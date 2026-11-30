# W4-WIRE-06 — Exposição HTML das funções da Onda 3 (áreas 21–24)

Documento de **planejamento**. Nenhuma linha de `garbage_intel/api.py`, `web/`,
`db.py` ou de qualquer módulo da Onda 3 é alterada aqui. A implementação das
rotas/views fica para uma missão posterior, que deve seguir estritamente este
plano.

**Resumo:** 10 rotas propostas · 3 views propostas · 10 riscos mapeados.
Áreas 22 (ingestão) e 23 (UX) não têm módulo novo na Onda 3 neste snapshot:
exposição adicional = zero (ver §7).

---

## 1. Escopo e fontes (`git diff` contra `orchestration/wave-3`)

O base `orchestration/wave-3` é `0af25b5`. O diff por branch dá:

| Área | Branch (delta vs. wave-3) | Arquivo novo | Situação |
| --- | --- | --- | --- |
| 21 — privacidade/governança | `orchestration/w3-21b` (`1624fb6`) | `garbage_intel/data_governance.py` (+ `docs/W3_21B.md`) | 13 ideias G-1018..G-1034 |
| 21 — privacidade/governança | `orchestration/w3-21c` (`3580d76`) | `garbage_intel/privacy_governance.py` (+ `docs/W3_21C.md`) | ideias G-1035..G-1050 |
| 22 — ingestão | `orchestration/w3-22a`, `w3-22b` | **nenhum delta** (branches em `0af25b5`) | sem módulo novo |
| 23 — UX | `orchestration/w3-23a`, `w3-23b`, `w3-23c` | **nenhum delta** (branches em `0af25b5`) | sem módulo novo |
| 24 — confiabilidade | `orchestration/w3-24a` (`1b22a30`) | `garbage_intel/runtime_reliability.py` (+ `docs/W3_24A.md`) | 13 ideias G-1153..G-1165 |

Os três módulos são aditivos, `stdlib`-only, sem rede e marcados como
*opt-in* pela própria documentação. Isso é uma oportunidade: a exposição HTML
pode ser desenhada sem tocar em nenhum fluxo existente.

---

## 2. Princípios de exposição

1. **Toda rota passa pelo guard existente.** Reutilizar `_allowed_local_request()`
   (loopback + mesma origem) e `mask_secrets` / `sanitize_log` já usados em
   `api.py`. Nenhum esquema novo de autenticação, token ou CORS.
2. **Leitura primeiro.** `GET` para todo dado derivado; `POST` só quando a
   entrada é estrutural (rótulos, contadores, datas, manifests sintéticos) e
   nunca conteúdo de caso.
3. **Mascaramento obrigatório no servidor.** O cliente não pode pedir
   `authorized=True`, `get_key()`, nem qualquer valor bruto. A resposta é
   construída já mascarada, não confiada ao JS.
4. **Limites rígidos antes de delegar.** Caps próprios da rota, menores ou
   iguais aos caps do módulo; nenhum parâmetro do módulo (`max_bytes`,
   `max_findings`, `cases`, `max_depth`) é aceito diretamente da query.
5. **Sem efeito durável.** Nenhuma rota grava arquivo, cria tabela, inicia
   worker, altera estado de cofre nem dispara transporte. Estado em memória
   (`LocalUsage`, `PluginReviewRegistry`, `JurisdictionNotes`) é por processo e
   não sobrevive ao restart — a UI deve dizer isso explicitamente.
6. **Falha fechada.** Qualquer erro de validação volta como mensagem curta e
   sanitizada; nenhum payload, caminho ou trecho de texto do chamador é ecoado.

---

## 3. Rotas propostas (10)

Handlers seriam adicionados ao `ROUTES` de `api.py` em outra missão; a coluna
"Delegada" mostra a única função do módulo que cada handler deve chamar.

| # | Método | Rota | Delegada | View | Limites / mascaramento |
| --- | --- | --- | --- | --- | --- |
| 1 | GET | `/api/privacy/sharing-policy` | `sharing_policy_snapshot()` | `privacy` | Estático; sem conteúdo de caso. Expor `audiences`, `default`, `fields`, `personal_entity_types`. |
| 2 | GET | `/api/privacy/jurisdictions` | `configured_jurisdictions()` + `legal_disclaimer()` | `privacy` | **Só códigos** (`br`, `pt-br`, `eu`) + texto fixo do disclaimer. Nunca devolver o texto informativo digitado pelo operador. `is_legal_advice: False`. |
| 3 | GET | `/api/privacy/telemetry` | `usage_report()` | `privacy` | Agregados apenas; `content_fields_stored: []`, `transmitted: False`. Desligado por padrão — a UI mostra zeros sem habilitar nada. |
| 4 | POST | `/api/privacy/plugin-assess` | `assess_plugin_privacy(manifest)` | `privacy` | Body ≤ 64 KiB; manifest com chaves fixas; `plugin_id` ≤ 64; **`declared_hosts` substituído por `host_count`**; `author` nunca lido/devolvido. |
| 5 | GET | `/api/privacy/demo-dataset` | `synthetic_demo_dataset(seed, cases)` | `privacy` | `seed` inteiro 0..2³²-1, `cases` fixo em 1..2 (módulo permite até 5). Dados sintéticos; validação G-1043 já é interna. Sem leitura de disco. |
| 6 | POST | `/api/governance/retention-check` | `retention_alerts()` + `retention_summary()` | `governance` | ≤ 200 registros estruturais `{id, kind, created_at}`; `kind` ∈ `logs\|evidence\|derived`; sem campos de conteúdo, sem textos livres. |
| 7 | POST | `/api/governance/secret-preview` | `scan_config_for_secrets()` + `preview_secret_findings()` | `governance` | Body ≤ 256 KiB (módulo aceita 2 MiB); `authorized` **forçado a `False` no servidor**; máx. 50 achados; só `kind/label/line/column/length/fingerprint/truncated`. Nunca `value`, nunca `repr`. |
| 8 | GET | `/api/governance/vault-status` | `keyring_available()` + `LocalKeyVault.exists()` / `.is_unlocked()` | `governance` | Booleans apenas: `{vault_exists, unlocked, keyring_available}`. Sem caminho, sem providers, sem fingerprints, sem datas. Nenhum método de mutação é chamado. |
| 9 | GET | `/api/reliability/diagnostic` | `diagnostic_report(queue, metrics)` | `reliability` | Filtro `_assert_metrics_only` do módulo permanece; `mode: metrics-only`, `content_collected: False`. Fila e registry são instâncias do processo, **nunca alimentadas por HTTP**. |
| 10 | GET | `/api/reliability/integrity` | `sqlite_integrity()` / `zip_integrity()` / `package_integrity()` | `reliability` | `kind` ∈ `sqlite\|zip\|package`; `path` **relativo ao workspace**, sem `..`, sem absoluto, sem symlink, alvo ≤ 4 MiB. Nenhum arquivo é modificado. |

Nota de implementação (fora do escopo desta missão): as rotas 1–10 devem ser
registradas no tuple `ROUTES` com o mesmo padrão
`(method, re.compile(...), handler_name, limit)` das 110 rotas atuais; os
handlers devem reutilizar `_json`, `_error` e o tratamento de `AppError` já
presentes.

---

## 4. Views propostas (3)

Seguir o padrão atual: entrada em `G.NAV`, renderer em `G.views.<view>`, hash
`#/<view>` e `<script defer>` em `web/index.html`.

| View | Arquivo novo | Grupo / abas | Painéis | Rotas |
| --- | --- | --- | --- | --- |
| `privacy` | `web/views-privacy.js` | Grupo "Configurações", aba "Privacidade" | Política de campos; Jurisdição e disclaimer; Telemetria local (desligada); Avaliador de plugin; Dataset sintético | 1–5 |
| `governance` | `web/views-governance.js` | Grupo "Configurações", aba "Governança" | Verificação de retenção; Prévia de segredos (aviso de mascaramento); Status do cofre | 6–8 |
| `reliability` | `web/views-reliability.js` | Grupo "Configurações", aba "Confiabilidade" | Diagnóstico (somente métricas); Integridade de artefato | 9–10 |

Regras para as views:

- A visão de segredos exige clique explícito do operador ("Analisar texto"),
  nunca analisa automaticamente o que estiver em um campo; o texto enviado não
  é reexibido na resposta.
- O avaliador de plugin mostra `risk`, `score`, `reasons`, `host_count` e
  `needs_network_review`. Não há botão de aprovar/ativar.
- O painel de telemetria e o de jurisdição exibem o aviso:
  *"Contagem local, não persistida e não transmitida. Não é aconselhamento
  jurídico."*
- O diagnóstico de confiabilidade deixa claro que a fila está vazia por padrão:
  o módulo é opt-in e nada é agendado pela interface.
- Nenhuma view introduce `<iframe>`, script remoto, fonte externa ou
  dependência nova — apenas `api()` e componentes já em `app.js`.

---

## 5. Limites e mascaramento (resumo executivo)

| Superfície | Limite proposto | Máscara / transformação |
| --- | --- | --- |
| Corpo do preview de segredos | 256 KiB, ≤ 50 achados | `authorized=False` fixo; `value` → `<kind@linha:coluna len=N>`; `fingerprint` é SHA-256 truncado |
| Corpo do assessor de plugin | 64 KiB | `declared_hosts` → contagem; `author` descartado |
| Retenção | ≤ 200 registros, datas ISO curtas | `id` técnico; nenhum valor de caso |
| Dataset sintético | `cases` 1–2, `seed` 0..2³²-1 | Só `.example` / RFC 5737; auto-validação G-1043 |
| Jurisdição | 3 códigos, texto fixo | Texto do operador **não** devolvido; `is_legal_advice: False` |
| Status do cofre | 3 booleanos | Sem segredo, caminho, provider ou fingerprint |
| Diagnóstico | saída validada por `_assert_metrics_only` | Sem payload, checkpoint, erro, caminho ou id de caso |
| Integridade | caminho relativo, ≤ 4 MiB, sem symlink | Resultado numérico/booleano; sem conteúdo do arquivo |
| Erros HTTP (todas as rotas) | mensagem curta | `mask_secrets` + `sanitize_log`, herdados de `api.py` |

---

## 6. O que NÃO expor (denylist)

| Função / método | Área | Motivo |
| --- | --- | --- |
| `require_import_justification`, `justification_required`, `find_sensitive_fields` com dado real | 21 | Exigiria enviar CPF/documentos ao servidor. Uso permitido apenas como ferramenta local; a UI mostra a política, não um formulário de importação. |
| `share_case_fields`, `strip_author_metadata`, `validate_demo_document` sobre caso real | 21 | Operam sobre conteúdo de caso; exposição criaria canal de saída de PII. |
| `scan_config_for_secrets(authorized=True)`, `SecretFinding.value`, `get_key()` | 21 | Revelação de segredo. `as_dict()` é chamado sem `authorized`. |
| `LocalKeyVault.initialize/unlock/lock/set_key/rotate_key/delete_key/delete_all_credentials` | 21 | Mutações de cofre e senha mestre; risco de destruição e de vazamento por erro. |
| `export_egress_log`, `secure_cleanup`, `find_temp_files`, `prune_expired_cache` | 21 | Escrita/exclusão em disco e caminhos arbitrários. |
| `review_plugin`, `activation_gate`, `assert_activation_allowed`, `reset_reviews`, `enable/disable_local_telemetry`, `configure_jurisdiction_limits`, `reset_*` | 21 | Gates de ativação e estado mutável; nenhuma rota de ativação de plugin é criada. |
| `build_case_inventory` com registros reais | 21 | Contagens e hashes de evidências reais; apenas o formato estrutural é ilustrado na UI. |
| `JobQueue.enqueue/claim/heartbeat/complete/fail/pause/resume/cancel/recover/simulate_crash/requeue_interrupted`, `list_jobs`, `get` | 24 | Execução de trabalho e possibilidade de ler payloads de casos. |
| `WorkBudget.request/cancel`, `Backpressure`, `checkpointed_lines`, `run_pipeline`, `stress_read`, `corrupt_copy`, `FdLeakDetector` | 24 | Controle de processo, bytes de evidência e detalhes internos do servidor; uso é de/testes, não de interface. |
| Parâmetros de limite do módulo vindos da query (`max_bytes`, `max_findings`, `max_depth`, `max_corrupt_bytes`, `cases > 2`) | 21/24 | Evita ampliação de caps pelo cliente. |

---

## 7. Áreas 22 (ingestão) e 23 (UX) — decisão explícita: sem exposição nova

O `git diff` contra `orchestration/wave-3` para `w3-22a`, `w3-22b`, `w3-23a`,
`w3-23b` e `w3-23c` é **vazio** (todas apontam para `0af25b5`). Não há função
nova para expor e, portanto, **0 rotas e 0 views adicionais** nestas áreas.

O que já existe continua servindo:

- Ingestão: `/api/cases/import` (`api_case_import`, cap 72 MiB) e
  `/api/graph/import` — rotas consolidadas, fora do escopo desta missão.
- UX: views `a11y`, `keyboard`, `hexview` e os utilitários em `web/views-utilities.js`,
  além de `web/a11y.css` / `a11y.js`.

Qualquer alteração nestas superfícies deve ser tratada como missão separada,
com seu próprio diff — não como efeito colateral desta wire.

---

## 8. Riscos e mitigação (10)

| ID | Risco | Mitigação |
| --- | --- | --- |
| R1 | Texto de configuração com segredos viaja no corpo do POST (rota 7). | Cap 256 KiB, mascaramento forçado no servidor, sem persistência, sem log do corpo, aviso na UI. |
| R2 | PII poderia entrar por endpoints que aceitam datasets (G-1018/G-1042/G-1022). | Denylist do §6; rotas 6 e 7 aceitam só estrutura; nenhum campo de conteúdo é lido. |
| R3 | Texto livre de jurisdição ou mensagem de erro vaza. | Rota 2 devolve só códigos + disclaimer fixo; todas as rotas usam `mask_secrets`/`sanitize_log`. |
| R4 | Vazamento/destruição via cofre. | Rota 8 expõe apenas `exists`/`unlocked`/`keyring_available`; mutações e `get_key` na denylist. |
| R5 | Path traversal em verificação de integridade. | `path` relativo, sem `..`/absoluto/symlink, allowlist de workspace, ≤ 4 MiB. |
| R6 | Estado global em memória vaza entre requisições ou engana o operador. | Instância única por processo, não durável; UI sinaliza "não persistido"; sem rotas de reset. |
| R7 | Payload de fila exposto por `list_jobs`/`get`. | Não expostos; rota 9 só `diagnostic_report` com guarda `_assert_metrics_only`. |
| R8 | Execução remota de trabalho / controle de processo. | Denylist de `run_pipeline`, `claim/complete`, `simulate_crash`, `stress_read`, `corrupt_copy`, `WorkBudget`. |
| R9 | Hosts declarados no manifest revelam infraestrutura. | Rota 4 devolve `host_count`, nunca as strings. |
| R10 | Abuso de tamanho/DoS e origem não-local. | Caps por rota (§5) + guard de loopback/mesma-origem herdado de `_dispatch`; nenhuma rota nova de upload grande. |

Riscos **não** mitigados nesta missão (aceitos e documentados): a varredura de
segredos é heurística (falsos positivos/negativos); a avaliação de plugin é uma
ajuda de revisão, não veredito de segurança; a checagem de integridade não
estabelece autenticidade ou origem.

---

## 9. Não-objetivos

- Não escrever código em `api.py`, `web/`, `db.py` nem nos módulos da Onda 3.
- Não usar rede, instalar dependências, importar `keyring` obrigatoriamente ou
  abrir sockets/processos externos.
- Não criar tabelas, migrações, índices nem novas colunas.
- Não persistir segredos, texto de jurisdição, eventos de telemetria ou fila de
  jobs.
- Não identificar pessoas, enriquecer entidades nem fazer resolução de
  identidade.
- Não agendar workers, impor limites de cgroup/CPU ou prometer ganho de
  desempenho.
- Não apresentar informação jurídica como aconselhamento.
- Não alterar docs proibidos: `README`, `TESTING`, `ARCHITECTURE`,
  `API_REFERENCE`, `ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`,
  `PLANO_OSINT`, `DEVELOPMENT_STATUS`.
- Não fazer merge: o commit desta wire permanece apenas em
  `orchestration/w4-wire-06`.

---

## 10. Estado

Planejamento concluído; nenhum teste precisa ser executado (nenhum código foi
modificado). Arquivo entregue: `docs/W4_WIRE_06.md`. A implementação posterior
deve ser validada com `python3 -m unittest tests.test_w3_21b tests.test_w3_21c
tests.test_w3_24a` e com a suíte existente de `api.py`, sem alterar o
comportamento das 110 rotas atuais.
