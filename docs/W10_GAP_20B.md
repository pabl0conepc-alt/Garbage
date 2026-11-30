# W10 — Fechamento de lacunas do bloco G-0976..G-1000 (wave-3)

Branch: `orchestration/w10-w3-20b`. Base: `orchestration/wave-3` @ `9105383`.
Módulo: `garbage_intel/incident_ops.py`. Testes: `tests/test_w3_20b.py`.
Documento de referência do bloco: `docs/W3_20B.md`.

A base era idêntica a `orchestration/w3-20b` (`git show orchestration/w3-20b:...`) —
as lacunas abaixo eram herdadas da implementação original e já haviam sido
identificadas em revisões posteriores (`W6_REVIEW_04`, `W6_FIX_05`, `W6_FIX_07`,
`W8_FIX_01`), mas **não** estavam presentes neste tronco. Foram corrigidas aqui,
sem merge, com testes de regressão.

## 1. Lacunas encontradas e corrigidas

| ID | Lacuna | Correção | Arquivo |
|---|---|---|---|
| G-0980 | `build_recovery_order()` contava apenas arestas cujo destino existia em `services`; um serviço que dependia de serviço **não declarado** entrava em `order` com `blocked=[]` e `cyclic=False`. | `indegree` passa a contar **todas** as dependências declaradas; o dependente permanece em `blocked`. Ciclos e a ordem por criticidade/nome foram preservados. | `garbage_intel/incident_ops.py` |
| G-0984 | `confirm_root_cause()` aceitava uma causa confirmada com retrospectiva + evidência mesmo **sem nenhuma hipótese** correspondente, e também quando a única hipótese com a mesma descrição estava `discarded`/`unvalidated`. | Exige hipótese com a mesma descrição e status `validated`; sem correspondência ou com hipótese não validada, `ValidationError`. | `garbage_intel/incident_ops.py` |
| G-0979 / G-0980 | Nomes públicos genéricos `Statement` e `Dependency` colidiam com modelos de outros módulos W3 (`ir_dossier`, `supply_chain`, `vuln_lifecycle`). | Renomeados para `ApprovedStatement` e `ServiceDependency` (definição, anotações, `IncidentOperations`, `__all__`); nomes antigos removidos, sem aliases, conforme a política de desambiguação. | `garbage_intel/incident_ops.py` |
| G-1000 / JSON | `to_json()` de `ClosureReport` e `IncidentOperations` duplicava a lógica de serialização determinística. | Uso do helper compartilhado `validation.JsonRecordMixin` (saída compacta, `sort_keys`, `ensure_ascii=False` preservados). Helper aditivo em `garbage_intel/validation.py`. | `garbage_intel/incident_ops.py`, `garbage_intel/validation.py` |

Nenhuma lacuna de implementação, documento, teste, offline ou não-objetivos foi
encontrada nos demais IDs. Nenhuma API pública pré-existente ao bloco foi
alterada; nenhuma dependência externa foi adicionada.

## 2. Verificação por ID

Legenda: **I** implementação · **D** doc (`W3_20B.md`) · **T** teste ·
**O** offline (somente stdlib + `errors`/`validation`; sem rede, subprocesso,
`os.system`, abertura de arquivos, banco, API, CLI ou rotas) ·
**N** não-objetivos (nenhuma ação externa: nada é enviado, executado, buscado ou
alterado no mundo real; "verificação" e "pré-condições" são declarações do
operador).

| ID | I | D | T | O | N | Observação |
|---|---|---|---|---|---|---|
| G-0976 | ok | ok | ok | ok | ok | checklist local de integridade antes de restauração externa |
| G-0977 | ok | ok | ok | ok | ok | hash/algorithm validados; `verified` exige etapa `validation` marcada |
| G-0978 | ok | ok | ok | ok | ok | comunicação registrada; nada enviado |
| G-0979 | ok | ok | ok | ok | ok | `ApprovedStatement`; campos de destinatários recusados |
| G-0980 | ok | ok | ok | ok | ok | dependência não declarada agora bloqueia a recuperação (corrigido) |
| G-0981 | ok | ok | ok | ok | ok | critérios imutáveis após encerramento |
| G-0982 | ok | ok | ok | ok | ok | revisão + critérios obrigatórios; bloqueia duplo encerramento |
| G-0983 | ok | ok | ok | ok | ok | retrospectiva com causas, fatores, lacunas e evidências |
| G-0984 | ok | ok | ok | ok | ok | causa confirmada exige hipótese validada correspondente (corrigido) |
| G-0985 | ok | ok | ok | ok | ok | lições vinculadas a `future_task_id`/papel, não a pessoas |
| G-0986 | ok | ok | ok | ok | ok | controle exige lição e método de verificação |
| G-0987 | ok | ok | ok | ok | ok | import local (JSON/dict/lista) com deduplicação; sem consulta externa |
| G-0988 | ok | ok | ok | ok | ok | indisponibilidade de fonte documentada; sem contato com a fonte |
| G-0989 | ok | ok | ok | ok | ok | `source_mode` fixo em `fictional-local` |
| G-0990 | ok | ok | ok | ok | ok | cartões fictícios; dados reais recusados |
| G-0991 | ok | ok | ok | ok | ok | tempos derivados de minutos declarados no exercício |
| G-0992 | ok | ok | ok | ok | ok | compara declarado vs. aprovado (ausentes, extras, ordem) |
| G-0993 | ok | ok | ok | ok | ok | rascunho → aprovado → publicado; versão estritamente maior |
| G-0994 | ok | ok | ok | ok | ok | pré-condições usam apenas `declared_met` |
| G-0995 | ok | ok | ok | ok | ok | apenas ações informativas locais |
| G-0996 | ok | ok | ok | ok | ok | comandos, mudanças operacionais e sintaxe de shell recusados |
| G-0997 | ok | ok | ok | ok | ok | link http(s) controlado pela organização; nunca buscado |
| G-0998 | ok | ok | ok | ok | ok | contatos institucionais fornecidos pelo administrador; sem pessoas |
| G-0999 | ok | ok | ok | ok | ok | seções por tipo; pendências listadas sem descrição |
| G-1000 | ok | ok | ok | ok | ok | relatório exige encerramento; `to_json()` determinístico via mixin |

A varredura `test_module_is_offline_and_action_free` continua cobrindo o módulo
inteiro (ausência de imports de rede/`subprocess`, `os.system`, `open(` e
`urlopen`), agora com 31 testes no arquivo.

## 3. Testes de regressão adicionados

Em `tests/test_w3_20b.py` (nenhum teste existente removido, alterado ou relaxado):

- `test_g0980_undeclared_dependency_blocks_recovery` — dependência não declarada
  mantém o dependente em `blocked` (G-0980).
- `test_g0984_root_cause_requires_matching_validated_hypothesis` — sem hipótese
  correspondente ou com hipótese não validada, a confirmação é recusada (G-0984).
- `test_public_model_names_are_disambiguated` — `ApprovedStatement` e
  `ServiceDependency` presentes em `__all__`; `Statement`/`Dependency` ausentes
  (G-0979/G-0980).

Comandos executados (**somente módulos afetados**):

```
python3 -m compileall -q garbage_intel/incident_ops.py garbage_intel/validation.py tests/test_w3_20b.py
python3 -m unittest tests.test_w3_20b -v          # 31 testes ... OK
python3 -m unittest tests.test_validation_layer tests.test_incident_model -q   # 33 testes ... OK
```

## 4. Escopo

- Somente biblioteca padrão; offline; sem merge; sem novas dependências.
- Nenhum documento protegido editado (`README`, `TESTING`, `ARCHITECTURE`,
  `API_REFERENCE`, `ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`,
  `PLANO_OSINT*`, `DEVELOPMENT_STATUS`).
- Arquivos alterados: `garbage_intel/incident_ops.py`,
  `garbage_intel/validation.py`, `tests/test_w3_20b.py`, `docs/W3_20B.md`
  (apenas a contagem de testes) e `docs/W10_GAP_20B.md`.
