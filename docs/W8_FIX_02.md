# W8-FIX-02 — correções e decisões de `W6-REVIEW-02`

Branch `orchestration/w8-fix-02`. Escopo: os 3 achados **confirmados** e os 3
**inconclusivos** de `docs/W6_REVIEW_02.md` (auditoria de `w6-fix-03` e
`w6-fix-08`). Somente `stdlib`; nenhum merge; nenhum documento proibido alterado
(README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/
INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS). Dados sintéticos em diretórios
temporários; nenhuma amostra real, nenhum subprocesso e nenhum acesso à rede
pelos testes (a única pesquisa com rede foi a leitura da spec pública FIRST,
feita pelo agente, não pelo código).

## Alinhamento da base

O branch `w8-fix-02` foi criado a partir de `orchestration/wave-4` (`ac7e764`),
linhagem que **não contém** `vuln_context.py`, `capture_review.py` nem
`resilience_checks.py` — os módulos auditados. Para corrigir o código sob revisão
o branch foi alinhado com a linhagem auditada: `orchestration/wave-3`
(`9105383`) mais os dois commits examinados pelo review, aplicados por
*cherry-pick* (`w6-fix-03` → `4042928`, `w6-fix-08` → `928959a`). Nenhum merge
foi criado.

## Achados confirmados — corrigidos (3/3)

### R02-N1 — `E:X`/`CR:X` rotulados `CVSS-BTE`

`parse_cvss()` usava `{"E","CR","IR","AR"} & metrics.keys()`, de modo que a
presença textual de `E:X` ou `CR:X` bastava para trocar `CVSS-B` por
`CVSS-BTE`, embora `X` signifique *Not Defined* e o score permaneça 9.3.

FIRST v4.0 spec §Nomenclature: *"The inclusion of the 'E' in the nomenclature is
appropriate if any Environmental metrics are used to generate the resulting
score. The inclusion of the 'T' ... if any Threat metrics are used"*; Table 12
define `E:X` como *Not Defined ... the default value*. Métrica não fornecida
não foi "usada".

**Correção:** só contam valores explicitamente fornecidos (`!= "X"`) nas
métricas de Threat/Environmental e nas modificadas. Verificado: `V40` →
`CVSS-B`; `V40 + /E:X/CR:X` → `CVSS-B` com o mesmo score; `E:P`/`CR:H` →
`CVSS-BTE`.

### R02-N2 — guarda `evidence/` no `capture_review`

`_export_destination()` verificava `resolved.parent.parts`. Assim
`destination=<dir>/evidence` escapava e falhava depois com
`IsADirectoryError`; um arquivo regular chamado `evidence` era aceito.

**Correção:** passou a verificar `resolved.parts` (o caminho resolvido
completo, incluindo o último componente). O teste cobre diretório `evidence`,
arquivo regular `evidence`, caminho aninhado, symlink e um destino ordinário
que continua funcionando.

### R02-N5 — subprocesso ainda possível com `allow_execution=True`

`isolated_parse()` iniciava um processo filho que importava e executava o módulo
escolhido pelo chamador sempre que `allow_execution=True`. O invariante I2
(nenhum módulo executa subprocessos) valia apenas no caminho padrão.

**Correção:** eliminação, não mitigação. Removidos `import subprocess`,
`import base64`, `_RUNNER_SOURCE` e todo o caminho de execução (incluindo
`preexec_fn`/`resource`). `allow_execution` é aceito por compatibilidade de API
mas é inerte: **nenhum** caminho inicia subprocesso, sempre com
`engine="disabled"`. Os parâmetros continuam validados. A linha de
`timeout_policy_report()` agora declara `enforcement="cooperative-deadline"`.
Os testes antigos que esperavam `engine="isolated-subprocess"` foram reescritos
como recusa, e um teste com `subprocess.run`/`Popen` espiados garante que nada
é chamado.

## Inconclusivos — decisões com evidência (3/3)

### R02-N3 — ordem de advisories vendor

FIRST não publica regras de remediação de fornecedores; a spec CVSS não arbitra
este caso. A decisão usa o próprio modelo de dados: `Advisory.published`.
**Decisão:** entre advisories vendor do mesmo CVE/produto, prevalece o mais
recente (`published` não vazio e maior, formato ISO ordenável); advisory sem
data fica em último; empates (inclusive todos sem data) são resolvidos por
`advisory_id` e `source`, tornando o resultado independente da ordem de
entrada. Aggregators continuam sem prevalecer sobre vendors. Implementado em
`_advisory_precedence()` + `max()`; testado nas duas ordens.

### R02-N4 — conflito EQ1/FIRST

`docs/W4_AUDIT_05.md`/`docs/W5_VERIFY_05.md` afirmavam que EQ1=1 continha apenas
três composições; `w6-fix-03` congelou `AV:L/PR:N/UI:N` → `100200`/8.6.

Evidência — FIRST CVSS v4.0 Specification Document v1.2, Table 24 (EQ1):

> Level 1: `(AV:N or PR:N or UI:N) and not (AV:N and PR:N and UI:N) and not AV:P`
> Highest Severity Vector(s): `AV:A/PR:N/UI:N or AV:N/PR:L/UI:N or AV:N/PR:N:/UI:P`

A spec define explicitamente que a coluna da direita traz os *highest severity
vectors* da classe e não todos os seus membros (com `AV:L/PR:N/UI:N` satisfazendo
as restrições). **Decisão:** manter `_eq1_level()` inalterado; o teste de
`w6-fix-03` está correto e a alegação anterior resultou de confundir membros
máximos com associação completa. Foi acrescentado o fundamento normativo no
código e testes que fixam as restrições da Tabela 24.

Fonte: https://www.first.org/cvss/v4.0/specification-document (Table 24, §8.3).

### R02-N6 — aceitação de `SI:S`/`SA:S` em vetor base

`w6-fix-03` passou a validar `SI`/`SA` com `_CVSS40_VALUES`, que inclui `S`,
aceitando um vetor base não previsto pela spec.

Evidência — FIRST CVSS v4.0 Specification Document v1.2:

- Tabelas 9 (SI) e 11 (SA): valores `High (H)`, `Low (L)`, `None (N)` apenas;
  a tabela de métricas também lista `SI`/`SA` como `[H,L,N]`.
- §4.2.1: *"A special case ... applies to the Modified Subsequent System
  Integrity (MSI) and the Modified Subsequent System Availability (MSA) which
  can be set to an additional special value of Safety (S) which is **not
  included in the Base Subsequent System impact metrics**."*
- Tabela 16: Safety suplementar usa `S:X/S:P/S:N`, não `SI:S`.

**Decisão:** a abertura era indevida. `parse_cvss()` voltou a rejeitar `SI:S` e
`SA:S` na base (via `_CVSS40_IMPACT`); `MSI:S`/`MSA:S` continuam válidos e
produzem EQ4=0. O teste `test_modified_sequential_impact_defaults_to_base` foi
corrigido para expressar Safety como `MSI:S`.

Fonte: https://www.first.org/cvss/v4.0/specification-document (§3.2, §4.2.1,
Tabelas 9, 11, 15 e 16).

## Verificação

- Comando (somente testes afetados):
  `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_w8_fix_02
  tests.test_w6_fix_03 tests.test_w3_13a tests.test_w3_24b tests.test_w3_11c`
- Resultado: **133 testes, OK**.
- Novo arquivo de regressão: `tests/test_w8_fix_02.py` (15 testes).
- Reproduções diretas confirmadas: `CVSS-B` com `E:X/CR:X` e score 9.3;
  `ValidationError` para `<dir>/evidence`; veredito `fixed` nas duas ordens de
  advisories; EQ1 `("L","N","N")=1` e macro `100200`; `engine=disabled` com
  `subprocess.run`/`Popen` espiados; rejeição de `SI:S`/`SA:S` e aceitação de
  `MSI:S` (macro `000000`).
- `py_compile` dos três módulos alterados: OK.
- `git diff --name-only`: apenas os arquivos de código/teste afetados e este
  documento; nenhum documento proibido.
