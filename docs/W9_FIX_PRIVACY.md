# W9-FIX-PRIVACY — correção de W7-SCAN-11-01 (G-1042)

Branch: `orchestration/w9-fix-privacy` (base `ac7e764`, linhagem wave-4).
Fonte do achado: `docs/W7_SCAN_11.md` em `orchestration/w7-scan-11` (`bd66338`).
Data: 2026-11-29. Stdlib/offline; nenhum merge, nenhum documento protegido
editado, nenhuma rede, dependência ou subprocesso de produção.

## Topologia

A base desta branch não contém os módulos de governança: eles vivem na
linhagem wave-3 e foram trazidos para a linhagem wave-4 por
`orchestration/w8-fix-04` (`8c9b4f4`). Sem mesclar branches, importei daí os
estados já corrigidos de `garbage_intel/privacy_governance.py` e
`garbage_intel/data_governance.py`; de `orchestration/w6-fix-06` (`4e49ed1`)
importei `tests/test_w3_21a.py`, `tests/test_w3_21b.py`,
`tests/test_w3_21c.py` e `docs/W3_21A.md` (necessário ao teste de cobertura
documental). Sobre esse estado apliquei apenas as correções abaixo.

## Bug corrigido — W7-SCAN-11-01 (médio-baixo)

`_share()` compara tipos de entidade **depois** de `_field_key()` (minúsculas,
separadores → `_`), mas `CONTACT_ENTITY_TYPES` guardava apenas grafias
compactas. Assim `mobile-phone` → `mobile_phone` e `full name` → `full_name`
não eram reconhecidos, e o bloqueio por `personal-entity` não disparava: a
proteção ficava só na heurística de formato do valor, que não cobre telefone
internacional nem nome sob chave genérica.

Correção em `garbage_intel/privacy_governance.py`: `CONTACT_ENTITY_TYPES` e
`PERSONAL_ENTITY_TYPES` passam a ser construídos por `_field_key()` sobre um
conjunto explícito de **todas** as variantes de campo de contato/identidade —
e-mail (`email`, `e-mail`, `email address`, `mail`, `correo`...), telefonia
(`phone`, `telefone`, `celular`, `mobile`, `mobile phone`, `phone number`...),
documentos (`cpf`, `cnpj`, `rg`, `passport`, `document`, `id number`...) e
pessoa/contato (`contact`, `person`, `person name`, `fullname`, `full name`,
`nome completo`, `name`, `username`, `address`, `birthdate`...). A comparação
em `_share()` permanece idêntica; a política é que passa a viver no mesmo
namespace normalizado. `sharing_policy_snapshot()` agora só publica tipos
normalizados. A verificação é local (nenhum dado é resolvido ou enviado).

Sondas do relatório após a correção:

```
share_case_fields({'type': 'mobile-phone', 'value': '+1 415 555 2671'}, 'public')
-> {'audience': 'public', 'shared': {}, 'dropped': ['/personal-entity'], 'fields_kept': 0}
share_case_fields({'type': 'full name', 'value': 'Joao Silva'}, 'public')
-> {'audience': 'public', 'shared': {}, 'dropped': ['/personal-entity'], 'fields_kept': 0}
```

## Observações informativas do relatório

- **`steps = max_steps + 1`:** já corrigido na base importada por W8-FIX-04.
  Sonda em `data_workbench.regex_search('a'*4000, '(a|a){50}z',
  max_steps=10000)` → `limited=True`, `reason='step_budget'`, `steps=10000`
  (exatamente o teto). Nenhuma alteração aqui.
- **Captura de `&`/`=` na regex de credencial:** confirmado
  (`password=password&x=1` → `password=pa********=1`). Corrigido em
  `garbage_intel/data_governance.py`: o valor de `credential_assignment`
  agora termina em `&` (separador de parâmetros de URL), mas mantém `=` para
  não truncar preenchimento base64 legítimo (`c2VjcmV0==`). Com isso o valor
  mascarado não herda o sufixo do parâmetro seguinte; o comportamento
  continua fail-closed.

## Testes

Somente as suítes autorizadas, com `unittest` puro:

```
python3 -m unittest tests.test_privacy_governance tests.test_w3_21a tests.test_w3_21b tests.test_w3_21c
Ran 120 tests ... OK
```

`tests/test_privacy_governance.py` (8 testes) cobre os dois probes exatos,
todas as variantes de alias com `type` e `entity_type`, normalização
adicional (caixa/separadores), snapshot sem grafias não normalizadas, a
não-regressão de entidade não pessoal (`domain`) e a regex de credencial
(`&` separador, `=` de base64 preservado).

Verificação anti-tautologia: copiando os testes para os arquivos **não
corrigidos** de `orchestration/w8-fix-04`, `tests.test_privacy_governance`
falha (47 falhas/subtestes), inclusive nos dois probes do relatório.

## Não-objetivos

Sem PII em exportações públicas (o compartilhamento falha fechado para
contatos), sem rede, sem dependências externas, sem alteração em
README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/
INSTALLATION/PLANO_OSINT*/DEVELOPMENT_STATUS, sem suíte completa e sem merge.

## Hashes (SHA-256 do conteúdo final)

- `garbage_intel/privacy_governance.py`: `f658b6ec1ab987ae256253e719d23c3178dc9d96a71be8a7afb94107c225cd7c`
- `garbage_intel/data_governance.py`: `61f159c7064a6edb6fcbff789d08055179c6bcd1e684c8f05153e09dcab826c0`
- `tests/test_privacy_governance.py`: `b9c857a6b593490de78a28f58a6e7f67e8a7fe1f25339296a5e4327e426374e7`
