# W10_GAP_15B — fechamento de lacunas de G-0726..G-0750

Verificação por ID de **implementação, documentação, teste, offline e
não-objetivos** no bloco G-0726..G-0750 de `orchestration/wave-3`, usando
`orchestration/w3-15b` como referência (`git show
orchestration/w3-15b:docs/W3_15B.md`, `...:garbage_intel/iac_code_audit.py`,
`...:tests/test_w3_15b.py`). Os três arquivos do bloco estavam idênticos no
branch atual. Nenhum módulo foi duplicado: todas as correções ficaram em
`garbage_intel/iac_code_audit.py`; a API pública existente e os documentos
protegidos não foram alterados.

## Verificação por ID

| ID | Função | Implementação | Doc | Teste | Offline | Não-objetivos |
| --- | --- | --- | --- | --- | --- | --- |
| G-0726 | `import_ansible_lint` | ok | ok | ok | ok | ok |
| G-0727 | `analyze_playbooks` | ok | ok | ok | ok | ok |
| G-0728 | `validate_k8s_manifest` | ok | ok | ok | ok | ok |
| G-0729 | `compare_helm_releases` | **lacuna 1** — identidade usava campos de topo, ignorando `metadata.name` | ok | **amplificado** | ok | ok |
| G-0730 | `analyze_rego` | **lacuna 2** — atribuição no corpo da regra contada como regra | ok | **amplificado** | ok | ok |
| G-0731 | `import_conftest` | ok | ok | ok | ok | ok |
| G-0732 | `analyze_dockerfile_policies` | ok | ok | **amplificado** | ok | **lacuna 3** — `instructions` devolvia segredo declarado em `ENV` |
| G-0733 | `detect_dockerfile_privilege` | **lacuna 4** — `chmod 755` marcado como permissão ampla | ok | **amplificado** | ok | **lacuna 3** — `instruction` ecoava segredo |
| G-0734 | `import_hadolint` | ok | ok | ok | ok | ok |
| G-0735 | `analyze_compose` | **lacuna 5** — porta longa numérica (`target`/`published`) virava string vazia | ok | **amplificado** | ok | ok |
| G-0736 | `inventory_iac_dependencies` | ok | ok | ok | ok | ok |
| G-0737 | `iac_drift_map` | ok | ok | ok | ok | ok |
| G-0738 | `scan_secrets` | **lacuna 6** — atribuição genérica `TOKEN=...` não era detectada | ok | **amplificado** | ok | ok |
| G-0739 | `mask_secret`, `redact_text`, `export_secret_findings` | **lacuna 7** — valor no formato da máscara retornava ele próprio | ok | **amplificado** | ok | **lacuna 7** — evidência podia manter o segredo |
| G-0740 | `import_secret_reports` | ok | ok | ok | ok | ok |
| G-0741 | `compare_secret_findings` | ok | ok | ok | ok | ok |
| G-0742 | `detect_external_endpoints` | **lacuna 8** — porta malformada lançava `ValueError` | **amplificado** | **amplificado** | ok | ok |
| G-0743 | `list_header_policies` | ok | ok | ok | ok | ok |
| G-0744 | `analyze_ci_workflow` | ok | ok | ok | ok | ok |
| G-0745 | `detect_unpinned_downloads` | ok | ok | ok | ok | ok |
| G-0746 | `detect_mutable_ci_images` | ok | ok | ok | ok | ok |
| G-0747 | `license_report` | ok | ok | ok | ok | ok |
| G-0748 | `map_asvs` | ok | ok (tabela curada V2–V14, subconjunto) | ok | ok | ok |
| G-0749 | `security_pr_view` | ok | ok | ok | ok | ok |
| G-0750 | `parse_git_diff`, `findings_in_diff` | ok | ok | ok | ok | ok |

## Lacunas corrigidas (com regressão)

1. **G-0729 (implementação)** — `index_release` montava a identidade com
   `name`/`namespace` no topo do manifesto. Manifests Helm reais usam
   `metadata.name`; dois ConfigMaps viravam um único objeto e mudanças eram
   silenciosamente perdidas. A identidade agora usa `metadata.name` e
   `metadata.namespace` quando presentes, mantendo o fallback para campos de
   topo e para documentos anônimos.
2. **G-0730 (implementação)** — o regex de regras reconhecia qualquer
   atribuição `x = 1` dentro do corpo como uma regra, inflando `rule_count`.
   O parser agora acompanha a profundidade de chaves e só considera cabeçalhos
   no nível 0 (comentários ignorados).
3. **G-0732/G-0733 (não-objetivos)** — `_dockerfile_instructions` devolvia os
   argumentos crus, então `ENV API_KEY=...` e `RUN TOKEN=...` apareciam em
   `instructions` e no campo `instruction` dos achados. Os argumentos agora
   passam por `redact_text` antes de serem ecoados; a detecção de políticas e
   privilégios continua funcionando sobre o texto mascarado.
4. **G-0733 (implementação)** — o regex de `chmod` tratava qualquer modo com
   bits de execução (incluindo `755`) como "permissão ampla". Novo auxiliar
   `_wide_chmod_mode` só sinaliza escrita para grupo/outros (máscara `0o022`),
   bits especiais (`0o7000`) ou modos simbólicos `a+w`/`g+w`/`o+w`.
5. **G-0735 (implementação)** — `_text` descarta não-string, portanto
   `target: 443` e `published: 8443` da sintaxe longa (YAML ou dict) eram
   reportados como `""`. Novo auxiliar `_port_text` converte números em texto
   limitado, preservando `public: true`.
6. **G-0738 (implementação)** — o padrão de atribuição cobria `password`,
   `api_key`, `auth_token` etc., mas não `TOKEN=...`; agora `token` também é
   reconhecido e mascarado.
7. **G-0739 (não-objetivos)** — `mask_secret("ab****cd")` devolvia o próprio
   valor, pois a máscara gerada era idêntica ao segredo; `redact_text` e
   `scan_secrets` podiam deixar o valor intacto na evidência. Se a máscara for
   igual à entrada, o resultado passa a ser `[REDACTED]`.
8. **G-0742 (implementação/doc)** — `split.port` estava fora do `try/except`,
   então `https://host:abc` ou porta fora de faixa abortavam toda a varredura
   com `ValueError`. Porta inválida agora vira `null`; `docs/W3_15B.md` registra
   o comportamento e a nova contagem de testes.

## Offline e não-objetivos

- Nenhum módulo foi duplicado e nada foi escrito em disco; o módulo continua
  stdlib-only, sem `subprocess`, socket, `urllib.request` ou acesso a remoto
  Git. `os`/`pathlib` continuam restritos a leitura de arquivos fornecidos.
- Valores secretos continuam mascarados em achados, evidências, comandos
  exibidos e exportações; a lista de campos exportáveis não foi ampliada.
- Nenhum documento protegido (README, TESTING, ARCHITECTURE, API_REFERENCE,
  ROADMAP, DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT, DEVELOPMENT_STATUS) foi
  editado.

## Testes de regressão

Adicionados 8 testes em `tests/test_w3_15b.py` (37 → 45):

- `GapRegressionTests.test_g0729_helm_identity_uses_kubernetes_metadata`
- `GapRegressionTests.test_g0730_rego_body_assignment_is_not_a_rule`
- `GapRegressionTests.test_g0732_0733_dockerfile_echoes_are_masked`
- `GapRegressionTests.test_g0733_standard_755_mode_is_not_wide_permission`
- `GapRegressionTests.test_g0735_long_syntax_numeric_ports_are_reported`
- `GapRegressionTests.test_g0738_generic_token_assignment_is_detected_and_masked`
- `GapRegressionTests.test_g0739_mask_shaped_secret_is_still_redacted`
- `GapRegressionTests.test_g0742_malformed_url_port_does_not_raise`

Execução isolada (única suíte afetada):

```
python3 -m unittest tests.test_w3_15b -v   # Ran 45 tests — OK
```
