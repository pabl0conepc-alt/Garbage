# W10_GAP_15A — Fechamento de lacunas de G-0701..G-0725

Branch: `orchestration/w10-w3-15a` (sem merge). Base: `orchestration/wave-3`.
O módulo `garbage_intel/code_iac_audit.py`, os testes `tests/test_w3_15a.py`,
`docs/W3_15A.md`, `garbage_intel/sarif_code.py`, `tests/test_sarif_code.py` e
`docs/SARIF_CODE.md` foram conferidos com `git show orchestration/w3-15a:...` e
chegaram idênticos à versão publicada. Nenhum módulo foi duplicado: as correções
foram feitas no módulo existente.

Critérios verificados por ideia: implementação presente, documentação, teste,
operação offline/pura e respeito aos não-objetivos (nenhuma rede, subprocesso,
abertura/gravação de arquivo, execução de ferramentas/playbooks/templates/CDK,
cópia de trechos de código ou de valores secretos e nenhuma alteração de APIs
públicas existentes).

## Auditoria por ID

| ID | Implementação | Doc | Teste | Offline | Não-objetivos | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0701 | `validate_sarif` (`sarif_code.py`) | Sim (`SARIF_CODE.md`) | Sim (`test_sarif_code.py`) | Sim | Somente envelope SARIF | OK — reaproveitado, não duplicado |
| G-0702 | `extract_regions` (`sarif_code.py`) | Sim | Sim | Sim (sem rede; leitura local somente-leitura e limitada) | Nenhuma escrita; path validado | OK — não duplicado |
| G-0703 | `map_cwe` (`sarif_code.py`) | Sim | Sim | Sim | Catálogo local, sem consulta externa | OK — reaproveitado via importação existente |
| G-0704 | `import_semgrep` | Sim | Sim | Sim | `extra.lines` descartado | OK |
| G-0705 | `import_codeql_sarif` | Sim | Sim | Sim | Caminhos de database reduzidos ao basename; comandos não copiados | OK |
| G-0706 | `import_bandit` | Sim | Sim | Sim | Campo `code` descartado | OK |
| G-0707 | `import_gosec` | Sim | Sim | Sim | Campo `Code` descartado | OK |
| G-0708 | `import_cargo_audit` | Sim | Sim | Sim | Sem execução de `cargo` | OK |
| G-0709 | `import_eslint` | Sim | Sim | Sim | Sem execução de `eslint` | OK + regras com namespace corrigidas |
| G-0710 | `import_cpp_sarif` | Sim | Sim | Sim | Nenhuma ferramenta C/C++ executada | OK |
| G-0711 | `detect_moved_duplicates` | Sim | Sim | Sim | Ambiguidade não resolvida por palpite | OK |
| G-0712 | `compare_findings` | Sim | Sim | Sim | Somente objetos do chamador | OK |
| G-0713 | `create_baseline` | Sim | Sim | Sim | Datas estritamente `YYYY-MM-DD` | OK + validação corrigida |
| G-0714 | `validate_baseline` | Sim | Sim | Sim | Relatório em `problems`, sem exceção por registro | OK + datas semanais recusadas |
| G-0715 | `terraform_inventory` | Sim | Sim | Sim | HCL não avaliado nem executado | OK |
| G-0716 | `compare_terraform_plan` | Sim | Sim | Sim | Diferenças por digest curto, sem valores | OK |
| G-0717 | `summarize_terraform_plan` | Sim | Sim | Sim | `before`/`after` contados, nunca copiados | OK |
| G-0718 | `missing_terraform_tags` | Sim | Sim | Sim | Valores de tags não copiados | OK + tags nulas/branco corrigidas |
| G-0719 | `terraform_modules` | Sim | Sim | Sim | Nenhum módulo baixado | OK |
| G-0720 | `validate_provider_constraints` | Sim | Sim | Sim | Nenhum provider instalado | OK |
| G-0721 | `import_pulumi_manifest` | Sim | Sim | Sim | Valores de inputs/outputs nunca copiados | OK + secretos aninhados contados |
| G-0722 | `analyze_cloudformation` | Sim | Sim | Sim | `Fn::ImportValue` contado, nunca resolvido | OK + mapa local de `Fn::Sub` corrigido |
| G-0723 | `import_cdk_template` | Sim | Sim | Sim | Nenhum comando `cdk`/arquivo acessado | OK + templates em texto aceitos |
| G-0724 | `analyze_ansible` | Sim | Sim | Sim | Sem conexão, import de role ou execução de módulo | OK + blocos e `become: false` corrigidos |
| G-0725 | `inventory_ansible_dependencies` | Sim | Sim | Sim | Sem download de roles/collections | OK + entradas em texto aceitas |

## Lacunas corrigidas

1. **G-0709** — o filtro de segurança só comparava o prefixo completo do
   identificador; regras namespaced como `@typescript-eslint/no-eval` e
   `react/no-danger` eram descartadas. `_is_security_rule()` também compara o
   segmento final da regra.
2. **G-0713/G-0714** — `date.fromisoformat()` aceita datas semanais
   (`2026-W05-1`), contrariando o contrato `YYYY-MM-DD`. `create_baseline`,
   `validate_baseline` (entradas) e `as_of` agora exigem o formato de calendário
   com regex explícita.
3. **G-0718** — uma tag com valor `None` era considerada presente
   (`str(None)` → `"None"`). `_tag_present()` trata nulo e texto em branco como
   ausentes.
4. **G-0721** — secretos aninhados (`inputs.cfg.password.fn::secret`) não eram
   contados. `_count_secrets()` percorre inputs/outputs com limite de profundidade.
5. **G-0722** — as chaves do mapa de variáveis local de `Fn::Sub`
   (`["${Env}-${Suffix}", {"Suffix": "dev"}]`) eram reportadas como referências
   não resolvidas. Passam a ser ignoradas; apenas referências reais entram em
   `references`/`problems`.
6. **G-0723** — `templates` com texto YAML/JSON e `properties.template` em texto
   eram convertidos em `{}`, gerando stacks vazias. `_as_template()` aceita os
   dois formatos sem abrir arquivos.
7. **G-0724** — tarefas dentro de `block`/`rescue`/`always` não eram inventariadas
   (o grupo era contado como uma tarefa sem módulo) e `become: false` com
   `become_user` continuava marcado como privilegiado. `_iter_tasks()` desdobra
   os grupos e a revogação explícita agora se aplica também ao `become_user`.
8. **G-0725** — entradas de `requirements.yml` escritas como texto
   (`- geerlingguy.nginx`, `- community.general`) eram silenciosamente
   descartadas. Passam a ser registradas como roles/collections.

Nenhuma assinatura pública, constante de limite ou versão de parser foi
alterada. As ideias G-0701..G-0703 continuam implementadas apenas em
`sarif_code.py`; um teste verifica que não há duplicação (`__all__` e identidade
das funções reaproveitadas).

## Testes

Somente os módulos afetados foram executados:

```
python3 -m unittest tests.test_w3_15a -q   → Ran 43 tests — OK
python3 -m unittest tests.test_sarif_code -q → Ran 24 tests — OK
```

Os 9 testes de regressão adicionados em `GapClosureTests` cobrem cada lacuna
acima com dados sintéticos, sem arquivos, processos, soquetes ou rede. Nenhum
documento proibido (README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/
DATABASE_SCHEMA/INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS) foi editado.
