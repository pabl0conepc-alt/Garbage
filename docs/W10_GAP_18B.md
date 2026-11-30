# W10 — fechamento de lacunas do bloco G-0876..G-0900 (W3-18B)

Branch: `orchestration/w10-w3-18b`. Base: `9105383db004739b5937dcc0fcab69a887e0d873`
(`orchestration/wave-3`). Referência lida com `git show orchestration/w3-18b:...`
(`docs/W3_18B.md`, `garbage_intel/detection_lifecycle.py`,
`tests/test_w3_18b.py`). Nenhum módulo foi duplicado: o bloco permanece na
seção G-0876..G-0900 do **módulo unificado**
`garbage_intel/detection_lifecycle.py`, que também abriga G-0854..G-0875. Os
renomes de merge `__w3_18a`/`__w3_18b` foram preservados, inclusive as duas
implementações de `export_package` e o dispatcher público.

## Método

Para cada ID foram conferidos: (a) implementação no módulo unificado,
(b) documentação em `docs/W3_18B.md`, (c) teste nominal em
`tests/test_w3_18b.py`, (d) fronteira offline (AST: somente biblioteca padrão
e o motor local `modules.yara_engine`; sem rede, subprocesso, download,
detonação, banco ou API) e (e) os não-objetivos (declarações fornecidas,
nenhuma aprovação/fusão/cópia automática, arquivos lidos apenas dentro de
`base_dir`, escrita apenas em `export_package(output_dir=...)`, valores
sintéticos fictícios).

A comparação com a origem mostrou que o unificado conserva integralmente as
25 funções públicas do bloco; as lacunas abaixo são do próprio bloco, não
divergência de merge.

## Matriz por ID

| ID | Função | Impl. | Doc | Teste | Offline | Não-objetivos | Situação |
| --- | --- | --- | --- | --- | --- | --- | --- |
| G-0876 | `compare_suppressions` | ok | ok | ok | ok | `copy_actions=[]` | OK |
| G-0877 | `build_content_package` | ok | ok | ok | ok | somente declaração | OK |
| G-0878 | `release_notes` | ok | ok | ok | ok | diff declarativo | OK |
| G-0879 | `verify_package` | ok | ok | ok | ok | leitura restrita a `base_dir` | OK |
| G-0880 | `import_yara_rules` | **lacuna 1** | ok (atualizada) | ok (amplificado) | ok | sem detonação | **corrigido** |
| G-0881 | `validate_yara_rules` | ok | ok | ok | ok | motor local, `evaluated=False` se indisponível | OK |
| G-0882 | `sigma_coverage_report` | **lacuna 2** | ok | ok (amplificado) | ok | cobertura declarada | **corrigido** |
| G-0883 | `map_controls` | ok | ok | ok | ok | não prova conformidade | OK |
| G-0884 | `parser_catalog` | ok | ok | ok | ok | catálogo declarativo | OK |
| G-0885 | `detect_field_renames` | ok | ok | ok | ok | candidatos, não fatos | OK |
| G-0886 | `normalize_fields` | ok | ok | ok | ok | não avalia regras | OK |
| G-0887 | `map_sensor_fields` | **lacuna 3** | ok | ok (amplificado) | ok | mapa é exemplo | **corrigido** |
| G-0888 | `import_ids_alerts` | ok | ok | ok | ok | alertas são registros | OK |
| G-0889 | `compare_sensor_alerts` | **lacuna 4** | ok | ok (amplificado) | ok | não funde alertas | **corrigido** |
| G-0890 | `capture_context` | ok | ok | ok | ok | versões declaradas | OK |
| G-0891 | `ruleset_drift` | ok | ok | ok | ok | sem aplicação automática | OK |
| G-0892 | `update_checklist` | ok | ok | ok | ok | nunca aprova | OK |
| G-0893 | `record_rationale` | ok | ok | ok | ok | somente em memória | OK |
| G-0894 | `fork_rule` | ok | ok | ok | ok | upstream intacto | OK |
| G-0895 | `attribution_report` | **lacuna 5** | ok | ok (amplificado) | ok | texto integral não reproduzido | **corrigido** |
| G-0896 | `normalize_rule_ast`, `compare_rule_asts` | ok | ok | ok | ok | heurística sintática | OK |
| G-0897 | `find_duplicate_rules` | ok | ok | ok | ok | não funde/remove | OK |
| G-0898 | `synthetic_log_examples` | ok | ok | ok | ok | RFC 5737 / `example.invalid` | OK |
| G-0899 | `sigma_compatibility` | ok | ok | ok | ok | nenhuma conversão | OK |
| G-0900 | `export_package` | **lacuna 6** | ok (atualizada) | ok (amplificado) | ok (grava só com `output_dir`) | não aprova nem implanta | **corrigido** |

## Lacunas confirmadas e correções

1. **G-0880 — evidência por tag era ignorada e chaves eram descartadas.**
   `import_yara_rules()` percorria apenas `meta.reference`; um dicionário de
   evidência indexado por tag não era vinculado. Além disso, quando a chave com
   o nome da regra estava presente, a atribuição
   `evidence_source[name] = evidence[name]` sobrescrevia o próprio dicionário
   e fazia todas as outras referências desaparecerem. Agora o mapa é copiado
   integralmente e as chaves `references | tags` são percorridas em ordem
   determinística; `matched_by` indica `reference` ou `tag`.
   Regressão: `test_g0880_tag_keyed_evidence_and_all_reference_keys_are_preserved`.
2. **G-0882 — cobertura parcial dependia da ordem do inventário.**
   O primeiro `entry` com `product` compatível era escolhido por ordem de
   inserção do dicionário de entrada, violando a convenção de saídas
   determinísticas/ordenadas. Passa a ser escolhida a chave lexicalmente menor
   entre os candidatos (`min(..., key=key)`).
   Regressão: `test_g0882_partial_coverage_ignores_inventory_order`.
3. **G-0887 — `conflicts` seguia a ordem de inserção de `overrides`.**
   Duas configurações equivalentes, com a ordem dos pares invertida, geravam
   listas de conflitos diferentes. O campo agora é ordenado por JSON canônico.
   Regressão: `test_g0887_conflicts_ignore_override_order`.
4. **G-0889 — tipo inválido em alerta terminava em `TypeError`.**
   `sensor`, `signature_id`, `signature_revision` e `timestamp` com valores
   compostos (dict/lista) quebravam `sorted()` ou a construção do conjunto,
   em vez de levantar `DetectionLifecycleError` como exige a convenção. Os
   quatro campos passam por validação escalar; a emissão é normalizada com
   `_text__w3_18b`. Regressão: `test_g0889_non_scalar_alert_fields_raise_lifecycle_error`.
5. **G-0895 — `manifest` não-dicionário causava `AttributeError`.**
   `attribution_report({"manifest": None})` falhava ao chamar `.get()`. Como
   em `verify_package` e `export_package`, um manifesto malformado é tratado
   como vazio; o relatório continua listando regras e licenças declaradas.
   Regressão: `test_g0895_malformed_manifest_is_ignored_not_crashed`.
6. **G-0900 — `export_package__w3_18b` duplicado em `__all__`.**
   O nome constava na lista principal e no `__all__.extend([...])`, quebrando
   a garantia de entradas únicas dos módulos unificados. A entrada redundante
   foi removida da lista principal; `__w3_18a`, `__w3_18b` e o dispatcher
   `export_package` continuam disponíveis.
   Regressão: `test_g0900_both_export_variants_are_exported_once`.

`docs/W3_18B.md` recebeu apenas a seção "Auditoria W10" com esses
comportamentos e o comando das suítes afetadas. Nenhum documento proibido
(README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/
INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS) foi editado.

## Hipóteses refutadas (sem alteração)

- G-0876/G-0878/G-0891/G-0897: relatórios apenas descrevem divergências;
  `copy_actions`, fusão e remoção não existem. G-0892 devolve `ready=False`
  enquanto faltam aprovações/testes/inventário/atribuição/rationale/diff.
- G-0879: sem `base_dir`, hashes declarados ficam `unverifiable` e não afetam
  `integrity`; com `base_dir`, `_resolve_path` barra absolutos e `..`.
- G-0881: sem amostras ou sem motor local, `evaluated=False`; nenhuma amostra
  é executada fora do motor determinístico local.
- G-0883/G-0884/G-0885/G-0886/G-0890/G-0899: relações, catálogos, renames e
  versões são declarações; nenhuma conversão, avaliação ou consulta externa.
- G-0888/G-0893/G-0894: `raw` e metadados são copiados, racionais ficam apenas
  no relatório e forks não alteram o objeto upstream.
- G-0898: os modelos embutidos usam somente `198.51.100.10`,
  `203.0.113.20` e `example.invalid`; o parâmetro `fields` é uma declaração
  explícita do operador e não é preenchido pelo módulo.
- Fronteira offline: AST do módulo não importa `socket`, `urllib`, `requests`,
  `subprocess`, `http`, `ftplib`, `paramiko` ou `shutil`. Nenhuma suíte tocou
  rede, banco, credenciais ou amostras reais.

## Testes de regressão

Novo arquivo `tests/test_w3_18b_gaps.py` (9 testes): matriz documental/teste
dos 25 IDs, presença das 26 funções públicas, fronteira offline por AST,
sentineles de não-objetivo e uma regressão para cada uma das seis lacunas.

Comando executado (somente suítes afetadas):

```sh
python3 -m unittest tests.test_w3_18a tests.test_w3_18b tests.test_w3_18b_gaps
```

Resultado: **73 testes, OK** (24 de `test_w3_18a`, 40 de `test_w3_18b` e 9 de
regressão).
