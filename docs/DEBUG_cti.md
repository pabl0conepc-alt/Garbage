# Depuração — exportação CTI, SARIF, vuln, CAPA, Sigma, SBOM e Ghidra

Escopo: `garbage_intel/{cti_export,sarif_code,vuln_import,capa_import,sigma_validator,sbom,reverse_export}.py`,
testes e documentação associados. Sem dependências, sem rede, sem tocar em
`api.py`, `web/` ou nos documentos proibidos. Foram encontrados **4 bugs**
(1 alto, 2 médios, 1 baixo). `capa_import.py`, `sigma_validator.py` e
`reverse_export.py` não apresentaram bugs confirmados nesta rodada.

| # | Bug | Severidade | Reprodução mínima | Causa | Correção | Teste de regressão | Arquivos |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Fail-open: `collection_basis` com rótulo TLP explícito não era tratado como restrito | **Alto** | `is_restricted({"collection_basis": "TLP:RED"})` → `False`; `filter_restricted([...])` devolvia o registro. Também `tlp:red`, `TLP RED`, `TLP:AMBER+STRICT`. | `is_restricted()` comparava o valor apenas com as chaves literais de `INTERNAL_CLASSIFICATIONS` (`restricted`, `restrito`, `secret`, ...), sem remover o prefixo `TLP:`/`TLP ` nem reconhecer o nível `red` sozinho. Observações e indicadores derivados podiam chegar ao bundle STIX/CSV/MISP. | Novo `_restricted_collection_label()`: normaliza prefixo, `amber+strict` e níveis TLP; continua sem tratar valores desconhecidos como restritos (o campo é livre, conforme a doc). | `tests/test_cti_export.py::TlpPolicyTests::test_tlp_prefixed_collection_basis_is_restricted` | `garbage_intel/cti_export.py`, `tests/test_cti_export.py`, `docs/CTI_EXPORT.md` |
| 2 | Perda de campo SBOM: `originator` descartado quando `supplier` é `NOASSERTION` | **Médio** | `import_spdx_json({"packages":[{"name":"lib","SPDXID":"SPDXRef-lib","supplier":"NOASSERTION","originator":"Organization: Acme", ...}]})` → `supplier == ""`, sem `originator` em `extra`. Igual em tag-value e RDF. | `_component_from_spdx_fields()` usava `supplier or originator`: `"NOASSERTION"` é truthy, então o originator nunca era consultado; além disso `originator` faz parte da lista de campos conhecidos e era excluído de `extra`, contrariando `docs/SBOM.md`. Em RDF, `_rdf_package_fields()` parava no `supplier` e nunca lia `originator`. | Quando o fornecedor normalizado é vazio, usa-se o `originator`; caso contrário ele é preservado em `extra`. Aplicado aos três adaptadores SPDX (JSON, tag-value, RDF). | `tests/test_sbom.py`: um teste em cada uma de `SpdxJsonTests`, `SpdxTagValueTests`, `SpdxRdfTests` (`test_originator_is_used_when_supplier_is_noassertion`) | `garbage_intel/sbom.py`, `tests/test_sbom.py`, `docs/SBOM.md` |
| 3 | Credenciais vazavam no texto de evidência: chaves entre aspas ou com prefixo | **Médio** | `redact_secrets('{"password": "hunter2"}')`, `redact_secrets("'api_token': 'abcdefgh1234'")`, `redact_secrets("client_secret=supersecret")` e `redact_secrets("db_password: hunter2")` devolviam a string original. | `_ASSIGNMENT` exigia `\b<nome>\b` imediatamente antes de `:`/`=`; aspas ao redor da chave impediam o `\b` seguinte e o `\b` inicial não permitia prefixos como `client_`/`db_`. Scanner output frequentemente cita JSON ou usa nomes prefixados. | Regex agora aceita chave opcionalmente aspas-duplas/simples e prefixos `[A-Za-z0-9]+[_-]`, preservando o nome completo na substituição; mantidas as proteções contra falsos positivos (`notpassword`), redação repetida e aspas de fechamento. | `tests/test_vuln_import.py::VulnImportTests::test_quoted_and_prefixed_secret_keys_are_redacted` | `garbage_intel/vuln_import.py`, `tests/test_vuln_import.py`, `docs/VULN_IMPORT.md` |
| 4 | Validação SARIF aceitava `message.text` com tipo inválido | **Baixo** | `validate_sarif({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"X"}},"results":[{"message":{"text":42}}]}]})` retornava `valid` e transformava o número em `""`, contrariando a doc que exige string opcional. | `validate_sarif()` validava o tipo de `message` (objeto), mas não o de `message.text`; `_message_text()` silenciosamente devolvia `""`. | Verificação explícita: quando `text` presente e não nulo, deve ser `str`; caso contrário `ValidationError` com `message.text` no texto. | `tests/test_sarif_code.py::ValidateSarifTests::test_rejects_non_string_message_text` | `garbage_intel/sarif_code.py`, `tests/test_sarif_code.py` (doc já declarava a regra) |

## Verificação

Comandos executados (somente os módulos do escopo):

```sh
python -m unittest tests.test_cti_export tests.test_sarif_code \
  tests.test_vuln_import tests.test_capa_import tests.test_sigma_validator \
  tests.test_sbom tests.test_reverse_export -q
# Ran 115 tests ... OK
```

Antes das correções, os 6 testes de regressão acima falhavam (12 falhas em
subtestes). Não houve mudança de comportamento nos testes existentes desses
módulos. Nenhuma dependência ou acesso à rede foi adicionado.

## Não-objetivos / não encontrado

- `capa_import.py`: análise de confiança explícita, limites de árvore/evidência e
  comparação `added/removed/unchanged/changed` funcionam conforme a doc; nenhum
  bug confirmado.
- `sigma_validator.py`: gramática AND/OR/NOT com parênteses, subconjunto YAML,
  fixação local e histórico não apresentaram falhas reproduzíveis; limitações
  de agregações/curingas são declaradas e os erros são relatados, não
  interpretados.
- `reverse_export.py`: normalização de hashes/arquitetura/seções, import JSON/CSV
  e mapeamento de offsets (inclusive a regra da seção mais estreita) não
  apresentaram falhas confirmadas.
- Nenhuma divergência adicional doc↔código relevante foi encontrada nos demais
  módulos; detalhes de contagem de testes nas docs são apenas informativos.
