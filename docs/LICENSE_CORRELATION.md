# Correlação de licenças (declarações × textos)

Função: `garbage_intel/supply_chain.py::correlate_license_declarations`. Offline e somente metadados: os textos são fornecidos pelo analista; nada é baixado, resolvido ou executado.

```python
correlate_license_declarations(declarations, texts) -> dict
```

- `declarations`: `{componente: licença}` ou lista de `{component, license}` / pares.
- `texts`: `{licença: texto}` ou lista de `{license, text}` / pares.
- Para cada componente o texto da licença declarada é varrido atrás dos IDs de `KNOWN_LICENSE_IDS`:
  - `match` — o ID declarado aparece no texto;
  - `mismatch` — há texto, mas ele só mostra outras licenças;
  - `missing_text` — não foi fornecido texto para o ID declarado.
- Devolve `items` (`component`, `declared`, `status`, `recognized`), `counts`, `problems` e `summary`.

Limites: `MAX_LICENSE_DECLARATIONS` (10.000), `MAX_LICENSE_TEXT_BYTES` (128 KiB por texto). Entrada malformada levanta `ValidationError`. Testes: `tests/test_supply_chain_licenses.py`.
