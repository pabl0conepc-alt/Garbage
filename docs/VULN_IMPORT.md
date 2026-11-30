# Importação de achados de scanners (área 13)

`garbage_intel/vuln_import.py` converte três formatos de troca para um único
esquema em memória. É somente leitura e local: não faz requisições, não grava
banco e não executa nada do export.

| ID | Formato | Função | Ferramenta preservada |
| --- | --- | --- | --- |
| G-0601 | SARIF 2.x (JSON) | `import_sarif(data)` | `runs[].tool.driver.name` de cada run |
| G-0602 | GVM/OpenVAS GMP (XML) | `import_gvm_xml(data)` | `gvm` |
| G-0603 | Nessus `.nessus` (XML) | `import_nessus(data)` | `nessus` |

`normalize(data, fmt="auto")` detecta o formato pelo formato do documento e
chama a função correspondente; `fmt` também aceita `sarif`, `gvm`, `nessus` e
`finding`. Aceita `bytes`, `str` e, no caso do SARIF, o dicionário já
interpretado. Um dicionário com as chaves do esquema comum é normalizado como
um único achado. O retorno é sempre `list[Finding]`.

## Esquema comum

`Finding` é um dataclass imutável com seis campos de texto:

| Campo | Conteúdo |
| --- | --- |
| `tool` | Ferramenta de origem (SARIF: nome do driver; XML: `gvm`/`nessus`). |
| `id` | Identificador do achado: `ruleId` do SARIF, `oid`/nome da NVT no GVM, `pluginID` no Nessus. |
| `severity` | `critical`, `high`, `medium`, `low`, `info` ou `unknown`. |
| `target` | Alvo com porta quando aplicável (`src/app.py:42`, `192.0.2.10:443/tcp`). |
| `evidence` | Texto curto, limpo e com segredos removidos. |
| `raw_ref` | Posição no documento de origem, por exemplo `sarif:run[0]/results[2]`, `gvm:results[1]` ou `nessus:Report[0]/ReportHost[0]/ReportItem[2]`. Não é uma cópia do resultado bruto. |

`Finding.to_dict()` devolve os seis campos em um dicionário; `finding["tool"]`
e `finding.get(...)` também funcionam.

### Severidade

- SARIF: `properties["security-severity"]` do resultado ou da regra (nota
  CVSS-like 0–10) tem precedência; na ausência, `level` usa
  `error→high`, `warning→medium`, `note→low`, `none→info`.
- GVM: `threat` do resultado, depois o da NVT; rótulos como `Critical`,
  `High`, `Medium`, `Low`, `None`, `Log` e `False Positive` são mapeados.
  Sem rótulo, usa `severity`/`cvss_base`.
- Nessus: `severity` numérico `0→info`, `1→low`, `2→medium`, `3→high`,
  `4→critical`; na ausência, `risk_factor` e depois `cvss_base_score`.
- Nota numérica: `≥9 critical`, `≥7 high`, `≥4 medium`, `>0 low`, `0 info`.
  Valores inválidos viram `unknown`, nunca uma estimativa inventada.

`severity_from_score`, `severity_from_text`, `severity_from_nessus` e
`normalize_severity` expõem esses mapeamentos.

## Credenciais e dados de autenticação

Nada de credencial é armazenado no `Finding`:

- Os importadores leem apenas uma lista explícita de campos. `Policy`,
  `HostProperties`, `<credentials>` e `properties` arbitrárias do SARIF não
  são lidos — apenas `security-severity` é consultado em `properties`.
- `is_sensitive_key` reconhece nomes como `password`, `token`, `api_key`,
  `authorization`, `credential`, `cookie` e `private_key`; esses nomes fazem
  parte da lista de campos que nunca entram na saída.
- Como proteção adicional, `redact_secrets` substitui por `[REDACTED]` padrões
  presentes no texto de evidência: `Bearer`/`Basic`, JWT, chaves de nuvem,
  atribuições `password=...`/`token: ...` (também com chave entre aspas, como
  `"password": "..."` ou `'api_token': '...'`, e com prefixo, como
  `db_password=...` e `client_secret=...`), usuário em URL
  (`https://u:p@host`), parâmetros de URL com segredos e elementos XML como
  `<password>...</password>`.
- `target` também passa por essa limpeza e descarta usuário, consulta e
  fragmento de URLs.

## Limites e falhas

- No máximo 16 MiB por export e 10 000 achados por chamada; evidência é
  limitada a 4 000 caracteres.
- XML com `<!DOCTYPE`/`<!ENTITY` é recusado (sem expansão de entidades).
- JSON ou XML inválido, formato desconhecido e campos com tipo inesperado
  levantam `VulnImportError` (subclasse de `ValidationError`). Nenhum traço é
  retornado em vez de um achado parcial quando o documento não é do tipo
  esperado.

## Uso

```python
import json
from garbage_intel.vuln_import import import_sarif, normalize

with open("scan.sarif", "rb") as stream:
    findings = import_sarif(stream.read())
for finding in findings:
    print(finding.tool, finding.id, finding.severity, finding.target)

from_any_format = normalize(open("scan.nessus", "rb").read())  # detecta o formato
payload = [item.to_dict() for item in from_any_format]
```

## Testes

`python -m unittest tests.test_vuln_import -v` usa exports sintéticos e
verifica os três formatos, a precedência de severidade, a preservação da
ferramenta SARIF, a remoção de credenciais e os limites. Nenhum teste deste
módulo toca a rede, o banco ou a API.
