# W4 — Auditoria 06 (branches w3-14/15/16/17)

Auditoria somente leitura das branches `w3-14a/b`, `w3-15a/b`, `w3-16a/b/c`,
`w3-17a/b/c` via `git diff orchestration/wave-3...orchestration/<branch>`.
Nenhum código de produção foi modificado; nenhuma rede, dependência externa ou
amostra foi executada. Documentação protegida (README, TESTING, ARCHITECTURE,
API_REFERENCE, ROADMAP, DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT,
DEVELOPMENT_STATUS) não foi tocada.

## Escopo real

| Branch | Unique commits vs `wave-3` | Artefatos |
| --- | --- | --- |
| `w3-14a` | 0 (idêntica a `wave-3`) | — |
| `w3-14b` | 1 (`c4756e9`) | `supply_chain.py`, `W3_14B.md`, 28 testes |
| `w3-15a` | 1 (`50979af`) | `code_iac_audit.py`, `W3_15A.md`, 34 testes |
| `w3-15b` | 1 (`89c4b25`) | `iac_code_audit.py`, `W3_15B.md`, 37 testes |
| `w3-16a/b/c` | 0 (idênticas a `wave-3`) | — |
| `w3-17a` | 1 (`87bad5d`) | `malware_triage.py`, `W3_17A.md`, 26 testes |
| `w3-17b` | 0 (idêntica a `wave-3`) | — |
| `w3-17c` | 1 (`6f51bda`) | `static_triage.py`, `W3_17C.md`, 32 testes |

As branches sem commits próprios não tinham código novo para auditar. Os 5
módulos novos foram lidos integralmente; as suítes focadas passam (157 testes,
0 falhas). Os bugs abaixo **não** são detectados por essas suítes.

## Resultado

**5 bugs confirmados** (reproduções locais, dados sintéticos):
- **2 ALTOS** (vazamento de segredo; parser HCL com perda de dados)
- **1 MÉDIO** (exceção não tratada em URL malformada)
- **2 BAIXOS** (falso positivo em `Fn::Sub`; falso positivo em porta loopback)

### Top 5

#### 1. [ALTO] Vazamento de segredo em `redact_text` / `scan_secrets` — `w3-15b`, G-0738/G-0739

`redact_text()` aplica o mascara assim:

```python
found = match.group(group) or match.group(0)
return match.group(0).replace(found, mask_secret(found), 1)
```

A substituição atinge a **primeira** ocorrência de `found` dentro de todo o
`match.group(0)`, que inclui o prefixo (`password=`, `api_key=`, ...). Quando o
valor secreto é igual a — ou substring de — esse prefixo, a máscara cai sobre o
nome da chave e o segredo permanece em claro em `evidence`, em `value` de
`list_header_policies`, em `command`/`url` de `detect_unpinned_downloads` e no
`context` de `findings_in_diff`.

```python
>>> redact_text("password=password")
'pa****rd=password'          # segredo "password" intacto
>>> redact_text("api_key=api_key")
'ap****ey=api_key'
>>> redact_text("secret=secret")
'[REDACTED]=secret'
>>> redact_text("password=pass")
'[REDACTED]word=pass'
>>> scan_secrets({"a.env": "password=password\n"})["findings"][0]["evidence"]
'pa****rd=password'
```

Isso contradiz diretamente a promessa do módulo e do `docs/W3_15B.md`:
"valores nunca aparecem completos em finding, evidência, log ou exportação
padrão" / "secret values are masked at discovery time and never copied into a
finding, log string or exported report". O campo `masked` está correto; a
fuga ocorre pela evidência. Correção: reconstruir a correspondência com
`match.group(0)[:start] + mask_secret(found) + match.group(0)[end:]`
(usando `match.start(group)`/`match.end(group)`), nunca `str.replace`.

#### 2. [ALTO] Parser HCL perde todas as entradas após a primeira em mapas/listas multilinha — `w3-15a`, G-0715/G-0718/G-0720

`_hcl_map()` usa `_split_top_level(inner)`, que separa **apenas por vírgula**.
Mapas HCL idiomáticos usam quebras de linha como separador, então só a primeira
chave sobrevive. Além disso, `_attributes()` não mascara o corpo de mapas
literais (mascara apenas blocos filhos), fazendo as chaves internas vazarem para
os atributos de topo do bloco.

```python
hcl = '''resource "aws_instance" "web" {
  tags = {
    Name = "web"
    Env  = "prod"
    Owner = "team-a"
  }
}
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.42.0"
    }
  }
}'''
missing_terraform_tags({"m.tf": hcl}, {"*": ["Name", "Env", "Owner"]})
# -> [{'missing': ['Env', 'Owner']}]   (ambas presentes no texto)
validate_provider_constraints({"m.tf": hcl})["providers"]
# -> aws: version "" / state "missing" (devia ser "pinned")
#    + provedores espúrios "source" e "version"
```

Impacto: inventário de tags corrompido, achados falsos de tags obrigatórias,
versão fixada de provider classificada como ausente e provedores inexistentes
no relatório. O `docs/W3_15A.md` afirma que o parser reconhece "mapas/listas",
o que não se sustenta para o formato multilinha padrão. Correção: separar
entradas também por newline no nível superior (respeitando deep e aspas) e
tratar `{...}` literal como corpo mascarado em `_attributes()`.

#### 3. [MÉDIO] `detect_external_endpoints` lança `ValueError` em porta malformada — `w3-15b`, G-0742

`urlsplit(raw)` está dentro de `try/except ValueError`, mas `split.port` é
lido fora dele. Portas inválidas ou fora de faixa quebram a varredura inteira:

```python
>>> detect_external_endpoints({"a.yml": "url: http://example.com:notaport/x\n"})
ValueError: Port could not be cast to integer value as 'notaport'
>>> detect_external_endpoints({"a.yml": "url: http://example.com:99999/x\n"})
ValueError: Port out of range 0-65535
```

O contrato declarado é "registros malformados são ignorados / ValidationError
para entradas inválidas", não exceção crua. Correção: calcular `port` dentro do
`try` (ou `try: port = split.port except ValueError: continue/skip`).

#### 4. [BAIXO] `Fn::Sub` com mapa de substituição explícito gera falso "unresolved" — `w3-15a`, G-0722

`_cfn_reference_names()` lê apenas os placeholders do template e os compara com
parâmetros, recursos e pseudo-parâmetros. Placeholders definidos no segundo
elemento do `Fn::Sub` não são considerados declarados:

```python
{"Fn::Sub": ["${Prefix}-${Env}", {"Prefix": "myapp"}]}
# Env é parâmetro -> OK; Prefix -> problems: "unresolved" (falso)
```

Correção: quando `value` for lista com mapa, incluir as chaves do mapa no
conjunto `declared` antes de validar.

#### 5. [BAIXO] Porta presa a loopback marcada como `public` — `w3-15b`, G-0735

`analyze_compose()` calcula `"public": bool(host)` e ignora `host_ip`.
`"127.0.0.1:9000:90"` (e `published` com `host_ip: 127.0.0.1`) aparece como
`public: true`, embora não seja exposto externamente. Correção: considerar
`host_ip` e marcar apenas quando o bind não for loopback.

## Verificações adicionais

- **Nenhuma execução de amostra:** nenhum `subprocess`, `os.system`, `eval`,
  `exec`, `socket` ou `urllib.request` nos cinco módulos novos. Os módulos de
  engenharia reversa (`malware_triage.py`, `static_triage.py`) não abrem
  arquivos; `supply_chain.py`/`iac_code_audit.py` leem apenas arquivos de
  configuração fornecidos pelo chamador, somente leitura. `capa_import.py`
  (G-0801..G-0803) e `modules/fuzzy_hash.py`
  (G-0810) permanecem intactos e são apenas reutilizados; as assinaturas
  `tlsh_distance(str, str)` / `ssdeep_compare(str, str)` usadas por
  `fuzzy_distance_report` conferem com o módulo existente (digests, não bytes).
- **Robustez:** mais de 1400 entradas de bytes aleatórios/truncados e PE/ISO mutados
  alimentaram `parse_pe_resources`, `parse_pe_imports`,
  `extract_build_metadata`, `detect_magic_family`, `detect_packer_markers`,
  `iso_boot_autorun` e `html_event_handlers` — nenhuma exceção fora
  `ValidationError`. As constantes de limite (64 MiB, 500 itens, 200 offsets,
  96 seções, 512 recursos, 8 MiB/1 MiB em `static_triage`, 500 arquivos/2 MB/
  500 achados em `iac_code_audit`) são aplicadas nos caminhos verificados.
- **Divergência doc↔código:** limites, `__all__` e contagem de testes (28/34/
  37/26/32) conferem com os documentos. As divergências relevantes são as
  garantias de privacidade (bug 1), de parsing de mapas HCL (bug 2) e de
  tratamento de erro (bug 3), todas com reprodução acima.
- **Não-objetivos:** não houve alteração de API pública, `api.py`, `web/`,
  `db.py`, testes existentes ou docs protegidos; nenhuma suíte completa foi
  executada; nenhum merge foi feito.

## Testes focados executados

`python3 -m unittest tests.test_w3_{14b,15a,15b,17a,17c}` em cópia isolada sob
`/tmp/opencode` (somente os módulos branch-específicos por cima de `wave-3`):
157 testes, 0 falhas. As reproduções de bugs usaram scripts de sonda descartáveis
no mesmo diretório temporário, sem tocar no worktree.
