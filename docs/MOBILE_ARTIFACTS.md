# Artefatos móveis (área 07 do catálogo)

Helpers offline para **dados técnicos de dispositivo fornecidos pelo próprio
proprietário**. O módulo `garbage_intel/mobile_artifacts.py` usa apenas a
biblioteca padrão (`zipfile`, `re`, `pathlib`), não faz rede e não lê arquivos
de terceiros. Ele não extrai conteúdo de bugreports nem interpreta dados
pessoais, mensagens, contatos ou coordenadas de pessoas.

| ID | Função | Entrada | Saída |
| --- | --- | --- | --- |
| G-0301 | `organize_bugreport(zip_path)` | ZIP de bugreport do proprietário | índice dos membros agrupado por subsistema, com nomes inseguros rejeitados |
| G-0302 | `parse_dumpsys(text)` | saída textual de `dumpsys` | seções técnicas com campos `chave: valor` / `chave=valor` |
| G-0303 | `parse_pm_packages(text)` | saída de `pm list packages` / `dumpsys package` | pacote, versionCode, UID e permissões declaradas |

Não há integração com `api.py`, banco de dados ou interface: são funções
puras, chamadas pelo código que já possui o artefato autorizado.

## G-0301 — organização do bugreport

```python
from garbage_intel.mobile_artifacts import organize_bugreport

result = organize_bugreport("bugreport-dispositivo.zip")
result["groups"]["FS"]["entry_count"]      # quantidade de arquivos em FS/
result["groups"]["FS"]["entries"][0]["path"]  # caminho normalizado
result["rejected"]                          # nomes recusados e motivo
```

O subsistema é o **primeiro componente do caminho** (`FS`, `proto`,
`screenshots`...). Arquivos na raiz vão para `root`; uma entrada de diretório
na raiz forma o grupo com o próprio nome. Cada entrada traz `path`, `size`,
`compressed_size` e `is_dir`. O resultado também contém `source` (somente o
nome do arquivo), `total_entries`, `accepted_entries`, `rejected_entries`,
`total_bytes` e `truncated`.

Segurança:

- `/` e `\` são tratados como separadores, então um nome criado para Windows
  também é validado em Linux;
- são rejeitados caminhos absolutos, letras de unidade (`C:`), UNC (`\\host\`),
  componentes `..`, componentes vazios/só pontos e caracteres de controle;
- nomes aceitos são normalizados (`a//b` → `a/b`) e nunca são usados para
  gravar em disco — **apenas o diretório central do ZIP é lido**, o conteúdo
  dos membros nunca é aberto;
- entrada inválida ou ZIP corrompido gera `ValidationError`, sem incluir o
  caminho do operador na mensagem.

Limite: no máximo `MAX_ENTRIES` (50 000) entradas indexadas; acima disso,
`truncated` é `True`.

## G-0302 — seções de `dumpsys`

```python
from garbage_intel.mobile_artifacts import parse_dumpsys

result = parse_dumpsys(texto_dumpsys)
result["section_names"]                 # ["battery", "wifi", "memory"]
result["sections"]["battery"]["fields"]["level"]  # "87"
result["skipped"]                       # seções não processadas (só o nome)
```

Reconhece marcadores `DUMP OF SERVICE <serviço>:`, cabeçalhos entre `===` e
títulos simples (linha sem indentação terminando em `:`, seguida de linhas
indentadas). Títulos repetidos são mesclados: `DUMP OF SERVICE battery:` e
`Current Battery Service state:` viram a mesma seção `battery`. Apelidos
comuns (`Wi-Fi` → `wifi`, `meminfo` → `memory`, `activity_manager` →
`activity`) são normalizados. Sem cabeçalho, todo o texto vira a seção
`unsectioned`.

Privacidade:

- seções sobre localização, contas, notificações, contatos, SMS/MMS, histórico
  e afins **não são processadas**; apenas o nome aparece em `skipped`;
- valores de campos com chave sensível (SSID, BSSID, serial, IMEI, telefone,
  e-mail, coordenadas, tokens...) são substituídos por `[redacted]`;
- só são devolvidos o cabeçalho e os pares chave/valor técnicos — nunca linhas
  brutas de log.

Cada seção traz `header`, `fields`, `line_count`, `field_count` e `truncated`.
O resultado global traz `field_count` e `redacted_count`. Valores são limitados
a `MAX_VALUE_LENGTH` (500) caracteres e seções a `MAX_FIELDS_PER_SECTION` (400)
campos / `MAX_SECTIONS` (120) seções.

## G-0303 — gerenciador de pacotes

```python
from garbage_intel.mobile_artifacts import parse_pm_packages

result = parse_pm_packages(texto_pm)
result["packages"][0]["package"]       # "com.example.app"
result["packages"][0]["version_code"]  # 42
result["packages"][0]["uid"]           # 10023
result["packages"][0]["permissions"]   # ["android.permission.INTERNET", ...]
```

Aceita:

- `pm list packages`, inclusive com `-f` (caminho do APK), `-U` (UID),
  `-i` (instalador) e `--show-versioncode`;
- blocos de `dumpsys package <pacote>` / `pm dump`, com `versionCode=`,
  `versionName=`, `userId=` e a lista `requested permissions:`;
- linhas `uses-permission: name='...'` de `aapt dump permissions`.

Pacotes repetidos são mesclados em ordem de primeira aparição (o primeiro
valor não vazio vence); permissões são validadas, deduplicadas e mantidas na
ordem em que aparecem. Cada pacote traz `package`, `version_code`,
`version_name`, `uid`, `installer`, `source_path`, `enabled`, `system` e
`permissions`. O resultado global traz `package_names`, `package_count`,
`permission_count`, `ignored_lines` e `truncated`. Limites: `MAX_PACKAGES`
(2000) pacotes e `MAX_PERMISSIONS_PER_PACKAGE` (500) permissões por pacote.

Qualquer texto que não seja `str` gera `ValidationError`. Nenhum número de
telefone, nome de pessoa ou coordenada é copiado para o resultado.

## Testes

Os testes são sintéticos (ZIPs e textos gerados em diretório temporário) e não
usam artefatos reais:

```bash
python3 -m unittest discover -s tests -p 'test_mobile_artifacts.py' -v
```
