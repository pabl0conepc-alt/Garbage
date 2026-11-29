# Validador de configuração do workspace (`tools/config_validator.py`)

Ferramenta CLI nova, local e somente leitura. Valida a configuração do
workspace a partir de três fontes:

1. **settings do banco** — tabela `application_settings`, chaves de API em
   `intel_api_keys` e senhas em `taxii_servers`;
2. **variáveis de ambiente** — ambiente do processo e, opcionalmente, um
   arquivo `.env` indicado explicitamente;
3. **manifests de plugin** — `plugin.json` em cada pasta do diretório de
   plugins.

Detecta segredos em claro, caminhos inseguros e valores fora de intervalo.
Cada achado traz `severity` (critical, high, medium, low ou info), uma mensagem
curta e `fix` (correção sugerida). **Nenhum valor de configuração é impresso**:
nem em texto, nem em JSON, nem em mensagens de erro.

## Limites

- somente biblioteca padrão do Python (`sqlite3`, `json`, `re`, `ipaddress`,
  `argparse` etc.);
- sem rede, sem subprocessos, sem gravar arquivos e sem importar
  `garbage_intel` — a ferramenta é independente do pacote da aplicação;
- não instala, aprova, executa ou modifica plugins; não altera settings,
  variáveis de ambiente nem o banco (abertura em modo `mode=ro`);
- não é um scanner de vulnerabilidades nem um gerenciador de segredos: apenas
  sinaliza o que encontra e sugere a correção.

As regras de settings replicam `garbage_intel.db.SETTING_SCHEMA` e os limites
de permissions replicam `garbage_intel.plugins.DEFAULTS` / `LIMITS`. Os testes
comparam as regras de settings com `SETTING_SCHEMA` para evitar divergência
silenciosa.

## Uso

```bash
python3 tools/config_validator.py
python3 tools/config_validator.py --database /caminho/intelligence.sqlite3 \
    --plugins-dir /caminho/plugins --env-file /caminho/.env
python3 tools/config_validator.py --json --fail-on high
```

| Opção | Efeito |
| --- | --- |
| `--database PATH` | banco a validar (padrão: `GARBAGE_DATABASE` ou `.garbage/intelligence.sqlite3`) |
| `--plugins-dir PATH` | plugins a validar (padrão: `GARBAGE_PLUGINS_DIR` ou `plugins/` ao lado do banco) |
| `--env-file PATH` | inspeciona também um `.env`; não é procurado automaticamente |
| `--json` | relatório estruturado, sem valores sensíveis |
| `--fail-on LEVEL` | severidade mínima que gera saída 1; padrão `medium`; `none` nunca falha |

Códigos de saída: `0` sem achados no nível escolhido, `1` com achados nesse
nível ou superior, `2` erro de uso/leitura (por exemplo, argumento inválido).

## O que é verificado

### Settings do banco

- chaves desconhecidas em `application_settings` (`low`);
- `choice`: valor fora das opções declaradas (`high`);
- `boolean`: valor que não representa true/false (`high`);
- `integer`: não numérico ou fora dos limites declarados, por exemplo
  `intel.max_workers` entre 1 e 16 e `board.autosave_delay_ms` entre 300 e
  30000 (`high`);
- `endpoint` (`ai.base_url`): URL inválida, `http://` para host remoto,
  credencial no userinfo ou segredo na query string (`high`/`critical`);
- `text` (`ai.model`): tamanho acima de 200 caracteres (`medium`);
- credencial em qualquer valor de setting (`critical`);
- chave de API armazenada em `intel_api_keys.secret` (`medium`, sugere
  `SNIPER_<PROVIDER>_API_KEY`) e senha em `taxii_servers.password` (`high`).

O banco é aberto em modo somente leitura (`mode=ro`); tabelas ausentes geram
apenas um aviso `info`, não um erro.

### Variáveis de ambiente

- segredo em variável cujo nome não indica credencial (`high`); variáveis
  `*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD` etc. são o local correto e não
  são sinalizadas apenas por conterem um segredo;
- valor placeholder (`changeme`, `your-api-key`, ...) em variável de segredo
  (`medium`);
- em `.env`: qualquer credencial em claro (`high`), inclusive em variáveis
  secretas, com sugestão de injeção em tempo de execução e rotação da chave;
- variáveis de caminho (`GARBAGE_NATIVE_DIR`, `GARBAGE_TESSERACT`,
  `GARBAGE_PDFTOPPM`, `GARBAGE_CLAMD`, `GARBAGE_CLAMSCAN`,
  `GARBAGE_SCREENSHOT_BROWSER`): segmento `..`, symlink, caminho inexistente ou
  permissões largas (`high`/`low`). `GARBAGE_DATABASE` e
  `GARBAGE_PLUGINS_DIR` são verificados como fontes, não duplicados aqui.

### Manifests de plugin

- JSON inválido, objeto ausente ou campo desconhecido (`medium`);
- credencial em qualquer campo/string do manifest (`critical`);
- `entry` com diretório, `..` ou extensão diferente de `.py` (`high`);
- `permissions.network` com host que não seja domínio público em minúsculas,
  ou que aponte para localhost/rede local (`high`);
- `permissions.max_requests` > 50, `timeout_seconds` > 60 ou
  `max_output_kb` > 1024, valores não inteiros ou abaixo de 1 (`high`);
- `contacts_target: true` (`low`);
- plugin sem digest aprovado no `plugin_registry` do banco (`info`).

O arquivo `plugin.json` não é executado e o código do plugin nunca é importado.

### Caminhos e permissões

Para o banco, o `.env`, o diretório de plugins e cada pasta de plugin:

- segmento `..` ou symlink (`high`);
- arquivo legível/gravável por grupo ou outros (`high` — sugestão: `chmod 600`);
- diretório gravável por grupo ou outros (`high` — sugestão: `chmod 755`).

## Segredos nunca são impressos

A detecção usa padrões conhecidos (PEM, AWS, GitHub, OpenAI, Slack, Google) e
um heuristic conservador de atribuição/entropia. A função pública
`looks_like_secret(valor)` devolve apenas `True`/`False`. Todo campo de um
achado passa por uma sanitização final (`_safe_text`) que substitui o texto por
`[redacted]` quando ele ainda parecer uma credencial. Nenhuma linha de arquivo,
valor de banco ou valor de ambiente é interpolado em mensagens, fixes ou no
JSON. Assim, um achado pode dizer *onde* está o problema sem revelar *o que*
está lá.

## Relatório

```json
{
  "database": "...",
  "plugins_dir": "...",
  "env_file": null,
  "summary": {"critical": 0, "high": 1, "medium": 0, "low": 2, "info": 0, "total": 3},
  "findings": [
    {
      "severity": "high",
      "source": "database",
      "location": "application_settings:intel.max_workers",
      "check": "out_of_range",
      "message": "The integer setting is outside its allowed range.",
      "fix": "Use an integer between 1 and 16."
    }
  ],
  "ok": false
}
```

A saída em texto usa o mesmo conteúdo, com uma linha `[severidade]` por achado
seguida de `Fix: ...`.

## API Python

O módulo pode ser importado diretamente (`tools` não é um pacote; carregue por
caminho de arquivo se necessário):

```python
from config_validator import validate_workspace, format_report, scan_database

report = validate_workspace(database="...", plugins_dir="...", env={})
print(format_report(report))
```

`validate_workspace` aceita `database`, `plugins_dir`, `env_file` e `env` e
retorna um dicionário serializável. `scan_database`, `scan_environment`,
`scan_env_file` e `scan_plugin_manifests` podem ser usados isoladamente.

## Testes

```bash
python3 -m unittest tests.test_config_validator_tool
```

Os testes usam apenas diretórios temporários, um banco SQLite criado no teste e
um ambiente controlado; nenhum segredo real é usado. Verificam limpeza de
workspace válido, intervalos, segredos (banco, ambiente, `.env` e manifest),
caminhos/permissões, manifests inválidos, `--json`, `--fail-on` e a garantia de
que o valor secreto nunca aparece na saída.
