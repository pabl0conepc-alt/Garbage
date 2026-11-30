# Visualizador de logs local (`tools/log_viewer.py`)

CLI stdlib-only para ler logs locais ou exportados, filtrar por nível, período e
componente e **mascará-los antes de qualquer saída**. Não abre banco de dados,
não faz requisições, não escreve arquivos e não depende do pacote
`garbage_intel` nem de bibliotecas de terceiros.

```bash
python3 tools/log_viewer.py app.log other.log [opções]
cat export.log | python3 tools/log_viewer.py - --format json
```

Cada caminho é lido como arquivo regular; `-` lê a entrada padrão. Diretórios e
caminhos inexistentes são erros (saída 2). Nenhum segredo é ecoado, nem em
mensagens de erro: a mensagem de erro também passa por `mask_secrets()`.

## Filtros

| Opção | Comportamento |
| --- | --- |
| `--level NOME` | severidade **mínima** inclusiva: `TRACE`, `DEBUG`, `INFO`, `NOTICE`, `WARNING`, `ERROR`, `CRITICAL` (`WARN` e `FATAL` são aceitos como aliases). Linhas sem nível ficam de fora quando há filtro. |
| `--since ISO` | início inclusivo do período. |
| `--until ISO` | fim inclusivo; uma data sem hora vale até `23:59:59.999999`. |
| `--component TEXTO` | substring do componente, sem diferenciar maiúsculas; repetível, com lógica OR. Linhas sem componente ficam de fora quando há filtro. |
| `--secret VALOR` | valor secreto conhecido a mascarar; repetível. Nunca é impresso, mesmo em erro de argumento. |

Timestamps usam ISO 8601 (`2026-01-02`, `2026-01-02T03:04:05Z`,
`2026-01-02 03:04:05+00:00`, com frações de segundo). Sem fuso horário, são
interpretados como UTC. Linhas com timestamp ausente ou inválido não passam no
filtro de período. `--since`/`--until` inválidos encerram com código 2.

### Formatos reconhecidos

- JSON por linha: objetos com `timestamp`/`time`/`asctime`/`@timestamp`/`date`,
  `level`/`levelname`/`severity`/`lvl`, `component`/`logger`/`module`/`name` e
  `message`/`msg`/`event`/`text` (aliases alternativos).
- Texto: `TIMESTAMP LEVEL [componente] mensagem` ou
  `[TIMESTAMP] [LEVEL] [componente] mensagem`; o nível entre colchetes ou
  parênteses também é aceito, e o componente pode vir antes de `:` em vez de
  estar entre colchetes.
- Qualquer outra linha é preservada como mensagem, sem nível, componente ou
  timestamp. Linhas em branco são ignoradas.

`WARN` é normalizado para `WARNING` e `FATAL` para `CRITICAL` na saída.

## Saída

`--format text` (padrão) imprime `arquivo:linha: timestamp [NÍVEL] componente: mensagem`.
`--format csv` emite cabeçalho `timestamp,level,component,message,source,line`
com escape adequado; campos ausentes ficam vazios. `--format json` imprime um
único objeto:

```json
{
  "records": [
    {
      "timestamp": "2026-01-02T03:04:05Z",
      "level": "INFO",
      "component": "auth.service",
      "message": "login aceito api_key=***",
      "source": "app.log",
      "line": 1
    }
  ],
  "matched": 1,
  "returned": 1,
  "truncated": false,
  "stats": {"lines_read": 1, "lines_clipped": 0, "files_clipped": 0}
}
```

`matched` conta os registros que passaram nos filtros até a interrupção;
`returned`, os efetivamente emitidos; `truncated` indica que houve mais
registros ou que o limite de bytes foi atingido. O campo `source` é o caminho
fornecido (`-` para stdin).

## Limites

| Opção | Padrão | Finalidade |
| --- | --- | --- |
| `--max-lines N` | 200 | máximo de registros emitidos. |
| `--max-bytes N` | 1 MiB (1048576) | tamanho máximo **final** da saída, após formatação. |
| `--max-line-bytes N` | 64 KiB | apara linhas de entrada muito longas antes de interpretá-las. |
| `--max-file-bytes N` | 64 MiB | teto de leitura por arquivo; o corte é contado em `stats.files_clipped`. |

A leitura é em blocos de 64 KiB, sem carregar o arquivo inteiro em memória.
Quando um limite é atingido, a saída é fechada de forma consistente (JSON
continua válido, CSV mantém o cabeçalho) e `truncated` é `true` no JSON. Se até
o invólucro JSON/CSV não couber em `--max-bytes`, o comando falha com código 2.

## Mascaramento

`mask_secrets(mensagem, *secrets)` substitui por `***`:

- cada valor passado em `--secret`, em texto puro, codificado em URL e em base64
  (valores com menos de 4 caracteres são removidos literalmente);
- cabeçalhos e campos credential-shaped (`Authorization`, `X-API-Key`,
  `api_key`, `access_token`, `client_secret`, `password`, `cookie`, etc.);
- parâmetros de query (`api_key`, `token`, `sig`, `signature`, etc.);
- tokens `Bearer ...`.

O rótulo e o separador são preservados para que o analista veja *qual*
credencial falhou. Quebras de linha e tabs são colapsados, evitando que uma
entrada forje uma segunda linha de log. O mascaramento é aplicado a mensagem,
componente, timestamp e caminho de origem, além das mensagens de erro.

A não ser pelo próprio arquivo de log fornecido, a ferramenta não consulta
nada: não há rede, banco, resolução de identidades nem inferência sobre
pessoas. Os padrões de redação replicam os de `garbage_intel.redaction` para
manter a ferramenta independente e executável diretamente do repositório.

## Verificação

```bash
python3 -m unittest tests.test_log_viewer_tool
```

Os 16 testes cobrem os três formatos, os filtros, os limites, o mascaramento de
segredos (inclusive em erros de CLI), stdin/múltiplos arquivos e a ausência de
imports de rede ou banco.
