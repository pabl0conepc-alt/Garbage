# Importação em massa local (G-1051, G-1052, G-1053)

Módulo: `garbage_intel/bulk_import.py`. Corresponde à área 22 do catálogo:

| ID | Recurso | Função |
| --- | --- | --- |
| G-1051 | JSON Lines em importadores de grandes volumes | `iter_jsonl()` |
| G-1052 | Parquet para datasets locais | `read_parquet_metadata()` |
| G-1053 | Importação incremental de arquivos que cresceram | `IncrementalReader` |

Tudo é local e usa somente a biblioteca padrão: sem rede, sem `pyarrow`, sem
instalação e sem gravação nos arquivos importados. Este módulo não altera
`api.py` nem a interface web; é uma camada de leitura para chamadores locais.

## 1. JSON Lines (G-1051)

```python
from garbage_intel.bulk_import import iter_jsonl

for record in iter_jsonl("feed.jsonl", max_line_bytes=4 * 1024 * 1024):
    ...
```

`iter_jsonl(path, *, max_line_bytes=8388608, skip_blank_lines=True,
start_offset=0)` devolve um gerador com um valor JSON por linha (em geral um
objeto). A leitura é feita em modo binário com `readline(max_line_bytes + 2)`,
portanto a memória por linha é limitada antes da decodificação: uma linha
gigante não é carregada inteira para só depois ser rejeitada. O limite conta
**bytes de conteúdo**, sem contar `\n` nem `\r`. UTF-8 é decodificado de forma
estrita; linhas em branco são ignoradas por padrão; a última linha sem newline
é aceita. `start_offset` retoma a leitura num offset de byte (use os offsets
internos ou o estado da seção 3). Números de linha em erros são relativos a
`start_offset`.

Erros: `LineTooLongError` (linha acima do limite, com número da linha),
`InvalidJsonLineError` (JSON ou UTF-8 inválido), `FileNotFoundError`, e
`ValidationError` para caminho que não é arquivo regular ou parâmetro inválido.
Todos herdam de `BulkImportError`, que por sua vez é uma `ValidationError`.

## 2. Metadados de Parquet (G-1052)

```python
from garbage_intel.bulk_import import read_parquet_metadata

meta = read_parquet_metadata("dataset.parquet")
# version, num_rows, num_row_groups, created_by, schema,
# key_value_metadata, size_bytes, footer_offset, footer_bytes
```

O leitor verifica `PAR1` no início e no fim, lê o tamanho do footer como
`uint32` little-endian logo antes do `PAR1` final e decodifica somente a
estrutura Thrift compact `FileMetaData` ali contida. Foi implementado um
decoder mínimo desse protocolo (varint/zigzag, binário, lista/conjunto, mapa,
estrutura e booleano) apenas na biblioteca padrão. Os testes geram footers
sintéticos com um escritor compatível e confirmam, com um handle instrumentado,
que a região de dados do arquivo não é lida.

Devolve: assinatura, tamanho do arquivo, offset/tamanho do footer, `version`,
`num_rows`, contagem de row groups, `created_by`, nomes e tipos primitivos do
schema (`type`, `repetition_type`, `converted_type`, `num_children`) e
`key_value_metadata`.

### Limites honestos

- **Não lê páginas de dados**, não descomprime, não valida checksums, não lê
  página de dicionário, índice de página, bloom filter nem estatísticas de
  coluna. Não é um leitor de Parquet: é apenas um inspetor do footer.
- Row groups aparecem só como contagem; não há detalhe por coluna.
- Campos obrigatórios com tipo inesperado (por exemplo `schema` escalar) são
  rejeitados com `BulkImportError`, não com `TypeError` cru.
- `logicalType` aninhado e `column_orders` são ignorados. O schema devolvido
  usa os tipos primitivos e `converted_type` (o enum legado); tipos lógicos
  modernos não são traduzidos.
- Footer criptografado (campo 8 do `FileMetaData`) é rejeitado com erro claro.
- Limite padrão de 16 MiB para o footer (ajustável até 128 MiB); também há
  limites de profundidade, número de itens e tamanho de string no decoder,
  para um footer malicioso não esgotar memória.
- Strings inválidas em UTF-8 são substituídas por U+FFFD em vez de falhar.
- **Não houve validação cruzada com arquivos Parquet reais**: o ambiente é
  offline e não tem `pyarrow`, `duckdb`, `pandas` ou `fastparquet`. A
  compatibilidade foi verificada contra footers sintéticos que seguem o
  formato Thrift compact; um arquivo produzido por outra implementação deve
  ser conferido antes de depender desta leitura em produção.

## 3. Importação incremental (G-1053)

```python
from garbage_intel.bulk_import import IncrementalReader

reader = IncrementalReader(".garbage/bulk-import-state.json")
records = reader.read_new("feed.jsonl")   # só o que foi acrescentado
```

`read_new(path, *, max_records=None)` devolve uma **lista** com os registros
novos. A lista (em vez de um gerador) garante que o checkpoint só é gravado
depois que todas as linhas do lote decodificaram com sucesso. `max_records`
limita o tamanho do lote; o restante fica para a chamada seguinte.

O estado é um JSON local, gravado de forma atômica (arquivo temporário,
`fsync`, `os.replace`). Se `state_path` for omitido, o estado fica apenas em
memória. Por arquivo monitorado são guardados:

- `uuid`: identificador estável gerado na primeira leitura;
- `identity`: `[st_dev, st_ino]` do arquivo real (após resolver symlinks);
- `size` e `offset`: tamanho visto na última leitura e início da próxima linha;
- `mtime_ns`: horário de modificação nanossegundos;
- `frame`: SHA-256 do conteúdo da última linha consumida;
- `line_number`: última linha consumida.

O estado é indexado pelo **caminho usado pelo chamador** (absoluto, sem
resolver symlinks), não pelo `realpath`. Assim, reposicionar um symlink para
outro arquivo troca a identidade sob a mesma chave e dispara
`FileRotatedError`, em vez de criar um estado novo e reimportar o arquivo desde
o byte zero. Checkpoints antigos gravados sob `realpath` são adotados na
primeira leitura seguinte.

Comportamento:

1. Na primeira chamada o arquivo é lido desde o início e o estado é criado.
2. Chamadas seguintes leem só a partir do offset salvo. Linha sem newline no
   fim do arquivo fica pendente: seus bytes não são consumidos até o newline
   chegar, para não importar um registro parcial.
3. Se nada mudou, devolve `[]` sem reprocessar.
4. Se o caminho passa a apontar para outro inode, raise `FileRotatedError`.
5. Se o arquivo encolheu, raise `FileTruncatedError`.
6. Se o tamanho é igual mas o mtime mudou, raise `FileChangedError` (alteração
   ambígua no mesmo lugar). Em 4, 5 e 6 o estado **não** é alterado: cabe ao
   chamador chamar `reset()` se decidir reimportar. `snapshot(path)` devolve
   uma cópia do checkpoint para diagnóstico.

### Limites honestos

- Rotação não é reimportada automaticamente: `reset()` é explícito para evitar
  duplicatas. Um `reset()` sem argumento limpa todos os arquivos monitorados.
- A detecção usa inode, tamanho e mtime. Edições no meio de linhas **já
  consumidas** que preservem tamanho e mtime não são detectáveis sem reler o
  arquivo inteiro; o `frame` é registrado como trilha, não como verificação
  retroativa.
- Num filesystem com resolução de mtime grossa, uma reescrita de mesmo tamanho
  pode passar despercebida. Por outro lado, um `touch` sem mudança de conteúdo
  dispara `FileChangedError`; isso é uma decisão conservadora, não uma perda
  silenciosa de registros.
- Um mesmo arquivo monitorado por dois processos com o mesmo arquivo de estado
  não é coordenado: não há lock entre processos, e o último `os.replace`
  vence. Não use concorrência entre processos no mesmo estado.
- O arquivo de estado não contém os registros, só offsets, hashes e
  identificadores; ainda assim deve ficar em diretório local com permissões
  adequadas (por exemplo `.garbage/`, já ignorado pelo Git).

## 4. Testes

Somente este módulo é exercitado, com dados sintéticos em diretório temporário:

```sh
python3 -m unittest tests.test_bulk_import -v
```

Os 18 testes cobrem streaming, limite de linha, offsets, CR/LF, JSON e UTF-8
inválidos, leitura apenas do footer, assinaturas e limites de Parquet, e todos
os caminhos do estado incremental (append, linha parcial, truncamento, rotação,
mudança em lugar, lotes e estado corrompido).
