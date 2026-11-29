# Melhorias em file intelligence

Este documento registra o endurecimento de
`garbage_intel/modules/file_intel.py` mantendo as assinaturas públicas. Todo o
processamento continua somente leitura, em memória e baseado apenas na
biblioteca padrão: nenhuma amostra é executada, emulada, extraída para disco ou
buscada na rede.

## Limites de análise

- `_PARSER_LIMITS` agora usa os tetos que o próprio módulo já aplica: 500
  entradas de arquivo, 6 000 caracteres de string, 1 MiB de expansão e
  profundidade 64. Antes os padrões do `parser_limits` eram tão altos que as
  verificações nunca disparavam.
- `_STRING_LIMITS` aplica `check_item` e `check_string` com os limites reais de
  extração de strings. Um estouro marca `strings["truncated"]` e interrompe a
  varredura; nenhum texto é retido além do limite.
- O cabeçalho `mimetype` de um EPUB é lido com `archive.open(...).read(40)` em
  vez de descomprimir o membro inteiro.
- `analyze_bytes()` rejeita tipos inviáveis e verifica o tamanho **antes** de
  copiar um `bytearray` do chamador; a mensagem informa o tipo recebido e a
  contagem de bytes.

## Detecção de truncamento

O resultado de `analyze_bytes()` ganhou o campo `truncation` (lista ordenada de
notas) e o finding `truncated-structure`. As notas também são derivadas das
mesmas flags usadas em `structural-note`, sem duplicar texto.

Origens detectadas:

| Formato | Sinal observado |
| --- | --- |
| ELF / PE / Mach-O | Cabeçalho inválido ou tabelas declaradas além dos bytes fornecidos. Falhas de parse viram nota, não exceção. |
| GZIP | Fluxo terminado antes do trailer (CRC32/tamanho). Um bomb limitado pelo preview continua classificado apenas como limite de descompressão. |
| ZIP | Ausência do registro EOCD `PK\x05\x06`; a listagem fica incompleta. |
| TAR | Ausência dos dois blocos zero finais. |
| PDF | Marcador `%%EOF` ausente no fim do arquivo. |

`_parse_structure()` concentra a conversão de `ValueError`, `struct.error`,
`IndexError` e `OverflowError` em notas, preservando hashes, strings,
indicadores e assinaturas embutidas mesmo quando o cabeçalho está cortado.

## Mensagens de erro

- `_uint()` informa deslocamento, bytes necessários e bytes disponíveis.
- `_brief_error()` transforma exceções em uma linha curta (no máximo 120
  caracteres), sem quebras ou texto de arquivo não saneado, antes de entrar nas
  notas estruturais.
- `ValidationError` de `analyze_bytes()` e da ponte de aquisição inclui tipo,
  contagens e limite aplicado, mantendo as substrings usadas pelos testes
  existentes (`4 MiB`, `must not be empty`).

## Integração segura

- `parser_limits`: um único `Budget` cobre os tamanhos não comprimidos
  declarados por todos os membros ZIP, e o budget do preview GZIP usa o mesmo
  `_PARSER_LIMITS`. Estouros viram notas estruturais; nenhuma alocação é feita
  antes da verificação.
- `acquisition.py`: `analyse_partition_table()` rejeita caminhos, texto e
  objetos antes de chamar `parse_partition_table()`, aplica o limite de 8 MiB
  daquele módulo e prefixa as mensagens de validação. Nenhum dispositivo ou
  caminho de evidência é aberto e nenhum comando é executado.

## Compatibilidade e não-objetivos

Assinaturas públicas, formatos de saída existentes e limites numéricos não
mudaram; a saída apenas acrescenta `truncation` e uma limitation. Arquivos bem
formados continuam com `truncation == []`.

Fora de escopo: execução ou detonação, extração de arquivos, detecção de
ciclos/referências em formatos estruturados, orçamento de tempo de CPU, fuzzing
e builds com sanitizers nativos.

## Testes

```bash
python3 -m unittest -v tests.test_file_intel_improvements
```

Os testes geram todos os bytes sinteticamente em memória e não abrem amostras
suspeitas do sistema de arquivos.
