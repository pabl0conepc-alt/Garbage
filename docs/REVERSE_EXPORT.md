# Ponte de exportação/importação com o Ghidra (área 16)

Módulo: `garbage_intel/reverse_export.py` (somente biblioteca padrão).

| ID | O que entrega | Função |
| --- | --- | --- |
| G-0751 | Exportar hashes, formato e arquitetura para uso no Ghidra externo | `export_for_ghidra(artifacts, *, as_bytes=False)` |
| G-0752 | Importar resultados que o usuário exportou do Ghidra em JSON ou CSV | `import_ghidra_json(data)`, `import_ghidra_csv(text)` |
| G-0753 | Associar nomes de funções a offsets e seções do binário original | `map_functions_to_offsets(functions, sections)` |

## Limites e segurança

Este módulo **não** faz engenharia reversa automática, **não** executa amostras
e **não** abre conexão de rede. Ele apenas formata metadados já coletados e
converte o que o analista trouxer manualmente do Ghidra. Nenhum nome de função
é inventado: se o Ghidra não enviou uma função, a lista de funções fica vazia.
A associação de offsets usa somente a tabela de seções fornecida; quando o
endereço não cai em nenhuma seção, o resultado marca `mapped=False` com
offsets nulos em vez de estimar um valor.

## G-0751 — exportação

`artifacts` aceita um dicionário de artefato, uma lista deles, bytes brutos
(nesse caso MD5, SHA-1 e SHA-256 são calculados localmente) ou um dicionário
com a chave `artifacts`. O retorno é um dicionário serializável em JSON; com
`as_bytes=True` ele volta como JSON UTF-8 em `bytes`.

Cada entrada contém:

- `id` e `name`: identificador e nome do arquivo, quando presentes;
- `hashes`: `md5`, `sha1`, `sha256`, `sha512`, `sha3-256`, `blake2b`, `tlsh` e
  `ssdeep` normalizados. Hashes explícitos prevalecem sobre os calculados;
- `file_format`: `elf`, `pe`, `macho`, `pdf`, `zip`, `tar`, `gzip`, `text` etc.;
- `architecture`: nome canônico da máquina (`x86-64`, `x86`, `aarch64`, `arm`,
  `ppc64`, `riscv`…), ou `unknown`;
- `architecture_details`: `machine`, `bits`, `endian` e uma **sugestão** de
  `ghidra_language` (por exemplo `x86:LE:64:default`). A sugestão é apenas uma
  dica para carregamento manual; o manifesto não seleciona uma linguagem;
- `size_bytes` e `sections`: tabela normalizada com `name`, `address`, `size` e
  `offset` (aceita tanto `virtual_address`/`virtual_size`/`raw_pointer` do
  analisador de arquivos quanto `start`/`end`/`offset` do Ghidra).

O manifesto inclui `schema` (`garbage-ghidra-export/1`), `generated_at`,
`count`, `artifacts` e `notes`.

```python
from garbage_intel.reverse_export import export_for_ghidra

manifest = export_for_ghidra(analysis)  # analysis: dict vindo da análise de arquivo
with open("sample.ghidra.json", "wb") as handle:
    handle.write(export_for_ghidra(analysis, as_bytes=True))
```

## G-0752 — importação

`import_ghidra_json` aceita texto JSON, bytes UTF-8, um dicionário ou uma
lista já interpretada. Procura listas de funções em `functions`,
`functionList`, `symbols` etc., inclusive aninhadas em `program`. Nomes são
lidos de `name`, `function`, `symbol`, `label`, `demangled`; endereços de
`address`, `entryPoint`, `start`, `offset`; tamanhos de `size`, `length`,
`bytes`; seções de `section`, `memoryBlock`, `segment`.

`import_ghidra_csv` aceita texto ou bytes, com cabeçalho (`Name,Address,Size,
Section` e sinônimos) ou sem cabeçalho, e detecta vírgula, ponto e vírgula,
tabulação ou pipe. Linhas sem nome ou endereço válido são descartadas.

Ambas retornam uma lista de:

```python
{"name": "main", "address": 4096, "size": 32, "section": ".text"}
```

`address` e `size` são inteiros. String de endereço com prefixo `0x` ou sufixo
`h` é hexadecimal; sem prefixo é decimal. Valores inválidos são ignorados, no
máximo 50.000 funções por importação.

## G-0753 — mapeamento

`map_functions_to_offsets(functions, sections)` recebe a saída da importação e
a tabela de seções (lista ou dicionário com `sections`/`memory_blocks`). Para
cada função, escolhe a seção **mais estreita** que contém o endereço e calcula:

- `section_offset` = `address - section.address`;
- `file_offset` = `section.offset + section_offset`;
- `section`: nome da seção encontrada (ou o nome original da função);
- `mapped`: `True` quando houve correspondência.

```python
functions = import_ghidra_json(open("functions.json", "rb").read())
mapped = map_functions_to_offsets(functions, analysis["structure"]["sections"])
```

## Testes

```sh
python3 -m unittest tests.test_reverse_export
```

Os 19 testes são sintéticos: usam apenas dicionários, bytes em memória e
documentos JSON/CSV curtos, sem depender de uma instalação do Ghidra.
