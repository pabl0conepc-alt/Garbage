# Melhorias no helper nativo C

Escopo: `native/c/garbage_native.c` (entropia e marcadores ELF/PE),
`native/c/garbage_fuzzy.c` (TLSH/ssdeep) e testes de regressão em
`tests/test_native.py` / `tests/test_fuzzy_hash.py`. A ABI ficou então a mesma
(`GI_NATIVE_ABI_VERSION = 1`; hoje é `2`, desde que `gi_pcap_summary` ganhou os
contadores de fragmentos); nenhuma amostra suspeita foi executada.

## Problemas corrigidos

1. **ELF truncado**: `data[4]` e `data[5]` eram lidos antes de validar o magic
   e o tamanho mínimo. Agora `magic` e `length >= 52` são verificados primeiro,
   seguidos do tamanho real do cabeçalho (52 ou 64 bytes). Um buffer de 4 bytes
   não indexa mais além do fim.
2. **Aritmética de deslocamentos**: nova auxiliar `table_entry()` calcula
   `base + indice * stride` em `uint64_t`, rejeita overflow e exige que a
   entrada inteira caiba no buffer. Passou a ser usada para cabeçalhos de
   programa, entradas dinâmicas, cabeçalhos de seção e `shstrndx`. Offsets
   fora do intervalo deixam de ser remapeados para zero e são simplesmente
   ignorados, como no fallback.
3. **`read_u64()`**: passou a validar a janela de 8 bytes de uma vez
   (`length - offset < 8`), eliminando a soma `offset + 4` sujeita a wrap.
4. **PE**: `magic` inválido era aceito (o fallback rejeita) e o campo
   `optional_size` era usado como requisito mínimo, recusando entradas que o
   Python aceita. Agora somente `0x10B`/`0x20B` são aceitos e `optional_size`
   é informativo; as leituras continuam limitadas pelo tamanho do buffer.
5. **Tabela de strings ELF**: removido o limite artificial `shstrndx < 256`,
   que podia esconder `.symtab` em binários grandes, e adicionado o mesmo teto
   de 1.000.000 bytes usado pelo fallback Python.
6. **Entropia**: `log2(p)` em vez de `log(p)/log(2)`, idêntico ao `math.log2`
   do Python; evita divergência na última casa ao arredondar o resultado.
7. **ssdeep**: cálculo do block size sem `length + 63` e sem
   `block_size * 64` (ambos poderiam transbordar), `twice` protegido e sufixo
   `,context` aceito como na regex do fallback.
8. **Capacidade de saída**: `gi_tlsh` (mínimo 73 bytes) e `gi_ssdeep`
   (mínimo 148 bytes) já verificavam o buffer; testes agora confirmam retorno
   `-1` e saída intocada com capacidades menores.

## Paridade preservada

- Em ELF32 o fallback lê a palavra em `+4` tanto como flags quanto como
  `p_offset` (a especificação coloca `p_flags` em `+24`). O C mantém os mesmos
  campos para não divergir; o comportamento está documentado no código.
- Os limites existentes (128 program headers, 256 section headers, 4096
  entradas dinâmicas, 96 bytes por nome) permanecem: o que excede é ignorado
  nos dois caminhos.

## Verificação

- `make -C native check`: 20 testes OK (4 novos), sem avisos de compilação com
  `-Wall -Wextra -Wpedantic -std=c11`.
- `GARBAGE_NATIVE_DIR="$PWD/native/build" python3 -m unittest tests.test_fuzzy_hash`:
  8 testes OK (2 novos).
- `python3 -m unittest discover -s tests`: 921 testes OK.
- Conferência determinística adicional (não versionada): 285 prefixos/mutações
  de ELF e 600 de PE compararam `native.hardening_raw` com o fallback Python
  sem divergência de presença, flags, bits, RELRO, stack ou detalhe.
