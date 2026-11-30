# W10_GAP_16C — fechamento de lacunas de G-0785..G-0800

Verificação por ID de **implementação, documentação, teste, offline e
não-objetivos** no bloco G-0785..G-0800 de `orchestration/wave-3`, usando
`git show orchestration/w3-16c:<path>` como fonte original e
`orchestration/w7-restore-lost` como versão reconciliada. Nenhum documento
protegido (README, TESTING, ARCHITECTURE, API_REFERENCE, ROADMAP,
DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT, DEVELOPMENT_STATUS) foi editado.

## Diagnóstico

O merge `fdc3388` (`w3-16c`) foi feito com `-s ours`: o conteúdo não entrou em
`wave-3`. Antes da correção, `garbage_intel/deep_static.py`, `docs/W3_16C.md` e
`tests/test_w3_16c.py` não existiam, e `garbage_intel/reverse_static.py`
continha apenas a versão `w3-16a` (52 definições de topo, sem as 16 funções e
sem os 12 auxiliares sufixados `__w3_16c`). Ou seja, **todos os 16 IDs estavam
ausentes nas cinco dimensões**; não havia implementação, documento, teste nem
superfície para auditar offline/não-objetivos.

## Verificação por ID

| ID | Função pública | Situação | Verificação |
| --- | --- | --- | --- |
| G-0785 | `entropy_regions` | restaurado | Entropia exata por janela e mapeamento para seções; doc, teste e paridade entre módulos. |
| G-0786 | `pe_overlays` | restaurado | Overlay PE com offset, tamanho e SHA-256 locais; cabecalhos validados antes de fatiar. |
| G-0787 | `abnormal_padding` | restaurado | Gaps entre seções sinalizados; alinhamento e bytes verificados. |
| G-0788 | `compare_toolchains` | restaurado | Perfis `same`/`different`/`missing`; campo ausente nunca inventado. |
| G-0789 | `wasm_sections` | restaurado | Magic, LEB128 limitado, seções de import/export; nenhuma instanciação. |
| G-0790 | `validate_wasm` | restaurado | Ordem/unicidade de seções e coerência função/corpo sem compilar o módulo. |
| G-0791 | `java_class` | restaurado | Constant pool completo, long/double em duas posições; classe não carregada. |
| G-0792 | `dex_header` | restaurado | Header, classes, métodos e protótipos; nenhuma instrução Dalvik interpretada. |
| G-0793 | `dotnet_metadata` | restaurado | CLI header `BSJB`, streams e tabelas Module/Assembly/TypeDef/MethodDef; CLR não carregado. |
| G-0794 | `msi_tables` | restaurado | CFB/FAT/mini-FAT, streams, `__SummaryInformation`; instalador nunca chamado. |
| G-0795 | `apk_package` | restaurado | ZIP em memória, manifest, `classes.dex`, blocos de assinatura; nada extraído. |
| G-0796 | `compare_apk_signatures` | restaurado | Comparação de impressões SHA-256 exatas, sem presumir rotação de chave. |
| G-0797 | `architecture_report` | restaurado | Declarado × observado; campo ausente permanece `unknown`. |
| G-0798 | `parser_provenance` | restaurado | Apenas versões declaradas pelo operador; nenhum parser externo sondado. |
| G-0799 | `build_analysis_project` | restaurado | Projeto com offsets, hashes e referências; JSON UTF-8 opcional. |
| G-0800 | `validate_corpus` | restaurado | Concordância de formato/arquitetura declarada × observada; sem rótulo de benignidade. |

Para cada ID, a linha correspondente em `docs/W3_16C.md` foi restaurada e
coberta por `tests/test_w3_16c.py` (43 testes sintéticos) e pelo novo
`tests/test_w10_gap_16c.py`, que também compara a saída das 16 funções entre
`deep_static.py` e a cópia unificada em `reverse_static.py`.

## Lacunas corrigidas (regressão)

- `garbage_intel/deep_static.py`: restaurado integralmente de `w3-16c`
  (`git show`), 2235 linhas, idêntico ao arquivo presente em
  `w7-restore-lost`.
- `garbage_intel/reverse_static.py`: substituído pela versão unificada de
  `w7-restore-lost` (16a + 16b + 16c). As 16 funções públicas de 16c passaram
  a existir no módulo e os 12 nomes em colisão com 16a/16b mantêm o sufixo
  `__w3_16c` (`SCHEMA`, `MAX_SECTIONS`, `_Truncated`, `_first`, `_int`,
  `_size`, `_text`, `_u8`, `_u16`, `_u32`, `_u64`, `_uleb`). Diferença
  controlada: após renomear esses 12 identificadores, a seção 16c do unificado
  é idêntica ao `deep_static.py`; a única exceção é o `__all__` global,
  deslocado para o fim do módulo unificado.
- `docs/W3_16C.md`: restaurado de `w3-16c` (tabela com os 16 IDs e as seções
  de segurança, limites e não-objetivos).
- `tests/test_w3_16c.py`: restaurado de `w3-16c` (43 testes, todos sintéticos).
- `tests/test_w10_gap_16c.py`: novo teste de regressão. Garante a presença dos
  4 arquivos, a existência e a paridade comportamental das 16 funções nos dois
  módulos, a preservação dos sufixos `__w3_16c`, a ausência de definições
  duplicadas, a cobertura documental por ID, o limite de imports stdlib e a
  permanência das declarações de não-objetivos.

## Offline e não-objetivos

- Os dois módulos importam apenas biblioteca padrão (mais o módulo interno
  `reverse_export`): sem `subprocess`, socket, `urllib`, `ctypes`, `eval`,
  `exec`, `open()` de arquivo ou escrita em disco.
- Nenhuma função executa, descompacta para disco, instala, carrega classe/
  assembly, instancia WASM, consulta rede ou perfila pessoas/contas.
- Os limites rígidos (`MAX_INPUT_BYTES`, `MAX_ENTROPY_BYTES`, `MAX_SECTIONS`,
  `MAX_ENTRIES`, `MAX_CONSTANT_POOL`, `MAX_CFB_SECTORS`) e o padrão de
  `issues` para dados truncados foram preservados.
- Reconhecedores descrevem o que foi visto; `validate_corpus` verifica apenas
  concordância de formato/arquitetura, nunca benignidade.

## Testes

Somente os módulos afetados foram executados:

```bash
python3 -m unittest -q tests.test_w3_16a tests.test_w3_16c tests.test_w10_gap_16c
```

70 testes OK (17 de `test_w3_16a`, 43 de `test_w3_16c`, 10 de regressão).

## Hashes SHA-256 dos arquivos restaurados

```
632758006592e28b1071ca672595dc068d27251b6305fb75cb04b80d926fff50  garbage_intel/deep_static.py
b2d86f84836373818d7b43b999e094f35f4e7610aeff789984af8ff6a313908b  garbage_intel/reverse_static.py
66a7b5f34a3a7df6cefaa32d00a07dda207b39141a18f52079afbf3da55a3023  tests/test_w3_16c.py
00b218b181e446cc5101973efa9b6b22895abb71528dd60880283aed38bd0b83  docs/W3_16C.md
```
