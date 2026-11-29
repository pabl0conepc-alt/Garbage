# W4 — Auditoria 04 (w3-08a … w3-10b)

Auditoria adversária somente leitura de código, sem alteração de produção.
Comparação: `git diff orchestration/wave-3..orchestration/<branch>` (three-dot),
com `wave-3` em `f03398a48c5936e3d5d092ee923b793278c0776a`. No início da
auditoria `wave-3` estava em `0af25b5`; durante o trabalho o orquestrador
incorporou `w3-08a`, `w3-09a` e vários outros ramos. Os códigos auditados de
`w3-08a`/`w3-09a` são **idênticos** aos hoje presentes em `wave-3`
(`git diff --stat` vazio para esses arquivos), então os achados abaixo também
se aplicam ao `wave-3` atual.

## Escopo por branch

| Branch | HEAD | Situação frente a `wave-3` |
| --- | --- | --- |
| `w3-08a` | `9ab889b7a5ccc6ec488d064630b9f67a9c5ea4fe` | `document_containers.py` + docs + 27 testes; hoje mergeado em `wave-3` |
| `w3-08b` | `0af25b5` | já era ancestral: sem diff |
| `w3-09a` | `91b5aa812b39e11b0a2b77c53d6b68d6ec0322c6` | `cloud_posture.py` (G-0404..G-0417) + 37 testes; hoje mergeado em `wave-3` |
| `w3-09b` | `c7cc0e5` | divergente: substitui `cloud_posture.py` por G-0418..G-0434 + 21 testes |
| `w3-09c` | `5b34e241ca1c0d785f99952ce4c697b651200838` | divergente: substitui `cloud_posture.py` por G-0435..G-0450 + 41 testes |
| `w3-10a` | `73ccfa5` | ancestral: sem diff |
| `w3-10b` | `94acd32` | ancestral: sem diff |

`w3-09b` recebeu revisão focada adicional (helpers de path/gzip, máscara de
dados pessoais e as 17 funções). Nenhum defeito de severidade alta foi
confirmado nesse ramo; os 21 testes passam. Um ponto de robustez fora de
contrato foi notado: `inventory_gcp_firewall` itera `allowed`/`denied` como
sequência mesmo quando o export traz esses campos como string/mapa
(`cloud_posture.py:1716-1722` de `w3-09b`), gerando protocolos espúrios;
exports GCP reais usam lista, então não é contado como bug confirmado.

## Resultado

**7 bugs confirmados — 2 High, 5 Medium.** Todos foram reproduzidos com dados
sintéticos e passaram por tentativa explícita de refutação (ver cada achado).
Nenhum teste da suíte foi alterado. Nenhum código de produção foi modificado.

### Top 5

1. **A1 (High)** — pacote de evidências sobrescreve o próprio `manifest.json`.
2. **A2 (High)** — descompressão gzip irrestrita gera `MemoryError`/OOM.
3. **A3 (Medium)** — `pdf_optional_layers` lança `TypeError` em PDF malformado.
4. **A4 (Medium)** — `pdf_orphan_objects` afirma órfãos sem xref válida.
5. **A5 (Medium)** — `pdf_orphan_objects` usa xref truncada e inventa 100 órfãos.

## Achados

### A1 — High — pacote de evidências destrói a própria evidência

`w3-09c:garbage_intel/cloud_posture.py:943-966` (`build_evidence_package`).

Cenário: um export chamado `manifest.json` é copiado para `out/manifest.json`
pelo loop; depois a linha 964 grava o manifesto gerado **no mesmo caminho**. O
manifesto passa a conter o `sha256` dos bytes originais, enquanto o arquivo
armazenado contém o JSON do manifesto. Colisões com arquivos **já existentes**
em `output_dir` também não são consideradas: `used` começa vazio, então um
export `pre.json` sobrescreve silenciosamente um `out/pre.json` anterior.

Refutação: o helper `_safe_filename` sanitiza apenas o nome e a colisão entre
entradas da mesma chamada funciona (teste existente `test_directory_input_collisions…`
passa); o problema é a reserva implícita de `manifest.json` e o estado prévio
do diretório, não cobertos. Reprodução: 18 bytes `EVIDENCIA-ORIGINAL` viram
`{\n "counts": ...}`; `sha256(arquivo gravado) != sha256 declarado`.

Impacto: quebra a finalidade de cadeia de custódia do G-0441 — o hash do
manifesto não corresponde ao arquivo entregue. Correção: excluir/reservar
`manifest.json` (e todos os nomes já presentes em `output_dir`) antes de
copiar, ou gravar o manifesto em nome distinto e falhar se houver colisão.

### A2 — High — gzip sem limite real de saída (DoS por descompressão)

`w3-09a:garbage_intel/cloud_posture.py:105-111` (`_parse_json`), `:1606-1612`
e `:1633-1637` (`_flow_lines`).

Cenário: `_parse_json` verifica o tamanho do blob **comprimido** (64 MiB), mas
`gzip.decompress(bytes(raw))[: _MAX_JSON_BYTES + 1]` só fatia **depois** de
materializar a saída inteira. Um gzip de ~300 KB que expande para 300 MiB
levanta `MemoryError` (não `ValidationError`); com expansão maior, o processo
morre por OOM. O mesmo padrão em `_flow_lines` foi reproduzido com ~245 KB
comprimidos expandindo para 240 MiB. A leitura por arquivo (`_read_bytes`) e o
carregador de `w3-09c` (`_read_json_file`) usam `read(limite+1)` e estão
corretos — a falha é específica das entradas em memória.

Refutação: a documentação promete explicitamente "64 MiB por arquivo JSON
descomprimido" e "estouros de limite geram `ValidationError`"; o limite em
`_parse_json` não é aplicável ao fluxo de descompressão. Reproduzido com
`RLIMIT_AS=380 MiB` em subprocesso: `EXC MemoryError Unable to allocate output
buffer.` nos dois caminhos.

Correção: descomprimir com `gzip.GzipFile(...).read(_MAX_JSON_BYTES + 1)`
(streaming) e rejeitar se exceder; aplicar o mesmo em `_flow_lines`, limitando
também o número de linhas durante a leitura.

### A3 — Medium — `TypeError` em `/Order` ou `/OFF` não-array

`w3-08a:garbage_intel/document_containers.py:1435-1441`
(`pdf_optional_layers`).

Cenário: um PDF com `<< /OCProperties << /D << /Order 7 >> >> >>` faz
`for item in raw_order` sobre um `int`; com `/OFF 9` o mesmo ocorre na
compreensão seguinte. Resultado observado: `TypeError: 'int' object is not
iterable` / `TypeError: 'NoneType' object is not iterable`, em vez de um
relatório com `problems` ou `ValidationError`.

Refutação: `/Order` e `/OFF` devem ser arrays pela especificação PDF, mas o
módulo se propõe a inspecionar arquivos não confiáveis e declara que entradas
inválidas levantam `ValidationError` (`W3_08A.md:12-13`); todos os outros
parsers do arquivo toleram valores inesperados. O teste `test_optional_layers`
cobre só o formato válido. Com `/Order [] /OFF []` a função funciona — logo o
crash depende apenas do valor malformado.

Correção: checar `isinstance(raw_order, (list, tuple))` antes da compreensão e
normalizar `OFF` com `_deref(...)` seguido de checagem de tipo.

### A4 — Medium — órfãos afirmados sem xref válida (contradição com a doc)

`w3-08a:garbage_intel/document_containers.py:876-883`
(`pdf_orphan_objects`).

Cenário: PDF com objetos físicos e `startxref` apontando para 0.
`list_revisions` devolve uma revisão com `valid=False`, `xref_type=stream`,
`object_count=0`; `live` fica vazio e a função devolve
`final_xref_found=true, orphan_objects=[1, 2, 9], orphan_count=3`. Sem
`startxref` nenhum, o resultado é `final_xref_found=false` com
`orphan_objects=[1, 9], orphan_count=2`. Ambos contradizem
`docs/W3_08A.md:66-67` e a própria limitação devolvida pela função
("Um PDF sem xref válida … nenhum órfão é afirmado").

Refutação: o teste existente `test_orphan_objects_without_xref_reports_limitation`
usa `b"no pdf at all"`, que não contém objetos — por isso passa. Com objetos
reais e xref ausente/inválida o comportamento é diferente e determinístico.

Impacto: falso positivo forense em PDFs danificados. Correção: usar
`revision["valid"]` (e exigir `object_ids` não truncados) antes de calcular
`orphans`; quando inválida, devolver listas vazias e sinalizar em `issues`.

### A5 — Medium — xref truncada a 1000 objetos gera órfãos falsos

`w3-08a:garbage_intel/document_containers.py:876-878`, combinado com
`garbage_intel/pdf_revisions.py:854` (`_bounded_ids`, `_MAX_OUTPUT_IDS=1000`).

Cenário: PDF válido com 1100 objetos. `list_revisions` devolve
`object_count=1100`, `objects_truncated=true`, mas `object_ids` com apenas
1000 entradas. `pdf_orphan_objects` reporta `physical_object_count=1100`,
`live_object_count=1000`, `orphan_count=100` e lista `[1001..1100]` como
órfãos, embora todos estejam vivos na xref.

Refutação: o limite de 1000 itens da documentação se aplica a listas de
**saída**; aqui os 100 IDs falsos cabem tranquilamente no limite e são
apresentados como achado, não como truncamento. `pdf_revisions` já expõe
`objects_truncated`; `pdf_orphan_objects` simplesmente não o consulta.

Correção: propagar `objects_truncated` e, quando verdadeiro, não classificar
`physical - live` como órfãos (ou usar a contagem/ids completos internamente).

### A6 — Medium — intervalo UTC calculado com fuso horário errado

`w3-09c:garbage_intel/cloud_posture.py:1413-1427` (`_bucket_range`).

Cenário: `start="2026-11-27T23:00:00-05:00"`, `end="2026-11-28T01:00:00-05:00"`
(correspondente a 28/11 04:00–06:00 UTC) e um evento em
`2026-11-28T04:30:00Z`. A função usa `start.year/month/day/hour` do objeto
tz-aware e constrói datetimes **UTC com esses componentes locais**, gerando
buckets `["2026-11-27", "2026-11-28"]`. O evento válido é descartado e
`missing_buckets=["2026-11-27"]`, `complete=false`.

Refutação: `_bucket_key` converte corretamente para UTC; a assimetria está só
na construção de `first`/`last`, que ignora o offset. Com limites em `Z` o
problema não aparece, o que explica os testes verdes.

Correção: converter `start` e `end` para UTC (`astimezone(timezone.utc)`)
antes de extrair os componentes do bucket.

### A7 — Medium — comparação de baseline silenciosamente truncada

`w3-09a:garbage_intel/cloud_posture.py:384-408` (`_flatten`) e `:978-989`
(`compare_config_baseline`).

Cenário: configuração com 600 campos e baseline idêntico exceto por
`k0550=999`. `_flatten` para em 500 caminhos (`_MAX_PATHS`), então
`CONFIG_DRIFT` nunca é emitido: `findings={}`, `baseline_fields` com 500
entradas. O chamador recebe "sem divergência" para uma diferença real.

Refutação: os testes de baseline usam poucos campos; a documentação de G-0409
não menciona limite de 500 campos (o limite de 1000 itens pertence ao módulo
08A). Correção: comparar o objeto completo com limite bem maior/explícito, ou
emitir um achado `BASELINE_TRUNCATED` quando o limite for atingido.

## Verificação

Testes focados executados nos worktrees dos respectivos ramos (suíte completa
não executada, conforme escopo):

- `python3 -m unittest tests.test_w3_08a` — 27 tests, OK.
- `python3 -m unittest tests.test_w3_09a` — 37 tests, OK.
- `python3 -m unittest tests.test_w3_09c` — 41 tests, OK.
- `python3 -m unittest discover -s tests -p 'test_w3_09b.py'` — 21 tests, OK.

Reproduções isoladas em `/tmp/opencode/audit04/repro_*.py` (fora do repositório)
cobriram os sete achados. Os testes verdes não cobrem nenhum dos cenários
acima — a robustez extra foi verificada por inputs sintéticos diretos.

## Não verificado / limitações

- Não houve execução de integração `api.py`/`web/`: os três módulos são
  bibliotecas isoladas, sem rotas ou persistência, conforme a doc.
- Não foi avaliado comportamento com exports reais de nuvem ou PDFs assinados
  de produção; apenas dados sintéticos.
- `w3-08b`, `w3-10a` e `w3-10b` são ancestrais de `wave-3` e não têm diff
  auditável; sua inclusão no resultado é apenas informativa.
- A análise de `w3-09b` foi focada (helpers, privacidade, paths e leitura de
  arquivos), não uma cobertura linha a linha das 17 funções.
- Como `wave-3` mudou durante a auditoria, as linhas citadas foram fixadas nos
  HEADs listados na tabela; o código de `w3-08a`/`w3-09a` citado é byte-a-byte
  o mesmo do `wave-3` atual.
