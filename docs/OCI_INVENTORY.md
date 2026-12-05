# Inventário OCI offline (catálogo, área 10)

Módulo: `garbage_intel/oci_inventory.py`. Itens **G-0451**, **G-0452** e
**G-0453**. Depende só da biblioteca padrão (`hashlib`, `json`, `re`, `struct`,
`collections`) e de `garbage_intel.errors.ValidationError`.

**Não há rede.** Nenhuma função faz pull de registry, resolução de tag ou
requisição HTTP. Todo digest é calculado sobre bytes que o analista já
exportou. O módulo não toca em banco de dados, `api.py` nem `web/`.

## Formatos aceitos

Manifesto: objeto Python, texto JSON ou bytes JSON de um *image manifest* OCI
(ou Docker v2). Um *image index* não é aceito — ele não tem `config`/`layers`.

- `schemaVersion` deve ser `2` (inteiro, não booleano).
- `mediaType` deve ser `application/vnd.oci.image.manifest.v1+json` ou
  `application/vnd.docker.distribution.manifest.v2+json`.
- `config` e cada item de `layers` devem ter `digest` no formato
  `sha256:<64 hex minúsculas>`; `size`, quando presente, é inteiro ≥ 0;
  `mediaType` e `annotations`, quando presentes, são texto e objeto.

Blobs exportados: mapeamento `{digest: bytes}` (qualquer objeto
`bytes`/`bytearray`/`memoryview`). A chave é o digest declarado; o módulo
recalcula o SHA-256 dos bytes e compara com a chave e com o manifesto.

Inventário exportado (para `compare_digests`): qualquer um destes formatos,

```python
{"config": "sha256:...", "layers": ["sha256:...", ...]}   # espelha o manifesto
{"blobs": ["sha256:...", {"digest": "sha256:...", "size": 123}]}
["sha256:...", ...]                                        # lista simples
```

## API

### `sha256_digest(data) -> str`

Retorna `sha256:<hex>` dos bytes fornecidos.

### `validate_manifest(data, *, blobs=None) -> dict` (G-0451)

Problemas estruturais (schema, mediaType, digests malformados, tamanhos
inválidos) levantam `ValidationError`. Divergência entre bytes exportados e o
digest declarado é um *achado*, devolvido no resultado para que todos os
problemas apareçam de uma vez:

```python
{
  "valid": bool,                  # False se houver divergência
  "schema_version": 2,
  "media_type": "...",
  "config": {"digest", "size", "media_type", "status", "actual"},
  "layers": [{"index", "digest", "size", "media_type", "status", "actual"}, ...],
  "counts": {"verified", "mismatch", "not_exported", "blobs_supplied"},
  "blob_mismatches": [{"digest", "actual"}, ...],
  "problems": [str, ...]
}
```

`status` é `verified` (bytes conferem), `mismatch` (não conferem) ou
`not_exported` (sem bytes para aquele digest). `valid` é `True` quando não há
divergência; `not_exported` não é erro — apenas indica o que não pôde ser
conferido.

### `compare_digests(manifest, inventory) -> dict` (G-0452)

Compara `config.digest` e a lista de `layers[].digest` com o inventário.
`match` só é `True` se o config for igual e as listas de camadas forem
exatamente iguais (contando duplicatas). Camadas ausentes e blobs extras do
inventário são listados separadamente (`missing`, `extra`), com contagens e
`problems`.

```python
{
  "match": bool,
  "config": {"manifest", "inventory", "status": "match|missing|mismatch"},
  "layers": {"manifest", "inventory", "matched", "missing", "extra"},
  "counts": {"manifest_layers", "inventory_layers", "matched", "missing", "extra"},
  "problems": [str, ...]
}
```

### `layer_report(manifest, *, blobs=None) -> dict` (G-0453)

Lista as camadas com tamanho comprimido e não comprimido:

- `size_compressed`: tamanho real dos bytes exportados, se houver; senão o
  `size` do descritor do manifesto (que, em OCI, é o tamanho do blob
  comprimido). `compressed_from` diz qual foi a origem.
- `size_uncompressed`: primeiro annotation conhecido
  (`org.opencontainers.image.uncompressed-size`, `uncompressed_size`,
  `uncompressedSize`, `size_uncompressed`), senão o campo ISIZE do trailer
  gzip de um blob exportado. `uncompressed_from` diz qual foi a origem.
  ISIZE é módulo 2³²: para camadas gzip acima de 4 GiB, use um annotation.
  Annotations negativos são rejeitados; blobs gzip truncados, corrompidos ou
  com múltiplos membros não fornecem ISIZE confiável (o valor fica `None`).
- `size` é um alias de `size_compressed` (compatível com o descritor OCI).
- `count`, `total_size_compressed`, `total_size_uncompressed`, `compressed_known`
  e `uncompressed_known` resumem o inventário. Os totais somam apenas valores
  conhecidos; `*_known` informa quantas camadas contribuíram.

Divergências entre o `size` declarado e o tamanho real do blob, e blobs cujos
bytes não conferem com a própria chave, aparecem em `problems`.

### `explain_manifest(manifest, *, blobs=None, inventory=None) -> dict`

Camada de explicação sobre as três funções acima: devolve um resumo em texto,
linhas determinísticas e códigos de motivo, sem buscar, executar ou gravar
nada. Um manifesto estruturalmente inválido levanta `ValidationError`.

```python
{
  "summary": str,
  "lines": [str, ...],
  "layers": [{"index", "digest", "media_type", "status",
              "size_compressed", "size_uncompressed", "code"}, ...],
  "facts": {"schema_version", "media_type", "config_digest", "layer_count",
            "verified", "mismatch", "not_exported",
            "total_size_compressed", "total_size_uncompressed",
            "inventory_match"},          # None sem inventário
  "reason_codes": [str, ...],             # ordenado, sem duplicatas
  "problems": [str, ...]
}
```

`code` por camada: `layer_digest_verified`, `layer_digest_mismatch` ou
`layer_not_exported`. Códigos de topo: `all_digests_verified`, `digest_mismatch`,
`blobs_not_exported`, `no_blobs_supplied`, `inventory_match` e
`inventory_mismatch`. Tamanhos só aparecem quando `blobs` é fornecido; sem
inventário, `inventory_match` é `None`. A mesma entrada produz sempre o mesmo
dicionário.

## Uso

```python
from garbage_intel.oci_inventory import compare_digests, layer_report, validate_manifest

manifest = open("manifest.json", "rb").read()
exported = {"sha256:...": open("blobs/sha256:...", "rb").read()}

check = validate_manifest(manifest, blobs=exported)
inventory = {"config": check["config"]["digest"],
             "layers": [layer["digest"] for layer in check["layers"]]}
diff = compare_digests(manifest, inventory)
sizes = layer_report(manifest, blobs=exported)
```

## Classificação, índice, acompanhamento e exportação

As quatro funções seguintes reutilizam `_manifest`/`_descriptor` e as
constantes existentes; nenhuma função anterior mudou. Continuam offline,
determinísticas e sem tocar em banco, `api.py` ou `web/`.

### `classify_manifest(manifest) -> dict`

Classifica o manifesto, o config e cada camada pelo `mediaType`: `config`,
`gzip` (camada tar+gzip), `plain` (camada tar) ou `unknown`. As famílias OCI e
Docker v2 ficam nas constantes `OCI_CONFIG_MEDIA_TYPES`,
`GZIP_LAYER_MEDIA_TYPES` e `PLAIN_LAYER_MEDIA_TYPES`.

```python
{
  "manifest": {"media_type": "...",
               "class": "oci-image-manifest|docker-image-manifest"},
  "config": {"digest", "media_type", "size", "class"},
  "layers": [{"index", "digest", "media_type", "size", "class"}, ...],
  "classes": {"config": n, "gzip": n, "plain": n, "unknown": n},  # ordenado
  "counts": {"entries", "layers", "known", "unknown"}
}
```

### `index_manifest(manifest) -> dict`

Índice determinístico por digest, preservando todas as posições:

```python
{
  "config": {"role": "config", "position": 0, "digest", "media_type", "size"},
  "layers": [{"role": "layer", "position": i, "digest", "media_type", "size"}, ...],
  "by_digest": {digest: [{"role", "position", "media_type", "size"}, ...]},
  "digests": [str, ...],                    # ordenado
  "duplicates": [str, ...],                 # digests usados mais de uma vez
  "counts": {"config", "layers", "entries", "unique_digests"}
}
```

Em `by_digest` o config vem antes das camadas e cada grupo é ordenado por
posição. As chaves do mapa são ordenadas.

### `track_manifest(previous, current) -> dict`

Compara dois manifests:

```python
{
  "changed": bool,
  "config": {"previous", "current", "changed"},
  "media_type": {"previous", "current", "changed"},
  "layers": {"added": [digest, ...], "removed": [digest, ...],
             "reordered": [{"digest", "previous_position", "current_position"}, ...],
             "media_type_changed": [{"digest", "previous", "current"}, ...]},
  "counts": {"previous_layers", "current_layers", "added", "removed",
             "reordered", "common"},
  "problems": [str, ...]
}
```

Listas de camadas são comparadas como multiconjunto (duplicatas contam).
`reordered` usa a primeira posição de cada digest. `problems` registra troca
de config, troca do `mediaType` do manifesto e camadas removidas.

### `export_manifest(manifest, *, fmt="json") -> str`

- `json`: objeto normalizado `{schema_version, media_type, config, layers}`
  com chaves ordenadas.
- `jsonl`: um descritor por linha, config primeiro e depois as camadas na
  ordem do manifesto, cada linha com `role` e `position`.
- Qualquer outro `fmt` levanta `ValidationError`; annotations que não podem
  virar JSON também.

## Testes

```sh
python3 -m unittest tests.test_oci_inventory -v
```

Os testes são sintéticos: manifests montados em memória e blobs pequenos
gerados com `hashlib`/`gzip`. Nenhum fixture ou repositório remoto é usado.
Cobrem entrada válida, malformada, determinismo e os limites das funções.
