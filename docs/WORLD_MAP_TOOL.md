# Gerador do mapa mundial offline (`tools/build_world_map.py`)

O GEBIN/GEOINT e a pesquisa multi-fonte desenham um contorno de mundo a partir
de `web/world.json`. O script converte dois arquivos GeoJSON locais do Natural
Earth 1:110m (v5.1.2, domínio público) nesse JSON e grava um manifesto com
hashes SHA-256. Ele usa apenas a biblioteca padrão do Python e **não abre rede**:
não baixa dados, não consulta servidores de tiles e não geocodifica.

## Uso

```sh
python3 tools/build_world_map.py \
  ne_110m_land.geojson \
  ne_110m_admin_0_boundary_lines_land.geojson \
  web/world.json
```

Argumentos posicionais (obrigatórios):

| Argumento | Descrição |
| --- | --- |
| `land` | GeoJSON local de terras (Natural Earth 1:110m) |
| `borders` | GeoJSON local de linhas de fronteira terrestre |
| `output` | JSON de destino, normalmente `web/world.json` |

Opções:

| Opção | Efeito |
| --- | --- |
| `--manifest CAMINHO` | Grava o manifesto em `CAMINHO` (padrão: `OUTPUT.manifest.json`) |
| `--no-manifest` | Não grava manifesto (incompatível com `--manifest`) |

O diretório pai de cada arquivo de saída é criado se não existir. Arquivos
existentes são substituídos de forma atômica (escrita temporária seguida de
`os.replace`), para não deixar JSON truncado se a escrita falhar.

## Validação das entradas

Cada fonte precisa ser um arquivo UTF-8 com um objeto GeoJSON
`FeatureCollection` e uma lista `features`. O script rejeita, com mensagem em
`stderr` e código de saída `2`:

- arquivo ausente, ilegível ou que não seja um arquivo comum;
- JSON inválido (com número de linha/coluna) ou número não finito (`NaN`,
  `Infinity`);
- estrutura que não seja `FeatureCollection`, geometria malformada, posição
  sem `[longitude, latitude]`, valor não numérico ou fora de `[-180, 180]` e
  `[-90, 90]`;
- fecho de anel poligonal com menos de duas posições;
- saída igual a uma fonte, ou manifesto igual à saída.

Geometrias `null` e tipos que não são contornos (por exemplo `Point` e
`GeometryCollection`) são ignorados e contados em `geometry.*.skipped`, sem
falhar a construção. Um `features: []` válido gera um caminho vazio.

## Formato da saída

```json
{
  "borders": "M49.46 35.2L50.02 34.72...",
  "height": 180,
  "land": "M120.43 170.04L120.13 170.55...",
  "projection": "equirectangular; x = longitude + 180, y = 90 - latitude",
  "source": "Natural Earth 1:110m ...",
  "width": 360
}
```

- Projeção equiretangular fixa: `x = lon + 180`, `y = 90 - lat`, com vértices
  arredondados a duas casas decimais; `-0` é normalizado para `0`.
- `Polygon`/`MultiPolygon` viram path SVG fechado (`Z`), na ordem dos anéis da
  fonte; `LineString`/`MultiLineString` viram path aberto.
- Ordem dos elementos é a dos arquivos de entrada. A serialização usa chaves
  ordenadas, separadores compactos, UTF-8 e uma quebra de linha final.

**Determinismo:** para os mesmos bytes de entrada, a saída e o manifesto são
byte a byte idênticos em qualquer máquina, independentemente de
`PYTHONHASHSEED`. O manifesto não contém horário, caminho absoluto nem outros
dados locais; nomes de arquivo são apenas `Path.name`. Reexecutar o script
sobre uma saída existente produz exatamente os mesmos bytes.

## Manifesto de hash

`web/world.json.manifest.json` (por padrão) descreve a compilação:

```json
{
  "algorithm": "sha256",
  "geometry": {
    "borders": {"characters": 39668, "features": 1, "paths": 1, "skipped": 0},
    "land": {"characters": 65609, "features": 1, "paths": 1, "skipped": 0}
  },
  "output": {"bytes": 105504, "name": "world.json", "sha256": "..."},
  "sources": [
    {"bytes": 123, "name": "ne_110m_land.geojson", "role": "land", "sha256": "..."},
    {"bytes": 456, "name": "ne_110m_admin_0_boundary_lines_land.geojson", "role": "borders", "sha256": "..."}
  ],
  "version": 1
}
```

O hash de `output` é calculado sobre os bytes do JSON gerado; os hashes de
`sources` são calculados sobre os bytes originais dos GeoJSON lidos. Para
conferir um artefato sem dependências:

```sh
python3 -c 'import hashlib,pathlib; p=pathlib.Path("web/world.json"); print(hashlib.sha256(p.read_bytes()).hexdigest())'
```

## Fora de escopo

- **Tiles remotos (OpenStreetMap, CARTO, Google, etc.) e qualquer servidor de
  mapas online não são usados por este script** e não têm manifesto aqui. O
  único mapa-base produzido é o contorno vetorial local acima; a interface web
  pode oferecer um mapa de ruas em uma ação explícita do usuário, mas isso é
  responsabilidade da interface, não do gerador.
- Geocodificação de endereços, consulta de coordenadas pela rede, download ou
  atualização automática do Natural Earth, projeções diferentes da
  equiretangular, renderização de raster e edição de `land`/`borders` não
  fazem parte desta ferramenta.
- As fontes GeoJSON devem ser fornecidas localmente pelo operador. O script
  não verifica a licença nem a versão dos arquivos além de registrar seus
  hashes: a proveniência (v5.1.2, domínio público) é uma convenção de quem
  prepara as entradas.

## Testes

```sh
python3 -m unittest discover -s tests -p 'test_world_map_tool.py' -v
```
