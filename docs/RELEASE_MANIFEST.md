# Manifesto de release (hash + assinatura destacada)

`tools/release_manifest.py` gera e verifica um manifesto **versionado** com os
hashes SHA-256 de todos os artefatos de uma release do GARBAGE: zipapp
(`dist/*.pyz`), documentação (`docs/**`) e árvore nativa (`native/**`). É uma
ferramenta de linha de comando em **biblioteca padrão**, sem rede, sem
dependências e sem chaves privadas. Ela **verifica** uma assinatura destacada
quando ela é fornecida; nunca assina nada.

## Uso

```bash
python3 tools/release_manifest.py create --output dist/release-manifest.json
python3 tools/release_manifest.py create --release 1.2.3 \
    --artifact scripts/run.sh --exclude 'docs/rascunho*'
python3 tools/release_manifest.py verify --manifest dist/release-manifest.json
python3 tools/release_manifest.py verify --manifest dist/release-manifest.json \
    --signature dist/release-manifest.sig --public-key dist/release.pub
python3 tools/release_manifest.py check-python --minimum 3.10
python3 tools/release_manifest.py check-python --version 3.9.9   # relatório, sem alterar nada
```

`create` e `verify` aceitam `--root` (por padrão, a raiz do repositório). Se
`--output`/`--manifest` forem omitidos, usam `dist/release-manifest.json`.
`--artifact` repete um arquivo ou diretório extra e pode ser usado várias vezes;
`--exclude` repete padrões `fnmatch` aplicados ao caminho relativo ou ao nome do
arquivo. `--no-check-files` restringe `verify` à assinatura e à compatibilidade
Python, sem re-hashar os artefatos em disco.

### Códigos de retorno

| Código | Significado |
| --- | --- |
| `0` | manifesto criado/verificado ou Python compatível |
| `1` | verificação encontrou problema (hash, assinatura ou Python incompatível) |
| `2` | erro de uso, caminho ausente, JSON inválido ou falha de leitura/escrita |

## Formato do manifesto

O arquivo é JSON legível com chaves ordenadas e uma linha final. Exemplo
abreviado:

```json
{
  "artifacts": [
    {
      "kind": "zipapp",
      "path": "dist/garbage.pyz",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "size_bytes": 12345
    }
  ],
  "manifest_version": 1,
  "python_check": {
    "compatible": true,
    "current": "3.12.0",
    "maximum": null,
    "minimum": "3.10.0",
    "reason": "version within the declared range"
  },
  "python_requires": ">=3.10.0",
  "release": "0.1.0"
}
```

- `manifest_version` identifica o formato; versões desconhecidas são recusadas.
- `release` vem de `--release` ou de `__version__` em `garbage_intel/__init__.py`.
- `artifacts` é ordenado pelo caminho POSIX relativo à raiz. O hash é sempre
  minúsculo e calculado em blocos de 1 MiB. `kind` é `zipapp`, `doc`, `native`
  ou `other` (para `--artifact` fora das árvores padrão).
- `python_requires` e `python_check` registram o requisito e o resultado da
  checagem no momento da geração. Não há carimbo de data/hora: o mesmo conteúdo
  produz o mesmo manifesto, o que o torna reproduzível e fácil de assinar.
- Caminhos absolutos, `..`, `\` e `./`, duplicatas e links simbólicos são
  recusados na coleta e na verificação. Caches (`__pycache__`, `.git`,
  `.pytest_cache`, ...), arquivos compilados e material de credencial
  (`*.pem`, `*.key`, `.env`, ...) nunca entram no manifesto.

## Verificação

`verify` relê o JSON, recalcula o SHA-256 de cada artefato listado e confere
tamanho, presença e caminhos. Problemas são impressos em `stderr` um por linha;
o resumo (inclusive `OK`/`FAILED`) vai para `stdout`. A verificação é somente
leitura: ela não reconstrói artefatos nem executa o zipapp.

### Assinatura destacada

O parâmetro `--signature` é opcional e exige `--public-key`. O formato aceito é
Ed25519 (RFC 8032), verificado com aritmética inteira da biblioteca padrão:

- assinatura: 64 bytes binários ou 128 caracteres hexadecimais, referentes
  aos **bytes exatos do arquivo de manifesto**;
- chave pública: 32 bytes binários ou 64 caracteres hexadecimais;
- ambos podem ser passados como caminho de arquivo, bytes ou string hex.

A assinatura cobre o arquivo como ele está em disco (incluindo espaçamento e
ordem das chaves), não uma representação canônica recomputada: qualquer edição
no JSON invalida a assinatura. Se nenhuma assinatura for fornecida, a etapa é
simplemente ignorada. Se apenas um dos dois argumentos for fornecido, a
verificação falha com erro explícito — nunca há "verificação silenciosa".

A ferramenta não possui comando de assinatura, não aceita chave privada e não
gera material criptográfico. Quem distribui a release pode produzir a
assinatura com ferramenta externa de sua confiança; aqui só existe a checagem.
Isso também significa que a ferramenta não contacta servidores de chaves, não
consulta revogações e não baixa nada da rede: a confiança na chave pública é
responsabilidade de quem opera a verificação.

## Compatibilidade Python

O projeto exige Python 3.10 ou superior (biblioteca padrão). O limite inferior
padrão é `3.10`; não há limite superior fixo, e a CI cobre 3.10 e 3.14.
`check-python` compara uma versão (a do interpretador em execução, por padrão)
com o requisito e imprime `compatible`/`incompatible` e o motivo. `create` e
`verify` fazem a mesma checagem: se o interpretador estiver abaixo do exigido
pelo manifesto, o comando termina com código `1`.

## API Python

```python
import importlib.util

spec = importlib.util.spec_from_file_location("rm", "tools/release_manifest.py")
rm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rm)

artifacts = rm.collect_artifacts()                 # hashes SHA-256 ordenados
manifest = rm.build_manifest(release="1.2.3")      # dicionário versionado
rm.write_manifest("dist/release-manifest.json", manifest)
report = rm.verify_manifest("dist/release-manifest.json")
```

Funções públicas: `sha256_bytes`, `sha256_file`, `collect_artifacts`,
`parse_python_version`, `check_python_compatibility`, `build_manifest`,
`canonical_bytes`, `write_manifest`, `load_manifest`, `verify_artifacts`,
`ed25519_verify` e `verify_manifest`. Os erros de uso/entrada são
`ReleaseManifestError`; problemas de conteúdo são devolvidos em
`report["issues"]`, não lançados como exceção.

## Testes

```bash
python3 -m unittest tests.test_release_manifest -v
```

Os testes usam diretórios temporários e vetores públicos da RFC 8032. Assinaturas
de teste são geradas no próprio arquivo de teste com uma semente conhecida; o
módulo da ferramenta continua sem qualquer caminho de assinatura.

## Não-objetivos

- Não fazer rede, resolver chaves remotas nem baixar dependências.
- Não assinar, não gerar chaves e não ler chaves privadas.
- Não construir o zipapp nem compilar os artefatos nativos; apenas enumerá-los
  e calcular seus hashes.
- Não alterar a documentação de outras áreas (arquitetura, API, instalação,
  testes, roadmap, esquema de banco ou plano OSINT).
