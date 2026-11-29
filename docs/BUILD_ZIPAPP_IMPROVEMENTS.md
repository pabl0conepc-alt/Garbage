# Melhorias no gerador de zipapp

`tools/build_zipapp.py` agora constrói **e verifica** o zipapp do GARBAGE usando
apenas a biblioteca padrão. Nenhum adaptador de rede, assinatura ou dependência
de terceiros foi acrescentado; o bundle continua sem `pip` e sem `requirements`.

## Uso

```bash
python3 tools/build_zipapp.py                       # dist/garbage.pyz
python3 tools/build_zipapp.py --output /tmp/garbage.pyz
python3 tools/build_zipapp.py --check /tmp/garbage.pyz
```

`--output` e `--check` são mutuamente exclusivos. O modo padrão recusa
sobrescrever um arquivo existente (mantém o comportamento anterior). O modo
`--check` é somente leitura: abre o arquivo, valida a estrutura e confere cada
hash, sem executar o zipapp.

Códigos de retorno:

| Código | Significado |
| --- | --- |
| `0` | build concluído e verificado, ou `--check` sem problemas |
| `1` | `--check` encontrou problema de integridade no arquivo |
| `2` | erro de uso ou de ambiente (saída existente, caminho ausente, diretório no lugar de arquivo, fonte incompleta, falha de E/S) |

## Validação de saída

Antes de gerar, o script valida o caminho de destino:

- saída existente é recusada com `output already exists: <caminho>`;
- um diretório no lugar do arquivo é recusado com mensagem explícita;
- a saída não pode ficar dentro de `garbage_intel/` nem de `web/`, para que um
  artefato antigo não seja copiado para dentro do próprio bundle;
- a árvore de origem precisa conter `garbage_intel/` e `web/`.

O arquivo é montado primeiro em um arquivo temporário no diretório de destino.
Esse temporário passa pela mesma verificação usada por `--check` e só depois é
movido para o destino com `os.replace`. Se qualquer etapa falhar, o temporário
é removido — o destino nunca fica com um zipapp parcial. A mensagem de sucesso
informa tamanho, quantidade de arquivos e que o manifesto foi verificado.

## Manifesto de hashes

O arquivo `MANIFEST.sha256` fica na raiz do zipapp e lista todos os outros
arquivos do bundle:

```
# GARBAGE zipapp manifest v1 (SHA-256)
# Format: <sha256>  <POSIX relative path>
# Verify with: python3 tools/build_zipapp.py --check <archive>
e3b0c442...  __main__.py
...          web/index.html
```

- o hash é SHA-256 do conteúdo de cada arquivo, em minúsculas;
- os caminhos são relativos à raiz do archive, com `/`, em ordem estável;
- o próprio manifesto não se inclui, portanto o conteúdo é determinístico para
  a mesma árvore de origem;
- o cabeçalho de versão (`v1`) permite detectar formatos desconhecidos.

## Exclusões

A cópia para o diretório de estagiamento usa um filtro que remove, em qualquer
nível da árvore:

| Tipo | Exemplos |
| --- | --- |
| Diretórios de cache/workspace | `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.tox`, `.garbage`, `.git` |
| Arquivos compilados | `*.pyc`, `*.pyo` |
| Arquivos de credencial | `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.kdbx`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `credentials.json` |

A correspondência é feita pelo nome completo ou pelo sufixo, sem diferenciar
maiúsculas. Assim, módulos legítimos cujo nome contém `key` — por exemplo
`garbage_intel/intel_keys.py`, `garbage_intel/modules/intel_keyed_connectors.py`
e `garbage_intel/sniper/connectors_keyed.py` — continuam no bundle. O filtro
também é reaplicado na verificação: se um desses arquivos aparecer no archive,
`--check` falha com `excluded file bundled in archive`.

## O que `--check` verifica

- Integridade do ZIP (`testzip`, CRC de cada entrada).
- Membros obrigatórios: `__main__.py`, `garbage_intel/__init__.py`,
  `web/index.html`.
- Presença e formato do `MANIFEST.sha256` (cabeçalho, linhas, hash de 64 hex,
  entradas duplicadas).
- Arquivos listados no manifesto mas ausentes, e arquivos presentes mas não
  listados.
- Divergência de SHA-256 entre o manifesto e o conteúdo real de cada arquivo.
- Caminhos inseguros no ZIP (absolutos, `..`, `./` ou `\`).
- Presença de caches ou credenciais no archive.

Os problemas são impressos um por linha em `stderr`, com contagem total; o
primeiro problema não esconde os demais.

## Testes

```bash
python3 -m unittest tests.test_build_zipapp -v
```

Os testes novos montam um projeto sintético em diretório temporário (cópia do
próprio script, um pacote mínimo e `web/index.html`) e exercitam build, manifesto,
exclusões e `--check` com arquivos alterados. Eles não usam dados de casos reais
nem executam o bundle gerado. O teste preexistente de inicialização/servidor do
zipapp foi mantido.

## Não-objetivos

- Não assinar o artefato nem verificar assinaturas.
- Não executar o zipapp durante a verificação; `--check` somente lê o ZIP.
- Não alterar o comportamento do CLI da aplicação nem as dependências do bundle.
- Não modificar documentação de outras áreas (arquitetura, API, instalação,
  testes, roadmap, esquema, plano OSINT).
