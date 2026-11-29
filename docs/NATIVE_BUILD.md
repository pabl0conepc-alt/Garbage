# Build nativo (C, C++ e Rust)

As bibliotecas em `native/` são **opcionais**. Python continua sendo a
implementação de referência: se uma biblioteca estiver ausente, com ABI
diferente ou sem o símbolo esperado, `garbage_intel.native` usa o fallback em
Python e a interface informa qual motor executou. Nenhum binário é baixado em
tempo de execução.

## Requisitos

| Ferramenta | Uso | Quando falta |
| --- | --- | --- |
| `make` | orquestra o build | — |
| `cc` (ou `gcc`/`clang`) | `libgarbage_c.so` | biblioteca C ignorada |
| `c++` (ou `g++`) | `libgarbage_cpp.so` | biblioteca C++ ignorada |
| `cargo` | `libgarbage_rust.so` | biblioteca Rust ignorada |
| `sha256sum`, `shasum` ou `python3` | manifesto de hashes | — |

A detecção usa `command -v` sobre a primeira palavra de `CC`, `CXX` e `CARGO`
(aceita wrappers como `CC="ccache cc"`). A ausência de uma toolchain **não**
aborta o build das demais: o Makefile emite um aviso e segue em frente. Assim,
`make -C native` funciona mesmo em máquinas sem Rust, por exemplo.

## Como compilar

```sh
make -C native            # todos os alvos disponíveis (padrão)
make -C native c          # somente C
make -C native cpp        # somente C++
make -C native rust       # somente Rust
make -C native help       # mostra alvos e toolchains detectadas
```

Variáveis sobreponíveis sem alterar o Makefile: `CC`, `CXX`, `CARGO`, `PYTHON`,
`CFLAGS`, `CXXFLAGS` e `BUILD` (padrão: `native/build`). Exemplo:

```sh
make -C native CC=clang CXX=clang++ BUILD=build-local
```

Em CI, onde a ausência de um motor pode mascarar um problema, use
`make -C native STRICT=1`: qualquer toolchain ausente vira erro em vez de aviso.

## Reprodutibilidade

O build procura gerar os mesmos bytes para as mesmas fontes e flags:

- O relógio do sistema não entra no resultado: o Makefile define e exporta
  **`SOURCE_DATE_EPOCH=0`**, eliminando `__DATE__`/`__TIME__` não determinísticos.
  Para manter a data real do compilador, sobrescreva a variável.
- `-ffile-prefix-map=<raiz do native>=.` evita caminhos absolutos em metadados.
- `-Wl,--build-id=none` remove o build-id gerado pelo linker.
- Cada flag é testada com o compilador instalado antes de ser usada; toolchains
  antigas que não a reconhecem continuam compilando normalmente.
- O Rust usa `cargo build --release --locked` (resolução fixa pelo `Cargo.lock`)
  e o perfil `release` já declarado em `native/rust/Cargo.toml`
  (`lto`, `codegen-units = 1`, `panic = "abort"`, `strip = true`). O cargo passa
  caminhos relativos ao rustc, então nenhum caminho absoluto é incorporado.

Para conferir, compile duas vezes do zero e compare os manifests:

```sh
make -C native clean && make -C native && cp native/build/SHA256SUMS /tmp/build1.txt
make -C native clean && make -C native && diff -u /tmp/build1.txt native/build/SHA256SUMS
```

A igualdade depende das mesmas versões de compilador/rustc e das mesmas flags.

## Manifesto SHA-256

Todo `make -C native` (inclusive `check`) gera
`native/build/SHA256SUMS` com o digest de cada `libgarbage_*` presente no
diretório de build. O formato é compatível com `sha256sum -c`:

```text
37916d...  libgarbage_c.so
1b7839...  libgarbage_cpp.so
36c35d...  libgarbage_rust.so
```

O arquivo é gerado por `native/hash_manifest.sh`, script POSIX que escolhe
entre `sha256sum`, `shasum -a 256` e `python3`. A lista é ordenada com
`LC_ALL=C`, o manifesto é atômico (`mv` de um temporário) e cobre apenas as
bibliotecas carregadas por `garbage_intel.native`.

```sh
make -C native verify                  # compara binários com o manifesto
cd native/build && sha256sum -c SHA256SUMS   # equivalente, sem make
```

O manifesto é um registro local de integridade, **não uma assinatura**: ele
detecta alterações posteriores nos binários, mas não prova quem os produziu.
Ele não cobre `native/rust/target/` (intermediários do cargo), apenas os
binários copiados para o diretório de build.

## Verificação e limpeza

```sh
make -C native check    # compila o disponível, gera/valida o manifesto e roda os testes
make -C native clean    # remove build/ e executa cargo clean (se houver cargo)
```

`check` executa `tests.test_native` com `GARBAGE_NATIVE_DIR` apontando para o
build atual. Sem toolchains, os testes específicos de nativo são ignorados de
forma limpa (`skipped`) e o restante da suíte roda normalmente; o manifesto
gerado estará vazio e a verificação ainda passa.

Em macOS as extensões são `.dylib`. Em Windows, use o fallback em Python: os
alvos do Makefile não constroem `.dll`.

## Alvos

| Alvo | Efeito |
| --- | --- |
| `all` (padrão) | compila C, C++ e Rust disponíveis e gera o manifesto |
| `c` / `cpp` / `rust` | compila apenas o motor correspondente |
| `manifest` | (re)gera `SHA256SUMS` após os builds |
| `verify` | falha se qualquer binário divergir do manifesto |
| `check` | `all` + testes Python + verificação do manifesto |
| `clean` | remove `build/` e os artefatos do cargo |
| `help` | lista alvos, toolchains detectadas e variáveis |
