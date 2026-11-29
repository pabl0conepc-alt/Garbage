# Correção final de documentação e dados sensíveis

Data: 2026-11-29. Branch: `orchestration/wave2-fix-docs` (worktree isolado
`.worktrees/w2-fix-docs`). Sem rede, sem código novo além da allow-list e sem
mesclas.

## 1. Contagens da suíte

Número aplicado: **963 testes rodados, OK (14 pulados)** — 949 executados e
aprovados. Os 14 pulados são os testes de paridade nativa C/C++/Rust, sem
mudança de categoria em relação ao documento anterior.

| Arquivo | Antes | Depois |
| --- | --- | --- |
| `README.md` | 505 rodados, OK (14 pulados) | 963 rodados, OK (14 pulados), 949 executados e aprovados |
| `docs/TESTING.md` | 505 rodados: OK (14 pulados), 491 executados | 963 rodados: OK (14 pulados), 949 executados |
| `docs/ROADMAP.md` (fase 10) | 295 testes | 963 testes em 2026-11-29; 295 mantido como marco histórico da fase |
| `docs/AUDITORIA_PLATAFORMA.md` | 30 arquivos, 226 testes passando | 226 mantido como medição de 2026-11-13; 963 em 2026-11-29 acrescentado |
| `DEVELOPMENT_STATUS.md` | sem contagem atual | contagem atual acrescentada no cabeçalho |

`tests/test_ci_docs.py` continua exigindo uma única afirmação de contagem
atual, idêntica em `README.md` e `docs/TESTING.md`, com aritmética
`executados + pulados == rodados`; os dois arquivos foram atualizados juntos.

Nota sobre a medição local: neste worktree o descarregador do `unittest`
encontrou 1500 testes, e `python3 -m unittest discover -s tests` terminou com
1500 rodados, 34 pulados, 13 falhas e 2 erros. A branch está em estado
intermediário de integração das ondas (por exemplo, `garbage_intel/net.py`
referencia `_system_resolver`, que não existe mais após o merge do
`offline_guard`). Como não há uma suíte verde aqui, esse número não foi
anunciado como "OK"; adotei o valor da última suíte verde informado pelo
coordenador (963/14), com a data de 2026-11-29. A inconsistência de integração
deve ser tratada pela sessão integradora, não por esta missão de documentação.

## 2. Índice de módulos e ferramentas no README

Secção nova "Modules and tools added in waves 1 and 2", agrupada por onda e
por área, montada a partir de `git diff --stat main..HEAD` e dos merges
`wave-1/*`, `wave-2/*` visíveis em `git log --first-parent`. Cada linha aponta
para a documentação existente do módulo/ferramenta; não há link quebrado para
arquivos novos.

## 3. Allow-list do auditor de fixtures

`garbage_intel/fixture_audit.py`: `12345678909` (o exemplo canônico
`123.456.789-09`) foi acrescentado a `_SYNTHETIC_DOCUMENTS`. A inclusão é por
valor exato de dígitos, depois da validação dos dígitos verificadores; a
detecção de qualquer outro CPF/CNPJ permanece idêntica. O teste
`test_flags_labelled_valid_document_and_live_credential` continua usando
`135.792.468-28` (fora da allow-list) e segue exigindo o finding, e
`test_ignores_synthetic_and_invalid_documents` agora cobre explicitamente o
exemplo recém-permitido.

## 4. CNPJ sintético

O CNPJ de empresa real `33.000.167/0001-01` foi substituído por
`11.222.333/0001-81` (`11222333000181`), sintético e com dígitos verificadores
válidos, em:

- `docs/SNIPER.md` (tabela de exemplos de entrada);
- `tests/test_br_search.py` (detecção formatada e teste de dígitos, incluindo o
  caso inválido `11222333000182`);
- `tests/test_fixture_audit.py` (exemplo que precisa continuar sendo sinalizado
  ao copiado para um fixture; o valor não está na allow-list).

As asserções e a cobertura dos testes foram preservadas. Outras ocorrências do
mesmo CNPJ em `tests/test_sniper_connectors.py` e
`tests/test_sniper_connectors_improvements.py` são exemplos de empresa pública
usados por conectores e ficaram fora do escopo explicitamente solicitado.

## 5. Verificação

Executados somente os módulos permitidos:

```sh
python3 -m unittest tests.test_fixture_audit tests.test_br_search tests.test_ci_docs
```

Resultado: 27 testes, OK.
