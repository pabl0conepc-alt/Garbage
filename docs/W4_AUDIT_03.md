# W4-AUDIT-03 — auditoria das branches W3-05A..W3-07B

Base: `orchestration/wave-3` (`aa390872f6ee9fcae30d81aea88e2d05f0be1846`).
Branches auditadas via `git diff --stat/diff` (nenhum código de produção foi
modificado): `w3-05a`, `w3-05b`, `w3-06a`, `w3-06b`, `w3-06c`, `w3-07a`,
`w3-07b`. Data: 2026-11-29.

## Resumo

| Métrica | Valor |
| --- | --- |
| Bugs confirmados | **7** |
| Alta severidade | 3 |
| Média severidade | 3 |
| Baixa severidade | 1 |
| Dados fabricados confirmados | 0 (nenhum) |
| Testes focados executados | 173 testes, todos OK (21+36+21+21+21+27+26) |

Cada bug abaixo foi reproduzido com script isolado em `/tmp` (sem rede e sem
dependências externas); as saídas citadas são reais.

## Top 5

1. **ALTA — `mobile_diagnostics.py:1701` abre `Manifest.db` com `mode=ro` sem `immutable=1`**: a leitura cria `-wal` e `-shm` ao lado da cópia forense e falha em mídia somente-leitura.
2. **ALTA — `browser_profile_artifacts.py:1627-1650` vaza credenciais de VPN (`http-proxy ... user pass`, `auth-user-pass <arquivo>`)** e reporta `redacted_fields=[]`, `secrets_exposed=False`.
3. **ALTA — `browser_local_artifacts.py:1525` (`enterprise_policies(include_values=True)`) devolve senhas/tokens**: `_sanitize()` não trata chaves com aparência de credencial, contrariando `docs/W3_06A.md:119-120`.
4. **MÉDIA — `browser_profile_artifacts.py:358-366` (`_origin`) mantém `user:pass@` do netloc**: `favicon_origins()` devolve `https://alice:hunter2@site.example.org`.
5. **MÉDIA — `mobile_diagnostics.py:1858, 1893, 1714` quebra com `Files` ausente**: três funções lançam `sqlite3.OperationalError` cru, ao contrário de `check_manifest_db()`, que trata esquema ausente.

## Achados detalhados

### A1 (ALTA) — SQLite em modo `ro` mutável em W3-07A

`garbage_intel/mobile_diagnostics.py:1701`:

```python
connection = sqlite3.connect(target.resolve().as_uri() + "?mode=ro", uri=True)
```

Todos os outros módulos da leva usam `mode=ro&immutable=1`; `docs/W3_07A.md:52`
declara apenas `mode=ro`. Reprodução com um `Manifest.db` em `journal_mode=WAL`:
antes da abertura `['Manifest.db']`, depois `['Manifest.db', 'Manifest.db-shm',
'Manifest.db-wal']`. Ou seja, a "importação somente leitura" altera o diretório
da evidência; se o diretório for gravado como somente-leitura, a abertura falha.
Correção: `?mode=ro&immutable=1` (com aviso documentado sobre sidecars, como nos
demais módulos).

### A2 (ALTA) — segredos de VPN em `vpn_config_profile` (W3-06B)

`_redact()` (`browser_profile_artifacts.py:442-444`) tem docstring "never its
stored value", mas retorna `value.strip()[:120]`. As chaves secretas são
filtradas por `_normalise_field()`, que troca `_`/`-` por espaço; por isso
`http-proxy`, `auth-user-pass` e `http-proxy-user` não batem com `_SECRET_KEYS`
(que usa underscores). Saída real para uma configuração sintética:

```
settings = {'client': '[empty]',
            'http proxy': 'proxy.example.org 8080 alice SECRET-PASS',
            'auth user pass': '/home/alice/vpn-creds.txt'}
redacted_fields = []
secrets_exposed = False
```

`docs/W3_06B.md:47-49,120` afirma que senhas, tokens e diretivas de identidade
são substituídas pelo nome do campo. Correção: normalizar as chaves antes de
comparar (remover todos os não-alfanuméricos dos dois lados) e incluir
`httpproxy`, `authuserpass`, `httpproxyuser`, `httpproxypass` em `_SECRET_KEYS`.

### A3 (ALTA) — `enterprise_policies(include_values=True)` não sanitiza credenciais (W3-06A)

`browser_local_artifacts.py:1525` aplica `_sanitize()` (linhas 360-375), que só
trata e-mails, URLs e caminhos absolutos profundos — nunca o **nome da chave**.
Saída real:

```
{'ApiToken': 'abc123-secret',
 'Nested': {'Password': 'p@ss-w0rd', ' Username ': '[redacted]'},
 'Password': 'hunter2'}
```

`docs/W3_06A.md:119-120` promete "valores ... sanitizados (e-mails, credenciais
e caminhos absolutos viram `[redacted]`)". Correção: percorrer as chaves e
substituir valores sob chaves `password|passwd|pwd|secret|token|key|credential`
por `[redacted]` antes de emitir `values`.

### A4 (MÉDIA) — userinfo de URL preservado em origens de favicon (W3-06B)

`_origin()` retorna `f"{parts.scheme}://{parts.netloc}"`; `parts.netloc` inclui
`usuario:senha@`. `favicon_origins()` (linhas 1161, 1197, 1214) usa essa função.
Saída real para `https://alice:hunter2@site.example.org/private?x=1`:

```
origins = [{'origin': 'https://alice:hunter2@site.example.org', ...}]
"hunter2" in json.dumps(report) == True
```

`docs/W3_06B.md:101-103` diz que não são devolvidas URLs completas nem valores.
Correção: usar `parts.hostname`/`parts.port`, como faz `_origin_from_text()` em
W3-06A.

### A5 (MÉDIA) — crash em `Manifest.db` com esquema ausente (W3-07A)

`_manifest_summary()` (`mobile_diagnostics.py:1714`) executa
`SELECT COUNT(*) FROM Files` sem tratamento; `find_encrypted_backup_items()`
(1858) e `catalog_backup_domains()` (1893) também consultam `Files` diretamente.
Com um `Manifest.db` válido contendo apenas `Domains`, as três funções lançam
`sqlite3.OperationalError: no such table: Files`. Em
`inspect_local_ios_backup()` o erro escapa até mesmo do `except ValidationError`
(linha 1769). `check_manifest_db()` (1823-1827) já trata o mesmo caso, o que
mostra a inconsistência. Correção: checar `sqlite_master` ou envolver com
`try/except sqlite3.Error` e devolver `warnings`/contagens zeradas.

### A6 (MÉDIA) — caminho absoluto do operador vazado em W3-05A

`inspect_spotlight_store()` (609), `extract_spotlight_attributes()` (672) e
`read_launch_items()` (925) emitem `"source": str(target.absolute())`; as
mensagens de `FileNotFoundError`/`ValueError` também incluem o caminho. Saída
real: `source = '/tmp/tmpXXXX/spotlight.db'`. Com uma aquisição em
`/home/<usuario>/...` ou `/Users/<usuario>/...`, o nome da pasta pessoal é
devolvido em claro, contrariando `docs/W3_05A.md:19-22`. Correção: aplicar
`_safe_text()` (ou um rótulo opaco/hash, como em W3-07A) a `source` e às
exceções.

### A7 (BAIXA) — histórico bruto por padrão em W3-06C

`read_browser_history()` (1496-1508) e `analyze()` (1596-1632) têm
`policy=None` por padrão; nesse caso `BrowserAdapter.read()` devolve `url` e
`title` sem mascaramento. Saída real com a fixture do próprio módulo:
`https://example.invalid/path?token=SECRET123`; com `NavigationMaskPolicy()`
o mesmo campo vira `https://example.invalid/path?***`.
`docs/W3_06C.md:39-40` afirma que e-mails e diretórios pessoais são mascarados
sem condicionar ao parâmetro. Não é vazamento de dado real (a fixture é
sintética), mas é divergência doc↔API: tornar `policy` obrigatório ou explícito
na doc.

## Não-objetivos e verificações negativas

- Nenhuma escrita indevida: apenas `write_fixture_profile()` (W3-06C) grava em
  disco, e está documentada e restrita a diretórios temporários.
- Nenhuma chamada de rede, subprocesso, download, descriptografia ou execução
  de amostra encontrada nos sete módulos.
- Nenhum dado fabricado encontrado: campos ausentes viram `None`/`[]`/`unknown`
  ou aviso; as únicas sínteses são fixtures explicitamente marcadas como
  sintéticas e a heurística de ano para syslog em `W3-06C` (documentada).
- Testes focados (um módulo por vez, nas worktrees das branches):
  `tests.test_w3_05a` 21, `tests.test_w3_05b` 36, `tests.test_w3_06a` 21,
  `tests.test_w3_06b` 21, `tests.test_w3_06c` 21, `tests.test_w3_07a` 27,
  `tests.test_w3_07b` 26 — **173 OK**. Nenhum teste cobre os sete casos acima.

## Hashes das branches

| Branch | Commit |
| --- | --- |
| `orchestration/w3-05a` | `06b1b00889a20c6da91e593e15f47c12858c0bcf` |
| `orchestration/w3-05b` | `e21e9a4061e37d4e605532cb05bb9419bd7193ff` |
| `orchestration/w3-06a` | `9226ad45c9d2abe888981bbdb6417635d550c81f` |
| `orchestration/w3-06b` | `78fef651a2a7f87bdd1caeb8dc4786f3660e9403` |
| `orchestration/w3-06c` | `7b74241d6134d4419d4cc1da2913810735b74795` |
| `orchestration/w3-07a` | `354633a5d5ece9487ae350d7954d1a4d58b4eb40` |
| `orchestration/w3-07b` | `e6663a4541664b2c226d92cdc1306c5b98fdb3d1` |
