# W10 — fechamento de lacunas do bloco G-0818..G-0834 (wave-3)

Escopo: apenas o módulo já existente `garbage_intel/static_triage.py`, o teste
`tests/test_w3_17b.py` e este documento. Nenhum módulo foi duplicado, nenhuma
amostra foi lida, aberta ou executada e nenhum documento protegido
(README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/
INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS) foi alterado.

Base de comparação: `git show orchestration/w3-17b:garbage_intel/static_triage.py`,
`git show orchestration/w3-17b:tests/test_w3_17b.py` e
`git show orchestration/w3-17b:docs/W3_17B.md`. Docs e testes do branch
original chegaram idênticos ao merge; a implementação chegou com helpers
renomeados (`_bytes__w3_17b`, `MAX_SECTIONS__w3_17b`, etc.), mas com lacunas
de exportação, cobertura e alguns caminhos quebrados.

## Verificação por ID

Legenda: **I** = implementação, **D** = documentação, **T** = teste,
**O** = offline/sem execução, **N** = não-objetivos (sem extração, verificação
criptográfica, confiança, rede ou efeitos). Todos os IDs têm I/D/O/N presentes
após este fechamento; `G-0829` permanece deliberadamente não implementado e
documentado como já coberto por `legacy_formats.vba_projects()` e
`file_intel._vba_findings()` (sem duplicação).

| ID | I | D | T | O | N | Lacuna encontrada / ação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0818 | ok | ok | ampliado | ok | ok | Teste de `definition` (importada vs. definida) ausente; adicionado. |
| G-0819 | ok | ok | ampliado | ok | ok | Forwarders de PE documentados mas não testados; teste adicionado. |
| G-0820 | ok | ok | ok | ok | ok | Sem lacuna. |
| G-0821 | ok | ok | ampliado | ok | ok | Seção ELF `.sig` e tabela PE malformada sem teste; ambos testados. |
| G-0822 | ok | ok | ok | ok | ok | Sem lacuna. |
| G-0823 | ok | ok | ampliado | ok | ok | Apenas `external-tsa` era testado; as três políticas agora são testadas. |
| G-0824 | ok | ok | ampliado | ok | ok | Caminho PEM (além do DER) sem teste; adicionado. |
| G-0825 | **corrigido** | ok | ampliado | ok | ok | `_tar_entries` não emitia `directory`/`encrypted`: `declared_attachments()` levantava `KeyError` para TAR. Chaves adicionadas; testes TAR e OLE. |
| G-0826 | **corrigido** | ok | ampliado | ok | ok | Mesma causa do G-0825 quebrava `package_tree()` para TAR. Testes de árvore TAR e de `max_nodes`. |
| G-0827 | ok | ok | ampliado | ok | ok | `max_depth` documentado mas não testado; teste adicionado. |
| G-0828 | **corrigido** | ok | ampliado | ok | ok | Checagem TAR "members checked" gravava `observed=True`; agora grava a contagem. Testes TAR e PE. |
| G-0830 | ok | ok | ampliado | ok | ok | Relatório como string JSON (distinto de dict) sem teste; adicionado. |
| G-0831 | **corrigido** | ok | ampliado | ok | ok | Só havia teste negativo; storages do `ObjectPool` eram listados como objetos. Storages ignorados; teste positivo com CLSID, tamanho nativo declarado e `linked`/`embedded`. |
| G-0832 | ok | ok | ampliado | ok | ok | `w:updateFields` e DDE em stream OLE sem teste; ambos testados. |
| G-0833 | **corrigido** | ok | ampliado | ok | ok | `ASCII85Decode` falhava com a quebra de linha que antecede `endstream`; decoder normaliza espaços e delimitadores. Testes ASCIIHex, ASCII85 e `/AA`. |
| G-0834 | ok | ok | ampliado | ok | ok | `foreignObject`, `animate` e URLs `javascript:` sem teste; adicionados. |
| G-0829 | pulado | ok | n/a | ok | ok | Ideia já coberta por módulos existentes; nada duplicado. |

## Lacuna transversal

`__all__` do módulo unificado listava apenas as funções da área 17C, de modo
que `from garbage_intel.static_triage import *` não expunha nenhuma das 16
funções G-0818..G-0834. As 16 funções foram adicionadas a `__all__`
(ordenação mantida). Um teste de cobertura verifica, para cada ID, que a
função existe, está em `__all__`, devolve `idea` correto e traz
`execution: "none"`, `extraction: "none"`, `source` e `limitations`. Um
segundo teste varre o AST das 16 funções e falha se qualquer uma chamar
`open`, `exec`, `eval`, `compile`, `system`, `popen`, `Popen`, `run`,
`urlopen`, `request`, `connect`, `remove`, `unlink` ou `makedirs`.

## Testes de regressão

`tests/test_w3_17b.py` passou de 21 para 38 testes. Todos usam artefatos
sintéticos construídos em memória (ELF64, PE32, ZIP, TAR, PDF, SVG,
certificados DER/PEM, OLE e relatório olevba); nenhuma amostra real é lida
ou executada.

```sh
python -m unittest tests.test_w3_17b
```

Resultado: 38 testes, 0 falhas, 0 erros. Nenhum outro teste foi executado.

Hash do commit destas alterações: ver `git log -1 --format=%H` neste branch
(também informado no relatório da subagent).
