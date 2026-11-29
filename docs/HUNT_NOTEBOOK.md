# Caderno de hunting (`garbage_intel/hunt_notebook.py`)

Módulo local, somente `stdlib`, sem rede, sem banco de dados e sem integração
com `api.py` ou `web/`. Ele guarda **o que foi perguntado** e **quais bytes
estavam disponíveis**; não interpreta nem executa a pergunta.

| ID | Requisito | Como é atendido |
| --- | --- | --- |
| G-0901 | Caderno com consultas, hipótese, dataset e conclusão | `HuntSession` (`hypothesis`, `dataset`, `queries`, `conclusion`), criada por `new_session()`; consultas registradas com `add_query()`. |
| G-0902 | Reexecutar a consulta sobre os mesmos dados | `replay_query(session, query_id, executor)` chama uma função local fornecida pelo operador só depois de conferir o digest do dataset; falhas e divergências ficam registradas em `session.replays`. |
| G-0903 | Hash e tamanho dos logs usados | `hash_file()` calcula SHA-256 e tamanho ao adicionar cada arquivo; `dataset_manifest()` devolve a lista, o total de bytes e o digest do conjunto. |

## Modelo

- `HuntFile`: `path` (caminho local ou nome lógico), `sha256` (64 hex), `size`
  (bytes). Os bytes dos logs **não** entram no caderno.
- `HuntQuery`: `query_id`, `statement` (texto inerte), `dataset_digest`
  (snapshot do dataset no momento da criação), `note`, `created_at`.
- `HuntReplay`: `query_id`, `executed_at`, `dataset_digest`, `same_dataset`,
  `ok`, `result` (JSON) e `error`.
- `HuntSession`: `session_id`, `title`, `hypothesis`, `created_at`, `dataset`,
  `queries`, `replays`, `conclusion`.

## Uso

```python
from garbage_intel import hunt_notebook as hn

session = hn.new_session(
    "Investigação do proxy",
    "Hipótese: there were access attempts to /admin.",
    dataset=["/caminho/auth.log", "/caminho/proxy.log"],
)

def contar_linhas(query, dataset):
    """Executador local escrito pelo operador; o módulo não executa SQL."""
    total = 0
    for item in dataset:
        with open(item.path, "rb") as handle:
            total += sum(1 for line in handle if b"admin" in line)
    return {"linhas_com_admin": total}

query = hn.add_query(session, "conte linhas com /admin", "hipótese original")
replay = hn.replay_query(session, query.query_id, contar_linhas)
print(replay.ok, replay.same_dataset, replay.result)
print(hn.dataset_manifest(session)["digest"])

session.conclusion = "Hipótese confirmada apenas para o auth.log."
json_text = session.to_json()
restored = hn.HuntSession.from_json(json_text)
```

`executor(query, dataset)` recebe a `HuntQuery` e uma sequência de `HuntFile`.
O módulo não avalia `statement`, não abre o arquivo na replay, não monta SQL e
não aceita uma string como executador. O retorno precisa ser serializável em
JSON; o resultado é limitado a 1 MiB. Exceções do executador são registradas
como erro, sem derrubar a sessão.

Se qualquer `path`, hash ou tamanho mudar depois que a consulta foi gravada, a
replay **não chama** o executador: devolve `same_dataset=False`, `ok=False`, com
o digest esperado e o encontrado. Assim duas execuções só são chamadas de
repetição quando viram exatamente os mesmos bytes.

`to_json()` / `from_json()` preservam dataset, consultas, replays e conclusão
(`version = 1`); JSON inválido, versão desconhecida ou entradas malformadas
são recusados.

## Limites

`título` 200 caracteres; `hypothesis` 8000; `statement` 4000; `note` 4000;
`conclusão` 20000; caminho 500; erro 500; resultado serializado 1 MiB.
`sha256` é obrigatoriamente hexadecimal de 64 caracteres e `size` é inteiro
não negativo.

Testes sintéticos (somente este módulo):

```sh
python3 -m unittest tests.test_hunt_notebook -v
```
