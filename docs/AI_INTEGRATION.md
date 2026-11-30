# Integração com modelos de IA

`garbage_intel/llm.py` é o cliente compartilhado pelo assistente
(`assistant.py`) e pelo investigador (`ai_agent.py`). Três configurações escolhem
o modelo: `ai.provider` (`disabled`, `openai-compatible` ou `anthropic`),
`ai.base_url` e `ai.model`. A chave fica no cofre local, sob `ai` (com
`openrouter` como legado). Nada disso depende de pacotes de terceiros: o
transporte é `http.client` para endpoints locais e `net.fetch` para os demais.

Esta página registra o endurecimento da integração: bloqueio offline, máscara
de segredos em erros, limites de requisição e preservação de estado após
reinício. Não há mudança de escopo de pesquisa: a workstation continua sem
buscar pessoas, CPF ou telefone, e não faz doxxing.

## Modo offline (correção do fail-open)

Todo chamado a um provedor passa por
`offline_guard.assert_network_allowed("ai_assistant")` **antes** de qualquer
resolução de nome, socket ou `fetch`:

- `llm.assert_provider_network_allowed()` é chamado no início de `llm.chat()` e
  `llm.chat_with_tools()` e novamente dentro de `llm._post()`. O caminho local,
  que usa `http.client` diretamente, já não contorna a política — era exatamente
  o fail-open apontado na revisão.
- `assistant.list_models()` verifica o guarda antes de buscar o catálogo da
  OpenRouter, inclusive quando o cache expirou.
- `llm.is_local_endpoint()` não chama `socket.getaddrinfo()` com o modo offline
  ligado: um nome não literal é tratado como remoto e a requisição é recusada
  pelo guarda. Assim não ocorre uma consulta DNS antes da checagem.
- O bloqueio é registrado no log de egresso com o rótulo `ai_assistant` e
  `allowed=False`, e é convertido em `llm.LLMError` (ou `AssistantError` no
  catálogo). `test_connection()` devolve `{"ok": False, "error": ...}` sem
  levantar uma exceção para a interface.
- Requisições permitidas são reportadas ao log de egresso apenas por host e
  finalidade (`provider request`, `model catalogue`) — nunca por URL, corpo ou
  chave. O estado do modo offline também aparece em `assistant.status()`.

O guarda é uma política local, não um firewall: código que chamasse a rede por
outro caminho continuaria fora dele. Aqui todos os caminhos da integração o
chamam.

## Máscara de segredos

`llm._post()` recebe a chave como `secrets` e passa cada mensagem de erro por
`redaction.sanitize_log()`. Um provedor que devolve a chave no corpo de um erro
HTTP 401/429 não a deixa vazar para `llm.LLMError`. Em camadas superiores:

- `ai_agent._run()` e `ai_agent.test_connection()` mascaram o erro antes de
  gravar `ai_sessions.error` ou devolver o resultado da checagem.
- `assistant._chat()` já mascarava; `_execute()` e os erros de ferramentas de
  interface também passaram a mascarar, e o tratamento genérico de `_loop()`
  faz o mesmo.
- `assistant.status()` devolve só `key_hint` com os últimos quatro caracteres.

A máscara é defensiva: cobre valores conhecidos em várias codificações e
formas genéricas (`Authorization`, `x-api-key`, `token`, parâmetros de query),
sem tentar identificar pessoas.

## Limites de contexto e tokens

Antes de enviar qualquer requisição, o cliente normaliza a conversa:

| Constante em `llm` | Valor | Efeito |
| --- | --- | --- |
| `MAX_TOKENS` | 32000 | teto de `max_tokens` (valores maiores são reduzidos) |
| `MAX_REQUEST_MESSAGES` | 64 | mensagens mais recentes preservadas |
| `MAX_MESSAGE_CHARS` | 16000 | texto por mensagem (inclui o prompt de sistema) |
| `MAX_CONTEXT_CHARS` | 200000 | total de caracteres da requisição, prompt de sistema reservado |
| `MAX_OUTPUT_CHARS` | 32000 | resposta devolvida ao chamador |
| `MAX_TOOL_CALLS` / `MAX_TOOL_ARGUMENTS_CHARS` | 32 / 8000 | ferramentas por requisição e argumentos por chamada |

As mensagens são percorridas da mais nova para a mais antiga; as antigas que
não cabem no orçamento são descartadas e a mensagem de fronteira é truncada. Um
bloco `tool` órfão no início da janela é removido. `max_tokens` deve ser
inteiro; valores inválidos produzem `LLMError`. Esses limites são complementares
aos do assistente (`MAX_HISTORY`, `MAX_TOOL_RESULT_CHARS`, `MAX_STEPS`).

## Estado após reinício

Nada é apagado para "limpar" uma execução interrompida:

- `assistant.recover(database)` (chamado por `api.prepare_runtime`) devolve
  `{"waiting", "resumable", "interrupted_sessions", "total"}`. Conversas com
  uma ferramenta pendente voltam para `waiting`, para que `confirm()` continue
  disponível; as demais voltam para `idle`, sem apagar mensagens, e uma nova
  mensagem retoma chamadas de ferramenta não respondidas a partir do histórico.
  A contagem de passos do loop é reconstruída das mensagens gravadas, de modo
  que uma confirmação não reinicia o orçamento de `MAX_STEPS`.
- O mesmo hook chama `ai_agent.recover_sessions(database)`, que marca sessões
  `running` órfãs como `interrupted` mantendo pergunta, modelo e `steps_json`.
- `ai_agent.resume_session(database, session_id, wait=...)` reconstrói a
  conversa a partir dos passos salvos (incluindo um resumo truncado de cada
  resultado em `result_text`), reconhece valores já consultados e continua pelo
  orçamento restante. Uma sessão que não está `interrupted` não pode ser
  retomada.

## Testes

```
python3 -m unittest tests.test_ai_integration -v
```

Os doze casos usam apenas `unittest`, fakes de `fetch`, de conexão HTTP local e
de `llm.chat`/`intel.run_query`. Nenhum teste abre socket, resolve nome ou
contata um provedor real; o guarda é reiniciado em `setUp`/`tearDown` para não
vazar estado entre casos.
