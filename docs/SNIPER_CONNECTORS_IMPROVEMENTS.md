# Melhorias nos conectores do Sniper

Este documento registra as mudanças em `connectors_open.py`,
`connectors_keyed.py`, `connectors_cli.py` e `catalog.py` do Sniper. Escopo:
mensagens de erro com segredos mascarados, orçamentos de timeout explícitos,
portões (`gates`) de chave e de ferramenta, e documentação honesta sobre fontes
que **nunca foram exercitadas contra um endpoint real**.

Nada aqui adiciona busca de pessoas. CPF, telefone, e-mail de terceiros e
expansão de contas pessoais continuam fora dos conectores; os fornecedores PF
do PNCP continuam omitidos no parse. A implementação usa apenas a biblioteca
padrão (`hashlib`, `json`, `re`, `shutil`, `subprocess`, `tempfile`, `urllib`).

## 1. Mascaramento de segredos nas mensagens de erro

O runtime (`garbage_intel/intel.py`, `_run_one`) já chamava
`mask_secrets(error, context.api_key)` antes de gravar a linha de erro. A
melhoria leva o mascaramento para a fronteira de cada conector, para que a
proteção também valha quando a função é chamada diretamente (fora de
`run_query`) e cubra segredos que não são a chave primária:

- `connectors_keyed.py`: `_gated(key_id, run)` envolve a função registrada de
  cada um dos 12 conectores com chave. Antes da chamada exige a chave; depois,
  qualquer `NetworkError` é relançado com `mask_secrets(exc, context.api_key,
  env_value("SNIPER_GOOGLE_CSE_CX"))`. Assim, um provedor que devolve o
  `apikey` em texto, em query string, em base64 ou em codificação de URL não
  consegue fazer o segredo chegar ao banco ou ao log.
- A mensagem de erro do Etherscan (que copia o campo `result` devolvido pelo
  provedor) é mascarada explicitamente antes de virar `NetworkError`.
- A falha do Google CSE por `SNIPER_GOOGLE_CSE_CX` ausente também passa pelo
  mascaramento; o id do motor de busca é tratado como valor sensível.
- `connectors_cli.py`: `_gated(tool, run)` e o erro de `OSError` no spawn usam
  `mask_secrets`, cobrindo texto com formato de credencial que uma ferramenta
  local possa ecoar.

`garbage_intel/redaction.py` continua sendo a única implementação do
mascaramento; nenhuma regex nova de segredo foi introduzida nos conectores.

## 2. Timeouts

Um `request_json` com o timeout padrão de 20 s, mais um retry de 1,5 s em
502/503/504, pode passar de 41 s. Como o orçamento padrão do runtime é 30 s,
um conector com duas chamadas podia ser marcado como `timeout` enquanto ainda
estava esperando a rede. Agora cada chamada tem timeout explícito:

| Módulo | Constante | Valor | Uso |
| --- | --- | --- | --- |
| `connectors_open.py` | `REQUEST_TIMEOUT_SECONDS` | 10 s | todas as consultas, exceto PNCP |
| `connectors_open.py` | `TWO_CALL_TIMEOUT_SECONDS` | 45 s | orçamento de mempool.space, SEC EDGAR e Wikidata |
| `connectors_open.py` | `PNCP_TIMEOUT_SECONDS` | 55 s | consulta do PNCP, com `timeout_seconds=60` no conector |
| `connectors_keyed.py` | `REQUEST_TIMEOUT_SECONDS` | 10 s | todas as consultas com chave |
| `connectors_keyed.py` | `ETHERSCAN_TIMEOUT_SECONDS` | 45 s | orçamento do conector Etherscan (duas chamadas) |
| `connectors_cli.py` | `TOOL_TIMEOUT_SECONDS` | 150 s | subprocesso, abaixo dos 170 s do conector |

Pior caso de uma chamada com o retry interno do `request_json`:
`10 + 1,5 + 10 = 21,5 s`, abaixo dos 30 s padrão do runtime. Um conector de
duas chamadas pode chegar a `2 × 21,5 = 43 s`; por isso mempool.space, SEC
EDGAR, Wikidata e Etherscan declaram 45 s de orçamento. O timeout do runtime
continua sendo o limite final de cada fonte; estas constantes apenas impedem
que uma única requisição o ultrapasse.

## 3. Portões de chave e de ferramenta

O runtime já impedia a execução sem chave (`key-missing`) ou sem executável
(`tool-missing`). Os conectores agora repetem o portão localmente, como
defesa em profundidade:

- `_require_key(context, key_id)` recusa `context.api_key` vazio ou só
  espaços **antes** de qualquer `FETCH`, e a mensagem diz qual variável de
  ambiente configurar (`SNIPER_<PROVEDOR>_API_KEY`, derivada de
  `env_var_names`). Nenhuma requisição não autenticada é enviada ao provedor.
- `_require_tool(name)` usa `shutil.which` por meio do ponto de injeção
  `TOOL_AVAILABLE`. Quando um runner é injetado em `RUN` (testes com saída
  gravada), o executável real não é necessário e a checagem de PATH é
  ignorada — o runner injetado representa a ferramenta.
- `theHarvester` também valida o domínio antes de spawnar o processo
  (`_HOST`): entradas com espaços, caminhos ou caracteres de shell são
  recusadas via `NetworkError`. Os argumentos já eram passados como lista,
  nunca por shell; a validação reduz ainda mais a superfície.
- `catalog.py` expõe `KEY_GATED_SOURCES`, `TOOL_GATED_SOURCES`,
  `gate_type(connector_id)` e `live_test_status(connector_id)` para que a
  interface e os testes possam descrever o portão de cada fonte sem ler o
  código do conector.

## 4. Status de validação ao vivo (honesto)

**Nenhuma fonte abaixo foi chamada contra um serviço real neste
repositório.** Os testes usam um transporte falsificado (`shared.FETCH`) ou
um runner injetado (`connectors_cli.RUN`) com respostas gravadas. Isso vale
também para as fontes "sem chave": o fato de não exigirem credencial não
significa que foram validadas ao vivo. Um contrato de API pode mudar sem
aviso, então uma resposta gravada com sucesso não é garantia de que a
consulta ainda funciona.

| Grupo | Fontes | O que foi testado | O que ainda falta |
| --- | --- | --- | --- |
| Open | `mempool-space`, `blockscout-eth`, `blockchair`, `gleif`, `sec-edgar`, `wikidata-org`, `icij-offshore`, `circl-vulnerability`, `pncp-orgao` | Parse de respostas gravadas, hosts permitidos, omissão de fornecedores PF, erro HTTP 503 e JSON inválido | Uma chamada real por provedor, conferindo formato atual, limites e políticas de uso |
| Com chave | `securitytrails`, `netlas`, `hunter`, `emailrep`, `brave-search`, `google-cse`, `tavily`, `exa`, `etherscan`, `opencorporates`, `companieshouse`, `opensanctions` | Cabeçalhos/parâmetros corretos, contagem sem e-mails, rejeição de `Person` no OpenSanctions, recusa sem chave, mascaramento de chave | Chave de operador e uma chamada real por provedor; confirmar os erros de 401/403 e os limites de requisição |
| CLI | `sherlock`, `maigret`, `theharvester` | Parse da saída com runner injetado, argumentos como lista, `tool-missing`, timeout, descarte de e-mails | Executáveis instalados e uma execução real por ferramenta; conferir o formato da saída na versão instalada |

`RECORDED_ONLY_SOURCES` em `catalog.py` contém exatamente essas 24 fontes e
`live_test_status()` devolve `recorded-only` para elas. Isso é apenas
metadado: não altera `base_confidence()`, que continua classificando a
natureza do dado (registro primário x indício), não a nossa sorte de ter ou
não feito uma chamada ao vivo. Um registro primário pode estar hoje
`recorded-only`.

## 5. Testes

`tests/test_sniper_connectors_improvements.py` cobre as mudanças. Todos os
testes são `unittest` com `FETCH`, `RUN`, `TOOL_AVAILABLE`, timeouts e variáveis
de ambiente falsificados; nenhum soquete é aberto e nenhuma ferramenta é
instalada. Execute somente este módulo:

```sh
python3 -m unittest tests.test_sniper_connectors_improvements
```

## 6. Fora de escopo

- Nenhuma busca de pessoas, CPF, telefone ou e-mail foi adicionada.
- Nenhuma dependência de terceiros foi introduzida.
- Nenhum chamada de rede real foi feita nos testes.
- `TESTING.md`, `ARCHITECTURE.md`, `API_REFERENCE.md`, `ROADMAP.md`,
  `DATABASE_SCHEMA.md`, `INSTALLATION.md` e `PLANO_OSINT_CSINT.md` não foram
  alterados; a documentação desta mudança fica apenas neste arquivo.
