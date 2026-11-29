# Robustez do runtime de inteligência multi-fonte

`garbage_intel/intel.py` ganhou quatro reforços sem alterar assinaturas,
formatos de retorno nem nomes públicos: concorrência configurável do pool de
background, heartbeat das execuções, recuperação seletiva de runs interrompidos
e limites/tratamento de falhas de conectores. Nenhum conector desta mudança
faz rede: os testes usam apenas funções locais.

## Concorrência do pool de background

Runs com `wait=False` continuam no mesmo `ThreadPoolExecutor` compartilhado
(`_BACKGROUND`), preservando o comportamento de fila e o cancelamento de jobs
ainda não iniciados. Antes de submeter um job, `run_query` aplica
`intel.max_workers` (1–16, padrão 4) ao tamanho do pool por meio de
`_resize_background_pool`. Assim, o mesmo ajuste que controla fontes por run
também controla quantas runs assíncronas progridem ao mesmo tempo. O executor
não é recriado: threads ociosas são reaproveitadas e o limite só se aplica a novas threads
na próxima submissão.

## Heartbeat e recuperação

Toda run `running` registra um batimento em `intel_run_heartbeats` (tabela
auxiliar criada sob demanda, fora do payload público de `get_run`/`list_runs`):

- `run_query` grava o primeiro batimento ao criar a run (cobre jobs na fila);
- `_execute` renova a cada 2 segundos enquanto espera os conectores;
- ao finalizar, cancelar ou recuperar a run, o batimento é removido.

`recover_interrupted_runs` agora só encerra runs sem batimento ou com batimento
mais antigo que `HEARTBEAT_STALE_SECONDS` (120 s). Runs com batimento fresco —
inclusive os de outro processo vivo — permanecem `running`. Runs legadas e
runs inseridas sem heartbeat continuam sendo marcadas como `interrupted`, com
resultados `pending` convertidos em `error` e `finished_at` preenchido. A
operação é idempotente.

## Limites de resultados

- `_run_one` continua limitando cada conector a `MAX_FINDINGS_PER_CONNECTOR`
  (200).
- `_write_outcome` reaplica o limite, remove duplicatas exatas
  (tipo, valor, URL, digest e dados) e respeita o orçamento global da run,
  `MAX_RESULTS_PER_RUN` (1000). A chave opcional `intel.max_results_per_run`
  em `application_settings` permite ajustar o teto entre 50 e 5000; sem ela,
  vale o padrão. O orçamento é contado no banco, antes de cada escrita, e é
  compartilhado por todas as fontes da run.
- Dados de conectores são serializados com `default=str`: um objeto não
  serializável não impede a gravação dos demais achados.

## Exceções de conectores

- Saídas inválidas (não lista) viram status `error` com mensagem objetiva; itens
  que não sejam `Finding` são descartados sem poluir os resultados.
- `_run_one` isola também exceções derivadas de `BaseException` lançadas por
  conectores (por exemplo `SystemExit`/`KeyboardInterrupt` internos), mantendo
  a mensagem genérica e sem vazamento de segredos.
- Em `_execute`, uma exceção que escape de um future é convertida em `error`
  para aquela fonte, e falhas ao persistir um resultado não impedem que as
  outras fontes sejam gravadas. Timeout e cancelamento seguem o mesmo caminho
  protegido.

## Cancelamento (não regressão)

`cancel_run` mantém a correção para pool saturado: se o job nunca chegou a
iniciar, ele próprio marca resultados e run como `cancelled` e remove o evento
do registro. Para jobs iniciados, o evento interrompe os conectores e o `finally`
de `_execute` finaliza a run. Em ambos os caminhos o heartbeat é limpo.

## Testes

`tests/test_intel_runtime_improvements.py` (10 testes, `unittest` da stdlib)
cobre concorrência configurável e clamp do pool, heartbeat vivo vs. obsoleto,
recuperação seletiva e idempotente, limites por conector/por run, deduplicação,
saídas inválidas, exceções escapadas e cancelamento iniciado/na fila. Nenhum
teste abre conexão de rede.
