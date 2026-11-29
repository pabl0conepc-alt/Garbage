# Agendamento e recuperação de monitores

`garbage_intel/monitoring.py` mantém consultas multifonte salvas que rodam em
intervalos fixos enquanto `garbage serve` está ligado. Esta página descreve o
comportamento de agendamento, recuperação após reinício, limites, diffs,
notificações locais e falhas. O módulo usa apenas a biblioteca padrão e não
adiciona nenhum envio de dados para fora da aplicação.

## Agendamento

Cada monitor tem `next_run_at` (UTC) e `interval_minutes` (15 min a 30 dias).
`due_monitors(database, now=None, *, limit=None)` devolve os monitores habilitados
cujo slot já venceu, em ordem de slot, opcionalmente limitados a `limit` itens.

`next_slot_at(previous, interval_minutes, now=None)` é a função de cadência:

- o próximo slot é calculado a partir do **slot anterior**, não do fim da
  execução — a cadência não sofre deriva com o tempo gasto rodando;
- se vários slots se perderam (servidor desligado, fila longa), o próximo slot
  é o primeiro no futuro: **uma** execução de recuperação, nunca uma execução
  por intervalo perdido;
- um `next_run_at` vazio ou ilegível reinicia a cadência em `now`;
- o resultado é sempre um instante UTC normalizado (`...Z`).

`update_monitor` mantém o slot atual quando o monitor já estava habilitado e
reinicia em `now` quando ele é reativado.

## Recuperação após reinício

`recover_after_restart(database, now=None)` é chamada por `Scheduler.start()`
na subida do servidor (use `recover=False` para desativar). Ela:

1. Limpa o conjunto em memória `_RUNNING`: travamentos pertencentes ao
   processo anterior não sobrevivem ao reinício.
2. Repara monitores habilitados com `next_run_at` inválido, marcando-os para
   rodar no próximo tick.
3. Conta monitores atrasados e slots perdidos sem executar nada.
4. Registra `monitoring.scheduler_recovered_at` e cria **uma** notificação
   local `kind="recovery"` resumindo a recuperação. A notificação não é
   duplicada enquanto existir uma notificação de recuperação não lida.

O resumo devolvido contém `recovered_at`, `cleared_locks`, `repaired`,
`overdue` (com `missed_slots` por monitor) e `notified`. Nenhuma mensagem é
enviada para fora: a execução dos atrasados acontece no tick seguinte.

`Scheduler.stop()` sinaliza a thread e faz `join` breve, para que um
`start()` imediato realmente inicie uma nova thread em vez de encontrar a
antiga ainda viva. `status(database=None)` expõe `running`, `last_tick`
(também persistido em `monitoring.scheduler_last_tick`, útil após reinício),
`tick_seconds`, `last_error`, `runs_last_tick`, `overdue`,
`max_runs_per_tick` e `recovered_at`.

## Limites de execução

| Constante | Valor | Finalidade |
| --- | --- | --- |
| `MIN_INTERVAL_MINUTES` / `MAX_INTERVAL_MINUTES` | 15 / 43200 | Intervalo aceito na criação/atualização. |
| `MAX_MONITORS` | 200 | Número total de monitores. |
| `MAX_RUNS_PER_TICK` | 10 | Monitores executados por tick do agendador (`tick(limit=...)` sobrescreve). |
| `MAX_DIFF_ITEMS` | 500 | Itens guardados por lado do diff; as contagens refletem o total. |
| `MAX_RUN_HISTORY` | 200 | Histórico mantido por monitor; registros antigos são apagados. |
| `MAX_CONSECUTIVE_FAILURES` / `BACKOFF_FACTOR` / `MAX_BACKOFF_MINUTES` | 3 / 2 / 720 | Recuo progressivo após falhas repetidas. |
| `MAX_ERROR_CHARS` | 300 | Tamanho máximo do erro persistido. |
| `TICK_SECONDS` | 30 | Período da thread do agendador. |

Os limites de rede por conector (tempo, taxa, paralelismo) continuam sendo os
do orquestrador em `garbage_intel.intel`; o monitor apenas herda esse
comportamento. Um `max_runs_per_tick` baixo evita que uma fila de centenas de
monitores atrasados ocupe a thread por muito tempo: o excedente fica para o
próximo tick.

### Recuo em falhas

`_consecutive_failures()` conta falhas consecutivas no histórico.
`effective_interval(interval_minutes, consecutive_failures)` multiplica a
espera por 2 a cada falha a partir da terceira, até 12 horas, sem alterar o
intervalo configurado pelo operador. A primeira execução bem-sucedida zera a
conta e volta à cadência normal.

## Diffs e notificações locais

Cada execução compara a assinatura
`(connector_id, result_type, value)` com a última execução bem-sucedida.
Tipos voláteis (contagens, `http-response`, imagens reassinadas por CDN etc.)
e conectores voláteis são ignorados. Uma fonte que falhou nesta execução não
faz todos os seus resultados aparecerem como "sumiram".

`added` e `removed` são ordenados por `(connector_id, result_type, value)`,
para que o diff e o texto da notificação sejam reproduzíveis independentemente
da ordem em que os conectores responderam. O histórico expõe `truncated` e
`consecutive_failures` no `diff_json`; as contagens `added_count` e
`removed_count` continuam refletindo o total, mesmo quando a lista guardada é
cortada em `MAX_DIFF_ITEMS`.

As notificações são linhas locais em `notifications` (consulta
`notifications()`, `mark_read()` e o sino da interface). Uma mudança gera uma
notificação `changed`; uma falha gera uma notificação `error` apenas na
transição para a falha ou quando a mensagem muda — repetir o mesmo erro a cada
intervalo não inunda a caixa de entrada. O corpo da notificação usa o erro
já sanitizado. Nenhum código novo neste módulo abre socket: os testes cobrem
apenas o caminho local e confirmam que `net.fetch` não é chamado.

O webhook opcional (Discord, Slack ou JSON) permanece como estava: é uma
configuração explícita e separada, não uma consequência das melhorias aqui.
Não há envio de e-mail nem entrega externa adicional.

## Tratamento de falhas

- Exceções de `run_query` são capturadas e sanitizadas com `mask_error`
  antes de virarem `error`, `body` de notificação ou `last_error` do
  agendador: segredos ecoados por um serviço remoto não são gravados.
- A inserção da notificação e o registro de expiração são envolvidos em
  tratamento de `sqlite3.Error`: se a gravação da notificação falhar, a
  execução e o próximo slot já estão salvos, e o campo
  `notification_error` do resultado registra o problema.
- `run_monitor` mantém a trava por monitor (`ConflictError` em execução
  sobreposta) e libera-a sempre em `finally`.
- `tick()` isola falhas por monitor, continua com os demais e guarda a última
  mensagem em `last_error`; a thread do agendador sobrevive a qualquer falha
  isolada de um tick.

## Não-objetivos

- Não implementar entrega por e-mail nem novos canais externos de
  notificação (o webhook existente permanece inalterado).
- Não alterar as travas de rede, alvos, chaves, cache, limites de taxa ou
  proveniência do orquestrador.
- Não fazer "people search", correlação de pessoas ou consulta a dados de
  vazamento.
- Não mudar o esquema do banco: a nova informação cabe em `diff_json` e em
  `application_settings`.
