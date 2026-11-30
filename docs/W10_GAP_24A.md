# W10_GAP_24A — fechamento de lacunas (G-1151..G-1167)

Branch `orchestration/w10-w3-24a`, base `orchestration/wave-3`, sem merge.
Referência: `git show orchestration/w3-24a:...`.

## Comparação com a origem

Os sete artefatos publicados por `w3-24a` chegaram **byte a byte idênticos** em
`orchestration/wave-3`:

- `garbage_intel/runtime_reliability.py` (G-1153..G-1165);
- `tests/test_w3_24a.py`;
- `docs/W3_24A.md`;
- `tools/benchmark.py`, `tests/test_benchmark_tool.py`,
  `docs/BENCHMARK_TOOL.md` (G-1151/G-1152, vindos de `w3-01a`);
- `garbage_intel/schema_audit.py`, `tests/test_schema_audit.py`,
  `docs/SCHEMA_AUDIT.md` (G-1166/G-1167/1172, vindos de `w3-02a`).

`git diff --name-status orchestration/w3-24a HEAD` só contém adições de outros
blocos: não houve perda, modificação ou duplicação de código deste intervalo.
Nenhuma das 17 ideias foi reimplementada. Os testes afetados passaram:
`python -m unittest tests.test_w3_24a tests.test_benchmark_tool tests.test_schema_audit`
— 64 testes, OK.

## Lacunas encontradas e fechadas

1. **Rastreabilidade por ID incompleta.** Os testes de G-1153..G-1165 e de
   G-1151/52/66/67 usam nomes descritivos e não o prefixo `test_gNNNN`, então um
   ID não podia ser localizado automaticamente. Fechado com um mapa explícito
   ID → método de teste em `tests/test_w10_gap_24a.py`.
2. **Contrato offline sem guarda.** Nenhum teste bloqueava rede nem verificava
   estaticamente que os três módulos do bloco não importam/chamam socket,
   `urlopen`, subprocessos ou `eval`/`exec`. Fechado com varredura AST +
   execução das funções públicas com `socket.socket`, `create_connection` e
   `urlopen` substituídos.
3. **Não-objetivos e limites sem verificação consolidada.** Os tetos
   (64 KiB de payload, 16 KiB de checkpoint, 16 MiB de corrupção, 4 MiB de
   benchmark), o caráter cooperativo do orçamento, a fila SQLite independente,
   a recusa de `external_resource` no `pause`, o relatório apenas com
   agregados e a ausência de matança de processo estavam espalhados ou só
   documentados. Agora são checados em um único lugar.
4. **ID incorreto na documentação do benchmark.** `docs/BENCHMARK_TOOL.md`
   atribuía a G-1153 o não-objetivo "sem gate de CI / speedup". G-1153 é o
   orçamento de CPU implementado em `runtime_reliability.py`. Corrigido para
   G-1151/G-1152.
5. **Descrição divergente de G-1152.** O mesmo arquivo descrevia G-1152 só como
   comparação nativo/fallback, enquanto `docs/W3_24A.md` fala em pico de
   memória. As duas descrições foram unificadas (pico `tracemalloc` **e**
   comparação de engines).
6. **Modo `flip` do `corrupt_copy` sem teste.** Só `truncate` e `zero_header`
   tinham teste de detecção. Acrescida verificação de que `flip` é
   determinístico pela semente e altera bytes; a detecção de corrupção de
   SQLite continua garantida pelo caso `zero_header` (algumas poucas viradas
   de bit podem cair em páginas não verificadas pelo `integrity_check`). O
   teste também confirma a recusa de arquivos acima de 16 MiB.

## Matriz por ID

Legenda: **I** = implementação chamável; **D** = documentação; **T** = teste;
**O** = offline (sem socket/urlopen/subprocesso, apenas arquivos locais);
**N** = não-objetivos respeitados. Todas as células foram confirmadas; as
colunas O/N passaram a ter guarda automática no teste de regressão.

| ID | Símbolo / módulo | I | D | T | O | N | Situação |
| --- | --- | :-: | :-: | :-: | :-: | :-: | --- |
| G-1151 | `parse_sizes`, `build_report`, `render_json` (`tools/benchmark.py`) | ✓ | ✓ | ✓ | ✓ | ✓ | Reaproveitado, não duplicado |
| G-1152 | `_measure`, `build_report` (`tools/benchmark.py`) | ✓ | ✓ | ✓ | ✓ | ✓ | Reaproveitado; doc unificada |
| G-1153 | `WorkBudget`, `BudgetExceeded`, `JobCancelled` | ✓ | ✓ | ✓ | ✓ | ✓ | Orçamento cooperativo; sem sinal/kill |
| G-1154 | `JobQueue` (`enqueue`/`claim`/`heartbeat`/`complete`/`fail`) | ✓ | ✓ | ✓ | ✓ | ✓ | SQLite próprio, estado recuperável |
| G-1155 | `CheckpointStore`, `checkpointed_lines` | ✓ | ✓ | ✓ | ✓ | ✓ | Offset de byte exato; JSON ≤ 16 KiB |
| G-1156 | `JobQueue.pause`/`resume`, `JobPreempted` | ✓ | ✓ | ✓ | ✓ | ✓ | `external_resource` recusado |
| G-1157 | `LANES`, `LANE_PRIORITIES`, `JobQueue.claim` | ✓ | ✓ | ✓ | ✓ | ✓ | FIFO por lane/prioridade |
| G-1158 | `Backpressure` (`admit`/`release`/`observe`) | ✓ | ✓ | ✓ | ✓ | ✓ | Histerese; nunca bloqueia |
| G-1159 | `STAGES`, `run_pipeline` | ✓ | ✓ | ✓ | ✓ | ✓ | Quatro estágios fixos |
| G-1160 | `MetricsRegistry.snapshot` | ✓ | ✓ | ✓ | ✓ | ✓ | Só agregados numéricos |
| G-1161 | `diagnostic_report`, `_assert_metrics_only` | ✓ | ✓ | ✓ | ✓ | ✓ | Sem texto livre ou conteúdo de caso |
| G-1162 | `FdSample`, `FdLeakDetector`, `FdLeakError` | ✓ | ✓ | ✓ | ✓ | ✓ | Conta descritores, não alvos |
| G-1163 | `stress_read` | ✓ | ✓ | ✓ | ✓ | ✓ | Cancelamento cooperativo por chunk |
| G-1164 | `corrupt_copy`, `sqlite_integrity`, `zip_integrity`, `package_integrity` | ✓ | ✓ | ✓ | ✓ | ✓ | Cópia ≤ 16 MiB, três modos, sem extração |
| G-1165 | `JobQueue.simulate_crash`/`recover`/`requeue_interrupted` | ✓ | ✓ | ✓ | ✓ | ✓ | Simula estado; não mata processo |
| G-1166 | `check_idempotent_migrations`, `_snapshot`, `_differences` | ✓ | ✓ | ✓ | ✓ | ✓ | Cópia isolada; target nunca escrito |
| G-1167 | `audit_schema`, `API_MODELS` | ✓ | ✓ | ✓ | ✓ | ✓ | Conexão `mode=ro`; schema vs. API |

## Arquivos alterados nesta auditoria

- `docs/W10_GAP_24A.md` (este arquivo);
- `tests/test_w10_gap_24a.py` (guarda de cobertura, offline e não-objetivos);
- `docs/BENCHMARK_TOOL.md` (IDs e descrição de G-1152 corrigidos).

Nenhum módulo de produção foi alterado: as lacunas eram de rastreabilidade,
documentação e verificação, não de implementação. Os documentos proibidos pela
missão (`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`, `ROADMAP`,
`DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT`, `DEVELOPMENT_STATUS`) não
foram tocados.

## Verificação

```
python -m unittest tests.test_w10_gap_24a tests.test_w3_24a tests.test_benchmark_tool tests.test_schema_audit
```

Somente estes quatro módulos foram executados. Todos usam arquivos sintéticos
em diretórios temporários, sem rede e sem dependências além da biblioteca
padrão.
