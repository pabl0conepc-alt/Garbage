# Melhorias no motor Sniper (wave 2)

Este documento registra o endurecimento de `garbage_intel/sniper/engine.py`,
`policy.py` e `extract.py`. Nenhuma assinatura pública mudou; nenhuma dependência
foi adicionada (somente stdlib) e nenhuma busca de pessoas foi habilitada.

## Limites

- `options` agora precisa ser um objeto; listas de `categories`/`connectors`
  são validadas e deduplicadas antes de serem gravadas em `options_json`.
- Um conector ruidoso não pode crescer uma pesquisa sem limite: no máximo
  `MAX_RESULTS_PER_NODE` (500) resultados por indicador são processados. O
  corte é sempre registrado como evento `warning` com a quantidade cortada.
- O orçamento de consultas e o limite de indicadores por nível continuam
  valendo; a auditoria de fechamento passa a registrar consultas, indicadores
  e achados.

## Escopo e política de pessoas

- `extract.PERSON_TYPES` é a única definição de tipo pessoal (CPF, telefone,
  e-mail, contas e usuários). `Scope.admits` usa essa definição inclusive com
  `scope_lock=False`: um dado pessoal é registrado, nunca expandido.
- `start_search` rejeita raiz pessoal ou de conta com `ValidationError`
  ("Sniper does not search people"). Um e-mail corporativo
  (`security@`, `abuse@`, `contato@`…) continua aceito como raiz.
- `Scope.admits` e `adopt_official_domain` validam o host (sem credenciais,
  espaços, rótulos vazios ou domínio truncado). Rótulos de serviço com `_`
  continuam válidos.
- `policy.is_role_address` centraliza o teste de caixa institucional;
  `classify_value` respeita o valor digitado pelo analista também para CPF e
  telefone (comparação por dígitos).
- `redact_data` agora omite telefones **dentro de strings** do dado bruto,
  sem transformar campos numéricos em texto. Motivos de CPF, e-mail e telefone
  continuam listados em `sniper_suppressed`.

## Deduplicação

- O hash de conteúdo normaliza caixa, espaços e ponto final do valor: a mesma
  resposta escrita de formas diferentes não cria um achado novo (fonte e
  indicador continuam fazendo parte do hash).
- Omissões de dados pessoais usam um id determinístico por pesquisa, fonte,
  tipo, motivo e pista: a mesma omissão é auditada uma única vez.
- Um indicador pessoal encontrado em níveis anteriores agora recebe o motivo
  `personal-not-expanded` mesmo quando `dedup_check` já o conhece.

## Confiança e contradição

- `_settle_confidence` reconstrói a confiança base a partir do dado bruto
  antes de aplicar corroboração e contradição. Rodá-lo duas vezes não duplica
  o motivo `corroborado por N fontes` nem os avisos de contradição.
- A comparação entre fontes normaliza caixa, espaços, prefixo `AS` e ponto
  final, mas o motivo exibido mantém os valores originais de cada fonte.
- Um único aviso de contradição por combinação é gravado na linha do tempo.

## Auditoria e recuperação

- `start_search` registra o ator e a base legal; `cancel_search` registra quem
  pediu o cancelamento; `_finish` registra contagens finais na atividade.
- `recover_interrupted`:
  - nunca marca como interrompida uma pesquisa com worker vivo no processo;
  - cancela os nós pendentes e as execuções multifonte ainda abertas;
  - preserva os achados já coletados e recalcula a confiança deles;
  - grava o motivo em `sniper_searches.error`, um evento `warning` e uma
    atividade `sniper-recover` com ator, investigação e contagens;
  - é idempotente (a segunda chamada não encontra nada).
- A recuperação **não retoma a execução**: ela fecha a pesquisa de forma
  auditável e deixa os resultados parciais disponíveis para relatório e
  promoção a caso.

## Verificação

Módulo executado (sem rede, somente conectores falsos em processo):

```
python3 -m unittest tests.test_sniper_engine_improvements
```

16 testes: OK.
