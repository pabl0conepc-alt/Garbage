# Exportação de relatórios: sanitização, limites e consistência

Os quatro formatos de exportação de um caso — HTML, Markdown, JSON e CSV —
passam pela mesma preparação antes de serem serializados. O código fica em
`garbage_intel/reporting.py`; `report_sections.py`, `dossier.py` e `compare.py`
aplicam as mesmas regras nas seções e nos dados que produzem. Nenhuma função
aqui faz rede, grava banco ou gera PDF.

## Pipeline compartilhado

`sanitize_report(report)` valida o envelope (`investigation`, `observations`,
`indicators`, `correlations` e `limitations`), normaliza a seleção de seções e
devolve uma cópia preparada. `render_html_report`, `render_markdown_report`,
`render_csv_report` e `render_json_report` sempre a chamam; o endpoint
`/api/investigation/<id>/export?format=json` também usa `render_json_report`
para que o JSON baixado não seja o dicionário bruto.

Cadeias de texto passam por `clean_text`:

1. `redaction.mask_secrets` substitui credenciais conhecidas e formatos
   credential-shaped (`Authorization: Bearer …`, `api_key=…`, `?token=…`,
   `password: …`, cookies) por `***`;
2. caracteres de controle C0 são transformados em espaço;
3. o texto é cortado em `MAX_TEXT_CHARS` (4000), com o marcador
   `… [truncated]` quando há corte.

`clean_value` aplica a regra recursivamente a dicionários e listas e limita
cada coleção a `MAX_ITEMS` (500 itens). Os limites e a ocorrência de corte são
publicados em `metadata.report_limits`, presente no JSON e sinalizado por uma
nota no HTML, no Markdown e por uma linha `record_type=limit` no CSV.

## HTML

- Todo valor interpolado passa por `_esc` (`html.escape(..., quote=True)`),
  incluindo títulos, observações, notas, métodos, técnicas e custódia.
- O grafo não é mais inserido cru. `sanitize_svg` reconstrói o fragmento com
  `html.parser` e uma lista de permissão de elementos (`svg`, `g`, `rect`,
  `line`, `circle`, `text`, `title`, `desc`) e atributos geométricos/estilo
  necessários. `script`, `foreignObject`, `onload`, `onclick`, esquemas
  `javascript:`/`data:` e atributos fora da lista são descartados; `viewBox`
  mantém a capitalização. Um SVG inválido ou maior que `MAX_SVG_CHARS`
  (100 000) não é incluído.
- `report_sections.graph_svg` continua determinístico e limitado a 150 nós e
  600 arestas; rótulos são mascarados, escapados e cortados em 28 caracteres,
  e posições não finitas fazem o grafo ser omitido.

## Seções vazias e seleção de seções

HTML e Markdown só emitem uma seção quando há registros para ela. Antes,
tabelas e cabeçalhos vazios apareciam mesmo sem entidades, evidências ou
observações. Agora uma seção ausente não produz `<section>` nem `## Título`.

A seleção em `report["sections"]` é respeitada pelos quatro formatos. O
Markdown, que antes listava todas as seções fixas, passou a usar a mesma
seleção do HTML. O CSV mantém a linha da investigação e passa a incluir linhas
para técnicas, custódia e — quando as observações não são exportadas —
indicadores, correlações e limitações, para que nenhum registro selecionado
fique só em um formato. O JSON conserva o envelope completo e informa em
`sections` o que os formatos visuais renderizam. Seções desconhecidas continuam
levantando `ValidationError` (`report_sections.parse_sections`).

## Dossiê e comparação

- `dossier.Facts` mascara e limita valores, campos de `data` e nomes de fontes
  antes de mesclar os resultados; `build` também limpa o valor consultado.
  Seções sem linhas, lista ou nota continuam sendo descartadas por `_section`.
- `compare._findings` descarta resultados não OK, limita a `MAX_ITEMS` e limpa
  recursivamente cada achado. Consultas, detalhes e evidências de sinais são
  mascarados antes de entrar na resposta; cada sinal mantém no máximo 10
  evidências.

## Escopo e testes

Não há PDF novo: a cadeia de revisões em PDF continua no Sniper. Nenhum módulo
dependente de pacote externo foi adicionado — a implementação usa apenas
`csv`, `html`, `json`, `html.parser`, `re`, `io` e os módulos internos.

`python -m unittest tests.test_reporting_improvements -v` cobre mascaramento
nos quatro formatos, escape de HTML, sanitização de SVG, omissão de seções
vazias, seleção de seções, limites de campo/lista, rótulos do grafo, dossiê e
comparação. Os testes usam apenas estruturas em memória e um `patch` na lookup
de runs; não tocam rede, banco ou API.
