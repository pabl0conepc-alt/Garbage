# Quadro de investigação (interface)

Implementado em `web/board.js`, registrado como `G.views.board`. É JavaScript
clássico carregado por `<script>`, sem módulos, frameworks ou CDN. Toda a
comunicação com o servidor continua usando `GET`/`PUT /api/investigations/:id/board`
e `GET /api/relationships`; **nenhuma API do backend foi alterada**.

## Estado derivado

A tela mantém duas fontes apenas:

- `server`: snapshot canônico devolvido pela API (`board`, `elements`,
  `connections`, revisão).
- `localDraft`: sobreposição local com o mesmo formato, escopo por caso e
  baseada na revisão do servidor no momento da primeira alteração.

`derive()` produz um único snapshot com mapa de elementos por id, contadores,
contagem por camada, seleção resolvida, limites e predicado de visibilidade.
`sync()` recalcula esse snapshot sempre que o conjunto de trabalho muda; a
barra de ferramentas, o canvas, o inspetor e o status consomem apenas esse
snapshot. Não há mais contadores ou índices duplicados espalhados pelos
renderizadores.

## Arrastar e soltar por teclado

Cada carta é focável (`tabindex="0"`, `role="button"`) e anuncia rótulo, tipo e
atalhos. O modo de movimentação é análogo a "pegar/soltar":

| Tecla (carta focada) | Ação |
| --- | --- |
| `Tab` / `Shift+Tab` | percorre cartas e conexões |
| `Enter` ou `Espaço` | pega a carta (ou solta se já estava pegando) |
| `←` `→` `↑` `↓` | move 10 px; inicia a pegada automaticamente |
| `Shift` + seta | move 50 px |
| `Enter` ou `Espaço` | solta e confirma a posição |
| `Escape` | cancela e restaura a posição original |
| `Excluir` / `Backspace` | remove a seleção |

Durante a pegada a carta recebe a classe `is-dragging` (contorno e elevação
já existentes), e cada passo é anunciado em região `role="status"`
`aria-live="polite"` (`visually-hidden`). A posição é limitada ao intervalo
aceito pelo backend e o anúncio informa quando o limite é atingido. O arraste
por ponteiro usa o mesmo limitador.

Conexões também são focáveis e respondem a `Enter`/`Espaço` para seleção.
O inspetor traz um painel **TECLADO** com esses atalhos.

## Persistência local por caso

Cada alteração grava um rascunho em
`localStorage["garbage.board.draft.<investigation_id>"]` com versão, id do
caso, revisão base, timestamp, `board`, `elements` e `connections`.

- O rascunho é validado (formato, ids únicos, referências de conexão, limites)
  e suas geometrias são normalizadas antes de serem aplicadas.
- Na abertura, o rascunho só é restaurado se a revisão ainda coincidir com a
  do servidor. Se outra sessão salvou, o rascunho obsoleto é descartado e o
  anúncio explica o motivo.
- Rascunhos restaurados aparecem com o status "Rascunho local · não
  sincronizado" e com o botão **Descartar rascunho local**, que recarrega o
  estado salvo no servidor.
- Um `PUT` bem-sucedido substitui o snapshot do servidor, limpa o rascunho e
  remania os nós do DOM para que eles passem a referenciar os registros
  canônicos. Conflito (`409`) ou falha de rede mantêm o rascunho intacto.
- Se `localStorage` estiver indisponível ou cheio, o quadro continua
  funcionando com o rascunho apenas em memória e o status/inspetor avisam.

## Limites e feedback visual

Os limites espelham `garbage_intel/boards.py` para que nenhuma edição local
gere um payload rejeitado pelo servidor:

| Recurso | Limite |
| --- | --- |
| Elementos ("cartas") | 2.000 por quadro |
| Conexões | 4.000 por quadro |
| Colunas do comando **Organizar** | 12 |
| Coordenadas x/y | -1.000.000 a 1.000.000 |
| Largura / altura | 80–1.200 / 60–800 px |
| `z_index` | 0 a 10.000 |

Botões de adição e conexão são desativados ao atingir o limite, com `title`
explicativo. A barra mostra `elementos/limite · conexões/limite`, o inspetor
mostra cartas por camada e tentativas de exceder o limite geram `toast` de erro
mais anúncio acessível. O comando **Organizar** informa quando o número de
colunas foi reduzido ao teto.

O status do quadro usa os estilos existentes: `is-dirty` (rascunho),
`is-saving`, `is-saved` e `is-error` (conflito/falha). Todas as mudanças
relevantes — movimento, cancelamento, adição, remoção, troca de camada,
exportação e salvamento — passam pela região de anúncio.

## Não-objetivos

Este quadro não é um Kanban com colunas criáveis pelo usuário: as "colunas"
são as camadas fixas (`LAYER_LABELS`) e a grade do **Organizar**. Não há novos
endpoint, persistência de rascunho no servidor, dependências externas ou
coleta de dados de pessoas além dos já exibidos pelo quadro.
