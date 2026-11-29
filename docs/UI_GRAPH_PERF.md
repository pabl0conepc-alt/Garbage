# Graph UI performance

The relationship graph used to build one SVG element per entity and
relationship returned by the API, and every pan/zoom tick only moved a single
transform. On a large workspace the first draw (and the layout before it) was
the slow part. These changes keep the whole payload in memory for semantics,
but bound what the browser actually draws and schedules work so a burst of
interactions becomes one update.

The backend contract is unchanged: `/api/graph` still returns the same payload
and the same `truncated` field, with 5,000 entities and 15,000 relationships
as its own limits (`garbage_intel/entities.py`).

## Drawing limits and virtualization

| Constant | Value | Effect |
| --- | --- | --- |
| `MAX_DRAWN_NODES` | 1,200 | Maximum node cards in the SVG at once. |
| `MAX_DRAWN_EDGES` | 4,000 | Maximum edge paths in the SVG at once. |
| `CULL_MARGIN` | 260 world units | Padding around the viewport so cards near an edge keep their DOM nodes while panning. |
| `MAX_MINIMAP_NODES` | 1,500 | Sampled dots in the overview; selected nodes are always included. |

`drawnSubgraph()` in `web/graph.js` works in three steps:

1. Apply the existing filters (investigation, type, search, hidden nodes,
   focus). These are unchanged and still drive path finding, exports and the
   inspector.
2. Drop nodes whose card rectangle does not intersect the padded viewport.
   This is the virtualization: the SVG only contains elements the user can
   plausibly see.
3. If the remaining set still exceeds the caps, keep the most connected nodes
   and, among edges, prefer path and hovered edges before the rest.

Edges are drawn only when both endpoints survived the cut, so the SVG never
contains a dangling line. Panning and zooming move the usual viewport transform
immediately; the cull that adds/removes elements is deferred to an animation
frame and rate limited to one pass every 90 ms. A node drag is never replaced
mid-gesture: the dragged card owns the pointer capture, so the cull is skipped
while `dragging` or `marquee` is active and flushed on pointer release. Resize
uses the same debounced path.

`renderLayers()` rebuilds only the three SVG layers. The dock, legend,
inspector, view tabs and minimap are still built from the full visible
subgraph, so selection and overview do not shrink with the viewport. An export
temporarily draws the uncapped subgraph, serializes it and restores the culled
drawing in a `finally` block; PNG/SVG exports therefore keep every visible
entity regardless of zoom. The "categories" layout draws a bounded scene and
is exempt from culling.

## Layout cancellation

`web/graph-layouts.js` accepts an optional `options.isCancelled()` callback.
Every expensive step checks it: BFS layers, connected components, barycentre
sweeps, the radial recursion, the community loop and each relaxation iteration.
`graph.js` passes a token-backed callback from `layoutNodes()`; `cancelLayout()`
clears a queued layout and invalidates the current token when a new graph load
starts. Rapid layout changes are debounced by 120 ms, so only the final choice
runs. A run that stops early can leave nodes unplaced; `graphLayouts.ensurePositions()`
fills those with a deterministic grid point before `fit()` uses coordinates.
The helper is exported as `G.graphLayoutEnsurePositions`, outside the
`graphLayouts` table, because callers enumerate that table to build the layout
menu.

## Debounced interactions

- Search input: 260 ms trailing debounce (one API request per pause). The
  existing `requestToken` still discards a response from a superseded query.
- Layout selection: 120 ms trailing debounce, with the pending timer cancelled
  by a graph reload or a newer selection.
- Viewport culling and window resize: one animation frame, at most one pass per
  90 ms.
- Matrix and timeline tooltips: at most one update per animation frame, with a
  `cancel()` on pointer leave/blur so a queued readout cannot reopen a tooltip
  after the pointer left.

The focus expansion in `visibleNodeSet()` now uses a `Set` for the BFS frontier
instead of `Array.includes()` per edge.

## Limit notices

`graph.js` keeps one `role="status"` notice with both cuts: the backend's
`truncated` counts and, when a drawing cap actually applies, a message such as
"Por desempenho, o desenho mostra apenas 1.200 de 1.840 entidades nesta
ampliação". The text is only written when it changes, so repeated culls do not
spam assistive technology. Zooming in removes the cap and clears the message.

The alternative views have their own bounds: the adjacency matrix keeps the
150 most connected entities (`MAX_MATRIX` in `web/graph-views.js`), and the
timeline keeps 400 records and 600 relationships (`MAX_TIMELINE_NODES`,
`MAX_TIMELINE_LINKS`) sorted by registration date. A capped timeline appends a
`tool-limit` note inside its view; switching tabs no longer accumulates resize
callbacks because detached hosts are dropped from the redraw registry.

## Non-goals

- No backend or `/api/graph` parameter changes.
- No CDN, build step, framework or module syntax: these remain classic scripts
  under the `G` namespace, served by `api._STATIC_FILES`.
- No change to layout results for graphs below the caps, and no change to
  exports, GraphML/JSON downloads, path finding or the inspector.
- No automated browser benchmark; the limits are deterministic and the code
  is validated with `node --check` plus a Node stub that runs each layout.

## Verification

```
node --check web/graph.js
node --check web/graph-views.js
node --check web/graph-layouts.js
```
