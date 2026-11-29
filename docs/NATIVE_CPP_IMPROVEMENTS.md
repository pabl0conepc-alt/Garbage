# Native C++ graph helper improvements

`native/cpp/garbage_graph.cpp` computes graph metrics, Brandes centrality,
deterministic Louvain communities and breadth-first shortest paths. Python in
`garbage_intel/native.py` remains the reference: a missing library, ABI
mismatch, unsupported input or failure inside the native engine is not fatal,
because the caller falls back to the Python implementation. The changes below
keep that contract while hardening the native path.

## Limits and return codes

Every entry point now applies the same bounds before allocating anything:

| Limit | Value | Reason |
| --- | --- | --- |
| Nodes | 2,000,000 | Already enforced; keeps per-node vectors predictable. |
| Edges | 4,000,000 | New. Bounds adjacency memory and makes the `edge_count * 2 + 1` reserve arithmetic overflow-free. |

Exceeding either bound returns `-2`; the Python wrapper sees a non-zero status
and uses its fallback, so callers never receive a truncated answer.

| Code | Meaning |
| --- | --- |
| `0` | Success (shortest path: `-3` only when the output buffer is too small, `1` when the goal is unreachable). |
| `-1` | Invalid pointer argument. |
| `-2` | Out-of-range node index or limit exceeded. |
| `-3` | `path_capacity` below the reconstructed path length. |
| `-4` | Allocation failure inside the library (new). |

All four functions wrap their bodies so a C++ exception cannot unwind through
the `extern "C"` boundary; an allocation failure becomes `-4` and the Python
fallback runs. The ABI version stays `1`, so older builds keep their symbols.

## Empty and disconnected inputs

- Metrics on an empty graph return an all-zero `gi_graph_metrics` (0
  components, 0 isolates, density 0) without allocating; any edge with zero
  nodes is still rejected as an out-of-range index.
- Centrality on an empty graph returns 0 without touching the output arrays.
  A single node and an isolate keep zero degree/betweenness/harmonic.
- Louvain on an edgeless graph writes one label per node and modularity 0, as
  in Python; an empty graph returns 0 without writing labels. Non-finite
  modularity is reported as 0 instead of propagating NaN.
- A shortest path to an unreachable goal (another component or an isolate)
  returns `1` with `path_length` cleared; `start == goal` returns the
  single-node path. A too-small buffer still returns `-3` without writing a
  partial path.
- Density is clamped to `[0, 1]` and guarded against non-finite values.

## Numerical stability and parity

Brandes' path counts can grow exponentially: a layered graph with two parallel
nodes per layer has `2^L` shortest paths, which overflows a plain `double`
around `L = 1024` and turns `sigma[pred] / sigma[node]` into `inf / inf`.

`sigma` is now stored with an integer power-of-two exponent:

- values are rescaled with `ldexp`/`frexp` only after passing a `2^512`
  ceiling, so the rescale is exact and the ratios stay correct;
- predecessors are brought into the node's scale before the dependency
  update, so the shift is never positive and cannot overflow;
- when no rescale happens (every graph of practical size), every operation
  is the original `double` operation, so results remain bit-for-bit identical
  to the Python reference.

Louvain deliberately keeps its original arithmetic and iteration order
(`std::map` ascending order matches Python's `sorted()`), including the
`1e-12` gain threshold. The new node/edge limits keep `total = 2m` finite, so
the modularity divisions are safe without changing any score. Betweenness and
modularity guard only non-finite results; finite values are unchanged.

## Verification

```sh
make -C native all
GARBAGE_NATIVE_DIR="$PWD/native/build" python3 -m unittest tests.test_native -v
```

Result: 20 tests pass (3.1 s), including the 150-graph native/Python parity
test and new cases for empty graphs, two disconnected components plus an
isolate, capacity/limit errors and a 2,200-node layered graph whose shortest
path count would overflow a plain `double`. Compilation is clean with
`-Wall -Wextra -Wpedantic -std=c++17`.

## Non-goals

- No change to the Python fallback algorithms or to the ctypes ABI.
- No new dependency, file/network access or owned pointer crossing the C ABI.
- No weighted/directed centrality or path semantics: the simple undirected
  graph (self-loops and duplicate pairs ignored) is unchanged.
- No sanitizer/fuzzing campaign or benchmark work beyond the native tests.
