/* Optional C++ graph metrics for the investigation relationship graph. */
#ifndef GARBAGE_GRAPH_H
#define GARBAGE_GRAPH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GI_GRAPH_ABI_VERSION 1u

/* Input caps, matching garbage_intel.native.GRAPH_MAX_NODES / GRAPH_MAX_EDGES.
 * Larger inputs return -2 so the Python fallback is used; empty graphs are
 * valid. Allocation failures inside the library return -4 instead of letting
 * a C++ exception cross the C ABI. */
#define GI_GRAPH_MAX_NODES 5000u
#define GI_GRAPH_MAX_EDGES 15000u

typedef struct {
    uint32_t abi_version;
    uint64_t nodes;
    uint64_t edges;
    uint64_t components;
    uint64_t isolates;
    uint64_t self_loops;
    uint64_t reciprocal_edges;
    uint64_t degree_sum;
    uint64_t max_degree;
    uint32_t max_degree_node;
    double density;
} gi_graph_metrics;

uint32_t gi_graph_abi_version(void);

/* Computes undirected components and degree facts. Edges are directed pairs of
 * node indexes. An empty graph returns an all-zero result without allocating.
 * Returns 0 on success, -1 on invalid pointers, -2 for an out-of-range node
 * index or for exceeding the node/edge limits, -4 on allocation failure. */
int gi_graph_metrics_calculate(size_t node_count, const uint32_t *sources,
                               const uint32_t *targets, size_t edge_count,
                               gi_graph_metrics *out);

/* Centrality on the simple undirected graph (self-loops and duplicate pairs
 * ignored): degree, Brandes betweenness normalised by (n-1)(n-2) and harmonic
 * closeness divided by (n-1). Each output array holds node_count doubles.
 * Shortest-path counts are kept in an exact power-of-two scale, so graphs
 * whose path counts overflow a plain double still produce finite scores while
 * ordinary graphs remain bit-identical to the Python reference.
 * Returns 0, -1 on invalid pointers, -2 for an out-of-range index or limits,
 * -4 on allocation failure. */
int gi_graph_centrality(size_t node_count, const uint32_t *sources,
                        const uint32_t *targets, size_t edge_count,
                        double *degree, double *betweenness, double *harmonic);

/* Deterministic Louvain communities on the simple undirected graph. Writes one
 * label per node (labels are 0..k-1 in order of first appearance) and the
 * modularity of the partition. An edgeless graph yields one label per node and
 * modularity 0; an empty graph returns 0 without touching the label array.
 * Returns 0, -1 or -2 as above, -4 on allocation failure. */
int gi_graph_communities(size_t node_count, const uint32_t *sources,
                         const uint32_t *targets, size_t edge_count,
                         uint32_t *labels, double *modularity);

/* Breadth-first shortest path between two nodes. Returns 0 and writes the node
 * sequence when a path exists (start == goal yields a single-node path), 1
 * when none exists (unreachable goal or isolate), -1/-2 on invalid input or
 * limits, -3 when path_capacity is too small and -4 on allocation failure. */
int gi_graph_shortest_path(size_t node_count, const uint32_t *sources,
                           const uint32_t *targets, size_t edge_count,
                           uint32_t start, uint32_t goal, uint32_t *path,
                           size_t path_capacity, size_t *path_length);

#ifdef __cplusplus
}
#endif

#endif /* GARBAGE_GRAPH_H */
