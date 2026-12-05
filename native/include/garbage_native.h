/* Stable C ABI for the optional GARBAGE native file-intelligence helpers.
 *
 * The library is read-only: it never opens files, allocates caller-visible
 * memory, executes input, spawns processes or touches the network. Every
 * buffer length is explicit and every read is bounds-checked.
 */
#ifndef GARBAGE_NATIVE_H
#define GARBAGE_NATIVE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Version 2 appended the fragment tallies to ``gi_pcap_summary``: a build
 * that still reports 1 predates them, so the loader rejects it rather than
 * showing every capture as unfragmented. */
#define GI_NATIVE_ABI_VERSION 2u

#define GI_PCAP_NAME_MAX 192u
#define GI_PCAP_MAX_NAMES 192u
#define GI_PCAP_MAX_FLOWS 256u
#define GI_PCAP_MAX_PACKETS 200000u
#define GI_PCAP_MAX_INTERFACES 16u

enum {
    GI_FORMAT_ELF = 1,
    GI_FORMAT_PE = 2
};

enum {
    GI_HARDEN_PIE = 1u << 0,
    GI_HARDEN_NX = 1u << 1,
    GI_HARDEN_RELRO = 1u << 2,
    GI_HARDEN_BIND_NOW = 1u << 3,
    GI_HARDEN_CANARY = 1u << 4,
    GI_HARDEN_FORTIFY = 1u << 5,
    GI_HARDEN_ASLR = 1u << 6,
    GI_HARDEN_CFG = 1u << 7,
    GI_HARDEN_HIGH_ENTROPY_VA = 1u << 8,
    GI_HARDEN_EXEC_STACK = 1u << 9,
    GI_HARDEN_STRIPPED = 1u << 10,
    GI_HARDEN_RELOCATIONS = 1u << 11
};

enum {
    GI_RELRO_NONE = 0,
    GI_RELRO_PARTIAL = 1,
    GI_RELRO_FULL = 2
};

enum {
    GI_STACK_UNKNOWN = 0,
    GI_STACK_NX = 1,
    GI_STACK_EXECUTABLE = 2
};

typedef struct {
    uint32_t kind; /* 1 DNS, 2 TLS SNI, 3 HTTP Host */
    uint32_t aux;  /* DNS qtype, otherwise 0 */
    char value[GI_PCAP_NAME_MAX];
} gi_pcap_name;

typedef struct {
    uint32_t abi_version;
    uint32_t format; /* 1 classic pcap, 2 pcapng */
    uint32_t link_type;
    uint32_t packet_count;
    uint32_t ipv4_count;
    uint32_t ipv6_count;
    uint32_t tcp_count;
    uint32_t udp_count;
    uint32_t icmp_count;
    uint32_t arp_count;
    uint32_t other_count;
    uint32_t name_count;
    uint32_t names_truncated;
    uint32_t truncated;
    uint64_t captured_bytes;
    uint64_t first_timestamp_us;
    uint64_t last_timestamp_us;
    char detail[128];
    /* Fragment tallies close the struct. They are part of ABI 2, not an
     * offset-compatible extension: a build that reports ABI 1 is rejected by
     * the loader, so nothing is expected to read this layout through the old
     * definition. Only the first fragment of a datagram carries a transport
     * header, so ``fragment_later_count`` explains packets that report no
     * ports. */
    uint32_t fragment_first_count;
    uint32_t fragment_later_count;
} gi_pcap_summary;

/* One directional conversation. ``bytes`` sums the IP datagram lengths, so a
 * flow can be compared with the Python reader without re-parsing payloads. */
typedef struct {
    uint32_t family; /* 4 or 6 */
    uint32_t protocol; /* IP protocol number: 1, 6, 17, 58, ... */
    uint32_t source_port; /* 0 when the transport header was not readable */
    uint32_t destination_port;
    uint64_t packets;
    uint64_t bytes;
    unsigned char source[16];
    unsigned char destination[16];
} gi_pcap_flow;

typedef struct {
    uint32_t abi_version;
    uint32_t format;
    uint32_t bits;
    uint32_t flags;
    uint32_t relro;
    uint32_t stack;
    uint32_t section_count;
    uint32_t symbol_table;
    char detail[192];
} gi_hardening;

/* Returns GI_NATIVE_ABI_VERSION. */
uint32_t gi_native_abi_version(void);

/* Shannon entropy over the supplied bytes. Returns 0 on success, -1 on a null
 * output pointer, -2 when data is null with a non-zero length. */
int gi_entropy(const unsigned char *data, size_t length, double *out_entropy);

/* Bounded ELF/PE hardening scan. Returns 0 on success, -1 for invalid
 * arguments, -2 for an unsupported or truncated format. */
int gi_hardening_scan(const unsigned char *data, size_t length, int format,
                      gi_hardening *out);

/* Bounded classic PCAP/PCAPNG triage. Names are deduplicated by the scanner.
 * Returns 0 on success (including a truncated but partially parsed capture),
 * -1 for invalid arguments and -2 for an unsupported capture. */
int gi_pcap_scan(const unsigned char *data, size_t length,
                 gi_pcap_summary *out, gi_pcap_name *names,
                 size_t names_capacity, size_t *names_written);

/* Bounded directional conversations, in first-seen order. At most
 * GI_PCAP_MAX_FLOWS are kept; ``truncated`` is set when a new conversation did
 * not fit. Returns 0 on success, -1 for invalid arguments and -2 for an
 * unsupported capture. */
int gi_pcap_conversations(const unsigned char *data, size_t length,
                          gi_pcap_flow *flows, size_t capacity,
                          size_t *written, uint32_t *truncated);

/* Similarity digests (garbage_fuzzy.c). gi_tlsh writes "T1" + 70 hex digits
 * (capacity >= 73) and returns 0, 1 when the input is too short or too
 * uniform for a digest, or -1 for invalid arguments. gi_ssdeep writes
 * "<block size>:<digest>:<digest>" (capacity >= 148) and returns 0 or -1. */
int gi_tlsh(const unsigned char *data, size_t length, char *out, size_t capacity);
int gi_ssdeep(const unsigned char *data, size_t length, char *out, size_t capacity);

/* TLSH distance (0 = identical digests) or ssdeep score (0-100); -1 when a
 * digest cannot be parsed. */
int gi_tlsh_distance(const char *left, const char *right);
int gi_ssdeep_compare(const char *left, const char *right);

#ifdef __cplusplus
}
#endif

#endif /* GARBAGE_NATIVE_H */
