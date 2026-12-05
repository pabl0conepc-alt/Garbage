/* Bounded, offline PCAP/PCAPNG triage. No packet is executed or transmitted. */
#include "garbage_native.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define GI_PCAP_MAX_PACKETS 200000u
#define GI_PCAP_MAX_INTERFACES 16u
#define GI_PCAP_MAX_DNS_QUESTIONS 16u
#define GI_PCAP_MAX_LABELS 32u

typedef struct {
    uint32_t kind;
    uint32_t aux;
    char value[GI_PCAP_NAME_MAX];
} pending_name;

typedef struct {
    gi_pcap_summary *summary;
    gi_pcap_name *names;
    size_t names_capacity;
    size_t names_written;
    gi_pcap_flow *flows;
    size_t flows_capacity;
    size_t flows_written;
    int flows_truncated;
} pcap_context;

static int read_u16(const unsigned char *data, size_t length, size_t offset,
                    int little, uint16_t *out) {
    if (offset > length || length - offset < 2u) {
        return 0;
    }
    if (little) {
        *out = (uint16_t)data[offset] | ((uint16_t)data[offset + 1u] << 8);
    } else {
        *out = ((uint16_t)data[offset] << 8) | (uint16_t)data[offset + 1u];
    }
    return 1;
}

static int read_u32(const unsigned char *data, size_t length, size_t offset,
                    int little, uint32_t *out) {
    if (offset > length || length - offset < 4u) {
        return 0;
    }
    if (little) {
        *out = (uint32_t)data[offset] |
               ((uint32_t)data[offset + 1u] << 8) |
               ((uint32_t)data[offset + 2u] << 16) |
               ((uint32_t)data[offset + 3u] << 24);
    } else {
        *out = ((uint32_t)data[offset] << 24) |
               ((uint32_t)data[offset + 1u] << 16) |
               ((uint32_t)data[offset + 2u] << 8) |
               (uint32_t)data[offset + 3u];
    }
    return 1;
}

static void lower_copy(char *target, size_t capacity, const unsigned char *source,
                       size_t length) {
    size_t index;
    size_t written = 0;
    if (capacity == 0u) {
        return;
    }
    for (index = 0; index < length && written + 1u < capacity; index++) {
        unsigned char value = source[index];
        if (value < 0x20u || value > 0x7eu) {
            break;
        }
        if (value >= 'A' && value <= 'Z') {
            value = (unsigned char)(value + 32u);
        }
        target[written++] = (char)value;
    }
    target[written] = '\0';
}

static void add_name(pcap_context *context, uint32_t kind, uint32_t aux,
                     const unsigned char *value, size_t length) {
    char lower[GI_PCAP_NAME_MAX];
    size_t index;
    if (length == 0u || length >= GI_PCAP_NAME_MAX) {
        return;
    }
    lower_copy(lower, sizeof(lower), value, length);
    if (lower[0] == '\0') {
        return;
    }
    for (index = 0; index < context->names_written; index++) {
        if (context->names[index].kind == kind &&
            context->names[index].aux == aux &&
            strcmp(context->names[index].value, lower) == 0) {
            return;
        }
    }
    if (context->names_written >= context->names_capacity ||
        context->names_written >= GI_PCAP_MAX_NAMES) {
        context->summary->names_truncated = 1u;
        return;
    }
    context->names[context->names_written].kind = kind;
    context->names[context->names_written].aux = aux;
    memcpy(context->names[context->names_written].value, lower,
           strlen(lower) + 1u);
    context->names_written += 1u;
    context->summary->name_count = (uint32_t)context->names_written;
}

/* Directional conversations are keyed by (family, protocol, source, target,
 * ports) and reported in first-seen order so the Python reader can sort them
 * with the same result. A full table reports truncation instead of evicting,
 * which keeps both engines on identical input. */
static void record_flow(pcap_context *context, uint32_t family,
                        const unsigned char *source,
                        const unsigned char *target, uint8_t protocol,
                        uint16_t source_port, uint16_t destination_port,
                        size_t bytes) {
    size_t address_size = family == 4u ? 4u : 16u;
    size_t index;
    gi_pcap_flow *flow;
    if (context->flows == NULL) {
        return;
    }
    for (index = 0; index < context->flows_written; index++) {
        flow = &context->flows[index];
        if (flow->family != family || flow->protocol != protocol ||
            flow->source_port != source_port ||
            flow->destination_port != destination_port) {
            continue;
        }
        if (memcmp(flow->source, source, address_size) != 0 ||
            memcmp(flow->destination, target, address_size) != 0) {
            continue;
        }
        flow->packets += 1u;
        flow->bytes += (uint64_t)bytes;
        return;
    }
    if (context->flows_written >= context->flows_capacity ||
        context->flows_written >= GI_PCAP_MAX_FLOWS) {
        context->flows_truncated = 1;
        return;
    }
    flow = &context->flows[context->flows_written];
    memset(flow, 0, sizeof(*flow));
    flow->family = family;
    flow->protocol = protocol;
    flow->source_port = source_port;
    flow->destination_port = destination_port;
    flow->packets = 1u;
    flow->bytes = (uint64_t)bytes;
    memcpy(flow->source, source, address_size);
    memcpy(flow->destination, target, address_size);
    context->flows_written += 1u;
}

static void parse_dns(pcap_context *context, const unsigned char *payload,
                      size_t length) {
    uint16_t questions = 0;
    size_t offset = 12u;
    unsigned question;
    if (length < 12u || !read_u16(payload, length, 4u, 0, &questions)) {
        return;
    }
    for (question = 0; question < questions && question < GI_PCAP_MAX_DNS_QUESTIONS;
         question++) {
        char name[GI_PCAP_NAME_MAX];
        size_t written = 0;
        unsigned label;
        for (label = 0; label < GI_PCAP_MAX_LABELS; label++) {
            uint8_t label_length;
            if (offset >= length) {
                return;
            }
            label_length = payload[offset++];
            if (label_length == 0u) {
                break;
            }
            if ((label_length & 0xc0u) != 0u || label_length > 63u ||
                offset + label_length > length) {
                return;
            }
            if (written != 0u && written + 1u < sizeof(name)) {
                name[written++] = '.';
            }
            if (written + label_length >= sizeof(name)) {
                return;
            }
            memcpy(name + written, payload + offset, label_length);
            written += label_length;
            offset += label_length;
        }
        if (offset + 2u > length || written == 0u) {
            return;
        }
        name[written] = '\0';
        {
            uint16_t qtype = 0;
            (void)read_u16(payload, length, offset, 0, &qtype);
            add_name(context, 1u, (uint32_t)qtype,
                     (const unsigned char *)name, written);
        }
        offset += 4u;
    }
}

static void parse_tls(pcap_context *context, const unsigned char *payload,
                      size_t length) {
    size_t cursor;
    size_t end;
    uint16_t extensions_length;
    if (length < 6u || payload[0] != 0x16u || payload[1] != 0x03u) {
        return;
    }
    cursor = 5u;
    if (cursor + 4u > length || payload[cursor] != 0x01u) {
        return;
    }
    cursor += 4u;
    if (cursor + 2u + 32u + 1u > length) {
        return;
    }
    cursor += 2u + 32u;
    cursor += 1u + payload[cursor];
    if (cursor + 2u > length) {
        return;
    }
    cursor += 2u + (((size_t)payload[cursor] << 8) | payload[cursor + 1u]);
    if (cursor + 1u > length) {
        return;
    }
    cursor += 1u + payload[cursor];
    if (cursor + 2u > length) {
        return;
    }
    extensions_length = (uint16_t)(((size_t)payload[cursor] << 8) |
                                   payload[cursor + 1u]);
    cursor += 2u;
    end = cursor + extensions_length;
    if (end > length) {
        end = length;
    }
    while (cursor + 4u <= end) {
        uint16_t type = (uint16_t)(((size_t)payload[cursor] << 8) |
                                   payload[cursor + 1u]);
        uint16_t size = (uint16_t)(((size_t)payload[cursor + 2u] << 8) |
                                   payload[cursor + 3u]);
        size_t extension_end = cursor + 4u + size;
        cursor += 4u;
        if (extension_end > end) {
            break;
        }
        if (type == 0u && cursor + 2u <= extension_end) {
            uint16_t list_length = (uint16_t)(((size_t)payload[cursor] << 8) |
                                              payload[cursor + 1u]);
            size_t list_cursor = cursor + 2u;
            size_t list_end = list_cursor + list_length;
            if (list_end > extension_end) {
                list_end = extension_end;
            }
            while (list_cursor + 3u <= list_end) {
                uint8_t name_type = payload[list_cursor];
                uint16_t name_length =
                    (uint16_t)(((size_t)payload[list_cursor + 1u] << 8) |
                               payload[list_cursor + 2u]);
                list_cursor += 3u;
                if (list_cursor + name_length > list_end) {
                    break;
                }
                if (name_type == 0u && name_length != 0u) {
                    add_name(context, 2u, 0u, payload + list_cursor,
                             name_length);
                }
                list_cursor += name_length;
            }
        }
        cursor = extension_end;
    }
}

static int is_http_method(const unsigned char *payload, size_t length) {
    static const char *methods[] = {"GET ", "POST ", "HEAD ", "PUT ",
                                    "OPTIONS ", "CONNECT ", "PATCH ",
                                    "DELETE "};
    size_t index;
    for (index = 0; index < sizeof(methods) / sizeof(methods[0]); index++) {
        size_t size = strlen(methods[index]);
        if (length >= size && memcmp(payload, methods[index], size) == 0) {
            return 1;
        }
    }
    return 0;
}

static void parse_http(pcap_context *context, const unsigned char *payload,
                       size_t length) {
    size_t limit = length < 4096u ? length : 4096u;
    size_t index;
    if (!is_http_method(payload, length)) {
        return;
    }
    for (index = 0; index + 6u < limit; index++) {
        if (payload[index] == '\n' &&
            (payload[index + 1u] == 'H' || payload[index + 1u] == 'h') &&
            (payload[index + 2u] == 'o' || payload[index + 2u] == 'O') &&
            (payload[index + 3u] == 's' || payload[index + 3u] == 'S') &&
            (payload[index + 4u] == 't' || payload[index + 4u] == 'T') &&
            payload[index + 5u] == ':') {
            size_t start = index + 6u;
            size_t end = start;
            while (start < limit &&
                   (payload[start] == ' ' || payload[start] == '\t')) {
                start++;
            }
            end = start;
            while (end < limit && payload[end] != '\r' && payload[end] != '\n') {
                end++;
            }
            if (end > start) {
                add_name(context, 3u, 0u, payload + start, end - start);
            }
            return;
        }
    }
}

static void parse_transport(pcap_context *context, uint32_t family,
                            const unsigned char *source,
                            const unsigned char *target, uint8_t protocol,
                            const unsigned char *payload, size_t length,
                            size_t datagram_bytes) {
    uint16_t source_port = 0;
    uint16_t destination_port = 0;
    size_t payload_offset = 0;
    if (protocol == 6u) {
        if (length >= 20u) {
            source_port = (uint16_t)(((size_t)payload[0] << 8) | payload[1]);
            destination_port =
                (uint16_t)(((size_t)payload[2] << 8) | payload[3]);
            payload_offset = ((size_t)payload[12] >> 4) * 4u;
            if (payload_offset < 20u || payload_offset > length) {
                payload_offset = 0u;
            }
        }
    } else if (protocol == 17u) {
        if (length >= 8u) {
            source_port = (uint16_t)(((size_t)payload[0] << 8) | payload[1]);
            destination_port =
                (uint16_t)(((size_t)payload[2] << 8) | payload[3]);
            payload_offset = 8u;
        }
    }
    /* A conversation is counted even when its transport header is truncated;
     * the Python reader does the same, so both report the same flow. */
    record_flow(context, family, source, target, protocol, source_port,
                destination_port, datagram_bytes);
    if (protocol == 6u) {
        context->summary->tcp_count++;
        if (payload_offset == 0u) {
            return;
        }
    } else if (protocol == 17u) {
        context->summary->udp_count++;
        if (payload_offset == 0u) {
            return;
        }
    } else if (protocol == 1u || protocol == 58u) {
        context->summary->icmp_count++;
        return;
    } else {
        return;
    }
    if (payload_offset >= length) {
        return;
    }
    const unsigned char *data = payload + payload_offset;
    size_t data_length = length - payload_offset;
    if (source_port == 53u || destination_port == 53u) {
        parse_dns(context, data, data_length);
    }
    if (protocol == 6u && (source_port == 443u || destination_port == 443u ||
                           (data_length > 2u && data[0] == 0x16u &&
                            data[1] == 0x03u))) {
        parse_tls(context, data, data_length);
    }
    if (protocol == 6u &&
        (source_port == 80u || destination_port == 80u ||
         source_port == 8080u || destination_port == 8080u ||
         source_port == 8000u || destination_port == 8000u ||
         source_port == 3128u || destination_port == 3128u)) {
        parse_http(context, data, data_length);
    }
}

static void parse_ipv4(pcap_context *context, const unsigned char *data,
                       size_t length) {
    size_t header_length;
    uint16_t flags_fragment;
    size_t total_length;
    if (length < 20u || (data[0] >> 4) != 4u) {
        return;
    }
    header_length = (size_t)(data[0] & 0x0fu) * 4u;
    if (header_length < 20u || header_length > length) {
        return;
    }
    /* Mirror pcap_offline._ip_packet: a non-first fragment carries no
     * transport header, and the datagram ends at its total length, so link
     * padding and snaplen-cut datagrams are treated like the Python reader. */
    if ((((size_t)data[6] << 8) | data[7]) & 0x1fffu) {
        return;
    }
    total_length = ((size_t)data[2] << 8) | data[3];
    if (total_length < header_length || total_length > length) {
        return;
    }
    length = total_length;
    context->summary->ipv4_count++;
    flags_fragment = (uint16_t)(((size_t)data[6] << 8) | data[7]);
    if ((flags_fragment & 0x1fffu) != 0u) {
        /* A non-first fragment has no transport header: reading ports from
         * its payload would invent conversations that never existed. */
        context->summary->fragment_later_count++;
        return;
    }
    if ((flags_fragment & 0x2000u) != 0u) {
        context->summary->fragment_first_count++;
    }
    parse_transport(context, 4u, data + 12, data + 16, data[9],
                    data + header_length, length - header_length, length);
}

static void parse_ipv6(pcap_context *context, const unsigned char *data,
                       size_t length) {
    uint8_t next_header;
    size_t payload_length;
    size_t offset = 40u;
    unsigned guard = 0;
    int later_fragment = 0;
    int more_fragments = 0;
    if (length < 40u || (data[0] >> 4) != 6u) {
        return;
    }
    payload_length = ((size_t)data[4] << 8) | data[5];
    if (40u + payload_length > length) {
        return;
    }
    length = 40u + payload_length;
    context->summary->ipv6_count++;
    next_header = data[6];
    while (guard++ < 8u && (next_header == 0u || next_header == 43u ||
                            next_header == 60u || next_header == 44u)) {
        size_t extension_length;
        if (offset + 8u > length) {
            return;
        }
        if (next_header == 44u) {
            uint16_t fragment = (uint16_t)(((size_t)data[offset + 2u] << 8) |
                                           data[offset + 3u]);
            if ((fragment & 0xfff8u) != 0u) {
                later_fragment = 1;
            } else if ((fragment & 0x0001u) != 0u) {
                more_fragments = 1;
            }
            extension_length = 8u;
        } else {
            extension_length = ((size_t)data[offset + 1u] + 1u) * 8u;
        }
        next_header = data[offset];
        offset += extension_length;
        if (offset > length) {
            return;
        }
    }
    if (later_fragment) {
        context->summary->fragment_later_count++;
        return;
    }
    if (more_fragments) {
        context->summary->fragment_first_count++;
    }
    parse_transport(context, 6u, data + 8, data + 24, next_header,
                    data + offset, length - offset, length);
}

static void parse_frame(pcap_context *context, const unsigned char *data,
                        size_t length, uint32_t link_type) {
    uint16_t ether_type;
    size_t offset;
    if (link_type == 1u) { /* Ethernet */
        if (length < 14u) {
            return;
        }
        ether_type = (uint16_t)(((size_t)data[12] << 8) | data[13]);
        offset = 14u;
        while ((ether_type == 0x8100u || ether_type == 0x88a8u ||
                ether_type == 0x9100u) &&
               offset + 4u <= length) {
            ether_type = (uint16_t)(((size_t)data[offset + 2u] << 8) |
                                    data[offset + 3u]);
            offset += 4u;
        }
    } else if (link_type == 113u) { /* Linux cooked v1 */
        if (length < 16u) {
            return;
        }
        ether_type = (uint16_t)(((size_t)data[14] << 8) | data[15]);
        offset = 16u;
    } else if (link_type == 276u) { /* Linux cooked v2 */
        if (length < 20u) {
            return;
        }
        ether_type = (uint16_t)(((size_t)data[0] << 8) | data[1]);
        offset = 20u;
    } else if (link_type == 0u || link_type == 108u) { /* BSD loopback */
        /* The address family's byte order depends on the capturing host, so
         * the IP version nibble decides, as in pcap_offline._ip_packet. */
        if (length < 4u) {
            return;
        }
        offset = 4u;
        ether_type = length > 4u && (data[4] >> 4) == 6u ? 0x86ddu : 0x0800u;
    } else if (link_type == 101u || link_type == 12u || link_type == 228u ||
               link_type == 229u) { /* raw IP */
        offset = 0u;
        ether_type = length != 0u && (data[0] >> 4) == 6u ? 0x86ddu : 0x0800u;
    } else {
        context->summary->other_count++;
        return;
    }
    if (ether_type == 0x0800u) {
        parse_ipv4(context, data + offset, length - offset);
    } else if (ether_type == 0x86ddu) {
        parse_ipv6(context, data + offset, length - offset);
    } else if (ether_type == 0x0806u) {
        context->summary->arp_count++;
    } else {
        context->summary->other_count++;
    }
}

static void update_timestamp(pcap_context *context, uint64_t timestamp_us,
                             int has_timestamp) {
    if (!has_timestamp) {
        return;
    }
    if (context->summary->packet_count == 1u) {
        context->summary->first_timestamp_us = timestamp_us;
    }
    context->summary->last_timestamp_us = timestamp_us;
}

/* Ticks to microseconds, rounded to nearest like the Python reader, which
 * divides by the if_tsresol unit and lets datetime round to microseconds.
 * The top bit of if_tsresol selects a power of two instead of ten. */
static uint64_t ticks_to_us(uint64_t ticks, uint8_t tsresol) {
    unsigned exponent = tsresol & 0x7fu;
    unsigned index;
    if (tsresol & 0x80u) {
        uint64_t whole;
        uint64_t rest;
        if (exponent == 0u) {
            return ticks * 1000000u;
        }
        if (exponent > 63u) {
            return 0u;
        }
        whole = ticks >> exponent;
        rest = ticks & ((UINT64_C(1) << exponent) - 1u);
        return whole * 1000000u +
               ((rest * 1000000u + (UINT64_C(1) << (exponent - 1u))) >> exponent);
    }
    if (exponent <= 6u) {
        for (index = exponent; index < 6u; index++) {
            ticks *= 10u;
        }
        return ticks;
    }
    if (exponent > 25u) {
        return 0u;
    }
    {
        uint64_t divisor = 1u;
        for (index = 6u; index < exponent; index++) {
            divisor *= 10u;
        }
        return (ticks + divisor / 2u) / divisor;
    }
}

static int supported_linktype(uint32_t link_type) {
    return link_type == 0u || link_type == 1u || link_type == 101u ||
           link_type == 108u || link_type == 113u || link_type == 276u;
}

static int parse_classic(const unsigned char *data, size_t length,
                         pcap_context *context) {
    int little;
    int nanosecond = 0;
    uint16_t major = 0;
    uint16_t minor = 0;
    uint32_t snaplen = 0;
    uint32_t link_type = 0;
    size_t offset = 24u;
    if (length < 24u) {
        return -2;
    }
    if (memcmp(data, "\xd4\xc3\xb2\xa1", 4) == 0) {
        little = 1;
    } else if (memcmp(data, "\xa1\xb2\xc3\xd4", 4) == 0) {
        little = 0;
    } else if (memcmp(data, "\x4d\x3c\xb2\xa1", 4) == 0) {
        little = 1;
        nanosecond = 1;
    } else if (memcmp(data, "\xa1\xb2\x3c\x4d", 4) == 0) {
        little = 0;
        nanosecond = 1;
    } else {
        return -2;
    }
    if (!read_u16(data, length, 4u, little, &major) ||
        !read_u16(data, length, 6u, little, &minor) ||
        !read_u32(data, length, 16u, little, &snaplen) ||
        !read_u32(data, length, 20u, little, &link_type)) {
        return -2;
    }
    if (major != 2u || minor != 4u || snaplen == 0u || snaplen > 262144u ||
        !supported_linktype(link_type)) {
        return -2;
    }
    context->summary->format = 1u;
    context->summary->link_type = link_type;
    while (offset + 16u <= length &&
           context->summary->packet_count < GI_PCAP_MAX_PACKETS) {
        uint32_t seconds = 0;
        uint32_t fraction = 0;
        uint32_t captured_length = 0;
        uint32_t original_length = 0;
        uint64_t timestamp_us;
        if (!read_u32(data, length, offset, little, &seconds) ||
            !read_u32(data, length, offset + 4u, little, &fraction) ||
            !read_u32(data, length, offset + 8u, little, &captured_length) ||
            !read_u32(data, length, offset + 12u, little, &original_length)) {
            context->summary->truncated = 1u;
            break;
        }
        offset += 16u;
        if (captured_length == 0u || captured_length > original_length ||
            captured_length > snaplen || captured_length > length - offset) {
            context->summary->truncated = 1u;
            break;
        }
        context->summary->packet_count++;
        timestamp_us = (uint64_t)seconds * 1000000u;
        timestamp_us += nanosecond ? (fraction + 500u) / 1000u : fraction;
        update_timestamp(context, timestamp_us, 1);
        parse_frame(context, data + offset, captured_length, link_type);
        offset += captured_length;
    }
    snprintf(context->summary->detail, sizeof(context->summary->detail),
             "classic pcap, %s-endian, linktype %u",
             little ? "little" : "big", (unsigned)link_type);
    return 0;
}

static int parse_pcapng(const unsigned char *data, size_t length,
                        pcap_context *context) {
    size_t offset = 0u;
    int little = 1;
    int endian_known = 0;
    uint32_t link_types[GI_PCAP_MAX_INTERFACES] = {0};
    uint8_t resolutions[GI_PCAP_MAX_INTERFACES];
    size_t interface_count = 0;
    size_t interfaces_seen = 0;
    uint32_t first_link_type = 0;
    unsigned interface;
    for (interface = 0; interface < GI_PCAP_MAX_INTERFACES; interface++) {
        resolutions[interface] = 6u;
    }
    while (offset + 12u <= length &&
           context->summary->packet_count < GI_PCAP_MAX_PACKETS) {
        uint32_t block_type = 0;
        uint32_t block_length = 0;
        if (!read_u32(data, length, offset, little, &block_type) ||
            !read_u32(data, length, offset + 4u, little, &block_length)) {
            context->summary->truncated = 1u;
            break;
        }
        if (block_type == 0x0a0d0d0au) {
            uint32_t little_bom = 0;
            uint32_t big_bom = 0;
            (void)read_u32(data, length, offset + 8u, 1, &little_bom);
            (void)read_u32(data, length, offset + 8u, 0, &big_bom);
            if (little_bom == 0x1a2b3c4du) {
                little = 1;
            } else if (big_bom == 0x1a2b3c4du) {
                little = 0;
            } else {
                return -2;
            }
            endian_known = 1;
            if (!read_u32(data, length, offset + 4u, little, &block_length)) {
                return -2;
            }
            /* Interface ids are local to a section (pcap_offline resets them
             * too), so a new section starts a new interface table. */
            interface_count = 0;
            for (interface = 0; interface < GI_PCAP_MAX_INTERFACES; interface++) {
                link_types[interface] = 0u;
                resolutions[interface] = 6u;
            }
        } else if (!endian_known) {
            return -2;
        }
        if (block_length < 12u || offset + block_length > length) {
            context->summary->truncated = 1u;
            break;
        }
        if (block_type == 1u && interface_count < GI_PCAP_MAX_INTERFACES) {
            uint16_t link_type = 0;
            if (!read_u16(data, length, offset + 8u, little, &link_type) ||
                !supported_linktype((uint32_t)link_type)) {
                return -2;
            }
            if (interfaces_seen++ == 0u) {
                first_link_type = link_type;
            }
            {
                link_types[interface_count] = link_type;
                size_t option = offset + 16u;
                size_t block_end = offset + block_length - 4u;
                while (option + 4u <= block_end) {
                    uint16_t code = 0;
                    uint16_t size = 0;
                    if (!read_u16(data, length, option, little, &code) ||
                        !read_u16(data, length, option + 2u, little, &size)) {
                        break;
                    }
                    option += 4u;
                    if (code == 0u) {
                        break;
                    }
                    if (option + size > block_end) {
                        break;
                    }
                    if (code == 9u && size >= 1u) {
                        resolutions[interface_count] = data[option];
                    }
                    option += (size + 3u) & ~3u;
                }
                interface_count++;
            }
        } else if (block_type == 6u) { /* Enhanced Packet Block */
            uint32_t interface_id = 0;
            uint32_t high = 0;
            uint32_t low = 0;
            uint32_t captured_length = 0;
            uint64_t raw_timestamp;
            uint64_t timestamp_us;
            size_t packet_offset = offset + 28u;
            if (read_u32(data, length, offset + 8u, little, &interface_id) &&
                read_u32(data, length, offset + 12u, little, &high) &&
                read_u32(data, length, offset + 16u, little, &low) &&
                read_u32(data, length, offset + 20u, little, &captured_length) &&
                packet_offset + captured_length <= offset + block_length) {
                raw_timestamp = ((uint64_t)high << 32) | low;
                timestamp_us = ticks_to_us(
                    raw_timestamp,
                    interface_id < interface_count ? resolutions[interface_id]
                                                   : 6u);
                context->summary->packet_count++;
                update_timestamp(context, timestamp_us, 1);
                parse_frame(context,
                            data + packet_offset,
                            captured_length,
                            link_types[interface_id < interface_count
                                           ? interface_id
                                           : 0]);
            } else {
                context->summary->truncated = 1u;
                break;
            }
        }
        offset += block_length;
    }
    context->summary->format = 2u;
    /* The first interface of the capture, as the Python reader reports. */
    context->summary->link_type = first_link_type;
    snprintf(context->summary->detail, sizeof(context->summary->detail),
             "pcapng, %s-endian, %u interface(s)", little ? "little" : "big",
             (unsigned)interfaces_seen);
    return 0;
}

int gi_pcap_scan(const unsigned char *data, size_t length,
                 gi_pcap_summary *out, gi_pcap_name *names,
                 size_t names_capacity, size_t *names_written) {
    pcap_context context;
    int status;
    if (data == NULL || out == NULL || length < 4u) {
        return -1;
    }
    if (names == NULL && names_capacity != 0u) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->abi_version = GI_NATIVE_ABI_VERSION;
    context.summary = out;
    context.names = names;
    context.names_capacity = names_capacity;
    context.names_written = 0;
    context.flows = NULL;
    context.flows_capacity = 0;
    context.flows_written = 0;
    context.flows_truncated = 0;
    if (memcmp(data, "\x0a\x0d\x0d\x0a", 4) == 0) {
        status = parse_pcapng(data, length, &context);
    } else {
        status = parse_classic(data, length, &context);
    }
    if (names_written != NULL) {
        *names_written = context.names_written;
    }
    out->name_count = (uint32_t)context.names_written;
    if (status == 0) {
        /* Match the Python reader: report the capture size, not the sum of
         * per-record lengths, so both engines describe the same input. */
        out->captured_bytes = (uint64_t)length;
    }
    return status;
}

int gi_pcap_conversations(const unsigned char *data, size_t length,
                          gi_pcap_flow *flows, size_t capacity,
                          size_t *written, uint32_t *truncated) {
    pcap_context context;
    gi_pcap_summary summary;
    int status;
    if (data == NULL || length < 4u) {
        return -1;
    }
    if (flows == NULL && capacity != 0u) {
        return -1;
    }
    /* Names are irrelevant here: the scan above already reports them, so this
     * pass only aggregates conversations. */
    memset(&summary, 0, sizeof(summary));
    summary.abi_version = GI_NATIVE_ABI_VERSION;
    context.summary = &summary;
    context.names = NULL;
    context.names_capacity = 0;
    context.names_written = 0;
    context.flows = flows;
    context.flows_capacity = capacity;
    context.flows_written = 0;
    context.flows_truncated = 0;
    if (memcmp(data, "\x0a\x0d\x0d\x0a", 4) == 0) {
        status = parse_pcapng(data, length, &context);
    } else {
        status = parse_classic(data, length, &context);
    }
    if (written != NULL) {
        *written = context.flows_written;
    }
    if (truncated != NULL) {
        *truncated = context.flows_truncated ? 1u : 0u;
    }
    return status;
}
