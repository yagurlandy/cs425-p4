
#include "lab.h"
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

void flow_table_init(FlowTable *table)
{
    if (table == NULL) return;
    table->items = NULL;
    table->count = 0;
    table->capacity = 0;
}

bool flow_table_add(
    FlowTable *table,
    uint8_t protocol,
    const uint8_t source_ip[4],
    uint16_t source_port,
    const uint8_t destination_ip[4],
    uint16_t destination_port,
    uint32_t original_length
)
{
    if (table == NULL || source_ip == NULL ||
        destination_ip == NULL ||
        (protocol != 6 && protocol != 17)) {
        return false;
    }

    for (size_t i = 0; i < table->count; i++) {
        Flow *flow = &table->items[i];

        if (flow->protocol != protocol) continue;

        bool forward =
            memcmp(flow->source_ip, source_ip, 4) == 0 &&
            memcmp(flow->destination_ip, destination_ip, 4) == 0 &&
            flow->source_port == source_port &&
            flow->destination_port == destination_port;

        bool reverse =
            memcmp(flow->source_ip, destination_ip, 4) == 0 &&
            memcmp(flow->destination_ip, source_ip, 4) == 0 &&
            flow->source_port == destination_port &&
            flow->destination_port == source_port;

        if (forward || reverse) {
            flow->packets++;
            flow->bytes += original_length;
            return true;
        }
    }

    if (table->count == table->capacity) {
        size_t new_capacity =
            table->capacity == 0 ? 8 : table->capacity * 2;

        if (new_capacity < table->capacity ||
            new_capacity > SIZE_MAX / sizeof(Flow)) {
            return false;
        }

        Flow *new_items = realloc(
            table->items,
            new_capacity * sizeof(Flow)
        );

        if (new_items == NULL) return false;

        table->items = new_items;
        table->capacity = new_capacity;
    }

    Flow *flow = &table->items[table->count++];
    memset(flow, 0, sizeof(*flow));

    flow->protocol = protocol;
    memcpy(flow->source_ip, source_ip, 4);
    memcpy(flow->destination_ip, destination_ip, 4);
    flow->source_port = source_port;
    flow->destination_port = destination_port;
    flow->packets = 1;
    flow->bytes = original_length;

    return true;
}

void flow_table_print(
    const FlowTable *table,
    FILE *output
)
{
    if (table == NULL || output == NULL) return;

    for (size_t i = 0; i < table->count; i++) {
        const Flow *flow = &table->items[i];
        char source[16];
        char destination[16];

        format_ip(flow->source_ip, source);
        format_ip(flow->destination_ip, destination);

        fprintf(
            output,
            "%s %s:%u <> %s:%u packets=%" PRIu64
            " bytes=%" PRIu64 "\n",
            flow->protocol == 6 ? "TCP" : "UDP",
            source,
            (unsigned)flow->source_port,
            destination,
            (unsigned)flow->destination_port,
            flow->packets,
            flow->bytes
        );
    }
}

void flow_table_free(FlowTable *table)
{
    if (table == NULL) return;

    free(table->items);
    table->items = NULL;
    table->count = 0;
    table->capacity = 0;
}

bool extract_flow(
    const uint8_t *data,
    size_t captured_length,
    size_t original_length,
    uint8_t *protocol,
    uint8_t source_ip[4],
    uint16_t *source_port,
    uint8_t destination_ip[4],
    uint16_t *destination_port
)
{
    if (data == NULL || protocol == NULL ||
        source_ip == NULL || source_port == NULL ||
        destination_ip == NULL || destination_port == NULL) {
        return false;
    }

    EthernetHeader eth = {0};

    if (!parse_ethernet(data, captured_length, &eth) ||
        eth.ethertype != 0x0800) {
        return false;
    }

    const uint8_t *ip_data = data + 14;
    size_t ip_captured = captured_length - 14;

    IPv4Header ip = {0};

    if (!parse_ipv4(ip_data, ip_captured, &ip)) {
        return false;
    }

    size_t ip_header_length = (size_t)ip.header_length;
    size_t ip_total_length = (size_t)ip.total_length;

    if (ip_total_length > ip_captured &&
        captured_length == original_length) {
        return false;
    }

    if (internet_checksum(ip_data, ip_header_length) != 0) {
        return false;
    }

    if ((ip.fragment_field & 0x3fffu) != 0) {
        return false;
    }

    size_t declared_transport_length =
        ip_total_length - ip_header_length;

    size_t available_transport_length =
        ip_captured - ip_header_length;

    if (available_transport_length >
        declared_transport_length) {
        available_transport_length =
            declared_transport_length;
    }

    const uint8_t *transport =
        ip_data + ip_header_length;

    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    if (ip.protocol == 6) {
        TCPHeader tcp = {0};

        if (!parse_tcp(
                transport,
                available_transport_length,
                &tcp)) {
            return false;
        }

        if ((size_t)tcp.header_length >
            declared_transport_length) {
            return false;
        }

        src_port = tcp.source_port;
        dst_port = tcp.destination_port;

    } else if (ip.protocol == 17) {
        UDPHeader udp = {0};

        if (!parse_udp(
                transport,
                available_transport_length,
                &udp)) {
            return false;
        }

        if ((size_t)udp.length >
            declared_transport_length) {
            return false;
        }

        src_port = udp.source_port;
        dst_port = udp.destination_port;

    } else {
        return false;
    }

    *protocol = ip.protocol;
    memcpy(source_ip, ip.source, 4);
    memcpy(destination_ip, ip.destination, 4);
    *source_port = src_port;
    *destination_port = dst_port;

    return true;
}