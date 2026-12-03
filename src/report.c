
#include "lab.h"
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#ifdef TEST
static bool fail_next_flow_allocation = false;

void flow_test_fail_next_allocation(void)
{
    fail_next_flow_allocation = true;
}

static bool fail_next_capacity_growth = false;

void flow_test_fail_next_capacity_growth(void)
{
    fail_next_capacity_growth = true;
}

#endif

static void *flow_realloc(void *ptr, size_t size)
{
#ifdef TEST
    if (fail_next_flow_allocation) {
        fail_next_flow_allocation = false;
        return NULL;
    }
#endif

    return realloc(ptr, size);
}

#ifndef TEST
static
#endif
bool flow_next_capacity(
    size_t current_capacity,
    size_t *next_capacity
)
{
#ifdef TEST
    if (fail_next_capacity_growth) {
        fail_next_capacity_growth = false;
        return false;
    }
#endif

    if (next_capacity == NULL) {
        return false;
    }

    const size_t max_capacity =
        SIZE_MAX / sizeof(Flow);

    if (current_capacity == 0) {
        *next_capacity = 8;
        return true;
    }

    if (current_capacity > max_capacity / 2) {
        return false;
    }

    *next_capacity = current_capacity * 2;
    return true;
}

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
        size_t new_capacity = 0;

        if (!flow_next_capacity(
                table->capacity,
                &new_capacity)) {
            return false;
        }

        Flow *new_items = flow_realloc(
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

int process_capture(
    const uint8_t *data,
    size_t length,
    bool summary_only,
    FILE *output
)
{
    if (data == NULL || output == NULL) {
        return 2;
    }

    PcapReader reader = {0};
    PcapStatus status = pcap_open(&reader, data, length);

    if (status != PCAP_OK) {
        fprintf(stderr,
                "Invalid pcap header (status=%d)\n",
                status);
        return 2;
    }

    PcapRecord record = {0};
    size_t frame = 0;

    FlowTable flows;
    flow_table_init(&flows);

    uint32_t first_seconds = 0;
    uint32_t first_microseconds = 0;

    while ((status = pcap_next(&reader, &record)) == PCAP_OK) {
        frame++;

        if (frame == 1) {
            first_seconds = record.timestamp_seconds;
            first_microseconds = record.timestamp_microseconds;
        }

        uint8_t protocol = 0;
        uint8_t source_ip[4] = {0};
        uint8_t destination_ip[4] = {0};
        uint16_t source_port = 0;
        uint16_t destination_port = 0;

        if (extract_flow(
                record.data,
                (size_t)record.captured_length,
                (size_t)record.original_length,
                &protocol,
                source_ip,
                &source_port,
                destination_ip,
                &destination_port)) {

            if (!flow_table_add(
                    &flows,
                    protocol,
                    source_ip,
                    source_port,
                    destination_ip,
                    destination_port,
                    record.original_length)) {

                fprintf(stderr, "Failed to record flow\n");
                flow_table_free(&flows);
                return 2;
            }
        }

        if (!summary_only) {
            char description[256];

            decode_frame(
                record.data,
                (size_t)record.captured_length,
                (size_t)record.original_length,
                description,
                sizeof(description)
            );

            double elapsed =
                (double)(record.timestamp_seconds -
                         first_seconds) +
                ((double)record.timestamp_microseconds -
                  (double)first_microseconds) / 1000000.0;

            fprintf(output, "%zu %.6f %s\n",
                    frame, elapsed, description);
        }
    }

    if (status != PCAP_END) {
        fprintf(stderr,
                "Malformed pcap record at frame %zu (status=%d)\n",
                frame + 1,
                status);
        flow_table_free(&flows);
        return 2;
    }

    if (!summary_only) {
        fprintf(output, "\n");
    }

    flow_table_print(&flows, output);
    flow_table_free(&flows);

    return 0;
}