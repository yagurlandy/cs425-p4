
#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    const uint8_t *data;
    size_t length;
    size_t offset;
    bool big_endian;
    uint32_t snaplen;
} PcapReader;

typedef struct {
    uint32_t timestamp_seconds;
    uint32_t timestamp_microseconds;
    uint32_t captured_length;
    uint32_t original_length;
    const uint8_t *data;
} PcapRecord;

typedef enum {
    PCAP_OK,
    PCAP_END,
    PCAP_INVALID,
    PCAP_TRUNCATED,
    PCAP_PCAPNG
} PcapStatus;

PcapStatus pcap_open(
    PcapReader *reader,
    const uint8_t *data,
    size_t length
);

PcapStatus pcap_next(
    PcapReader *reader,
    PcapRecord *record
);

typedef struct {
    uint8_t destination[6];
    uint8_t source[6];
    uint16_t ethertype;
} EthernetHeader;

typedef struct {
    uint16_t opcode;
    uint8_t sender_mac[6];
    uint8_t sender_ip[4];
    uint8_t target_mac[6];
    uint8_t target_ip[4];
} ArpHeader;

bool parse_ethernet(
    const uint8_t *data,
    size_t length,
    EthernetHeader *header
);

bool parse_arp(
    const uint8_t *data,
    size_t length,
    ArpHeader *header
);

void format_mac(
    const uint8_t mac[6],
    char output[18]
);

void format_ip(
    const uint8_t ip[4],
    char output[16]
);

void decode_frame(
    const uint8_t *data,
    size_t captured_length,
    size_t original_length,
    char *output,
    size_t output_size
);

typedef struct {
    uint8_t header_length;
    uint16_t total_length;
    uint16_t identification;
    uint16_t fragment_field;
    uint8_t protocol;
    uint8_t source[4];
    uint8_t destination[4];
} IPv4Header;

bool parse_ipv4(
    const uint8_t *data,
    size_t length,
    IPv4Header *header
);

uint16_t internet_checksum(
    const uint8_t *data,
    size_t length
);

typedef struct {
    uint16_t source_port;
    uint16_t destination_port;
    uint16_t length;
    uint16_t checksum;
} UDPHeader;

typedef struct {
    uint16_t source_port;
    uint16_t destination_port;
    uint32_t sequence;
    uint32_t acknowledgment;
    uint8_t header_length;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
} TCPHeader;

bool parse_udp(
    const uint8_t *data,
    size_t length,
    UDPHeader *header
);

bool parse_tcp(
    const uint8_t *data,
    size_t length,
    TCPHeader *header
);

void format_tcp_flags(uint8_t flags, char output[9]);

uint16_t transport_checksum(
    const uint8_t source[4],
    const uint8_t destination[4],
    uint8_t protocol,
    const uint8_t *segment,
    size_t segment_length
);

typedef struct {
    uint8_t protocol;
    uint8_t source_ip[4];
    uint8_t destination_ip[4];
    uint16_t source_port;
    uint16_t destination_port;
    uint64_t packets;
    uint64_t bytes;
} Flow;

typedef struct {
    Flow *items;
    size_t count;
    size_t capacity;
} FlowTable;

void flow_table_init(FlowTable *table);

bool flow_table_add(
    FlowTable *table,
    uint8_t protocol,
    const uint8_t source_ip[4],
    uint16_t source_port,
    const uint8_t destination_ip[4],
    uint16_t destination_port,
    uint32_t original_length
);

void flow_table_print(
    const FlowTable *table,
    FILE *output
);

void flow_table_free(FlowTable *table);

bool extract_flow(
    const uint8_t *data,
    size_t captured_length,
    size_t original_length,
    uint8_t *protocol,
    uint8_t source_ip[4],
    uint16_t *source_port,
    uint8_t destination_ip[4],
    uint16_t *destination_port
);

int process_capture(
    const uint8_t *data,
    size_t length,
    bool summary_only,
    FILE *output
);

#ifdef TEST
void flow_test_fail_next_allocation(void);
void flow_test_fail_next_capacity_growth(void);

bool flow_next_capacity(
    size_t current_capacity,
    size_t *next_capacity
);
#endif

#endif