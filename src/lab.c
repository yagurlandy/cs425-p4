
#include "lab.h"

static uint16_t read16(const uint8_t *p, bool big)
{
    if (big) {
        return (uint16_t)(
            ((uint16_t)p[0] << 8) | p[1]
        );
    }

    return (uint16_t)(
        ((uint16_t)p[1] << 8) | p[0]
    );
}

static uint32_t read32(const uint8_t *p, bool big)
{
    if (big) {
        return ((uint32_t)p[0] << 24) |
               ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) |
               (uint32_t)p[3];
    }

    return ((uint32_t)p[3] << 24) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[1] << 8) |
           (uint32_t)p[0];
}

PcapStatus pcap_open(
    PcapReader *reader,
    const uint8_t *data,
    size_t length
)
{
    if (reader == NULL || data == NULL) {
        return PCAP_INVALID;
    }

    if (length < 4) {
        return PCAP_TRUNCATED;
    }

    if (data[0] == 0x0a &&
        data[1] == 0x0d &&
        data[2] == 0x0d &&
        data[3] == 0x0a) {
        return PCAP_PCAPNG;
    }

    bool big;

    if (read32(data, false) == 0xa1b2c3d4) {
        big = false;
    } else if (read32(data, true) == 0xa1b2c3d4) {
        big = true;
    } else {
        return PCAP_INVALID;
    }

    if (length < 24) {
        return PCAP_TRUNCATED;
    }

    if (read16(data + 4, big) != 2) {
        return PCAP_INVALID;
    }

    if (read32(data + 20, big) != 1) {
        return PCAP_INVALID;
    }

    reader->data = data;
    reader->length = length;
    reader->offset = 24;
    reader->big_endian = big;
    reader->snaplen = read32(data + 16, big);

    return PCAP_OK;
}

PcapStatus pcap_next(
    PcapReader *reader,
    PcapRecord *record
)
{
    if (reader == NULL || record == NULL ||
        reader->data == NULL ||
        reader->offset > reader->length) {
        return PCAP_INVALID;
    }

    size_t remaining = reader->length - reader->offset;

    if (remaining == 0) {
        return PCAP_END;
    }

    if (remaining < 16) {
        return PCAP_TRUNCATED;
    }

    const uint8_t *p = reader->data + reader->offset;
    bool big = reader->big_endian;

    uint32_t captured = read32(p + 8, big);
    uint32_t original = read32(p + 12, big);

    if (captured > original) {
        return PCAP_INVALID;
    }

    reader->offset += 16;

    remaining = reader->length - reader->offset;

    if ((size_t)captured > remaining) {
        return PCAP_TRUNCATED;
    }

    record->timestamp_seconds = read32(p, big);
    record->timestamp_microseconds = read32(p + 4, big);
    record->captured_length = captured;
    record->original_length = original;
    record->data = reader->data + reader->offset;

    reader->offset += (size_t)captured;

    return PCAP_OK;
}

#include <stdio.h>
#include <string.h>

bool parse_ethernet(
    const uint8_t *data,
    size_t length,
    EthernetHeader *header
)
{
    if (data == NULL || header == NULL || length < 14) {
        return false;
    }

    memcpy(header->destination, data, 6);
    memcpy(header->source, data + 6, 6);

    header->ethertype = read16(data + 12, true);

    return true;
}

bool parse_arp(
    const uint8_t *data,
    size_t length,
    ArpHeader *header
)
{
    if (data == NULL || header == NULL || length < 28) {
        return false;
    }

    uint16_t hardware_type = read16(data, true);
    uint16_t protocol_type = read16(data + 2, true);

    if (hardware_type != 1 ||
        protocol_type != 0x0800 ||
        data[4] != 6 ||
        data[5] != 4) {
        return false;
    }

    header->opcode = read16(data + 6, true);

    memcpy(header->sender_mac, data + 8, 6);
    memcpy(header->sender_ip, data + 14, 4);
    memcpy(header->target_mac, data + 18, 6);
    memcpy(header->target_ip, data + 24, 4);

    return true;
}

void format_mac(
    const uint8_t mac[6],
    char output[18]
)
{
    snprintf(
        output, 18,
        "%02x:%02x:%02x:%02x:%02x:%02x",
        (unsigned)mac[0], (unsigned)mac[1],
        (unsigned)mac[2], (unsigned)mac[3],
        (unsigned)mac[4], (unsigned)mac[5]
    );
}

void format_ip(
    const uint8_t ip[4],
    char output[16]
)
{
    snprintf(
        output, 16,
        "%u.%u.%u.%u",
        (unsigned)ip[0], (unsigned)ip[1],
        (unsigned)ip[2], (unsigned)ip[3]
    );
}

void decode_frame(
    const uint8_t *data,
    size_t length,
    char *output,
    size_t output_size
)
{
    if (output == NULL || output_size == 0) {
        return;
    }

    EthernetHeader eth = {0};

    if (!parse_ethernet(data, length, &eth)) {
        snprintf(output, output_size, "malformed Ethernet");
        return;
    }

    if (eth.ethertype == 0x0806) {
        ArpHeader arp = {0};

        if (!parse_arp(data + 14, length - 14, &arp)) {
            snprintf(output, output_size, "malformed ARP");
            return;
        }

        char sender_ip[16];
        char target_ip[16];
        char sender_mac[18];

        format_ip(arp.sender_ip, sender_ip);
        format_ip(arp.target_ip, target_ip);
        format_mac(arp.sender_mac, sender_mac);

        if (arp.opcode == 1) {
            snprintf(
                output, output_size,
                "ARP request who-has %s tell %s",
                target_ip, sender_ip
            );
        } else if (arp.opcode == 2) {
            snprintf(
                output, output_size,
                "ARP reply %s is-at %s",
                sender_ip, sender_mac
            );
        } else {
            snprintf(
                output, output_size,
                "ARP op=%u",
                (unsigned)arp.opcode
            );
        }

        return;
    }

    snprintf(
        output, output_size,
        "Ethernet type=0x%04x",
        (unsigned)eth.ethertype
    );
}

uint16_t internet_checksum(
    const uint8_t *data,
    size_t length
)
{
    uint32_t sum = 0;

    for (size_t i = 0; i < length; i += 2) {
        uint16_t word = (uint16_t)data[i] << 8;

        if (i + 1 < length) {
            word |= data[i + 1];
        }

        sum += word;
    }

    while (sum >> 16) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }

    return (uint16_t)~sum;
}


bool parse_ipv4(
    const uint8_t *data,
    size_t length,
    IPv4Header *header
)
{
    if (data == NULL || header == NULL || length < 20) {
        return false;
    }

    uint8_t version = data[0] >> 4;
    uint8_t ihl = data[0] & 0x0f;

    if (version != 4 || ihl < 5) {
        return false;
    }

    size_t header_length = (size_t)ihl * 4;

    if (header_length > length) {
        return false;
    }

    uint16_t total_length = read16(data + 2, true);

    if (total_length < header_length) {
        return false;
    }

    header->header_length = (uint8_t)header_length;
    header->total_length = total_length;
    header->identification = read16(data + 4, true);
    header->fragment_field = read16(data + 6, true);
    header->protocol = data[9];

    memcpy(header->source, data + 12, 4);
    memcpy(header->destination, data + 16, 4);

    return true;
}