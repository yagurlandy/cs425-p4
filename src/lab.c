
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
    size_t captured_length,
    size_t original_length,
    char *output,
    size_t output_size
)
{
    if (output == NULL || output_size == 0) {
        return;
    }

    EthernetHeader eth = {0};

    if (!parse_ethernet(data, captured_length, &eth)) {
        snprintf(output, output_size, "malformed Ethernet");
        return;
    }

    if (eth.ethertype == 0x0806) {
        ArpHeader arp = {0};

        if (!parse_arp(data + 14, captured_length - 14, &arp)) {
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

    if (eth.ethertype == 0x0800) {
        IPv4Header ip = {0};

        const uint8_t *ip_data = data + 14;
        size_t ip_captured = captured_length - 14;
        size_t ip_original = original_length >= 14
            ? original_length - 14
            : 0;

        if (!parse_ipv4(ip_data, ip_captured, &ip)) {
            snprintf(output, output_size, "malformed IPv4");
            return;
        }

        char source_ip[16];
        char destination_ip[16];

        format_ip(ip.source, source_ip);
        format_ip(ip.destination, destination_ip);

        const char *protocol = "OTHER";

        if (ip.protocol == 6) {
            protocol = "TCP";
        } else if (ip.protocol == 17) {
            protocol = "UDP";
        } else if (ip.protocol == 1) {
            protocol = "ICMP";
        }

        bool checksum_valid =
            internet_checksum(
                ip_data,
                (size_t)ip.header_length
            ) == 0;

        bool fragmented =
            (ip.fragment_field & 0x3fffu) != 0;

        bool truncated =
            (size_t)ip.total_length > ip_captured &&
            ip_captured < ip_original;

        if ((size_t)ip.total_length > ip_captured &&
            !truncated) {
            snprintf(
                output,
                output_size,
                "malformed IPv4 length"
            );
            return;
        }

        /* Only decode transport headers when the IPv4
           packet is complete and not fragmented. */
        size_t ip_header_length = (size_t)ip.header_length;
        size_t ip_total_length = (size_t)ip.total_length;

        bool non_initial_fragment =
            (ip.fragment_field & 0x1fffu) != 0;

        bool more_fragments =
            (ip.fragment_field & 0x2000u) != 0;

        
        if (!non_initial_fragment && !more_fragments) {

            const uint8_t *transport =
                ip_data + ip_header_length;

            size_t declared_transport_length =
                ip_total_length - ip_header_length;

            size_t available_transport_length =
                ip_captured - ip_header_length;

            if (available_transport_length >
                declared_transport_length) {
                available_transport_length =
                    declared_transport_length;
            }

            if (ip.protocol == 6) {
                TCPHeader tcp = {0};

                if (!parse_tcp(
                        transport,
                        available_transport_length,
                        &tcp)) {
                    snprintf(output, output_size,
                             "malformed TCP");
                    return;
                }

                if ((size_t)tcp.header_length >
                    declared_transport_length) {
                    snprintf(output, output_size, "malformed TCP");
                    return;
                }

                size_t payload_length =
                    declared_transport_length -
                    (size_t)tcp.header_length;

                char flags[9];
                format_tcp_flags(tcp.flags, flags);

                
                const char *checksum_status;

                if (available_transport_length <
                    declared_transport_length) {
                    checksum_status = "partial";
                } else {
                    checksum_status =
                        transport_checksum(
                            ip.source,
                            ip.destination,
                            6,
                            transport,
                            declared_transport_length
                        ) == 0 ? "ok" : "bad";
                }

                snprintf(
                    output,
                    output_size,
                    "TCP %s:%u > %s:%u "
                    "[%s] seq=%u ack=%u win=%u "
                    "len=%zu cksum=%s",
                    source_ip,
                    (unsigned)tcp.source_port,
                    destination_ip,
                    (unsigned)tcp.destination_port,
                    flags,
                    (unsigned)tcp.sequence,
                    (unsigned)tcp.acknowledgment,
                    (unsigned)tcp.window,
                    payload_length,
                    checksum_status
                );

                return;
            }

            if (ip.protocol == 17) {
                UDPHeader udp = {0};

                if (!parse_udp(
                        transport,
                        available_transport_length,
                        &udp)) {
                    snprintf(output, output_size,
                             "malformed UDP");
                    return;
                }

                if ((size_t)udp.length >
                    declared_transport_length) {
                    snprintf(output, output_size,
                             "malformed UDP length");
                    return;
                }
                
                
                const char *checksum_status;

                if (udp.checksum == 0) {
                    checksum_status = "none";
                } else if ((size_t)udp.length >
                        available_transport_length) {
                    checksum_status = "partial";
                } else {
                    checksum_status =
                        transport_checksum(
                            ip.source,
                            ip.destination,
                            17,
                            transport,
                            (size_t)udp.length
                        ) == 0 ? "ok" : "bad";
                }

                snprintf(
                    output,
                    output_size,
                    "UDP %s:%u > %s:%u len=%u cksum=%s",
                    source_ip,
                    (unsigned)udp.source_port,
                    destination_ip,
                    (unsigned)udp.destination_port,
                    (unsigned)(udp.length - 8u),
                    checksum_status
                );

                return;
            }
        }
        
        snprintf(
            output,
            output_size,
            "IPv4 %s > %s %s len=%u checksum=%s%s%s",
            source_ip,
            destination_ip,
            protocol,
            (unsigned)ip.total_length,
            checksum_valid ? "ok" : "bad",
            fragmented ? " fragmented" : "",
            truncated ? " truncated" : ""
        );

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

bool parse_udp(
    const uint8_t *data,
    size_t length,
    UDPHeader *header
)
{
    if (data == NULL || header == NULL || length < 8) {
        return false;
    }

    header->source_port = read16(data, true);
    header->destination_port = read16(data + 2, true);
    header->length = read16(data + 4, true);
    header->checksum = read16(data + 6, true);

    if (header->length < 8) {
        return false;
    }

    return true;
}

bool parse_tcp(
    const uint8_t *data,
    size_t length,
    TCPHeader *header
)
{
    if (data == NULL || header == NULL || length < 20) {
        return false;
    }

    uint8_t offset = data[12] >> 4;

    if (offset < 5) {
        return false;
    }

    size_t header_length = (size_t)offset * 4;

    if (header_length > length) {
        return false;
    }

    header->source_port = read16(data, true);
    header->destination_port = read16(data + 2, true);

    header->sequence =
        ((uint32_t)data[4] << 24) |
        ((uint32_t)data[5] << 16) |
        ((uint32_t)data[6] << 8) |
        (uint32_t)data[7];

    header->acknowledgment =
        ((uint32_t)data[8] << 24) |
        ((uint32_t)data[9] << 16) |
        ((uint32_t)data[10] << 8) |
        (uint32_t)data[11];

    header->header_length = (uint8_t)header_length;
    header->flags = data[13];
    header->window = read16(data + 14, true);
    header->checksum = read16(data + 16, true);

    return true;
}

void format_tcp_flags(uint8_t flags, char output[9])
{
    size_t pos = 0;

    if (flags & 0x01) output[pos++] = 'F';
    if (flags & 0x02) output[pos++] = 'S';
    if (flags & 0x04) output[pos++] = 'R';
    if (flags & 0x08) output[pos++] = 'P';
    if (flags & 0x20) output[pos++] = 'U';
    if (flags & 0x40) output[pos++] = 'E';
    if (flags & 0x80) output[pos++] = 'W';
    if (flags & 0x10) output[pos++] = '.';

    if (pos == 0) {
        output[0] = 'n';
        output[1] = 'o';
        output[2] = 'n';
        output[3] = 'e';
        output[4] = '\0';
    } else {
        output[pos] = '\0';
    }
}

uint16_t transport_checksum(
    const uint8_t source[4],
    const uint8_t destination[4],
    uint8_t protocol,
    const uint8_t *segment,
    size_t segment_length
)
{
    if (source == NULL || destination == NULL ||
        segment == NULL || segment_length > 65535u) {
        return 0xffffu;
    }

    uint32_t sum = 0;

    /* IPv4 pseudo-header addresses */
    for (size_t i = 0; i < 4; i += 2) {
        sum += ((uint32_t)source[i] << 8) |
               source[i + 1];

        sum += ((uint32_t)destination[i] << 8) |
               destination[i + 1];
    }

    /* Zero byte + protocol + transport length */
    sum += protocol;
    sum += (uint32_t)segment_length;

    /* TCP or UDP header and payload */
    for (size_t i = 0; i < segment_length; i += 2) {
        uint16_t word = (uint16_t)segment[i] << 8;

        if (i + 1 < segment_length) {
            word |= segment[i + 1];
        }

        sum += word;
    }

    /* Fold carries */
    while (sum >> 16) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }

    return (uint16_t)~sum;
}