
#include <stdint.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"
#include <stdlib.h>

void setUp(void) {}
void tearDown(void) {}

static const uint8_t little_header[24] = {
    0xd4, 0xc3, 0xb2, 0xa1,
    0x02, 0x00, 0x04, 0x00,
    0, 0, 0, 0,
    0, 0, 0, 0,
    0xff, 0xff, 0, 0,
    0x01, 0, 0, 0
};

static const uint8_t big_header[24] = {
    0xa1, 0xb2, 0xc3, 0xd4,
    0, 0x02, 0, 0x04,
    0, 0, 0, 0,
    0, 0, 0, 0,
    0, 0, 0xff, 0xff,
    0, 0, 0, 0x01
};

static void update_ipv4_checksum(uint8_t *packet)
{
    packet[24] = 0;
    packet[25] = 0;

    uint16_t checksum =
        internet_checksum(packet + 14, 20);

    packet[24] = (uint8_t)(checksum >> 8);
    packet[25] = (uint8_t)(checksum & 0xff);
}

void test_little_endian_header(void)
{
    PcapReader reader = {0};

    TEST_ASSERT_EQUAL(
        PCAP_OK,
        pcap_open(&reader, little_header, sizeof(little_header))
    );

    TEST_ASSERT_FALSE(reader.big_endian);
    TEST_ASSERT_EQUAL_UINT32(65535, reader.snaplen);
    TEST_ASSERT_EQUAL(24, reader.offset);
}

void test_big_endian_header(void)
{
    PcapReader reader = {0};

    TEST_ASSERT_EQUAL(
        PCAP_OK,
        pcap_open(&reader, big_header, sizeof(big_header))
    );

    TEST_ASSERT_TRUE(reader.big_endian);
    TEST_ASSERT_EQUAL_UINT32(65535, reader.snaplen);
}

void test_truncated_header(void)
{
    PcapReader reader = {0};

    TEST_ASSERT_EQUAL(
        PCAP_TRUNCATED,
        pcap_open(&reader, little_header, 7)
    );
}

void test_invalid_magic(void)
{
    uint8_t bytes[24] = {0};
    PcapReader reader = {0};

    TEST_ASSERT_EQUAL(
        PCAP_INVALID,
        pcap_open(&reader, bytes, sizeof(bytes))
    );
}

void test_pcapng_detection(void)
{
    uint8_t bytes[24] = {
        0x0a, 0x0d, 0x0d, 0x0a
    };

    PcapReader reader = {0};

    TEST_ASSERT_EQUAL(
        PCAP_PCAPNG,
        pcap_open(&reader, bytes, sizeof(bytes))
    );
}

void test_empty_capture(void)
{
    PcapReader reader = {0};
    PcapRecord record = {0};

    TEST_ASSERT_EQUAL(
        PCAP_OK,
        pcap_open(&reader, little_header, sizeof(little_header))
    );

    TEST_ASSERT_EQUAL(
        PCAP_END,
        pcap_next(&reader, &record)
    );
}

void test_record_reading(void)
{
    uint8_t bytes[44] = {0};

    memcpy(bytes, little_header, 24);

    bytes[24] = 1;  // Timestamp seconds
    bytes[32] = 4;  // Captured length
    bytes[36] = 4;  // Original length

    bytes[40] = 0xaa;
    bytes[41] = 0xbb;
    bytes[42] = 0xcc;
    bytes[43] = 0xdd;

    PcapReader reader = {0};
    PcapRecord record = {0};

    TEST_ASSERT_EQUAL(
        PCAP_OK,
        pcap_open(&reader, bytes, sizeof(bytes))
    );

    TEST_ASSERT_EQUAL(
        PCAP_OK,
        pcap_next(&reader, &record)
    );

    TEST_ASSERT_EQUAL_UINT32(1, record.timestamp_seconds);
    TEST_ASSERT_EQUAL_UINT32(4, record.captured_length);
    TEST_ASSERT_EQUAL_HEX8(0xaa, record.data[0]);

    TEST_ASSERT_EQUAL(
        PCAP_END,
        pcap_next(&reader, &record)
    );
}

void test_truncated_record(void)
{
    uint8_t bytes[42] = {0};

    memcpy(bytes, little_header, 24);

    bytes[32] = 10;
    bytes[36] = 10;

    PcapReader reader = {0};
    PcapRecord record = {0};

    TEST_ASSERT_EQUAL(
        PCAP_OK,
        pcap_open(&reader, bytes, sizeof(bytes))
    );

    TEST_ASSERT_EQUAL(
        PCAP_TRUNCATED,
        pcap_next(&reader, &record)
    );
}

void test_ethernet_header(void)
{
    uint8_t frame[14] = {
        0, 1, 2, 3, 4, 5,
        6, 7, 8, 9, 10, 11,
        0x08, 0x06
    };

    EthernetHeader header = {0};
    char mac[18];

    TEST_ASSERT_TRUE(
        parse_ethernet(frame, sizeof(frame), &header)
    );

    TEST_ASSERT_EQUAL_HEX16(0x0806, header.ethertype);

    format_mac(header.source, mac);
    TEST_ASSERT_EQUAL_STRING("06:07:08:09:0a:0b", mac);

    TEST_ASSERT_FALSE(
        parse_ethernet(frame, 13, &header)
    );
}

void test_arp_header(void)
{
    uint8_t arp[28] = {
        0, 1, 0x08, 0,
        6, 4, 0, 1,
        0, 1, 2, 3, 4, 5,
        192, 168, 1, 10,
        0, 0, 0, 0, 0, 0,
        192, 168, 1, 1
    };

    ArpHeader header = {0};
    char ip[16];

    TEST_ASSERT_TRUE(
        parse_arp(arp, sizeof(arp), &header)
    );

    TEST_ASSERT_EQUAL_UINT16(1, header.opcode);

    format_ip(header.sender_ip, ip);
    TEST_ASSERT_EQUAL_STRING("192.168.1.10", ip);

    format_ip(header.target_ip, ip);
    TEST_ASSERT_EQUAL_STRING("192.168.1.1", ip);

    TEST_ASSERT_FALSE(
        parse_arp(arp, 27, &header)
    );

    arp[4] = 5;

    TEST_ASSERT_FALSE(
        parse_arp(arp, sizeof(arp), &header)
    );
}

void test_ipv4_valid_header(void)
{
    uint8_t packet[20] = {
        0x45, 0x00, 0x00, 0x14,
        0x00, 0x01, 0x00, 0x00,
        64, 6, 0, 0,
        192, 168, 1, 10,
        192, 168, 1, 1
    };

    IPv4Header header = {0};

    TEST_ASSERT_TRUE(
        parse_ipv4(packet, sizeof(packet), &header)
    );

    TEST_ASSERT_EQUAL_UINT8(20, header.header_length);
    TEST_ASSERT_EQUAL_UINT16(20, header.total_length);
    TEST_ASSERT_EQUAL_UINT8(6, header.protocol);

    char ip[16];
    format_ip(header.source, ip);
    TEST_ASSERT_EQUAL_STRING("192.168.1.10", ip);
}

void test_ipv4_malformed_headers(void)
{
    uint8_t packet[24] = {
        0x45, 0, 0, 24,
        0, 0, 0, 0,
        64, 6, 0, 0,
        192, 168, 1, 10,
        192, 168, 1, 1,
        0, 0, 0, 0
    };

    IPv4Header header = {0};

    TEST_ASSERT_FALSE(parse_ipv4(packet, 19, &header));

    packet[0] = 0x65;
    TEST_ASSERT_FALSE(parse_ipv4(packet, 24, &header));

    packet[0] = 0x44;
    TEST_ASSERT_FALSE(parse_ipv4(packet, 24, &header));

    packet[0] = 0x46;
    TEST_ASSERT_TRUE(parse_ipv4(packet, 24, &header));
    TEST_ASSERT_EQUAL_UINT8(24, header.header_length);

    TEST_ASSERT_FALSE(parse_ipv4(packet, 23, &header));

    packet[2] = 0;
    packet[3] = 20;
    TEST_ASSERT_FALSE(parse_ipv4(packet, 24, &header));
}

void test_internet_checksum(void)
{
    uint8_t data[] = {
        0x00, 0x01, 0xf2, 0x03,
        0xf4, 0xf5, 0xf6, 0xf7
    };

    TEST_ASSERT_EQUAL_HEX16(
        0x220d,
        internet_checksum(data, sizeof(data))
    );

    uint8_t odd[] = {0x01, 0x02, 0x03};

    TEST_ASSERT_EQUAL_HEX16(
        0xfbfd,
        internet_checksum(odd, sizeof(odd))
    );
}


void test_udp_header(void)
{
    uint8_t packet[8] = {
        0x00, 0x35,
        0xc0, 0x00,
        0x00, 0x08,
        0x12, 0x34
    };

    UDPHeader header = {0};

    TEST_ASSERT_TRUE(
        parse_udp(packet, sizeof(packet), &header)
    );

    TEST_ASSERT_EQUAL_UINT16(53, header.source_port);
    TEST_ASSERT_EQUAL_UINT16(49152, header.destination_port);
    TEST_ASSERT_EQUAL_UINT16(8, header.length);
    TEST_ASSERT_EQUAL_HEX16(0x1234, header.checksum);

    TEST_ASSERT_FALSE(parse_udp(packet, 7, &header));
    TEST_ASSERT_FALSE(parse_udp(NULL, 8, &header));
    TEST_ASSERT_FALSE(parse_udp(packet, 8, NULL));

    packet[5] = 7;
    TEST_ASSERT_FALSE(parse_udp(packet, 8, &header));
}

void test_tcp_header(void)
{
    uint8_t packet[24] = {
        0x01, 0xbb,
        0xc0, 0x00,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02,
        0x60, 0x12,
        0x20, 0x00,
        0xab, 0xcd,
        0x00, 0x00,
        0x01, 0x01, 0x01, 0x01
    };

    TCPHeader header = {0};

    TEST_ASSERT_TRUE(
        parse_tcp(packet, sizeof(packet), &header)
    );

    TEST_ASSERT_EQUAL_UINT16(443, header.source_port);
    TEST_ASSERT_EQUAL_UINT16(49152, header.destination_port);
    TEST_ASSERT_EQUAL_UINT32(1, header.sequence);
    TEST_ASSERT_EQUAL_UINT32(2, header.acknowledgment);
    TEST_ASSERT_EQUAL_UINT8(24, header.header_length);
    TEST_ASSERT_EQUAL_HEX8(0x12, header.flags);
    TEST_ASSERT_EQUAL_UINT16(8192, header.window);
    TEST_ASSERT_EQUAL_HEX16(0xabcd, header.checksum);

    TEST_ASSERT_FALSE(parse_tcp(packet, 19, &header));
    TEST_ASSERT_FALSE(parse_tcp(NULL, 24, &header));
    TEST_ASSERT_FALSE(parse_tcp(packet, 24, NULL));

    packet[12] = 0x40;
    TEST_ASSERT_FALSE(parse_tcp(packet, 24, &header));

    packet[12] = 0x70;
    TEST_ASSERT_FALSE(parse_tcp(packet, 24, &header));
}


void test_decode_frame_malformed_ethernet(void)
{
    uint8_t packet[10] = {0};
    char output[256] = {0};

    decode_frame(
        packet,
        sizeof(packet),
        sizeof(packet),
        output,
        sizeof(output)
    );

    TEST_ASSERT_EQUAL_STRING(
        "malformed Ethernet",
        output
    );
}

void test_decode_frame_ipv4_length(void)
{
    uint8_t packet[34] = {0};
    char output[256] = {0};

    /* Ethernet type: IPv4 */
    packet[12] = 0x08;
    packet[13] = 0x00;

    /* IPv4 version and header length */
    packet[14] = 0x45;

    /* Declared IPv4 length: 1000 bytes */
    packet[16] = 0x03;
    packet[17] = 0xe8;

    /* UDP protocol */
    packet[23] = 17;

    uint16_t checksum = internet_checksum(packet + 14, 20);
    packet[24] = (uint8_t)(checksum >> 8);
    packet[25] = (uint8_t)(checksum & 0xff);

    decode_frame(
        packet,
        sizeof(packet),
        sizeof(packet),
        output,
        sizeof(output)
    );

    TEST_ASSERT_EQUAL_STRING(
        "malformed IPv4",
        output
    );

    /* Same captured bytes, larger original frame */
    decode_frame(
        packet,
        sizeof(packet),
        1014,
        output,
        sizeof(output)
    );

    TEST_ASSERT_EQUAL_STRING(
        "malformed UDP",
        output
    );
}

void test_format_tcp_flags(void)
{
    char output[9];

    format_tcp_flags(0x02, output);
    TEST_ASSERT_EQUAL_STRING("S", output);

    format_tcp_flags(0x12, output);
    TEST_ASSERT_EQUAL_STRING("S.", output);

    format_tcp_flags(0x10, output);
    TEST_ASSERT_EQUAL_STRING(".", output);

    format_tcp_flags(0x18, output);
    TEST_ASSERT_EQUAL_STRING("P.", output);

    format_tcp_flags(0x11, output);
    TEST_ASSERT_EQUAL_STRING("F.", output);

    format_tcp_flags(0x00, output);
    TEST_ASSERT_EQUAL_STRING("none", output);

    format_tcp_flags(0xff, output);
    TEST_ASSERT_EQUAL_STRING("FSRPUEW.", output);
}

void test_transport_checksum(void)
{
    uint8_t source[4] = {192, 168, 1, 10};
    uint8_t destination[4] = {192, 168, 1, 20};

    uint8_t udp[8] = {
        0x00, 0x35,
        0xc0, 0x00,
        0x00, 0x08,
        0x00, 0x00
    };

    uint16_t checksum = transport_checksum(
        source,
        destination,
        17,
        udp,
        sizeof(udp)
    );

    /* Insert calculated checksum into UDP header */
    udp[6] = (uint8_t)(checksum >> 8);
    udp[7] = (uint8_t)(checksum & 0xff);

    TEST_ASSERT_EQUAL_HEX16(
        0,
        transport_checksum(
            source,
            destination,
            17,
            udp,
            sizeof(udp)
        )
    );

    /* Corrupt the destination port */
    udp[3] ^= 0x01;

    TEST_ASSERT_NOT_EQUAL(
        0,
        transport_checksum(
            source,
            destination,
            17,
            udp,
            sizeof(udp)
        )
    );

        /* Independent odd-length UDP checksum vector */
        uint8_t odd_source[4] = {192, 0, 2, 1};
        uint8_t odd_destination[4] = {198, 51, 100, 2};

        uint8_t odd_udp[11] = {
            0x12, 0x34, 0x56, 0x78,
            0x00, 0x0b, 0x00, 0x00,
            0x41, 0x42, 0x43
        };

        /* First verify that the computed checksum is stable. */
        uint16_t odd_checksum = transport_checksum(
            odd_source, odd_destination, 17,
            odd_udp, sizeof(odd_udp)
        );

        TEST_ASSERT_EQUAL_HEX16(0x26b2, odd_checksum);

        odd_udp[6] = (uint8_t)(odd_checksum >> 8);
        odd_udp[7] = (uint8_t)(odd_checksum & 0xff);

        TEST_ASSERT_EQUAL_HEX16(
            0,
            transport_checksum(
                odd_source, odd_destination, 17,
                odd_udp, sizeof(odd_udp)
            )
        );

        /* Force repeated carries with many large 16-bit words. */
        uint8_t large_segment[100] = {0};

        for (size_t i = 0; i < sizeof(large_segment); i++) {
            large_segment[i] = 0xff;
        }

        uint16_t large_checksum = transport_checksum(
            odd_source, odd_destination, 6,
            large_segment, sizeof(large_segment)
        );

        TEST_ASSERT_NOT_EQUAL(0, large_checksum);
}

void test_truncated_udp_payload(void)
{
    uint8_t packet[42] = {0};
    char output[256] = {0};

    /* Ethernet: IPv4 */
    packet[12] = 0x08;
    packet[13] = 0x00;

    /* IPv4 header: 20 bytes, total length 60 */
    packet[14] = 0x45;
    packet[16] = 0x00;
    packet[17] = 0x3c;
    packet[23] = 17;

    uint16_t checksum = internet_checksum(packet + 14, 20);
    packet[24] = (uint8_t)(checksum >> 8);
    packet[25] = (uint8_t)(checksum & 0xff);

    /* UDP header begins at offset 34 */
    packet[34] = 0x12;
    packet[35] = 0x34;
    packet[36] = 0x00;
    packet[37] = 0x35;
    packet[38] = 0x00;
    packet[39] = 0x28;
    packet[40] = 0xab;
    packet[41] = 0xcd;

    decode_frame(
        packet,
        sizeof(packet),
        74,
        output,
        sizeof(output)
    );

    TEST_ASSERT_NOT_NULL(
        strstr(output, "cksum=partial")
    );
}

void test_truncated_tcp_payload(void)
{
    uint8_t packet[54] = {0};
    char output[256] = {0};

    /* Ethernet: IPv4 */
    packet[12] = 0x08;
    packet[13] = 0x00;

    /* IPv4 header: 20 bytes, total length 80 */
    packet[14] = 0x45;
    packet[16] = 0x00;
    packet[17] = 0x50;
    packet[23] = 6;
    uint16_t checksum = internet_checksum(packet + 14, 20);
    packet[24] = (uint8_t)(checksum >> 8);
    packet[25] = (uint8_t)(checksum & 0xff);

    /* TCP header begins at offset 34 */
    packet[34] = 0x12;
    packet[35] = 0x34;
    packet[36] = 0x00;
    packet[37] = 0x50;

    /* TCP data offset = 5 (20 bytes) */
    packet[46] = 0x50;
    packet[47] = 0x02;

    decode_frame(
        packet,
        sizeof(packet),
        94,
        output,
        sizeof(output)
    );

    TEST_ASSERT_NOT_NULL(
        strstr(output, "cksum=partial")
    );
}

void test_bidirectional_flow(void)
{
    FlowTable table;
    flow_table_init(&table);

    uint8_t a[4] = {192, 168, 1, 10};
    uint8_t b[4] = {192, 168, 1, 20};

    TEST_ASSERT_TRUE(
        flow_table_add(&table, 6, a, 5000, b, 80, 100)
    );

    TEST_ASSERT_TRUE(
        flow_table_add(&table, 6, b, 80, a, 5000, 200)
    );

    TEST_ASSERT_EQUAL_UINT(1, table.count);
    TEST_ASSERT_EQUAL_UINT64(2, table.items[0].packets);
    TEST_ASSERT_EQUAL_UINT64(300, table.items[0].bytes);

    TEST_ASSERT_EQUAL_MEMORY(
        a, table.items[0].source_ip, 4
    );

    TEST_ASSERT_EQUAL_UINT16(
        5000, table.items[0].source_port
    );

    flow_table_free(&table);
}

void test_ipv4_fallback_format(void)
{
    uint8_t packet[34] = {0};
    char output[256] = {0};

    /* Ethernet: IPv4 */
    packet[12] = 0x08;
    packet[13] = 0x00;

    /* IPv4 version 4, header length 20 */
    packet[14] = 0x45;

    /* IPv4 total length 20 */
    packet[16] = 0x00;
    packet[17] = 0x14;

    /* Protocol 1 = ICMP */
    packet[23] = 1;

    decode_frame(
        packet,
        sizeof(packet),
        sizeof(packet),
        output,
        sizeof(output)
    );

    TEST_ASSERT_EQUAL_STRING(
        "IPv4 0.0.0.0 > 0.0.0.0 proto=1 bad-header-cksum",
        output
    );
}

void test_extract_flow_udp_no_checksum(void)
{
    uint8_t packet[47] = {0};
    char output[256] = {0};

    packet[12] = 0x08;
    packet[13] = 0x00;

    const uint8_t ip_header[20] = {
        0x45, 0x00, 0x00, 0x21,
        0x00, 0x07, 0x00, 0x00,
        0x40, 0x11, 0x66, 0xc3,
        0x0a, 0x00, 0x00, 0x01,
        0x0a, 0x00, 0x00, 0x02
    };

    const uint8_t udp_header[8] = {
        0x13, 0x88, 0x17, 0x70,
        0x00, 0x0d, 0x00, 0x00
    };

    memcpy(packet + 14, ip_header, 20);
    memcpy(packet + 34, udp_header, 8);

    uint8_t protocol = 0;
    uint8_t src_ip[4] = {0};
    uint8_t dst_ip[4] = {0};
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    decode_frame(packet, 47, 47, output, sizeof(output));

    TEST_ASSERT_NOT_NULL(strstr(output, "cksum=none"));

    TEST_ASSERT_TRUE(extract_flow(
        packet, 47, 47,
        &protocol, src_ip, &src_port,
        dst_ip, &dst_port
    ));

    TEST_ASSERT_EQUAL_UINT8(17, protocol);
    TEST_ASSERT_EQUAL_UINT16(5000, src_port);
    TEST_ASSERT_EQUAL_UINT16(6000, dst_port);
}

void test_flow_table_validation(void)
{
    FlowTable table;
    flow_table_init(&table);

    uint8_t a[4] = {10, 0, 0, 1};
    uint8_t b[4] = {10, 0, 0, 2};

    TEST_ASSERT_FALSE(
        flow_table_add(NULL, 6, a, 1000, b, 80, 50)
    );

    TEST_ASSERT_FALSE(
        flow_table_add(&table, 6, NULL, 1000, b, 80, 50)
    );

    TEST_ASSERT_FALSE(
        flow_table_add(&table, 6, a, 1000, NULL, 80, 50)
    );

    TEST_ASSERT_FALSE(
        flow_table_add(&table, 1, a, 1000, b, 80, 50)
    );

    for (uint16_t port = 1000; port < 1010; port++) {
        TEST_ASSERT_TRUE(
            flow_table_add(&table, 6, a, port, b, 80, 50)
        );
    }

    TEST_ASSERT_EQUAL_UINT(10, table.count);
    TEST_ASSERT_TRUE(table.capacity >= 10);

    TEST_ASSERT_TRUE(
        flow_table_add(&table, 6, a, 1000, b, 80, 25)
    );

    TEST_ASSERT_EQUAL_UINT64(2, table.items[0].packets);
    TEST_ASSERT_EQUAL_UINT64(75, table.items[0].bytes);

    flow_table_free(&table);
}

void test_extract_flow_invalid_packets(void)
{
    uint8_t packet[47] = {0};

    const uint8_t ip_header[20] = {
        0x45, 0x00, 0x00, 0x21,
        0x00, 0x07, 0x00, 0x00,
        0x40, 0x11, 0x66, 0xc3,
        0x0a, 0x00, 0x00, 0x01,
        0x0a, 0x00, 0x00, 0x02
    };

    const uint8_t udp_header[8] = {
        0x13, 0x88, 0x17, 0x70,
        0x00, 0x0d, 0x00, 0x00
    };

    packet[12] = 0x08;
    packet[13] = 0x00;
    memcpy(packet + 14, ip_header, 20);
    memcpy(packet + 34, udp_header, 8);

    uint8_t protocol = 0;
    uint8_t src_ip[4] = {0};
    uint8_t dst_ip[4] = {0};
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

#define EXTRACT() extract_flow( \
    packet, sizeof(packet), sizeof(packet), \
    &protocol, src_ip, &src_port, dst_ip, &dst_port)

    /* Baseline: valid UDP packet */
    TEST_ASSERT_TRUE(EXTRACT());

    /* Invalid Ethernet type */
    packet[13] = 0x06;
    TEST_ASSERT_FALSE(EXTRACT());
    packet[13] = 0x00;

    /* Incomplete Ethernet header */
    TEST_ASSERT_FALSE(extract_flow(
        packet, 10, 10,
        &protocol, src_ip, &src_port, dst_ip, &dst_port));

    /* Invalid IPv4 version */
    packet[14] = 0x65;
    TEST_ASSERT_FALSE(EXTRACT());
    packet[14] = 0x45;

    /* Invalid IPv4 checksum */
    packet[24] ^= 0x01;
    TEST_ASSERT_FALSE(EXTRACT());
    packet[24] ^= 0x01;

    /* Fragmented IPv4 packet */
    packet[20] = 0x20;
    packet[21] = 0x00;
    uint16_t checksum;
    packet[24] = 0;
    packet[25] = 0;
    checksum = internet_checksum(packet + 14, 20);
    packet[24] = (uint8_t)(checksum >> 8);
    packet[25] = (uint8_t)(checksum & 0xff);
    TEST_ASSERT_FALSE(EXTRACT());

    /* Restore unfragmented packet */
    packet[20] = 0;
    packet[21] = 0;
    packet[24] = 0;
    packet[25] = 0;
    checksum = internet_checksum(packet + 14, 20);
    packet[24] = (uint8_t)(checksum >> 8);
    packet[25] = (uint8_t)(checksum & 0xff);

    /* IPv4 total length exceeds complete capture */
    packet[17] = 0x50;
    TEST_ASSERT_FALSE(EXTRACT());
    packet[17] = 0x21;

    /* Invalid UDP length */
    packet[38] = 0;
    packet[39] = 40;
    TEST_ASSERT_FALSE(EXTRACT());

    /* UDP length smaller than the minimum 8 bytes */
    packet[38] = 0;
    packet[39] = 7;

    TEST_ASSERT_FALSE(EXTRACT());

#undef EXTRACT
}

void test_flow_table_print(void)
{
    FlowTable table;
    flow_table_init(&table);

    uint8_t a[4] = {10, 0, 0, 1};
    uint8_t b[4] = {10, 0, 0, 2};

    TEST_ASSERT_TRUE(
        flow_table_add(&table, 6, a, 5000, b, 80, 54)
    );

    TEST_ASSERT_TRUE(
        flow_table_add(&table, 17, a, 5001, b, 53, 47)
    );

    FILE *file = tmpfile();
    TEST_ASSERT_NOT_NULL(file);

    flow_table_print(&table, file);

    rewind(file);

    char output[512] = {0};
    size_t count = fread(output, 1, sizeof(output) - 1, file);
    output[count] = '\0';

    TEST_ASSERT_NOT_NULL(strstr(
        output,
        "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54"
    ));

    TEST_ASSERT_NOT_NULL(strstr(
        output,
        "UDP 10.0.0.1:5001 <> 10.0.0.2:53 packets=1 bytes=47"
    ));

    fclose(file);
    flow_table_free(&table);
}

void test_extract_flow_tcp(void)
{
    uint8_t packet[54] = {0};

    /* Ethernet: IPv4 */
    packet[12] = 0x08;
    packet[13] = 0x00;

    /* IPv4 header: 20 bytes, total length 40 */
    packet[14] = 0x45;
    packet[16] = 0x00;
    packet[17] = 0x28;
    packet[23] = 6;

    /* Valid IPv4 checksum */
    uint16_t checksum = internet_checksum(packet + 14, 20);
    packet[24] = (uint8_t)(checksum >> 8);
    packet[25] = (uint8_t)(checksum & 0xff);

    /* TCP source port 5000, destination port 80 */
    packet[34] = 0x13;
    packet[35] = 0x88;
    packet[36] = 0x00;
    packet[37] = 0x50;

    /* TCP header length = 20 bytes */
    packet[46] = 0x50;
    packet[47] = 0x02;

    uint8_t protocol = 0;
    uint8_t src_ip[4] = {0};
    uint8_t dst_ip[4] = {0};
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

#define EXTRACT_TCP() extract_flow( \
    packet, sizeof(packet), sizeof(packet), \
    &protocol, src_ip, &src_port, dst_ip, &dst_port)

    /* Valid TCP extraction */
    TEST_ASSERT_TRUE(EXTRACT_TCP());
    TEST_ASSERT_EQUAL_UINT8(6, protocol);
    TEST_ASSERT_EQUAL_UINT16(5000, src_port);
    TEST_ASSERT_EQUAL_UINT16(80, dst_port);

    /* TCP header declares 24 bytes, IPv4 allows only 20 */
    packet[46] = 0x60;
    TEST_ASSERT_FALSE(EXTRACT_TCP());

    /* TCP header too short to parse */
    packet[46] = 0x50;
    TEST_ASSERT_FALSE(extract_flow(
        packet, 44, 54,
        &protocol, src_ip, &src_port, dst_ip, &dst_port
    ));

#undef EXTRACT_TCP
}

void test_decode_frame_arp_variants(void)
{
    uint8_t packet[42] = {0};
    char output[256] = {0};

    /* Ethernet: ARP */
    packet[12] = 0x08;
    packet[13] = 0x06;

    /* Ethernet/IPv4 ARP header */
    packet[14] = 0x00;
    packet[15] = 0x01;
    packet[16] = 0x08;
    packet[17] = 0x00;
    packet[18] = 6;
    packet[19] = 4;

    /* Sender MAC */
    packet[22] = 0xaa;
    packet[23] = 0xbb;
    packet[24] = 0xcc;
    packet[25] = 0xdd;
    packet[26] = 0xee;
    packet[27] = 0xff;

    /* Sender IP: 10.0.0.1 */
    packet[28] = 10;
    packet[31] = 1;

    /* Target IP: 10.0.0.2 */
    packet[38] = 10;
    packet[41] = 2;

    /* ARP request */
    packet[21] = 1;
    decode_frame(packet, 42, 42, output, sizeof(output));
    TEST_ASSERT_EQUAL_STRING(
        "ARP request who-has 10.0.0.2 tell 10.0.0.1",
        output
    );

    /* ARP reply */
    packet[21] = 2;
    decode_frame(packet, 42, 42, output, sizeof(output));
    TEST_ASSERT_EQUAL_STRING(
        "ARP reply 10.0.0.1 is-at aa:bb:cc:dd:ee:ff",
        output
    );

    /* Unknown ARP operation */
    packet[21] = 3;
    decode_frame(packet, 42, 42, output, sizeof(output));
    TEST_ASSERT_EQUAL_STRING("ARP op=3", output);

    /* Truncated ARP */
    decode_frame(packet, 20, 42, output, sizeof(output));
    TEST_ASSERT_EQUAL_STRING("malformed ARP", output);
}

void test_pcap_reader_invalid_inputs(void)
{
    PcapReader reader = {0};
    PcapRecord record = {0};

    uint8_t header[24] = {
        0xd4, 0xc3, 0xb2, 0xa1,
        0x02, 0x00, 0x04, 0x00
    };

    header[20] = 1;

    TEST_ASSERT_EQUAL(
        PCAP_INVALID,
        pcap_open(NULL, header, sizeof(header))
    );

    TEST_ASSERT_EQUAL(
        PCAP_INVALID,
        pcap_open(&reader, NULL, sizeof(header))
    );

    TEST_ASSERT_EQUAL(
        PCAP_TRUNCATED,
        pcap_open(&reader, header, 3)
    );

    header[4] = 3;
    TEST_ASSERT_EQUAL(
        PCAP_INVALID,
        pcap_open(&reader, header, sizeof(header))
    );
    header[4] = 2;

    header[20] = 2;
    TEST_ASSERT_EQUAL(
        PCAP_INVALID,
        pcap_open(&reader, header, sizeof(header))
    );
    header[20] = 1;

    TEST_ASSERT_EQUAL(
        PCAP_OK,
        pcap_open(&reader, header, sizeof(header))
    );

    TEST_ASSERT_EQUAL(
        PCAP_INVALID,
        pcap_next(NULL, &record)
    );

    TEST_ASSERT_EQUAL(
        PCAP_INVALID,
        pcap_next(&reader, NULL)
    );

    reader.offset = reader.length + 1;
    TEST_ASSERT_EQUAL(
        PCAP_INVALID,
        pcap_next(&reader, &record)
    );
}

void test_pcap_record_invalid_lengths(void)
{
    uint8_t capture[40] = {0};

    /* Little-endian pcap header */
    capture[0] = 0xd4;
    capture[1] = 0xc3;
    capture[2] = 0xb2;
    capture[3] = 0xa1;
    capture[4] = 2;
    capture[6] = 4;
    capture[20] = 1;

    PcapReader reader = {0};
    PcapRecord record = {0};

    /* Incomplete 16-byte record header */
    TEST_ASSERT_EQUAL(
        PCAP_OK,
        pcap_open(&reader, capture, 30)
    );

    TEST_ASSERT_EQUAL(
        PCAP_TRUNCATED,
        pcap_next(&reader, &record)
    );

    /* Captured length 20, original length 10 */
    capture[32] = 20;
    capture[36] = 10;

    TEST_ASSERT_EQUAL(
        PCAP_OK,
        pcap_open(&reader, capture, sizeof(capture))
    );

    TEST_ASSERT_EQUAL(
        PCAP_INVALID,
        pcap_next(&reader, &record)
    );
}

void test_decode_transport_malformed(void)
{
    uint8_t packet[54] = {0};
    char output[256] = {0};

    /* Ethernet IPv4 */
    packet[12] = 0x08;
    packet[13] = 0x00;

    /* IPv4: 20-byte header, 40-byte datagram */
    packet[14] = 0x45;
    packet[17] = 40;
    packet[23] = 6;

    /* TCP: 20-byte header */
    packet[46] = 0x50;
    update_ipv4_checksum(packet);

    /* Valid TCP */
    decode_frame(packet, 54, 54, output, sizeof(output));
    TEST_ASSERT_NOT_NULL(strstr(output, "TCP "));

    /* Too few captured bytes for TCP header */
    decode_frame(packet, 44, 54, output, sizeof(output));
    TEST_ASSERT_EQUAL_STRING("malformed TCP", output);

    /* TCP data offset exceeds declared IPv4 payload */
    packet[46] = 0x60;
    decode_frame(packet, 54, 54, output, sizeof(output));
    TEST_ASSERT_EQUAL_STRING("malformed TCP", output);

    /* Restore TCP and switch to UDP */
    packet[46] = 0x50;
    packet[23] = 17;
    update_ipv4_checksum(packet);

    /* UDP header at offset 34 */
    packet[38] = 0;
    packet[39] = 40;

    /* UDP length exceeds 20-byte IPv4 payload */
    decode_frame(packet, 54, 54, output, sizeof(output));
    TEST_ASSERT_EQUAL_STRING("malformed UDP", output);

    /* Unsupported IPv4 protocol */
    packet[23] = 1;
    update_ipv4_checksum(packet);

    decode_frame(packet, 54, 54, output, sizeof(output));
    TEST_ASSERT_EQUAL_STRING(
        "IPv4 0.0.0.0 > 0.0.0.0 proto=1",
        output
    );
}

void test_decode_udp_checksum_status(void)
{
    uint8_t packet[42] = {0};
    char output[256] = {0};

    /* Ethernet IPv4 */
    packet[12] = 0x08;
    packet[13] = 0x00;

    /* IPv4 header: 20 bytes + UDP header: 8 bytes */
    packet[14] = 0x45;
    packet[17] = 28;
    packet[23] = 17;

    /* Source IP: 192.168.1.10 */
    packet[26] = 192;
    packet[27] = 168;
    packet[28] = 1;
    packet[29] = 10;

    /* Destination IP: 192.168.1.20 */
    packet[30] = 192;
    packet[31] = 168;
    packet[32] = 1;
    packet[33] = 20;

    /* UDP source port 53, destination port 49152 */
    packet[34] = 0;
    packet[35] = 53;
    packet[36] = 0xc0;
    packet[37] = 0x00;

    /* UDP length = 8 */
    packet[38] = 0;
    packet[39] = 8;

    update_ipv4_checksum(packet);

    /* Calculate valid UDP checksum */
    uint16_t checksum = transport_checksum(
        packet + 26,
        packet + 30,
        17,
        packet + 34,
        8
    );

    packet[40] = (uint8_t)(checksum >> 8);
    packet[41] = (uint8_t)(checksum & 0xff);

    decode_frame(packet, 42, 42, output, sizeof(output));

    TEST_ASSERT_NOT_NULL(
        strstr(output, "cksum=ok")
    );

    /* Corrupt UDP destination port */
    packet[37] ^= 0x01;

    decode_frame(packet, 42, 42, output, sizeof(output));

    TEST_ASSERT_NOT_NULL(
        strstr(output, "cksum=bad")
    );

    /* UDP checksum disabled */
    packet[40] = 0;
    packet[41] = 0;

    decode_frame(packet, 42, 42, output, sizeof(output));

    TEST_ASSERT_NOT_NULL(
        strstr(output, "cksum=none")
    );
}

void test_decode_remaining_paths(void)
{
    uint8_t packet[54] = {0};
    char output[256] = {0};

    packet[12] = 0x08;
    packet[13] = 0x00;

    /* Malformed IPv4 version */
    packet[14] = 0x65;
    decode_frame(packet, 54, 54, output, sizeof(output));
    TEST_ASSERT_EQUAL_STRING("malformed IPv4", output);

    /* Valid IPv4 with TCP */
    packet[14] = 0x45;
    packet[17] = 40;
    packet[23] = 6;
    packet[46] = 0x50;
    update_ipv4_checksum(packet);

    /* TCP header declares 24 bytes but IPv4 payload is 20 */
    packet[46] = 0x60;
    decode_frame(packet, 54, 54, output, sizeof(output));
    TEST_ASSERT_EQUAL_STRING("malformed TCP", output);

    /* Ethernet type not IPv4 or ARP */
    packet[12] = 0x86;
    packet[13] = 0xdd;
    decode_frame(packet, 54, 54, output, sizeof(output));
    TEST_ASSERT_EQUAL_STRING(
        "Ethernet type=0x86dd",
        output
    );
}

void test_decode_ipv4_padding(void)
{
    uint8_t packet[60] = {0};
    char output[256] = {0};

    /* Ethernet IPv4 */
    packet[12] = 0x08;
    packet[13] = 0x00;

    /* IPv4 total length = 28 bytes */
    packet[14] = 0x45;
    packet[17] = 28;
    packet[23] = 17;

    /* UDP header */
    packet[34] = 0x13;
    packet[35] = 0x88;
    packet[36] = 0x00;
    packet[37] = 0x35;
    packet[38] = 0;
    packet[39] = 8;

    update_ipv4_checksum(packet);

    /* 60 captured bytes, but IPv4 declares only 28 */
    decode_frame(
        packet,
        sizeof(packet),
        sizeof(packet),
        output,
        sizeof(output)
    );

    TEST_ASSERT_NOT_NULL(
        strstr(output, "UDP ")
    );

    TEST_ASSERT_NOT_NULL(
        strstr(output, "len=0")
    );
}

void test_transport_checksum_invalid_inputs(void)
{
    uint8_t ip[4] = {10, 0, 0, 1};
    uint8_t segment[8] = {0};

    TEST_ASSERT_EQUAL_HEX16(
        0xffff,
        transport_checksum(NULL, ip, 17, segment, 8)
    );

    TEST_ASSERT_EQUAL_HEX16(
        0xffff,
        transport_checksum(ip, NULL, 17, segment, 8)
    );

    TEST_ASSERT_EQUAL_HEX16(
        0xffff,
        transport_checksum(ip, ip, 17, NULL, 8)
    );

    TEST_ASSERT_EQUAL_HEX16(
        0xffff,
        transport_checksum(ip, ip, 17, segment, 65536)
    );
}

void test_extract_flow_null_arguments(void)
{
    uint8_t packet[42] = {0};
    uint8_t protocol = 0;
    uint8_t src[4] = {0};
    uint8_t dst[4] = {0};
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    TEST_ASSERT_FALSE(extract_flow(
        NULL, 42, 42,
        &protocol, src, &src_port, dst, &dst_port
    ));

    TEST_ASSERT_FALSE(extract_flow(
        packet, 42, 42,
        NULL, src, &src_port, dst, &dst_port
    ));

    TEST_ASSERT_FALSE(extract_flow(
        packet, 42, 42,
        &protocol, src, NULL, dst, &dst_port
    ));
}

void test_extract_flow_edge_cases(void)
{
    uint8_t packet[60] = {0};

    packet[12] = 0x08;
    packet[13] = 0x00;

    /* IPv4 total length = 28 */
    packet[14] = 0x45;
    packet[17] = 28;
    packet[23] = 17;

    /* UDP length = 8 */
    packet[38] = 0;
    packet[39] = 8;

    update_ipv4_checksum(packet);

    uint8_t protocol = 0;
    uint8_t src[4] = {0};
    uint8_t dst[4] = {0};
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    /* Ethernet padding beyond IPv4 total length */
    TEST_ASSERT_TRUE(extract_flow(
        packet, sizeof(packet), sizeof(packet),
        &protocol, src, &src_port, dst, &dst_port
    ));

    /* Unsupported IPv4 protocol */
    packet[23] = 1;
    update_ipv4_checksum(packet);

    TEST_ASSERT_FALSE(extract_flow(
        packet, sizeof(packet), sizeof(packet),
        &protocol, src, &src_port, dst, &dst_port
    ));
}

void test_process_capture_empty(void)
{
    uint8_t capture[24] = {0};

    /* Valid little-endian pcap header */
    capture[0] = 0xd4;
    capture[1] = 0xc3;
    capture[2] = 0xb2;
    capture[3] = 0xa1;
    capture[4] = 2;
    capture[6] = 4;
    capture[20] = 1;

    FILE *output = tmpfile();
    TEST_ASSERT_NOT_NULL(output);

    TEST_ASSERT_EQUAL_INT(
        0,
        process_capture(
            capture,
            sizeof(capture),
            false,
            output
        )
    );

    rewind(output);

    char buffer[16] = {0};
    size_t bytes = fread(
        buffer, 1, sizeof(buffer) - 1, output
    );

    TEST_ASSERT_EQUAL_UINT(1, bytes);
    TEST_ASSERT_EQUAL_STRING("\n", buffer);

    fclose(output);
}

void test_process_capture_full(void)
{
    FILE *capture = fopen("day-in-the-life.pcap", "rb");
    TEST_ASSERT_NOT_NULL(capture);

    TEST_ASSERT_EQUAL_INT(0, fseek(capture, 0, SEEK_END));
    long size = ftell(capture);
    TEST_ASSERT_TRUE(size > 0);
    rewind(capture);

    uint8_t *data = malloc((size_t)size);
    TEST_ASSERT_NOT_NULL(data);

    TEST_ASSERT_EQUAL_UINT(
        (size_t)size,
        fread(data, 1, (size_t)size, capture)
    );
    fclose(capture);

    FILE *output = tmpfile();
    TEST_ASSERT_NOT_NULL(output);

    TEST_ASSERT_EQUAL_INT(
        0,
        process_capture(data, (size_t)size, false, output)
    );

    rewind(output);

    char buffer[256] = {0};

    TEST_ASSERT_NOT_NULL(fgets(buffer, sizeof(buffer), output));
    TEST_ASSERT_NOT_NULL(strstr(buffer, "UDP "));


    fclose(output);

    /* Run the same capture in summary-only mode */
    output = tmpfile();
    TEST_ASSERT_NOT_NULL(output);

    TEST_ASSERT_EQUAL_INT(
        0,
        process_capture(data, (size_t)size, true, output)
    );

    rewind(output);

    memset(buffer, 0, sizeof(buffer));

    TEST_ASSERT_NOT_NULL(
        fgets(buffer, sizeof(buffer), output)
    );

    /* Summary mode starts directly with a flow */
    TEST_ASSERT_NOT_NULL(strstr(buffer, "UDP "));
    TEST_ASSERT_NULL(strstr(buffer, "packets=0"));

    fclose(output);
    free(data);
}

void test_process_capture_errors(void)
{
    uint8_t capture[40] = {0};

    /* Valid little-endian pcap header */
    capture[0] = 0xd4;
    capture[1] = 0xc3;
    capture[2] = 0xb2;
    capture[3] = 0xa1;
    capture[4] = 2;
    capture[6] = 4;
    capture[20] = 1;

    FILE *output = tmpfile();
    TEST_ASSERT_NOT_NULL(output);

    /* Null input */
    TEST_ASSERT_EQUAL_INT(
        2,
        process_capture(NULL, sizeof(capture), false, output)
    );

    /* Null output */
    TEST_ASSERT_EQUAL_INT(
        2,
        process_capture(capture, sizeof(capture), false, NULL)
    );

    /* Invalid pcap header */
    capture[0] = 0;

    TEST_ASSERT_EQUAL_INT(
        2,
        process_capture(capture, sizeof(capture), false, output)
    );

    capture[0] = 0xd4;

    /*
     * Valid file header, followed by an incomplete
     * 16-byte record header.
     */
    TEST_ASSERT_EQUAL_INT(
        2,
        process_capture(capture, 30, false, output)
    );

    fclose(output);
}

void test_flow_next_capacity_boundaries(void)
{
    size_t next = 0;

    /* Invalid output pointer */
    TEST_ASSERT_FALSE(
        flow_next_capacity(8, NULL)
    );

    /* Initial capacity */
    TEST_ASSERT_TRUE(
        flow_next_capacity(0, &next)
    );
    TEST_ASSERT_EQUAL_UINT(8, next);

    /* Normal growth */
    TEST_ASSERT_TRUE(
        flow_next_capacity(8, &next)
    );
    TEST_ASSERT_EQUAL_UINT(16, next);

    /* Capacity overflow */
    size_t max_capacity =
        SIZE_MAX / sizeof(Flow);

    TEST_ASSERT_FALSE(
        flow_next_capacity(max_capacity, &next)
    );
}

void test_flow_allocation_failure(void)
{
    uint8_t source[4] = {10, 0, 0, 1};
    uint8_t destination[4] = {10, 0, 0, 2};

    FlowTable table;
    flow_table_init(&table);

    flow_test_fail_next_allocation();

    TEST_ASSERT_FALSE(
        flow_table_add(
            &table,
            17,
            source,
            5000,
            destination,
            6000,
            47
        )
    );

    TEST_ASSERT_EQUAL_UINT(0, table.count);
    TEST_ASSERT_NULL(table.items);

    flow_table_free(&table);
}

void test_process_capture_allocation_failure(void)
{
    FILE *capture = fopen("day-in-the-life.pcap", "rb");
    TEST_ASSERT_NOT_NULL(capture);

    TEST_ASSERT_EQUAL_INT(0, fseek(capture, 0, SEEK_END));
    long size = ftell(capture);
    TEST_ASSERT_TRUE(size > 0);
    rewind(capture);

    uint8_t *data = malloc((size_t)size);
    TEST_ASSERT_NOT_NULL(data);

    TEST_ASSERT_EQUAL_UINT(
        (size_t)size,
        fread(data, 1, (size_t)size, capture)
    );
    fclose(capture);

    FILE *output = tmpfile();
    TEST_ASSERT_NOT_NULL(output);

    /* Force the first flow-table allocation to fail */
    flow_test_fail_next_allocation();

    TEST_ASSERT_EQUAL_INT(
        2,
        process_capture(data, (size_t)size, true, output)
    );

    fclose(output);
    free(data);
}

void test_parser_null_argument_branches(void)
{
    uint8_t data[64] = {0};

    EthernetHeader ethernet = {0};
    ArpHeader arp = {0};
    IPv4Header ipv4 = {0};

    TEST_ASSERT_FALSE(
        parse_ethernet(NULL, sizeof(data), &ethernet)
    );

    TEST_ASSERT_FALSE(
        parse_ethernet(data, sizeof(data), NULL)
    );

    TEST_ASSERT_FALSE(
        parse_arp(NULL, sizeof(data), &arp)
    );

    TEST_ASSERT_FALSE(
        parse_arp(data, sizeof(data), NULL)
    );

    TEST_ASSERT_FALSE(
        parse_ipv4(NULL, sizeof(data), &ipv4)
    );

    TEST_ASSERT_FALSE(
        parse_ipv4(data, sizeof(data), NULL)
    );
}

void test_pcapng_partial_magic_branches(void)
{
    const uint8_t signatures[3][24] = {
        {0x0a, 0x00, 0x0d, 0x0a},
        {0x0a, 0x0d, 0x00, 0x0a},
        {0x0a, 0x0d, 0x0d, 0x00}
    };

    for (size_t i = 0; i < 3; i++) {
        PcapReader reader = {0};

        TEST_ASSERT_EQUAL(
            PCAP_INVALID,
            pcap_open(
                &reader,
                signatures[i],
                sizeof(signatures[i])
            )
        );
    }
}

void test_remaining_parser_validation_branches(void)
{
    PcapReader reader = {0};
    PcapRecord record = {0};

    /* Reader has no data buffer */
    TEST_ASSERT_EQUAL(
        PCAP_INVALID,
        pcap_next(&reader, &record)
    );

    uint8_t arp_data[28] = {0};
    ArpHeader arp = {0};

    /* Valid Ethernet/IPv4 ARP fields */
    arp_data[1] = 1;
    arp_data[2] = 0x08;
    arp_data[4] = 6;
    arp_data[5] = 4;

    /* Invalid hardware type */
    arp_data[1] = 2;
    TEST_ASSERT_FALSE(parse_arp(arp_data, 28, &arp));
    arp_data[1] = 1;

    /* Invalid protocol type */
    arp_data[2] = 0;
    TEST_ASSERT_FALSE(parse_arp(arp_data, 28, &arp));
    arp_data[2] = 0x08;

    /* Invalid hardware address length */
    arp_data[4] = 5;
    TEST_ASSERT_FALSE(parse_arp(arp_data, 28, &arp));
    arp_data[4] = 6;

    /* Invalid protocol address length */
    arp_data[5] = 5;
    TEST_ASSERT_FALSE(parse_arp(arp_data, 28, &arp));

    /* Output validation */
    uint8_t frame[14] = {0};
    char output[64] = {0};

    decode_frame(frame, sizeof(frame), sizeof(frame),
                 NULL, sizeof(output));

    decode_frame(frame, sizeof(frame), sizeof(frame),
                 output, 0);
}

void test_decode_ipv4_fragment_branches(void)
{
    uint8_t packet[47] = {0};

    const uint8_t ip_header[20] = {
        0x45, 0x00, 0x00, 0x21,
        0x00, 0x07, 0x00, 0x00,
        0x40, 0x11, 0x66, 0xc3,
        0x0a, 0x00, 0x00, 0x01,
        0x0a, 0x00, 0x00, 0x02
    };

    const uint8_t udp_header[8] = {
        0x13, 0x88, 0x17, 0x70,
        0x00, 0x0d, 0x00, 0x00
    };

    packet[12] = 0x08;
    packet[13] = 0x00;

    memcpy(packet + 14, ip_header, 20);
    memcpy(packet + 34, udp_header, 8);

    const uint16_t fragment_flags[] = {
        0x2000, /* First fragment */
        0x0001, /* Later fragment */
        0x2001  /* Intermediate fragment */
    };

    for (size_t i = 0; i < 3; i++) {
        uint16_t flags = fragment_flags[i];

        packet[20] = (uint8_t)(flags >> 8);
        packet[21] = (uint8_t)(flags & 0xff);

        packet[24] = 0;
        packet[25] = 0;

        uint16_t checksum =
            internet_checksum(packet + 14, 20);

        packet[24] = (uint8_t)(checksum >> 8);
        packet[25] = (uint8_t)(checksum & 0xff);

        char output[256] = {0};

        decode_frame(
            packet,
            sizeof(packet),
            sizeof(packet),
            output,
            sizeof(output)
        );

        TEST_ASSERT_EQUAL_STRING(
            "IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment",
            output
        );
    }
}

void test_report_null_argument_branches(void)
{
    FlowTable table;
    flow_table_init(&table);

    /* Null table initialization */
    flow_table_init(NULL);

    /* Null output stream */
    flow_table_print(&table, NULL);

    /* Null flow table */
    FILE *output = tmpfile();

    TEST_ASSERT_NOT_NULL(output);

    flow_table_print(NULL, output);

    /* Null table cleanup */
    flow_table_free(NULL);

    /* Missing extract_flow output pointers */
    uint8_t packet[47] = {0};
    uint8_t protocol = 0;
    uint8_t source_ip[4] = {0};
    uint8_t destination_ip[4] = {0};
    uint16_t source_port = 0;
    uint16_t destination_port = 0;

    TEST_ASSERT_FALSE(extract_flow(
        packet, sizeof(packet), sizeof(packet),
        &protocol, NULL, &source_port,
        destination_ip, &destination_port
    ));

    TEST_ASSERT_FALSE(extract_flow(
        packet, sizeof(packet), sizeof(packet),
        &protocol, source_ip, NULL,
        destination_ip, &destination_port
    ));

    TEST_ASSERT_FALSE(extract_flow(
        packet, sizeof(packet), sizeof(packet),
        &protocol, source_ip, &source_port,
        NULL, &destination_port
    ));

    TEST_ASSERT_FALSE(extract_flow(
        packet, sizeof(packet), sizeof(packet),
        &protocol, source_ip, &source_port,
        destination_ip, NULL
    ));

    fclose(output);
    flow_table_free(&table);
}

void test_flow_matching_branch_combinations(void)
{
    FlowTable table;
    flow_table_init(&table);

    const uint8_t a[4] = {10, 0, 0, 1};
    const uint8_t b[4] = {10, 0, 0, 2};
    const uint8_t c[4] = {10, 0, 0, 3};

    /* Original TCP flow */
    TEST_ASSERT_TRUE(
        flow_table_add(&table, 6, a, 5000, b, 80, 100)
    );

    /* Forward: same IPs and source port, different destination port */
    TEST_ASSERT_TRUE(
        flow_table_add(&table, 6, a, 5000, b, 81, 100)
    );

    /* Reverse: same destination IP, different source IP */
    TEST_ASSERT_TRUE(
        flow_table_add(&table, 6, c, 80, a, 5000, 100)
    );

    /* Reverse: same IPs, different source port */
    TEST_ASSERT_TRUE(
        flow_table_add(&table, 6, b, 81, a, 5000, 100)
    );

    /* Reverse: same IPs and source port, different destination port */
    TEST_ASSERT_TRUE(
        flow_table_add(&table, 6, b, 80, a, 5001, 100)
    );

    /* Matching reverse flow */
    TEST_ASSERT_TRUE(
        flow_table_add(&table, 6, b, 80, a, 5000, 100)
    );

    TEST_ASSERT_EQUAL_UINT(4, table.count);
    TEST_ASSERT_EQUAL_UINT64(2, table.items[0].packets);

    flow_table_free(&table);
}

void test_flow_capacity_growth_failure(void)
{
    FlowTable table;
    flow_table_init(&table);

    uint8_t source[4] = {10, 0, 0, 1};
    uint8_t destination[4] = {10, 0, 0, 2};

    flow_test_fail_next_capacity_growth();

    TEST_ASSERT_FALSE(
        flow_table_add(
            &table,
            17,
            source,
            5000,
            destination,
            6000,
            47
        )
    );

    TEST_ASSERT_EQUAL_UINT(0, table.count);
    TEST_ASSERT_EQUAL_UINT(0, table.capacity);
    TEST_ASSERT_NULL(table.items);

    flow_table_free(&table);
}

int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_little_endian_header);
    RUN_TEST(test_big_endian_header);
    RUN_TEST(test_truncated_header);
    RUN_TEST(test_invalid_magic);
    RUN_TEST(test_pcapng_detection);
    RUN_TEST(test_empty_capture);
    RUN_TEST(test_record_reading);
    RUN_TEST(test_truncated_record);
    RUN_TEST(test_ethernet_header);
    RUN_TEST(test_arp_header);
    RUN_TEST(test_ipv4_valid_header);
    RUN_TEST(test_ipv4_malformed_headers);
    RUN_TEST(test_internet_checksum);
    RUN_TEST(test_udp_header);
    RUN_TEST(test_tcp_header);
    RUN_TEST(test_decode_frame_malformed_ethernet);
    RUN_TEST(test_decode_frame_ipv4_length);
    RUN_TEST(test_format_tcp_flags);
    RUN_TEST(test_transport_checksum);
    RUN_TEST(test_truncated_udp_payload);
    RUN_TEST(test_truncated_tcp_payload);
    RUN_TEST(test_bidirectional_flow);
    RUN_TEST(test_ipv4_fallback_format);
    RUN_TEST(test_extract_flow_udp_no_checksum);
    RUN_TEST(test_flow_table_validation);
    RUN_TEST(test_extract_flow_invalid_packets);
    RUN_TEST(test_flow_table_print);
    RUN_TEST(test_extract_flow_tcp);
    RUN_TEST(test_decode_frame_arp_variants);
    RUN_TEST(test_pcap_reader_invalid_inputs);
    RUN_TEST(test_pcap_record_invalid_lengths);
    RUN_TEST(test_decode_transport_malformed);
    RUN_TEST(test_decode_udp_checksum_status);
    RUN_TEST(test_decode_remaining_paths);
    RUN_TEST(test_decode_ipv4_padding);
    RUN_TEST(test_transport_checksum_invalid_inputs);
    RUN_TEST(test_extract_flow_null_arguments);
    RUN_TEST(test_extract_flow_edge_cases);
    RUN_TEST(test_process_capture_empty);
    RUN_TEST(test_process_capture_full);
    RUN_TEST(test_process_capture_errors);
    RUN_TEST(test_flow_next_capacity_boundaries);
    RUN_TEST(test_flow_allocation_failure);
    RUN_TEST(test_process_capture_allocation_failure);
    RUN_TEST(test_parser_null_argument_branches);
    RUN_TEST(test_pcapng_partial_magic_branches);
    RUN_TEST(test_remaining_parser_validation_branches);
    RUN_TEST(test_decode_ipv4_fragment_branches);
    RUN_TEST(test_report_null_argument_branches);
    RUN_TEST(test_flow_matching_branch_combinations);
    RUN_TEST(test_flow_capacity_growth_failure);

    return UNITY_END();
}
