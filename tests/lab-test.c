
#include <stdint.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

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

    decode_frame(
        packet,
        sizeof(packet),
        sizeof(packet),
        output,
        sizeof(output)
    );

    TEST_ASSERT_EQUAL_STRING(
        "malformed IPv4 length",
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

    return UNITY_END();
}
