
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

    return UNITY_END();
}
