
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
