
#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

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

#endif