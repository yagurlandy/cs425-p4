# Submission Report

- Submission generated at 12/03/2026 at 18:03:02

- Machine info: Linux runnervm5g69j 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

# Project 4

- Name: Andy Lopez-Martinez
- Email: andylopezmartine@u.boisestate.edu
- Class: CS425-001

## Overview

For this project, I built a packet capture analyzer in C that reads pcap files and breaks down the information in each packet. The program parses Ethernet, ARP, IPv4, TCP, and UDP headers, checks for invalid checksums, and creates a summary of the network conversations.

It also supports little-endian and big-endian pcap files and handles malformed or truncated packets without reading beyond the available data.

## Design

I organized the program into three layers so I could test each part separately and make it easier to find problems.

### 1. Pcap Reader

This part reads the capture data and handles the pcap file and record headers. It checks the byte order, makes sure the lengths are valid, and detects incomplete or invalid records.

### 2. Header Parsers

I created separate functions for Ethernet, ARP, IPv4, TCP, and UDP. Each function takes a pointer and a length so it can check that enough data is available before reading anything.

This layer also handles checksum calculations and formatting addresses and TCP flags.

### 3. Decoding and Reporting

This part uses the header parsers to decode each frame and generate the output. It also tracks TCP and UDP conversations in both directions and calculates the total packets and bytes for each flow.

The `main.c` file handles the command-line arguments and reads the capture file before passing the data to the reporting functions.

Separating everything this way made it easier to test individual functions without needing an entire capture file for every test.

## Building and Running

Build the release version:

    make release

Run the program with a capture file:

    ./build/release/myapp day-in-the-life.pcap

Print only the flow summary:

    ./build/release/myapp -s day-in-the-life.pcap

Run the tests and generate the coverage report:

    make check
    make report

## Testing

I wrote 51 Unity tests to check the different parts of the program. These include valid and invalid headers, different pcap byte orders, truncated packets, checksum calculations, IPv4 options, fragmentation, Ethernet padding, and flow tracking.

I also added tests for error handling and allocation failures.

All 51 tests passed.

### Code Coverage

| File | Line Coverage | Branch Coverage |
|---|---|---|
| `src/lab.c` | 315/315 (100%) | 192/192 (100%) |
| `src/report.c` | 187/187 (100%) | 120/120 (100%) |
| **Total** | **502/502 (100%)** | **312/312 (100%)** |

### Capture Validation

I ran the program against all five provided capture files.

| Capture | Result |
|---|---|
| `day-in-the-life.pcap` | Successfully decoded all 24 frames |
| `day-in-the-life-be.pcap` | Produced the same output as the little-endian capture |
| `snaplen.pcap` | Handled packets that were only partially captured |
| `truncated.pcap` | Detected the incomplete record at frame 13 and exited with status 2 |
| `malformed.pcap` | Output matched `malformed.txt` exactly |

### Memory Safety

I ran the debug version against all five captures with AddressSanitizer and leak detection enabled.

No memory leaks or invalid memory accesses were reported during these tests. The truncated capture returned the expected error instead of crashing.

## Known Bugs or Issues

I did not find any remaining bugs during my final tests or Wireshark comparisons.

The program does not reassemble fragmented IPv4 packets or fully decode ICMP messages because those features were not required for this assignment.

## Experience

One of the harder parts of this project was figuring out how to handle packets that were missing data. At first, I had to work through the difference between a packet that was actually malformed and one that was just partially captured. I learned that checking both the captured length and original length was important because they are not always the same.

The checksum calculations were also challenging, especially for TCP and UDP because they use the IPv4 pseudo-header. I had to make sure the program could tell the difference between a bad checksum and one that could not be verified because part of the packet was missing.

Another thing I spent time on was the flow table. I needed to make sure packets traveling in opposite directions were counted as part of the same conversation instead of creating separate flows.

Getting to 100% coverage took more work than I expected. I added tests for malformed packets, invalid inputs, and error conditions that would not normally happen with the provided captures. I also used test-only failure conditions to check that the program handled allocation errors without causing memory problems.

The Wireshark comparison helped me understand what was actually happening in the capture. It was useful to see the bad TCP checksum, the retransmission, and the ICMP response and then compare those details against my own program.

## Analysis

I compared my program's output against Wireshark 4.4.19 using TShark. I checked the TCP and UDP conversations, checksum results, sequence numbers, and specific frames from the assignment.

### TCP and UDP Conversation Comparison

| Flow | My Packets | Wireshark Packets | My Bytes | Wireshark Bytes |
|---|---:|---:|---:|---:|
| UDP 0.0.0.0:68 ↔ 255.255.255.255:67 | 2 | 2 | 684 | 684 |
| UDP 68.85.2.1:67 ↔ 255.255.255.255:68 | 2 | 2 | 684 | 684 |
| UDP 68.85.2.101:51334 ↔ 68.87.71.226:53 | 2 | 2 | 164 | 164 |
| TCP 68.85.2.101:49152 ↔ 64.233.169.105:80 | 13 | 13 | 4403 | 4403 |
| UDP 68.85.2.101:41337 ↔ 64.233.169.105:33434 | 1 | 1 | 82 | 82 |
| **Total** | **20** | **20** | **6017** | **6017** |

All five conversations matched Wireshark's packet counts and byte totals. I did not find any differences that required changes to my parser during the final comparison.

### 1. Why Do the First DHCP Messages Use 0.0.0.0 and 255.255.255.255?

Frames 1–4 show Dynamic Host Configuration Protocol (DHCP) traffic.

The laptop uses `0.0.0.0` because it does not have an assigned IPv4 address yet. It sends messages to `255.255.255.255`, which is the broadcast address, so the DHCP server can receive them.

This allows the laptop to request network configuration information before it has its own IP address.

### 2. Why Is the ARP Request 42 Bytes and the Reply 60 Bytes?

Frame 6 is an Address Resolution Protocol (ARP) request that is 42 bytes, while frame 7 is an ARP reply that is 60 bytes.

The Ethernet header is 14 bytes, and the ARP message is 28 bytes, which adds up to 42 bytes.

Ethernet has a minimum frame size of 60 bytes, not counting the frame check sequence.

The request was captured before the laptop's network card added padding. The reply was received with the extra 18 bytes of padding already included, making it 60 bytes.

Wireshark confirmed both frame lengths.

### 3. Which Frame Has a Bad Checksum, and What Did TCP Do About It?

Frame 15 has a bad TCP checksum.

- **Frame:** 15
- **Sequence number:** 2215467234
- **Payload length:** 1460 bytes
- **Recorded checksum:** `0xf96c`
- **Calculated checksum:** `0xf56c`

My program reports `cksum=bad`, and Wireshark confirms that the checksum is incorrect.

![Frame 15 - Bad TCP checksum](screenshots/frame15-bad-checksum.png)

Frame 17 acknowledges only through sequence number 2215467234, meaning the missing data had not been acknowledged.

In frame 18, the server sends the same 1460-byte segment again with the same sequence number, but this time the checksum is valid. Wireshark also identifies this frame as a suspected retransmission.

![Frame 18 - TCP retransmission](screenshots/frame18-retransmission.png)

Frame 19 acknowledges the data after the retransmission.

The retransmission happened about 230 milliseconds after frame 15.

This shows how TCP can recover when a segment is not successfully received.

### 4. What Is Frame 24, and What Made the Router Send It?

Frame 24 is an Internet Control Message Protocol (ICMP) Time Exceeded message, Type 11, Code 0.

In frame 23, the laptop sends a UDP packet from `68.85.2.101:41337` to `64.233.169.105:33434`.

The packet has a Time to Live (TTL) value of 1. When router `68.85.2.1` tries to forward it, the TTL reaches zero.

The router drops the packet and sends an ICMP Time Exceeded message back to the laptop.

This is how traceroute can identify routers along the path to a destination.

### 5. Snaplen Capture Comparison

I also checked frame 15 in `snaplen.pcap`.

Wireshark showed that the original frame was 1514 bytes, but only 96 bytes were captured.

- **Original frame length:** 1514 bytes
- **Captured length:** 96 bytes
- **TCP payload length:** 1460 bytes
- **TCP checksum:** Unverified
- **Packet-size limitation:** HTTP truncated

![Snaplen frame 15 - Partial capture](screenshots/snaplen-frame15.png)

My program reports `len=1460 cksum=partial`.

This makes sense because the payload length comes from the TCP and IPv4 headers, but the full checksum cannot be verified without the missing bytes.

Wireshark calls the checksum *Unverified*, while my program uses *partial* for the same incomplete-capture situation.

---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug/lab.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/report.c -o build/debug/report.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/main.c.o build/debug/lab.c.o build/debug/report.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/lab.c -o build/release/lab.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/report.c -o build/release/report.c.o
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/main.c.o build/release/lab.c.o build/release/report.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/report.c -o build/tests/report.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/main.c.o build/tests/lab.c.o build/tests/report.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/report.c -o build/debug-test/report.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/report.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
Invalid pcap header (status=2)
Malformed pcap record at frame 1 (status=3)
Failed to record flow
tests/lab-test.c:2014:test_little_endian_header:PASS
tests/lab-test.c:2015:test_big_endian_header:PASS
tests/lab-test.c:2016:test_truncated_header:PASS
tests/lab-test.c:2017:test_invalid_magic:PASS
tests/lab-test.c:2018:test_pcapng_detection:PASS
tests/lab-test.c:2019:test_empty_capture:PASS
tests/lab-test.c:2020:test_record_reading:PASS
tests/lab-test.c:2021:test_truncated_record:PASS
tests/lab-test.c:2022:test_ethernet_header:PASS
tests/lab-test.c:2023:test_arp_header:PASS
tests/lab-test.c:2024:test_ipv4_valid_header:PASS
tests/lab-test.c:2025:test_ipv4_malformed_headers:PASS
tests/lab-test.c:2026:test_internet_checksum:PASS
tests/lab-test.c:2027:test_udp_header:PASS
tests/lab-test.c:2028:test_tcp_header:PASS
tests/lab-test.c:2029:test_decode_frame_malformed_ethernet:PASS
tests/lab-test.c:2030:test_decode_frame_ipv4_length:PASS
tests/lab-test.c:2031:test_format_tcp_flags:PASS
tests/lab-test.c:2032:test_transport_checksum:PASS
tests/lab-test.c:2033:test_truncated_udp_payload:PASS
tests/lab-test.c:2034:test_truncated_tcp_payload:PASS
tests/lab-test.c:2035:test_bidirectional_flow:PASS
tests/lab-test.c:2036:test_ipv4_fallback_format:PASS
tests/lab-test.c:2037:test_extract_flow_udp_no_checksum:PASS
tests/lab-test.c:2038:test_flow_table_validation:PASS
tests/lab-test.c:2039:test_extract_flow_invalid_packets:PASS
tests/lab-test.c:2040:test_flow_table_print:PASS
tests/lab-test.c:2041:test_extract_flow_tcp:PASS
tests/lab-test.c:2042:test_decode_frame_arp_variants:PASS
tests/lab-test.c:2043:test_pcap_reader_invalid_inputs:PASS
tests/lab-test.c:2044:test_pcap_record_invalid_lengths:PASS
tests/lab-test.c:2045:test_decode_transport_malformed:PASS
tests/lab-test.c:2046:test_decode_udp_checksum_status:PASS
tests/lab-test.c:2047:test_decode_remaining_paths:PASS
tests/lab-test.c:2048:test_decode_ipv4_padding:PASS
tests/lab-test.c:2049:test_transport_checksum_invalid_inputs:PASS
tests/lab-test.c:2050:test_extract_flow_null_arguments:PASS
tests/lab-test.c:2051:test_extract_flow_edge_cases:PASS
tests/lab-test.c:2052:test_process_capture_empty:PASS
tests/lab-test.c:2053:test_process_capture_full:PASS
tests/lab-test.c:2054:test_process_capture_errors:PASS
tests/lab-test.c:2055:test_flow_next_capacity_boundaries:PASS
tests/lab-test.c:2056:test_flow_allocation_failure:PASS
tests/lab-test.c:2057:test_process_capture_allocation_failure:PASS
tests/lab-test.c:2058:test_parser_null_argument_branches:PASS
tests/lab-test.c:2059:test_pcapng_partial_magic_branches:PASS
tests/lab-test.c:2060:test_remaining_parser_validation_branches:PASS
tests/lab-test.c:2061:test_decode_ipv4_fragment_branches:PASS
tests/lab-test.c:2062:test_report_null_argument_branches:PASS
tests/lab-test.c:2063:test_flow_matching_branch_combinations:PASS
tests/lab-test.c:2064:test_flow_capacity_growth_failure:PASS

-----------------------
51 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
Invalid pcap header (status=2)
Malformed pcap record at frame 1 (status=3)
Failed to record flow
tests/lab-test.c:2014:test_little_endian_header:PASS
tests/lab-test.c:2015:test_big_endian_header:PASS
tests/lab-test.c:2016:test_truncated_header:PASS
tests/lab-test.c:2017:test_invalid_magic:PASS
tests/lab-test.c:2018:test_pcapng_detection:PASS
tests/lab-test.c:2019:test_empty_capture:PASS
tests/lab-test.c:2020:test_record_reading:PASS
tests/lab-test.c:2021:test_truncated_record:PASS
tests/lab-test.c:2022:test_ethernet_header:PASS
tests/lab-test.c:2023:test_arp_header:PASS
tests/lab-test.c:2024:test_ipv4_valid_header:PASS
tests/lab-test.c:2025:test_ipv4_malformed_headers:PASS
tests/lab-test.c:2026:test_internet_checksum:PASS
tests/lab-test.c:2027:test_udp_header:PASS
tests/lab-test.c:2028:test_tcp_header:PASS
tests/lab-test.c:2029:test_decode_frame_malformed_ethernet:PASS
tests/lab-test.c:2030:test_decode_frame_ipv4_length:PASS
tests/lab-test.c:2031:test_format_tcp_flags:PASS
tests/lab-test.c:2032:test_transport_checksum:PASS
tests/lab-test.c:2033:test_truncated_udp_payload:PASS
tests/lab-test.c:2034:test_truncated_tcp_payload:PASS
tests/lab-test.c:2035:test_bidirectional_flow:PASS
tests/lab-test.c:2036:test_ipv4_fallback_format:PASS
tests/lab-test.c:2037:test_extract_flow_udp_no_checksum:PASS
tests/lab-test.c:2038:test_flow_table_validation:PASS
tests/lab-test.c:2039:test_extract_flow_invalid_packets:PASS
tests/lab-test.c:2040:test_flow_table_print:PASS
tests/lab-test.c:2041:test_extract_flow_tcp:PASS
tests/lab-test.c:2042:test_decode_frame_arp_variants:PASS
tests/lab-test.c:2043:test_pcap_reader_invalid_inputs:PASS
tests/lab-test.c:2044:test_pcap_record_invalid_lengths:PASS
tests/lab-test.c:2045:test_decode_transport_malformed:PASS
tests/lab-test.c:2046:test_decode_udp_checksum_status:PASS
tests/lab-test.c:2047:test_decode_remaining_paths:PASS
tests/lab-test.c:2048:test_decode_ipv4_padding:PASS
tests/lab-test.c:2049:test_transport_checksum_invalid_inputs:PASS
tests/lab-test.c:2050:test_extract_flow_null_arguments:PASS
tests/lab-test.c:2051:test_extract_flow_edge_cases:PASS
tests/lab-test.c:2052:test_process_capture_empty:PASS
tests/lab-test.c:2053:test_process_capture_full:PASS
tests/lab-test.c:2054:test_process_capture_errors:PASS
tests/lab-test.c:2055:test_flow_next_capacity_boundaries:PASS
tests/lab-test.c:2056:test_flow_allocation_failure:PASS
tests/lab-test.c:2057:test_process_capture_allocation_failure:PASS
tests/lab-test.c:2058:test_parser_null_argument_branches:PASS
tests/lab-test.c:2059:test_pcapng_partial_magic_branches:PASS
tests/lab-test.c:2060:test_remaining_parser_validation_branches:PASS
tests/lab-test.c:2061:test_decode_ipv4_fragment_branches:PASS
tests/lab-test.c:2062:test_report_null_argument_branches:PASS
tests/lab-test.c:2063:test_flow_matching_branch_combinations:PASS
tests/lab-test.c:2064:test_flow_capacity_growth_failure:PASS

-----------------------
51 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      315      315   100%
src/report.c                                   189      189   100%
------------------------------------------------------------------------------
TOTAL                                          504      504   100%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
Invalid pcap header (status=2)
Malformed pcap record at frame 1 (status=3)
Failed to record flow
tests/lab-test.c:2014:test_little_endian_header:PASS
tests/lab-test.c:2015:test_big_endian_header:PASS
tests/lab-test.c:2016:test_truncated_header:PASS
tests/lab-test.c:2017:test_invalid_magic:PASS
tests/lab-test.c:2018:test_pcapng_detection:PASS
tests/lab-test.c:2019:test_empty_capture:PASS
tests/lab-test.c:2020:test_record_reading:PASS
tests/lab-test.c:2021:test_truncated_record:PASS
tests/lab-test.c:2022:test_ethernet_header:PASS
tests/lab-test.c:2023:test_arp_header:PASS
tests/lab-test.c:2024:test_ipv4_valid_header:PASS
tests/lab-test.c:2025:test_ipv4_malformed_headers:PASS
tests/lab-test.c:2026:test_internet_checksum:PASS
tests/lab-test.c:2027:test_udp_header:PASS
tests/lab-test.c:2028:test_tcp_header:PASS
tests/lab-test.c:2029:test_decode_frame_malformed_ethernet:PASS
tests/lab-test.c:2030:test_decode_frame_ipv4_length:PASS
tests/lab-test.c:2031:test_format_tcp_flags:PASS
tests/lab-test.c:2032:test_transport_checksum:PASS
tests/lab-test.c:2033:test_truncated_udp_payload:PASS
tests/lab-test.c:2034:test_truncated_tcp_payload:PASS
tests/lab-test.c:2035:test_bidirectional_flow:PASS
tests/lab-test.c:2036:test_ipv4_fallback_format:PASS
tests/lab-test.c:2037:test_extract_flow_udp_no_checksum:PASS
tests/lab-test.c:2038:test_flow_table_validation:PASS
tests/lab-test.c:2039:test_extract_flow_invalid_packets:PASS
tests/lab-test.c:2040:test_flow_table_print:PASS
tests/lab-test.c:2041:test_extract_flow_tcp:PASS
tests/lab-test.c:2042:test_decode_frame_arp_variants:PASS
tests/lab-test.c:2043:test_pcap_reader_invalid_inputs:PASS
tests/lab-test.c:2044:test_pcap_record_invalid_lengths:PASS
tests/lab-test.c:2045:test_decode_transport_malformed:PASS
tests/lab-test.c:2046:test_decode_udp_checksum_status:PASS
tests/lab-test.c:2047:test_decode_remaining_paths:PASS
tests/lab-test.c:2048:test_decode_ipv4_padding:PASS
tests/lab-test.c:2049:test_transport_checksum_invalid_inputs:PASS
tests/lab-test.c:2050:test_extract_flow_null_arguments:PASS
tests/lab-test.c:2051:test_extract_flow_edge_cases:PASS
tests/lab-test.c:2052:test_process_capture_empty:PASS
tests/lab-test.c:2053:test_process_capture_full:PASS
tests/lab-test.c:2054:test_process_capture_errors:PASS
tests/lab-test.c:2055:test_flow_next_capacity_boundaries:PASS
tests/lab-test.c:2056:test_flow_allocation_failure:PASS
tests/lab-test.c:2057:test_process_capture_allocation_failure:PASS
tests/lab-test.c:2058:test_parser_null_argument_branches:PASS
tests/lab-test.c:2059:test_pcapng_partial_magic_branches:PASS
tests/lab-test.c:2060:test_remaining_parser_validation_branches:PASS
tests/lab-test.c:2061:test_decode_ipv4_fragment_branches:PASS
tests/lab-test.c:2062:test_report_null_argument_branches:PASS
tests/lab-test.c:2063:test_flow_matching_branch_combinations:PASS
tests/lab-test.c:2064:test_flow_capacity_growth_failure:PASS

-----------------------
51 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### lab.c

```c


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

        bool truncated =
            (size_t)ip.total_length > ip_captured &&
            ip_captured < ip_original;

        if ((size_t)ip.total_length > ip_captured &&
            !truncated) {
            snprintf(output, output_size, "malformed IPv4");
            return;
        }

        bool checksum_valid =
            internet_checksum(
                ip_data,
                (size_t)ip.header_length
            ) == 0;

        if (!checksum_valid) {
            snprintf(
                output,
                output_size,
                "IPv4 %s > %s proto=%u bad-header-cksum",
                source_ip,
                destination_ip,
                (unsigned)ip.protocol
            );
            return;
        }

        bool fragmented =
            (ip.fragment_field & 0x3fffu) != 0;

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
                            "malformed UDP");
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
            "IPv4 %s > %s proto=%u%s",
            source_ip,
            destination_ip,
            (unsigned)ip.protocol,
            fragmented ? " fragment" : ""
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
```

### lab.h

```c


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
```

### main.c

```c

#include "lab.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif



static void usage(void)
{
    printf("Usage: myapp [-s] <capture>\n\n");
    printf("  -s         print only the flow summary\n");
    printf("  <capture>  a pcap file of Ethernet frames\n");
}

static int read_file(const char *path, uint8_t **data, size_t *length)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }

    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return 0;
    }

    long size = ftell(file);
    if (size < 0) {
        fclose(file);
        return 0;
    }

    rewind(file);

    *length = (size_t)size;
    *data = malloc(*length == 0 ? 1 : *length);

    if (*data == NULL) {
        fclose(file);
        return 0;
    }

    if (fread(*data, 1, *length, file) != *length) {
        free(*data);
        *data = NULL;
        fclose(file);
        return 0;
    }

    fclose(file);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc == 1) {
        usage();
        return 0;
    }

    int summary_only = 0;
    int option;

    while ((option = getopt(argc, argv, "s")) != -1) {
        if (option == 's') {
            summary_only = 1;
        } else {
            usage();
            return 1;
        }
    }

    if (optind != argc - 1) {
        usage();
        return 1;
    }

    uint8_t *data = NULL;
    size_t length = 0;

    if (!read_file(argv[optind], &data, &length)) {
        fprintf(stderr, "Cannot read capture file\n");
        return 2;
    }

    
    int result = process_capture(
        data,
        length,
        summary_only != 0,
        stdout
    );

    free(data);
    return result;

}
```

### report.c

```c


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
```

## Tests Files
### lab-test.c

```c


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

```

## Scripts Files
Report generated on 12/03/2026 at 18:03:05


---

## End of Report

SHA-256 Hash of the report: fcff2fda18b6de68e4ec8071a1f41bb24f7a31d8f0f92a865f1b316dba79e630

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: yagurlandy/cs425-p4
- The repository visibility is public.
- The workflow was triggered by yagurlandy
