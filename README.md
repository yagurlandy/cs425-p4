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
