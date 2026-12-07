# CS 425 P4 - Packet Capture and Analysis

Name: Martin Gonzalez
Email: martingonzalez@u.boisestate.edu
Class: 425-001

## Known Bugs or Issues

No known bugs or issues. 

## Design

Lab.h is divided into the three layers per Task 2:

1. **Pcap reader** reads an in memory byte buffer. It handles  pcap byte 
   order and returns one record at a time. It does not open files.
2. **Header parsers** parse Ethernet, ARP, IPv4, TCP, and UDP headers from 
   a pointer and length. They provide Internet and transport checksum checks 
   and address/flag formatting.
3. **Decoding and reporting** walks each frame through the parsers, formats 
   descriptions, tracks flows, and writes the report to caller provided streams.

## Wireshark 

1. Comparison Table
| Flow | Program packets | Program bytes | Wireshark packets | Wireshark bytes |
|---|---:|---:|---:|---:|
| UDP `0.0.0.0:68` ↔ `255.255.255.255:67` | 2 | 684 | 2 | 684 |
| UDP `68.85.2.1:67` ↔ `255.255.255.255:68` | 2 | 684 | 2 | 684 |
| UDP `68.85.2.101:51334` ↔ `68.87.71.226:53` | 2 | 164 | 2 | 164 |
| TCP `68.85.2.101:49152` ↔ `64.233.169.105:80` | 13 | 4403 | 13 | 4kB |
| UDP `68.85.2.101:41337` ↔ `64.233.169.105:33434` | 1 | 82 | 1 | 82 |

2. No disagreements with Wireshark found. The checksums came back identical, 
  and the sequence number of the frames was the same across several frames. 

  I opened up snaplen.pcap in wireshark and line 15 reads:
  15	0.097004	64.233.169.105	68.85.2.101	HTTP	1514	HTTP/1.1 200 OK [Packet size limited during capture]
  This is expected because the data was too large and had to be truncated when it was captured, and 
  it gave me a checksum = partial because it couldn't be validated without all the data. 

3. Short Answers

- **Why do the first DHCP messages come from `0.0.0.0` and go to `255.255.255.255`?** 
  The laptop hasn't veen assigned an IP yet so it uses `0.0.0.0`.
  It broadcasts DHCP requests so a DHCP server on the local network can hear them, 
  and `255.255.255.255` is the broadcast address. 

- **The ARP request is 42 bytes and the reply is 60. Why?** The ARP request is 42 bytes 
  because it contains a 28 byte ARP message and a 14 byte Ethernet header. To meet the 
  Ethernet minimum, it gets padded to 60 bytes. 

- **Which frame has a bad checksum, and what did TCP do about it? Name the frames.** 
  Frame 15 has a bad TCP checksum. TCP detected the corrupted segment and did not acknowledge 
  the data. Frame 18 shows the retransmitting of the same data, and frame 19 acknowledges 
  the data.
  
- **What is frame 24, and what made the router send it?** 
  From Wireshark:
  24	1.205236	68.85.2.1	68.85.2.101	ICMP	78	Time-to-live exceeded (Time to live exceeded in transit)

  It is an ICMP time-exceeded response. The router sent it because the TTL of an IP packet 
  reached zero while being forwarded. The router discarded the packet and sent an ICMP 
  response to notify us.
