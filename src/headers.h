#ifndef HEADERS_H
#define HEADERS_H

#include <stddef.h>
#include <stdint.h>

typedef enum
{
  HEADER_PARSE_OK,
  HEADER_PARSE_TOO_SHORT,
  HEADER_PARSE_INVALID
} HeaderParseResult;

typedef struct
{
  uint8_t destination[6];
  uint8_t source[6];
  uint16_t type;
} EthernetHeader;

typedef struct
{
  uint16_t hardware_type;
  uint16_t protocol_type;
  uint8_t hardware_length;
  uint8_t protocol_length;
  uint16_t opcode;
  uint8_t sender_mac[6];
  uint8_t sender_ip[4];
  uint8_t target_mac[6];
  uint8_t target_ip[4];
} ArpHeader;

typedef struct
{
  uint8_t version;
  uint8_t header_length;
  uint8_t type_of_service;
  uint16_t total_length;
  uint16_t identification;
  uint16_t flags_and_fragment_offset;
  uint8_t time_to_live;
  uint8_t protocol;
  uint16_t checksum;
  uint8_t source[4];
  uint8_t destination[4];
} Ipv4Header;

typedef struct
{
  uint16_t source_port;
  uint16_t destination_port;
  uint32_t sequence;
  uint32_t acknowledgment;
  uint8_t header_length;
  uint8_t flags;
  uint16_t window;
  uint16_t checksum;
  uint16_t urgent_pointer;
} TcpHeader;

typedef struct
{
  uint16_t source_port;
  uint16_t destination_port;
  uint16_t length;
  uint16_t checksum;
} UdpHeader;

HeaderParseResult parse_ethernet_header(const uint8_t *data, size_t length, EthernetHeader *header);
HeaderParseResult parse_arp_header(const uint8_t *data, size_t length, ArpHeader *header);
HeaderParseResult parse_ipv4_header(const uint8_t *data, size_t length, Ipv4Header *header);
HeaderParseResult parse_tcp_header(const uint8_t *data, size_t length, TcpHeader *header);
HeaderParseResult parse_udp_header(const uint8_t *data, size_t captured_length,
                                  size_t ipv4_payload_length, UdpHeader *header);
uint16_t internet_checksum(const uint8_t *data, size_t length);
int ipv4_transport_checksum_valid(const uint8_t source[4], const uint8_t destination[4],
                                  uint8_t protocol, const uint8_t *segment, size_t length);
int format_ipv4_address(const uint8_t address[4], char *buffer, size_t buffer_length);
int format_mac_address(const uint8_t address[6], char *buffer, size_t buffer_length);
int format_tcp_flags(uint8_t flags, char *buffer, size_t buffer_length);

#endif
