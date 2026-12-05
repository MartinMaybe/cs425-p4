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

HeaderParseResult parse_ethernet_header(const uint8_t *data, size_t length, EthernetHeader *header);
HeaderParseResult parse_arp_header(const uint8_t *data, size_t length, ArpHeader *header);
HeaderParseResult parse_ipv4_header(const uint8_t *data, size_t length, Ipv4Header *header);
uint16_t internet_checksum(const uint8_t *data, size_t length);

#endif
