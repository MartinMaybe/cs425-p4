#include "headers.h"

#include <stdbool.h>

static uint16_t read_u16_be(const uint8_t *data)
{
  return (uint16_t) (((uint16_t) data[0] << 8) | (uint16_t) data[1]);
}

static void copy_bytes(uint8_t *destination, const uint8_t *source, size_t length)
{
  for (size_t i = 0; i < length; i++)
  {
    destination[i] = source[i];
  }
}

HeaderParseResult parse_ethernet_header(const uint8_t *data, size_t length, EthernetHeader *header)
{
  if (data == NULL || header == NULL)
  {
    return HEADER_PARSE_INVALID;
  }
  if (length < 14)
  {
    return HEADER_PARSE_TOO_SHORT;
  }

  copy_bytes(header->destination, data, 6);
  copy_bytes(header->source, data + 6, 6);
  header->type = read_u16_be(data + 12);
  return HEADER_PARSE_OK;
}

HeaderParseResult parse_arp_header(const uint8_t *data, size_t length, ArpHeader *header)
{
  if (data == NULL || header == NULL)
  {
    return HEADER_PARSE_INVALID;
  }
  if (length < 28)
  {
    return HEADER_PARSE_TOO_SHORT;
  }

  header->hardware_type = read_u16_be(data);
  header->protocol_type = read_u16_be(data + 2);
  header->hardware_length = data[4];
  header->protocol_length = data[5];
  header->opcode = read_u16_be(data + 6);
  if (header->hardware_type != 1
      || header->protocol_type != UINT16_C(0x0800)
      || header->hardware_length != 6
      || header->protocol_length != 4)
  {
    return HEADER_PARSE_INVALID;
  }

  copy_bytes(header->sender_mac, data + 8, 6);
  copy_bytes(header->sender_ip, data + 14, 4);
  copy_bytes(header->target_mac, data + 18, 6);
  copy_bytes(header->target_ip, data + 24, 4);
  return HEADER_PARSE_OK;
}

HeaderParseResult parse_ipv4_header(const uint8_t *data, size_t length, Ipv4Header *header)
{
  if (data == NULL || header == NULL)
  {
    return HEADER_PARSE_INVALID;
  }
  if (length < 20)
  {
    return HEADER_PARSE_TOO_SHORT;
  }

  const uint8_t version = (uint8_t) (data[0] >> 4);
  const uint8_t header_words = (uint8_t) (data[0] & 0x0f);
  const size_t header_length = (size_t) header_words * 4;
  if (version != 4 || header_words < 5 || header_length > length)
  {
    return HEADER_PARSE_INVALID;
  }

  const uint16_t total_length = read_u16_be(data + 2);
  if ((size_t) total_length < header_length)
  {
    return HEADER_PARSE_INVALID;
  }

  header->version = version;
  header->header_length = (uint8_t) header_length;
  header->type_of_service = data[1];
  header->total_length = total_length;
  header->identification = read_u16_be(data + 4);
  header->flags_and_fragment_offset = read_u16_be(data + 6);
  header->time_to_live = data[8];
  header->protocol = data[9];
  header->checksum = read_u16_be(data + 10);
  copy_bytes(header->source, data + 12, 4);
  copy_bytes(header->destination, data + 16, 4);
  return HEADER_PARSE_OK;
}

uint16_t internet_checksum(const uint8_t *data, size_t length)
{
  if (data == NULL && length > 0)
  {
    return 0;
  }

  uint32_t sum = 0;
  size_t offset = 0;
  while (length - offset >= 2)
  {
    sum += ((uint32_t) data[offset] << 8) | (uint32_t) data[offset + 1];
    offset += 2;
  }
  if (offset < length)
  {
    sum += (uint32_t) data[offset] << 8;
  }

  while ((sum >> 16) != 0)
  {
    sum = (sum & UINT32_C(0xffff)) + (sum >> 16);
  }
  return (uint16_t) ~sum;
}
