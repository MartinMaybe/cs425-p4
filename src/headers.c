#include "headers.h"

#include <stdbool.h>
#include <stdio.h>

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

HeaderParseResult parse_tcp_header(const uint8_t *data, size_t length, TcpHeader *header)
{
  if (data == NULL || header == NULL)
  {
    return HEADER_PARSE_INVALID;
  }
  if (length < 20)
  {
    return HEADER_PARSE_TOO_SHORT;
  }

  const uint8_t header_words = (uint8_t) (data[12] >> 4);
  const size_t header_length = (size_t) header_words * 4;
  if (header_words < 5 || header_length > length)
  {
    return HEADER_PARSE_INVALID;
  }

  header->source_port = read_u16_be(data);
  header->destination_port = read_u16_be(data + 2);
  header->sequence = ((uint32_t) data[4] << 24)
    | ((uint32_t) data[5] << 16)
    | ((uint32_t) data[6] << 8)
    | (uint32_t) data[7];
  header->acknowledgment = ((uint32_t) data[8] << 24)
    | ((uint32_t) data[9] << 16)
    | ((uint32_t) data[10] << 8)
    | (uint32_t) data[11];
  header->header_length = (uint8_t) header_length;
  header->flags = data[13];
  header->window = read_u16_be(data + 14);
  header->checksum = read_u16_be(data + 16);
  header->urgent_pointer = read_u16_be(data + 18);
  return HEADER_PARSE_OK;
}

HeaderParseResult parse_udp_header(const uint8_t *data, size_t captured_length,
                                  size_t ipv4_payload_length, UdpHeader *header)
{
  if (data == NULL || header == NULL)
  {
    return HEADER_PARSE_INVALID;
  }
  if (captured_length < 8)
  {
    return HEADER_PARSE_TOO_SHORT;
  }

  const uint16_t udp_length = read_u16_be(data + 4);
  if (udp_length < 8 || (size_t) udp_length > ipv4_payload_length)
  {
    return HEADER_PARSE_INVALID;
  }

  header->source_port = read_u16_be(data);
  header->destination_port = read_u16_be(data + 2);
  header->length = udp_length;
  header->checksum = read_u16_be(data + 6);
  return HEADER_PARSE_OK;
}

static uint32_t checksum_add(uint32_t sum, const uint8_t *data, size_t length)
{
  size_t offset = 0;
  while (length - offset >= 2)
  {
    sum += ((uint32_t) data[offset] << 8) | (uint32_t) data[offset + 1];
    sum = (sum & UINT32_C(0xffff)) + (sum >> 16);
    offset += 2;
  }
  if (offset < length)
  {
    sum += (uint32_t) data[offset] << 8;
    sum = (sum & UINT32_C(0xffff)) + (sum >> 16);
  }
  return sum;
}

static uint16_t checksum_finish(uint32_t sum)
{
  while ((sum >> 16) != 0)
  {
    sum = (sum & UINT32_C(0xffff)) + (sum >> 16);
  }
  return (uint16_t) ~sum;
}

uint16_t internet_checksum(const uint8_t *data, size_t length)
{
  if (data == NULL && length > 0)
  {
    return 0;
  }
  return checksum_finish(checksum_add(0, data, length));
}

int ipv4_transport_checksum_valid(const uint8_t source[4], const uint8_t destination[4],
                                  uint8_t protocol, const uint8_t *segment, size_t length)
{
  if (source == NULL || destination == NULL || segment == NULL || length > UINT16_MAX)
  {
    return 0;
  }

  uint32_t sum = checksum_add(0, source, 4);
  sum = checksum_add(sum, destination, 4);
  sum += (uint32_t) protocol;
  sum += (uint32_t) length;
  sum = checksum_add(sum, segment, length);
  return checksum_finish(sum) == 0 ? 1 : 0;
}

int format_ipv4_address(const uint8_t address[4], char *buffer, size_t buffer_length)
{
  if (address == NULL || buffer == NULL || buffer_length == 0)
  {
    return 0;
  }

  const int written = snprintf(buffer, buffer_length, "%u.%u.%u.%u",
                               (unsigned int) address[0], (unsigned int) address[1],
                               (unsigned int) address[2], (unsigned int) address[3]);
  return written >= 0 && (size_t) written < buffer_length ? 1 : 0;
}

int format_mac_address(const uint8_t address[6], char *buffer, size_t buffer_length)
{
  if (address == NULL || buffer == NULL || buffer_length == 0)
  {
    return 0;
  }

  const int written = snprintf(buffer, buffer_length, "%02x:%02x:%02x:%02x:%02x:%02x",
                               (unsigned int) address[0], (unsigned int) address[1],
                               (unsigned int) address[2], (unsigned int) address[3],
                               (unsigned int) address[4], (unsigned int) address[5]);
  return written >= 0 && (size_t) written < buffer_length ? 1 : 0;
}

static int append_flag(char *buffer, size_t buffer_length, size_t *position, char flag)
{
  if (*position + 1 >= buffer_length)
  {
    return 0;
  }
  buffer[*position] = flag;
  (*position)++;
  buffer[*position] = '\0';
  return 1;
}

int format_tcp_flags(uint8_t flags, char *buffer, size_t buffer_length)
{
  if (buffer == NULL || buffer_length == 0)
  {
    return 0;
  }

  size_t position = 0;
  buffer[0] = '\0';
  const struct
  {
    uint8_t mask;
    char letter;
  } flag_letters[] = {
    {0x01, 'F'}, {0x02, 'S'}, {0x04, 'R'}, {0x08, 'P'},
    {0x20, 'U'}, {0x40, 'E'}, {0x80, 'W'}, {0x10, '.'}
  };
  for (size_t i = 0; i < sizeof(flag_letters) / sizeof(flag_letters[0]); i++)
  {
    if ((flags & flag_letters[i].mask) != 0
        && append_flag(buffer, buffer_length, &position, flag_letters[i].letter) == 0)
    {
      return 0;
    }
  }
  return 1;
}
