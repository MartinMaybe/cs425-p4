#include "pcap.h"

static uint16_t read_u16(const uint8_t *data, bool little_endian)
{
  if (little_endian)
  {
    return (uint16_t) ((uint16_t) data[0] | ((uint16_t) data[1] << 8));
  }
  return (uint16_t) (((uint16_t) data[0] << 8) | (uint16_t) data[1]);
}

static uint32_t read_u32(const uint8_t *data, bool little_endian)
{
  if (little_endian)
  {
    return (uint32_t) data[0]
      | ((uint32_t) data[1] << 8)
      | ((uint32_t) data[2] << 16)
      | ((uint32_t) data[3] << 24);
  }
  return ((uint32_t) data[0] << 24)
    | ((uint32_t) data[1] << 16)
    | ((uint32_t) data[2] << 8)
    | (uint32_t) data[3];
}

PcapError pcap_reader_init(PcapReader *reader, const uint8_t *data, size_t length)
{
  if (reader == NULL)
  {
    return PCAP_ERROR_INVALID_INPUT;
  }

  reader->data = data;
  reader->length = length;
  reader->offset = 0;
  reader->snaplen = 0;
  reader->records_read = 0;
  reader->little_endian = false;
  reader->error = PCAP_ERROR_NONE;

  if (data == NULL)
  {
    reader->error = PCAP_ERROR_INVALID_INPUT;
    return reader->error;
  }
  if (length >= 4
      && data[0] == 0x0a && data[1] == 0x0d
      && data[2] == 0x0d && data[3] == 0x0a)
  {
    reader->error = PCAP_ERROR_PCAPNG;
    return reader->error;
  }
  if (length < 24)
  {
    reader->error = PCAP_ERROR_TOO_SHORT;
    return reader->error;
  }

  const bool little_magic = read_u32(data, true) == UINT32_C(0xa1b2c3d4);
  const bool big_magic = read_u32(data, false) == UINT32_C(0xa1b2c3d4);
  if (!little_magic && !big_magic)
  {
    reader->error = PCAP_ERROR_BAD_MAGIC;
    return reader->error;
  }
  reader->little_endian = little_magic;

  if (read_u16(data + 4, reader->little_endian) != 2)
  {
    reader->error = PCAP_ERROR_VERSION;
    return reader->error;
  }
  reader->snaplen = read_u32(data + 16, reader->little_endian);
  if (read_u32(data + 20, reader->little_endian) != 1)
  {
    reader->error = PCAP_ERROR_LINK_TYPE;
    return reader->error;
  }
  reader->offset = 24;
  return PCAP_ERROR_NONE;
}

PcapNextResult pcap_reader_next(PcapReader *reader, PcapRecord *record)
{
  if (reader == NULL || record == NULL || reader->data == NULL)
  {
    if (reader != NULL)
    {
      reader->error = PCAP_ERROR_INVALID_INPUT;
    }
    return PCAP_NEXT_ERROR;
  }
  if (reader->error != PCAP_ERROR_NONE)
  {
    return PCAP_NEXT_ERROR;
  }

  if (reader->offset == reader->length)
  {
    return PCAP_NEXT_EOF;
  }
  if (reader->offset > reader->length || reader->length - reader->offset < 16)
  {
    reader->error = PCAP_ERROR_RECORD_HEADER;
    return PCAP_NEXT_ERROR;
  }

  const uint8_t *header = reader->data + reader->offset;
  const uint32_t captured_length = read_u32(header + 8, reader->little_endian);
  const uint32_t original_length = read_u32(header + 12, reader->little_endian);
  if (captured_length > original_length)
  {
    reader->error = PCAP_ERROR_CAPTURED_LENGTH;
    return PCAP_NEXT_ERROR;
  }

  const size_t data_offset = reader->offset + 16;
  if ((size_t) captured_length > reader->length - data_offset)
  {
    reader->error = PCAP_ERROR_RECORD_DATA;
    return PCAP_NEXT_ERROR;
  }

  record->timestamp_seconds = read_u32(header, reader->little_endian);
  record->timestamp_microseconds = read_u32(header + 4, reader->little_endian);
  record->captured_length = captured_length;
  record->original_length = original_length;
  record->frame = reader->data + data_offset;
  record->number = reader->records_read + 1;
  reader->offset = data_offset + (size_t) captured_length;
  reader->records_read++;
  return PCAP_NEXT_RECORD;
}
