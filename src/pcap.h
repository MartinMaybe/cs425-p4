#ifndef PCAP_H
#define PCAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum
{
  PCAP_ERROR_NONE,
  PCAP_ERROR_INVALID_INPUT,
  PCAP_ERROR_TOO_SHORT,
  PCAP_ERROR_PCAPNG,
  PCAP_ERROR_BAD_MAGIC,
  PCAP_ERROR_VERSION,
  PCAP_ERROR_LINK_TYPE,
  PCAP_ERROR_RECORD_HEADER,
  PCAP_ERROR_RECORD_DATA,
  PCAP_ERROR_CAPTURED_LENGTH
} PcapError;

typedef enum
{
  PCAP_NEXT_RECORD,
  PCAP_NEXT_EOF,
  PCAP_NEXT_ERROR
} PcapNextResult;

typedef struct
{
  const uint8_t *data;
  size_t length;
  size_t offset;
  uint32_t snaplen;
  size_t records_read;
  bool little_endian;
  PcapError error;
} PcapReader;

typedef struct
{
  uint32_t timestamp_seconds;
  uint32_t timestamp_microseconds;
  uint32_t captured_length;
  uint32_t original_length;
  const uint8_t *frame;
  size_t number;
} PcapRecord;

PcapError pcap_reader_init(PcapReader *reader, const uint8_t *data, size_t length);
PcapNextResult pcap_reader_next(PcapReader *reader, PcapRecord *record);

#endif
