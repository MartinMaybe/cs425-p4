#include <stdlib.h>
#include <stdio.h>
#include "harness/unity.h"
#include "../src/lab.h"
#include "../src/headers.h"
#include "../src/pcap.h"


void setUp(void) {
  printf("Setting up tests...\n");
}

void tearDown(void) {
  printf("Tearing down tests...\n");
}

void test_get_greeting(void) {
  char *greeting = get_greeting("Alice");
  TEST_ASSERT_NOT_NULL(greeting);
  TEST_ASSERT_EQUAL_STRING("Hello, Alice!", greeting);
  free(greeting); // Free the allocated memory for the greeting

  greeting = get_greeting(NULL);
  TEST_ASSERT_NULL(greeting);

  greeting = get_greeting("");
  TEST_ASSERT_NOT_NULL(greeting);
  TEST_ASSERT_EQUAL_STRING("Hello, !", greeting);
  free(greeting);
}

static void write_u16_le(uint8_t *data, uint16_t value)
{
  data[0] = (uint8_t) value;
  data[1] = (uint8_t) (value >> 8);
}

static void write_u32_le(uint8_t *data, uint32_t value)
{
  data[0] = (uint8_t) value;
  data[1] = (uint8_t) (value >> 8);
  data[2] = (uint8_t) (value >> 16);
  data[3] = (uint8_t) (value >> 24);
}

static void make_pcap_header(uint8_t *data, bool little_endian)
{
  const uint8_t little_magic[] = {0xd4, 0xc3, 0xb2, 0xa1};
  const uint8_t big_magic[] = {0xa1, 0xb2, 0xc3, 0xd4};
  const uint8_t *magic = little_endian ? little_magic : big_magic;
  for (size_t i = 0; i < 4; i++)
  {
    data[i] = magic[i];
  }
  if (little_endian)
  {
    write_u16_le(data + 4, 2);
    write_u16_le(data + 6, 4);
    write_u32_le(data + 16, 65535);
    write_u32_le(data + 20, 1);
  }
  else
  {
    data[4] = 0;
    data[5] = 2;
    data[6] = 0;
    data[7] = 4;
    data[16] = 0;
    data[17] = 0;
    data[18] = 0xff;
    data[19] = 0xff;
    data[20] = 0;
    data[21] = 0;
    data[22] = 0;
    data[23] = 1;
  }
}

void test_pcap_reader_accepts_truncated_file_header(void)
{
  uint8_t bytes[7] = {0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4};
  PcapReader reader;
  TEST_ASSERT_EQUAL_INT(PCAP_ERROR_TOO_SHORT, pcap_reader_init(&reader, bytes, sizeof(bytes)));
}

void test_pcap_reader_identifies_pcapng(void)
{
  const uint8_t bytes[] = {0x0a, 0x0d, 0x0d, 0x0a};
  PcapReader reader;
  TEST_ASSERT_EQUAL_INT(PCAP_ERROR_PCAPNG, pcap_reader_init(&reader, bytes, sizeof(bytes)));
}

void test_pcap_reader_reads_little_endian_record(void)
{
  uint8_t bytes[42] = {0};
  make_pcap_header(bytes, true);
  write_u32_le(bytes + 24, 123);
  write_u32_le(bytes + 28, 456);
  write_u32_le(bytes + 32, 2);
  write_u32_le(bytes + 36, 2);
  bytes[40] = 0xaa;
  bytes[41] = 0xbb;

  PcapReader reader;
  PcapRecord record;
  TEST_ASSERT_EQUAL_INT(PCAP_ERROR_NONE, pcap_reader_init(&reader, bytes, sizeof(bytes)));
  TEST_ASSERT_EQUAL_INT(PCAP_NEXT_RECORD, pcap_reader_next(&reader, &record));
  TEST_ASSERT_EQUAL_UINT32(123, record.timestamp_seconds);
  TEST_ASSERT_EQUAL_UINT32(456, record.timestamp_microseconds);
  TEST_ASSERT_EQUAL_UINT32(2, record.captured_length);
  TEST_ASSERT_EQUAL_UINT32(2, record.original_length);
  TEST_ASSERT_EQUAL_INT(1, (int) record.number);
  TEST_ASSERT_EQUAL_HEX8(0xaa, record.frame[0]);
  TEST_ASSERT_EQUAL_HEX8(0xbb, record.frame[1]);
  TEST_ASSERT_EQUAL_INT(PCAP_NEXT_EOF, pcap_reader_next(&reader, &record));
}

void test_pcap_reader_reads_big_endian_record(void)
{
  uint8_t bytes[41] = {0};
  make_pcap_header(bytes, false);
  bytes[24] = 0x01;
  bytes[25] = 0x02;
  bytes[26] = 0x03;
  bytes[27] = 0x04;
  bytes[32] = 0;
  bytes[33] = 0;
  bytes[34] = 0;
  bytes[35] = 1;
  bytes[36] = 0;
  bytes[37] = 0;
  bytes[38] = 0;
  bytes[39] = 1;
  bytes[40] = 0x5a;

  PcapReader reader;
  PcapRecord record;
  TEST_ASSERT_EQUAL_INT(PCAP_ERROR_NONE, pcap_reader_init(&reader, bytes, sizeof(bytes)));
  TEST_ASSERT_EQUAL_INT(PCAP_NEXT_RECORD, pcap_reader_next(&reader, &record));
  TEST_ASSERT_EQUAL_UINT32(UINT32_C(0x01020304), record.timestamp_seconds);
  TEST_ASSERT_EQUAL_UINT32(1, record.captured_length);
  TEST_ASSERT_EQUAL_HEX8(0x5a, record.frame[0]);
}

void test_pcap_reader_reports_invalid_record_lengths(void)
{
  uint8_t bytes[41] = {0};
  make_pcap_header(bytes, true);
  write_u32_le(bytes + 32, 2);
  write_u32_le(bytes + 36, 1);

  PcapReader reader;
  PcapRecord record;
  TEST_ASSERT_EQUAL_INT(PCAP_ERROR_NONE, pcap_reader_init(&reader, bytes, sizeof(bytes)));
  TEST_ASSERT_EQUAL_INT(PCAP_NEXT_ERROR, pcap_reader_next(&reader, &record));
  TEST_ASSERT_EQUAL_INT(PCAP_ERROR_CAPTURED_LENGTH, reader.error);

  write_u32_le(bytes + 32, 2);
  write_u32_le(bytes + 36, 3);
  TEST_ASSERT_EQUAL_INT(PCAP_ERROR_NONE, pcap_reader_init(&reader, bytes, sizeof(bytes)));
  TEST_ASSERT_EQUAL_INT(PCAP_NEXT_ERROR, pcap_reader_next(&reader, &record));
  TEST_ASSERT_EQUAL_INT(PCAP_ERROR_RECORD_DATA, reader.error);

  TEST_ASSERT_EQUAL_INT(PCAP_ERROR_NONE, pcap_reader_init(&reader, bytes, 24 + 15));
  TEST_ASSERT_EQUAL_INT(PCAP_NEXT_ERROR, pcap_reader_next(&reader, &record));
  TEST_ASSERT_EQUAL_INT(PCAP_ERROR_RECORD_HEADER, reader.error);
}

void test_ethernet_header_parser(void)
{
  const uint8_t bytes[] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0x08, 0x00
  };
  EthernetHeader header;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_TOO_SHORT,
                        parse_ethernet_header(bytes, sizeof(bytes) - 1, &header));
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_OK,
                        parse_ethernet_header(bytes, sizeof(bytes), &header));
  TEST_ASSERT_EQUAL_HEX8(0x00, header.destination[0]);
  TEST_ASSERT_EQUAL_HEX8(0x55, header.destination[5]);
  TEST_ASSERT_EQUAL_HEX8(0x66, header.source[0]);
  TEST_ASSERT_EQUAL_HEX8(0xbb, header.source[5]);
  TEST_ASSERT_EQUAL_HEX16(0x0800, header.type);
}

void test_arp_header_parser_checks_ipv4_ethernet_format(void)
{
  const uint8_t bytes[] = {
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 192, 168, 1, 2,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 192, 168, 1, 1
  };
  uint8_t malformed[sizeof(bytes)];
  for (size_t i = 0; i < sizeof(bytes); i++)
  {
    malformed[i] = bytes[i];
  }

  ArpHeader header;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_TOO_SHORT,
                        parse_arp_header(bytes, sizeof(bytes) - 1, &header));
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_OK,
                        parse_arp_header(bytes, sizeof(bytes), &header));
  TEST_ASSERT_EQUAL_UINT16(1, header.opcode);
  TEST_ASSERT_EQUAL_HEX8(0x55, header.sender_mac[5]);
  TEST_ASSERT_EQUAL_UINT8(192, header.sender_ip[0]);
  TEST_ASSERT_EQUAL_UINT8(1, header.target_ip[3]);

  malformed[4] = 5;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                        parse_arp_header(malformed, sizeof(malformed), &header));
}

void test_ipv4_header_parser_checks_header_lengths(void)
{
  uint8_t bytes[] = {
    0x45, 0x10, 0x00, 0x1c, 0x12, 0x34, 0x20, 0x00,
    64, 17, 0, 0, 192, 168, 1, 2, 8, 8, 8, 8,
    0xaa, 0xbb, 0xcc, 0xdd
  };
  Ipv4Header header;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_TOO_SHORT,
                        parse_ipv4_header(bytes, 19, &header));
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_OK,
                        parse_ipv4_header(bytes, sizeof(bytes), &header));
  TEST_ASSERT_EQUAL_UINT8(4, header.version);
  TEST_ASSERT_EQUAL_UINT8(20, header.header_length);
  TEST_ASSERT_EQUAL_UINT16(28, header.total_length);
  TEST_ASSERT_EQUAL_UINT8(17, header.protocol);
  TEST_ASSERT_EQUAL_UINT8(192, header.source[0]);
  TEST_ASSERT_EQUAL_UINT8(8, header.destination[0]);

  bytes[0] = 0x65;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                        parse_ipv4_header(bytes, sizeof(bytes), &header));
  bytes[0] = 0x44;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                        parse_ipv4_header(bytes, sizeof(bytes), &header));
  bytes[0] = 0x46;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                        parse_ipv4_header(bytes, 20, &header));
  bytes[0] = 0x45;
  bytes[2] = 0;
  bytes[3] = 19;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                        parse_ipv4_header(bytes, sizeof(bytes), &header));
}

void test_internet_checksum_handles_odd_length(void)
{
  const uint8_t bytes[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6};
  TEST_ASSERT_EQUAL_HEX16(0x2304, internet_checksum(bytes, sizeof(bytes)));
  TEST_ASSERT_EQUAL_HEX16(0xffff, internet_checksum(NULL, 0));
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_get_greeting);
  RUN_TEST(test_pcap_reader_accepts_truncated_file_header);
  RUN_TEST(test_pcap_reader_identifies_pcapng);
  RUN_TEST(test_pcap_reader_reads_little_endian_record);
  RUN_TEST(test_pcap_reader_reads_big_endian_record);
  RUN_TEST(test_pcap_reader_reports_invalid_record_lengths);
  RUN_TEST(test_ethernet_header_parser);
  RUN_TEST(test_arp_header_parser_checks_ipv4_ethernet_format);
  RUN_TEST(test_ipv4_header_parser_checks_header_lengths);
  RUN_TEST(test_internet_checksum_handles_odd_length);
  return UNITY_END();
}
