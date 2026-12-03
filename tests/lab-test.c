#include <stdlib.h>
#include <stdio.h>
#include "harness/unity.h"
#include "../src/lab.h"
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

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_get_greeting);
  RUN_TEST(test_pcap_reader_accepts_truncated_file_header);
  RUN_TEST(test_pcap_reader_identifies_pcapng);
  RUN_TEST(test_pcap_reader_reads_little_endian_record);
  RUN_TEST(test_pcap_reader_reads_big_endian_record);
  RUN_TEST(test_pcap_reader_reports_invalid_record_lengths);
  return UNITY_END();
}
