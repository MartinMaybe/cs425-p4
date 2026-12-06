#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"
#include "../src/headers.h"
#include "../src/decode.h"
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

void test_arp_header_parser_rejects_each_invalid_format_field(void)
{
  const uint8_t valid[] = {
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 192, 168, 1, 2,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 192, 168, 1, 1
  };
  const size_t invalid_offsets[] = {1, 3, 4, 5};
  const uint8_t invalid_values[] = {0, 1, 5, 5};
  ArpHeader header;
  for (size_t i = 0; i < sizeof(invalid_offsets) / sizeof(invalid_offsets[0]); i++)
  {
    uint8_t bytes[sizeof(valid)];
    memcpy(bytes, valid, sizeof(valid));
    bytes[invalid_offsets[i]] = invalid_values[i];
    TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                          parse_arp_header(bytes, sizeof(bytes), &header));
  }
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

void test_ipv4_header_parser_rejects_each_malformed_header_case(void)
{
  const uint8_t valid[] = {
    0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0,
    10, 0, 0, 1, 10, 0, 0, 2
  };
  Ipv4Header header;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_TOO_SHORT, parse_ipv4_header(valid, 19, &header));

  uint8_t bytes[sizeof(valid)];
  memcpy(bytes, valid, sizeof(valid));
  bytes[0] = 0x65;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID, parse_ipv4_header(bytes, sizeof(bytes), &header));

  memcpy(bytes, valid, sizeof(valid));
  bytes[0] = 0x44;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID, parse_ipv4_header(bytes, sizeof(bytes), &header));

  memcpy(bytes, valid, sizeof(valid));
  bytes[0] = 0x46;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID, parse_ipv4_header(bytes, sizeof(bytes), &header));

  memcpy(bytes, valid, sizeof(valid));
  bytes[2] = 0;
  bytes[3] = 19;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID, parse_ipv4_header(bytes, sizeof(bytes), &header));
}

void test_internet_checksum_handles_odd_length(void)
{
  const uint8_t bytes[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6};
  TEST_ASSERT_EQUAL_HEX16(0x2304, internet_checksum(bytes, sizeof(bytes)));
  TEST_ASSERT_EQUAL_HEX16(0xffff, internet_checksum(NULL, 0));

  const uint8_t multiple_carries[] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
  };
  TEST_ASSERT_EQUAL_HEX16(0, internet_checksum(multiple_carries, sizeof(multiple_carries)));
}

void test_tcp_header_parser_checks_data_offset(void)
{
  uint8_t bytes[] = {
    0xc0, 0x00, 0x00, 0x50, 0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0x07, 0x08, 0x50, 0x12, 0x12, 0x34,
    0xab, 0xcd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00
  };
  TcpHeader header;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_TOO_SHORT,
                        parse_tcp_header(bytes, 19, &header));
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_OK,
                        parse_tcp_header(bytes, sizeof(bytes), &header));
  TEST_ASSERT_EQUAL_UINT16(49152, header.source_port);
  TEST_ASSERT_EQUAL_UINT16(80, header.destination_port);
  TEST_ASSERT_EQUAL_UINT32(UINT32_C(0x01020304), header.sequence);
  TEST_ASSERT_EQUAL_UINT32(UINT32_C(0x05060708), header.acknowledgment);
  TEST_ASSERT_EQUAL_UINT8(20, header.header_length);
  TEST_ASSERT_EQUAL_HEX8(0x12, header.flags);
  TEST_ASSERT_EQUAL_UINT16(0x1234, header.window);
  TEST_ASSERT_EQUAL_UINT16(0xabcd, header.checksum);

  bytes[12] = 0x40;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                        parse_tcp_header(bytes, sizeof(bytes), &header));
  bytes[12] = 0x60;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                        parse_tcp_header(bytes, 20, &header));
}

void test_tcp_header_parser_rejects_each_malformed_header_case(void)
{
  uint8_t valid[24] = {0};
  valid[12] = 0x50;
  TcpHeader header;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_TOO_SHORT, parse_tcp_header(valid, 19, &header));

  uint8_t bytes[sizeof(valid)];
  memcpy(bytes, valid, sizeof(valid));
  bytes[12] = 0x40;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID, parse_tcp_header(bytes, sizeof(bytes), &header));

  memcpy(bytes, valid, sizeof(valid));
  bytes[12] = 0x60;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID, parse_tcp_header(bytes, 20, &header));
}

void test_udp_header_parser_checks_lengths(void)
{
  const uint8_t bytes[] = {0x13, 0x88, 0x00, 0x35, 0x00, 0x0c, 0x12, 0x34,
                           0xaa, 0xbb, 0xcc, 0xdd};
  UdpHeader header;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_TOO_SHORT,
                        parse_udp_header(bytes, 7, sizeof(bytes), &header));
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_OK,
                        parse_udp_header(bytes, sizeof(bytes), sizeof(bytes), &header));
  TEST_ASSERT_EQUAL_UINT16(5000, header.source_port);
  TEST_ASSERT_EQUAL_UINT16(53, header.destination_port);
  TEST_ASSERT_EQUAL_UINT16(12, header.length);
  TEST_ASSERT_EQUAL_UINT16(0x1234, header.checksum);

  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                        parse_udp_header(bytes, sizeof(bytes), 11, &header));
  uint8_t malformed[sizeof(bytes)];
  for (size_t i = 0; i < sizeof(bytes); i++)
  {
    malformed[i] = bytes[i];
  }
  malformed[4] = 0;
  malformed[5] = 7;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                        parse_udp_header(malformed, sizeof(malformed), sizeof(malformed), &header));
}

void test_udp_header_parser_rejects_each_malformed_header_case(void)
{
  const uint8_t valid[] = {0, 1, 0, 2, 0, 8, 0, 1};
  UdpHeader header;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_TOO_SHORT,
                        parse_udp_header(valid, 7, sizeof(valid), &header));

  uint8_t bytes[sizeof(valid)];
  memcpy(bytes, valid, sizeof(valid));
  bytes[4] = 0;
  bytes[5] = 7;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                        parse_udp_header(bytes, sizeof(bytes), sizeof(bytes), &header));

  memcpy(bytes, valid, sizeof(valid));
  bytes[4] = 0;
  bytes[5] = 9;
  TEST_ASSERT_EQUAL_INT(HEADER_PARSE_INVALID,
                        parse_udp_header(bytes, sizeof(bytes), sizeof(bytes), &header));
}

void test_ipv4_transport_checksum_and_formatters(void)
{
  const uint8_t source[] = {192, 168, 1, 2};
  const uint8_t destination[] = {8, 8, 8, 8};
  uint8_t packet[] = {
    192, 168, 1, 2, 8, 8, 8, 8, 0, 17, 0, 8,
    0x13, 0x88, 0x00, 0x35, 0x00, 0x08, 0, 0
  };
  uint8_t segment[] = {0x13, 0x88, 0x00, 0x35, 0x00, 0x08, 0, 0};
  const uint16_t checksum = internet_checksum(packet, sizeof(packet));
  segment[6] = (uint8_t) (checksum >> 8);
  segment[7] = (uint8_t) checksum;
  TEST_ASSERT_EQUAL_INT(1, ipv4_transport_checksum_valid(source, destination, 17,
                                                          segment, sizeof(segment)));
  segment[7] ^= 0x01;
  TEST_ASSERT_EQUAL_INT(0, ipv4_transport_checksum_valid(source, destination, 17,
                                                          segment, sizeof(segment)));

  char formatted[32];
  TEST_ASSERT_EQUAL_INT(1, format_ipv4_address(source, formatted, sizeof(formatted)));
  TEST_ASSERT_EQUAL_STRING("192.168.1.2", formatted);
  const uint8_t mac[] = {0x00, 0x11, 0x22, 0xaa, 0xbb, 0xff};
  TEST_ASSERT_EQUAL_INT(1, format_mac_address(mac, formatted, sizeof(formatted)));
  TEST_ASSERT_EQUAL_STRING("00:11:22:aa:bb:ff", formatted);
  TEST_ASSERT_EQUAL_INT(0, format_mac_address(mac, formatted, 4));

  TEST_ASSERT_EQUAL_INT(1, format_tcp_flags(0x00, formatted, sizeof(formatted)));
  TEST_ASSERT_EQUAL_STRING("", formatted);
  TEST_ASSERT_EQUAL_INT(1, format_tcp_flags(0x9b, formatted, sizeof(formatted)));
  TEST_ASSERT_EQUAL_STRING("FSPW.", formatted);
  TEST_ASSERT_EQUAL_INT(0, format_tcp_flags(0xff, formatted, 4));
}

static void make_udp_frame(uint8_t *frame, bool reverse)
{
  const uint8_t source[] = {10, 1, 2, 3};
  const uint8_t destination[] = {8, 8, 8, 8};
  const uint8_t *ip_source = reverse ? destination : source;
  const uint8_t *ip_destination = reverse ? source : destination;
  for (size_t i = 0; i < 12; i++)
  {
    frame[i] = 0;
  }
  frame[12] = 0x08;
  frame[13] = 0x00;
  uint8_t *ip = frame + 14;
  ip[0] = 0x45;
  ip[1] = 0;
  ip[2] = 0;
  ip[3] = 28;
  ip[4] = 0;
  ip[5] = 1;
  ip[6] = 0;
  ip[7] = 0;
  ip[8] = 64;
  ip[9] = 17;
  ip[10] = 0;
  ip[11] = 0;
  for (size_t i = 0; i < 4; i++)
  {
    ip[12 + i] = ip_source[i];
    ip[16 + i] = ip_destination[i];
  }
  const uint16_t ip_checksum = internet_checksum(ip, 20);
  ip[10] = (uint8_t) (ip_checksum >> 8);
  ip[11] = (uint8_t) ip_checksum;

  uint8_t *udp = ip + 20;
  const uint16_t source_port = reverse ? 53 : 1234;
  const uint16_t destination_port = reverse ? 1234 : 53;
  udp[0] = (uint8_t) (source_port >> 8);
  udp[1] = (uint8_t) source_port;
  udp[2] = (uint8_t) (destination_port >> 8);
  udp[3] = (uint8_t) destination_port;
  udp[4] = 0;
  udp[5] = 8;
  udp[6] = 0;
  udp[7] = 0;
}

static void make_udp_capture(uint8_t *bytes)
{
  make_pcap_header(bytes, true);
  for (size_t i = 0; i < 2; i++)
  {
    uint8_t *record = bytes + 24 + i * 58;
    write_u32_le(record, 10);
    write_u32_le(record + 4, (uint32_t) (500 + i * 1000));
    write_u32_le(record + 8, 42);
    write_u32_le(record + 12, 42);
    make_udp_frame(record + 16, i != 0);
  }
}

static void write_u16_be(uint8_t *data, uint16_t value)
{
  data[0] = (uint8_t) (value >> 8);
  data[1] = (uint8_t) value;
}

static size_t make_udp_ipv4_frame(uint8_t *frame, size_t ip_header_length,
                                  uint16_t udp_length, uint16_t udp_checksum)
{
  memset(frame, 0, 60);
  frame[12] = 0x08;
  frame[13] = 0x00;

  uint8_t *ip = frame + 14;
  ip[0] = ip_header_length == 24 ? 0x46 : 0x45;
  write_u16_be(ip + 2, (uint16_t) (ip_header_length + udp_length));
  ip[4] = 0;
  ip[5] = 1;
  ip[8] = 64;
  ip[9] = 17;
  const uint8_t source[] = {10, 1, 2, 3};
  const uint8_t destination[] = {8, 8, 8, 8};
  memcpy(ip + 12, source, sizeof(source));
  memcpy(ip + 16, destination, sizeof(destination));
  const uint16_t ip_checksum = internet_checksum(ip, ip_header_length);
  write_u16_be(ip + 10, ip_checksum);

  uint8_t *udp = ip + ip_header_length;
  write_u16_be(udp, 1234);
  write_u16_be(udp + 2, 53);
  write_u16_be(udp + 4, udp_length);
  write_u16_be(udp + 6, udp_checksum);
  return 14 + ip_header_length + 8;
}

static size_t make_single_frame_capture(uint8_t *capture, const uint8_t *frame,
                                        size_t captured_length, uint32_t original_length)
{
  make_pcap_header(capture, true);
  write_u32_le(capture + 24, 10);
  write_u32_le(capture + 28, 500);
  write_u32_le(capture + 32, (uint32_t) captured_length);
  write_u32_le(capture + 36, original_length);
  memcpy(capture + 40, frame, captured_length);
  return 40 + captured_length;
}

static void read_stream(FILE *stream, char *buffer, size_t buffer_length)
{
  TEST_ASSERT_NOT_NULL(stream);
  TEST_ASSERT_TRUE(buffer_length > 0);
  TEST_ASSERT_EQUAL_INT(0, fflush(stream));
  TEST_ASSERT_EQUAL_INT(0, fseek(stream, 0, SEEK_SET));
  const size_t count = fread(buffer, 1, buffer_length - 1, stream);
  buffer[count] = '\0';
}

void test_report_capture_uses_ipv4_options_for_transport_offset(void)
{
  uint8_t frame[60];
  const size_t frame_length = make_udp_ipv4_frame(frame, 24, 8, 0);
  uint8_t capture[100];
  const size_t capture_length = make_single_frame_capture(capture, frame, frame_length,
                                                          (uint32_t) frame_length);
  FILE *output = tmpfile();
  FILE *errors = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_NOT_NULL(errors);
  TEST_ASSERT_EQUAL_INT(0, report_capture(capture, capture_length, false, output, errors));

  char result[512];
  read_stream(output, result, sizeof(result));
  TEST_ASSERT_EQUAL_STRING(
    "1 0.000000 UDP 10.1.2.3:1234 > 8.8.8.8:53 len=0 cksum=none\n"
    "\n"
    "UDP 10.1.2.3:1234 <> 8.8.8.8:53 packets=1 bytes=46\n",
    result);
  TEST_ASSERT_EQUAL_INT(0, fclose(output));
  TEST_ASSERT_EQUAL_INT(0, fclose(errors));
}

void test_report_capture_ignores_padding_and_accepts_snaplen_cutoff(void)
{
  uint8_t frame[60];
  (void) make_udp_ipv4_frame(frame, 20, 8, 0);
  uint8_t padded_capture[100];
  const size_t padded_length = make_single_frame_capture(padded_capture, frame, 60, 60);
  FILE *output = tmpfile();
  FILE *errors = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_NOT_NULL(errors);
  TEST_ASSERT_EQUAL_INT(0, report_capture(padded_capture, padded_length, false, output, errors));

  char result[512];
  read_stream(output, result, sizeof(result));
  TEST_ASSERT_EQUAL_STRING(
    "1 0.000000 UDP 10.1.2.3:1234 > 8.8.8.8:53 len=0 cksum=none\n"
    "\n"
    "UDP 10.1.2.3:1234 <> 8.8.8.8:53 packets=1 bytes=60\n",
    result);
  TEST_ASSERT_EQUAL_INT(0, fclose(output));

  const size_t truncated_frame_length = make_udp_ipv4_frame(frame, 20, 16, 0x1234);
  uint8_t snaplen_capture[100];
  const size_t snaplen_length = make_single_frame_capture(snaplen_capture, frame,
                                                          truncated_frame_length, 60);
  output = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_EQUAL_INT(0, report_capture(snaplen_capture, snaplen_length, false, output, errors));
  read_stream(output, result, sizeof(result));
  TEST_ASSERT_EQUAL_STRING(
    "1 0.000000 UDP 10.1.2.3:1234 > 8.8.8.8:53 len=8 cksum=partial\n"
    "\n"
    "UDP 10.1.2.3:1234 <> 8.8.8.8:53 packets=1 bytes=60\n",
    result);
  TEST_ASSERT_EQUAL_INT(0, fclose(output));
  TEST_ASSERT_EQUAL_INT(0, fclose(errors));
}

void test_report_capture_rejects_ipv4_length_past_uncropped_frame(void)
{
  uint8_t frame[60];
  const size_t frame_length = make_udp_ipv4_frame(frame, 20, 16, 0x1234);
  uint8_t capture[100];
  const size_t capture_length = make_single_frame_capture(capture, frame, frame_length,
                                                          (uint32_t) frame_length);
  FILE *output = tmpfile();
  FILE *errors = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_NOT_NULL(errors);
  TEST_ASSERT_EQUAL_INT(0, report_capture(capture, capture_length, false, output, errors));

  char result[256];
  read_stream(output, result, sizeof(result));
  TEST_ASSERT_EQUAL_STRING("1 0.000000 malformed IPv4\n\n", result);
  read_stream(errors, result, sizeof(result));
  TEST_ASSERT_EQUAL_STRING("", result);
  TEST_ASSERT_EQUAL_INT(0, fclose(output));
  TEST_ASSERT_EQUAL_INT(0, fclose(errors));
}

void test_report_capture_prints_frames_and_directionless_flow(void)
{
  uint8_t bytes[140] = {0};
  make_udp_capture(bytes);
  FILE *output = tmpfile();
  FILE *errors = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_NOT_NULL(errors);
  TEST_ASSERT_EQUAL_INT(0, report_capture(bytes, sizeof(bytes), false, output, errors));

  char result[512];
  read_stream(output, result, sizeof(result));
  TEST_ASSERT_EQUAL_STRING(
    "1 0.000000 UDP 10.1.2.3:1234 > 8.8.8.8:53 len=0 cksum=none\n"
    "2 0.001000 UDP 8.8.8.8:53 > 10.1.2.3:1234 len=0 cksum=none\n"
    "\n"
    "UDP 10.1.2.3:1234 <> 8.8.8.8:53 packets=2 bytes=84\n",
    result);
  read_stream(errors, result, sizeof(result));
  TEST_ASSERT_EQUAL_STRING("", result);
  TEST_ASSERT_EQUAL_INT(0, fclose(output));
  TEST_ASSERT_EQUAL_INT(0, fclose(errors));
}

void test_report_capture_summary_only_and_bad_record(void)
{
  uint8_t bytes[140] = {0};
  make_udp_capture(bytes);
  FILE *output = tmpfile();
  FILE *errors = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_NOT_NULL(errors);
  TEST_ASSERT_EQUAL_INT(0, report_capture(bytes, sizeof(bytes), true, output, errors));

  char result[256];
  read_stream(output, result, sizeof(result));
  TEST_ASSERT_EQUAL_STRING("UDP 10.1.2.3:1234 <> 8.8.8.8:53 packets=2 bytes=84\n", result);
  TEST_ASSERT_EQUAL_INT(0, fclose(output));

  output = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_EQUAL_INT(2, report_capture(bytes, sizeof(bytes) - 1, false, output, errors));
  read_stream(output, result, sizeof(result));
  TEST_ASSERT_EQUAL_STRING(
    "1 0.000000 UDP 10.1.2.3:1234 > 8.8.8.8:53 len=0 cksum=none\n",
    result);
  read_stream(errors, result, sizeof(result));
  TEST_ASSERT_EQUAL_STRING("pcap error at frame 2: truncated record data\n", result);
  TEST_ASSERT_EQUAL_INT(0, fclose(output));
  TEST_ASSERT_EQUAL_INT(0, fclose(errors));
}

static uint8_t *read_file_bytes(const char *path, size_t *length)
{
  FILE *file = fopen(path, "rb");
  TEST_ASSERT_NOT_NULL(file);
  TEST_ASSERT_EQUAL_INT(0, fseek(file, 0, SEEK_END));
  const long file_length = ftell(file);
  TEST_ASSERT_TRUE(file_length >= 0);
  TEST_ASSERT_EQUAL_INT(0, fseek(file, 0, SEEK_SET));
  uint8_t *bytes = malloc((size_t) file_length);
  TEST_ASSERT_NOT_NULL(bytes);
  TEST_ASSERT_EQUAL_UINT((size_t) file_length, fread(bytes, 1, (size_t) file_length, file));
  TEST_ASSERT_EQUAL_INT(0, fclose(file));
  *length = (size_t) file_length;
  return bytes;
}

void test_report_capture_matches_malformed_reference(void)
{
  size_t capture_length = 0;
  uint8_t *capture = read_file_bytes("p4-captures/malformed.pcap", &capture_length);
  TEST_ASSERT_NOT_NULL(capture);
  size_t expected_length = 0;
  uint8_t *expected = read_file_bytes("p4-captures/malformed.txt", &expected_length);
  TEST_ASSERT_NOT_NULL(expected);

  FILE *output = tmpfile();
  FILE *errors = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_NOT_NULL(errors);
  TEST_ASSERT_EQUAL_INT(0, report_capture(capture, capture_length, false, output, errors));

  char result[8192];
  read_stream(output, result, sizeof(result));
  TEST_ASSERT_EQUAL_STRING_LEN((const char *) expected, result, (int) expected_length);
  TEST_ASSERT_EQUAL_INT(0, fclose(output));
  TEST_ASSERT_EQUAL_INT(0, fclose(errors));
  free(expected);
  free(capture);
}

void test_report_capture_handles_supplied_capture_variants(void)
{
  size_t little_length = 0;
  uint8_t *little_capture = read_file_bytes("p4-captures/day-in-the-life.pcap", &little_length);
  TEST_ASSERT_NOT_NULL(little_capture);
  size_t big_length = 0;
  uint8_t *big_capture = read_file_bytes("p4-captures/day-in-the-life-be.pcap", &big_length);
  TEST_ASSERT_NOT_NULL(big_capture);

  FILE *output = tmpfile();
  FILE *errors = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_NOT_NULL(errors);
  TEST_ASSERT_EQUAL_INT(0, report_capture(little_capture, little_length, false, output, errors));
  char little_report[8192];
  read_stream(output, little_report, sizeof(little_report));
  TEST_ASSERT_EQUAL_INT(0, fclose(output));

  output = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_EQUAL_INT(0, report_capture(big_capture, big_length, false, output, errors));
  char big_report[8192];
  read_stream(output, big_report, sizeof(big_report));
  TEST_ASSERT_EQUAL_STRING(little_report, big_report);
  TEST_ASSERT_NOT_NULL(strstr(little_report,
                              "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=13 bytes=4403\n"));
  TEST_ASSERT_EQUAL_INT(0, fclose(output));
  free(big_capture);
  free(little_capture);

  size_t snaplen_length = 0;
  uint8_t *snaplen_capture = read_file_bytes("p4-captures/snaplen.pcap", &snaplen_length);
  TEST_ASSERT_NOT_NULL(snaplen_capture);
  output = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_EQUAL_INT(0, report_capture(snaplen_capture, snaplen_length, false, output, errors));
  char snaplen_report[8192];
  read_stream(output, snaplen_report, sizeof(snaplen_report));
  TEST_ASSERT_NOT_NULL(strstr(snaplen_report, "cksum=partial"));
  TEST_ASSERT_NOT_NULL(strstr(snaplen_report,
                              "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=13 bytes=4403\n"));
  TEST_ASSERT_EQUAL_INT(0, fclose(output));
  free(snaplen_capture);

  size_t truncated_length = 0;
  uint8_t *truncated_capture = read_file_bytes("p4-captures/truncated.pcap", &truncated_length);
  TEST_ASSERT_NOT_NULL(truncated_capture);
  output = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  TEST_ASSERT_EQUAL_INT(2, report_capture(truncated_capture, truncated_length, false, output, errors));
  char truncated_report[8192];
  read_stream(output, truncated_report, sizeof(truncated_report));
  TEST_ASSERT_NOT_NULL(strstr(truncated_report, "12 0.068512 TCP "));
  TEST_ASSERT_NULL(strstr(truncated_report, "13 "));
  TEST_ASSERT_NULL(strstr(truncated_report, "\n\n"));
  read_stream(errors, truncated_report, sizeof(truncated_report));
  TEST_ASSERT_EQUAL_STRING("pcap error at frame 13: truncated record data\n", truncated_report);
  TEST_ASSERT_EQUAL_INT(0, fclose(output));
  TEST_ASSERT_EQUAL_INT(0, fclose(errors));
  free(truncated_capture);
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
  RUN_TEST(test_arp_header_parser_rejects_each_invalid_format_field);
  RUN_TEST(test_ipv4_header_parser_checks_header_lengths);
  RUN_TEST(test_ipv4_header_parser_rejects_each_malformed_header_case);
  RUN_TEST(test_internet_checksum_handles_odd_length);
  RUN_TEST(test_tcp_header_parser_checks_data_offset);
  RUN_TEST(test_tcp_header_parser_rejects_each_malformed_header_case);
  RUN_TEST(test_udp_header_parser_checks_lengths);
  RUN_TEST(test_udp_header_parser_rejects_each_malformed_header_case);
  RUN_TEST(test_ipv4_transport_checksum_and_formatters);
  RUN_TEST(test_report_capture_uses_ipv4_options_for_transport_offset);
  RUN_TEST(test_report_capture_ignores_padding_and_accepts_snaplen_cutoff);
  RUN_TEST(test_report_capture_rejects_ipv4_length_past_uncropped_frame);
  RUN_TEST(test_report_capture_prints_frames_and_directionless_flow);
  RUN_TEST(test_report_capture_summary_only_and_bad_record);
  RUN_TEST(test_report_capture_matches_malformed_reference);
  RUN_TEST(test_report_capture_handles_supplied_capture_variants);
  return UNITY_END();
}
