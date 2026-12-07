#include "decode.h"

#include "headers.h"
#include "pcap.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

typedef struct
{
  uint8_t protocol;
  uint8_t address_a[4];
  uint8_t address_b[4];
  uint16_t port_a;
  uint16_t port_b;
  uint64_t packets;
  uint64_t bytes;
} Flow;

typedef struct
{
  Flow *items;
  size_t count;
  size_t capacity;
} FlowTable;

#ifdef TEST
static bool fail_next_flow_allocation;
static bool overflow_next_flow_capacity;

void decode_test_fail_next_flow_allocation(void)
{
  fail_next_flow_allocation = true;
}

void decode_test_overflow_next_flow_capacity(void)
{
  overflow_next_flow_capacity = true;
}
#endif

static int format_line(char *line, size_t length, const char *format, ...)
  __attribute__((format(printf, 3, 4)));

static int format_line(char *line, size_t length, const char *format, ...)
{
  va_list arguments;
  va_start(arguments, format);
  const int written = vsnprintf(line, length, format, arguments);
  va_end(arguments);
  return written >= 0 && (size_t) written < length ? 1 : 0;
}

static int update_flow(FlowTable *flows, uint8_t protocol,
                       const uint8_t source[4], uint16_t source_port,
                       const uint8_t destination[4], uint16_t destination_port,
                       uint32_t original_length)
{
  for (size_t i = 0; i < flows->count; i++)
  {
    Flow *flow = &flows->items[i];
    if (flow->protocol == protocol
        && ((flow->port_a == source_port && flow->port_b == destination_port
             && memcmp(flow->address_a, source, 4) == 0
             && memcmp(flow->address_b, destination, 4) == 0)
            || (flow->port_a == destination_port && flow->port_b == source_port
                && memcmp(flow->address_a, destination, 4) == 0
                && memcmp(flow->address_b, source, 4) == 0)))
    {
      flow->packets++;
      flow->bytes += original_length;
      return 1;
    }
  }

#ifdef TEST
  if (overflow_next_flow_capacity)
  {
    flows->count = SIZE_MAX;
    flows->capacity = SIZE_MAX;
    overflow_next_flow_capacity = false;
  }
#endif

  if (flows->count == flows->capacity)
  {
    const size_t new_capacity = flows->capacity == 0 ? 8 : flows->capacity * 2;
    if (new_capacity < flows->capacity || new_capacity > SIZE_MAX / sizeof(*flows->items))
    {
      return 0;
    }
    Flow *new_items;
#ifdef TEST
    if (fail_next_flow_allocation)
    {
      fail_next_flow_allocation = false;
      new_items = NULL;
    }
    else
#endif
    {
      new_items = realloc(flows->items, new_capacity * sizeof(*flows->items));
    }
    if (new_items == NULL)
    {
      return 0;
    }
    flows->items = new_items;
    flows->capacity = new_capacity;
  }

  Flow *flow = &flows->items[flows->count++];
  flow->protocol = protocol;
  memcpy(flow->address_a, source, 4);
  memcpy(flow->address_b, destination, 4);
  flow->port_a = source_port;
  flow->port_b = destination_port;
  flow->packets = 1;
  flow->bytes = original_length;
  return 1;
}

static int decode_frame(const PcapRecord *record, FlowTable *flows,
                        char *line, size_t line_length)
{
  EthernetHeader ethernet;
  if (parse_ethernet_header(record->frame, record->captured_length, &ethernet) != HEADER_PARSE_OK)
  {
    return format_line(line, line_length, "malformed Ethernet");
  }

  if (ethernet.type == UINT16_C(0x0806))
  {
    ArpHeader arp;
    if (parse_arp_header(record->frame + 14, (size_t) record->captured_length - 14, &arp)
        != HEADER_PARSE_OK)
    {
      return format_line(line, line_length, "malformed ARP");
    }

    char sender_ip[16];
    char target_ip[16];
    char sender_mac[18];
    (void) format_ipv4_address(arp.sender_ip, sender_ip, sizeof(sender_ip));
    (void) format_ipv4_address(arp.target_ip, target_ip, sizeof(target_ip));
    (void) format_mac_address(arp.sender_mac, sender_mac, sizeof(sender_mac));
    if (arp.opcode == 1)
    {
      return format_line(line, line_length, "ARP request who-has %s tell %s",
                         target_ip, sender_ip);
    }
    if (arp.opcode == 2)
    {
      return format_line(line, line_length, "ARP reply %s is-at %s",
                         sender_ip, sender_mac);
    }
    return format_line(line, line_length, "ARP op=%u", (unsigned int) arp.opcode);
  }

  if (ethernet.type != UINT16_C(0x0800))
  {
    return format_line(line, line_length, "Ethernet type=0x%04x", (unsigned int) ethernet.type);
  }

  const size_t captured_ip_length = (size_t) record->captured_length - 14;
  Ipv4Header ip;
  if (parse_ipv4_header(record->frame + 14, captured_ip_length, &ip) != HEADER_PARSE_OK)
  {
    return format_line(line, line_length, "malformed IPv4");
  }

  char source_ip[16];
  char destination_ip[16];
  (void) format_ipv4_address(ip.source, source_ip, sizeof(source_ip));
  (void) format_ipv4_address(ip.destination, destination_ip, sizeof(destination_ip));

  const size_t ip_header_length = ip.header_length;
  const size_t ip_payload_length = (size_t) ip.total_length - ip_header_length;
  if ((size_t) ip.total_length > captured_ip_length
      && record->captured_length >= record->original_length)
  {
    return format_line(line, line_length, "malformed IPv4");
  }
  if (internet_checksum(record->frame + 14, ip_header_length) != 0)
  {
    return format_line(line, line_length, "IPv4 %s > %s proto=%u bad-header-cksum",
                       source_ip, destination_ip, (unsigned int) ip.protocol);
  }
  if ((ip.flags_and_fragment_offset & UINT16_C(0x2000)) != 0
      || (ip.flags_and_fragment_offset & UINT16_C(0x1fff)) != 0)
  {
    return format_line(line, line_length, "IPv4 %s > %s proto=%u fragment",
                       source_ip, destination_ip, (unsigned int) ip.protocol);
  }
  if (ip.protocol != 6 && ip.protocol != 17)
  {
    return format_line(line, line_length, "IPv4 %s > %s proto=%u",
                       source_ip, destination_ip, (unsigned int) ip.protocol);
  }

  const size_t captured_payload_length = captured_ip_length > ip_header_length
    ? captured_ip_length - ip_header_length : 0;
  const size_t available_payload_length = captured_payload_length < ip_payload_length
    ? captured_payload_length : ip_payload_length;
  const uint8_t *transport = record->frame + 14 + ip_header_length;

  if (ip.protocol == 6)
  {
    TcpHeader tcp;
    if (parse_tcp_header(transport, available_payload_length, &tcp) != HEADER_PARSE_OK)
    {
      return format_line(line, line_length, "malformed TCP");
    }

    const size_t tcp_payload_length = ip_payload_length - tcp.header_length;
    const int checksum_valid = available_payload_length == ip_payload_length
      ? ipv4_transport_checksum_valid(ip.source, ip.destination, ip.protocol,
                                      transport, ip_payload_length)
      : -1;
    char flags[9];
    (void) format_tcp_flags(tcp.flags, flags, sizeof(flags));
    if (update_flow(flows, ip.protocol, ip.source, tcp.source_port,
                    ip.destination, tcp.destination_port, record->original_length) == 0)
    {
      return 0;
    }

    const char *checksum = checksum_valid < 0 ? "partial"
      : checksum_valid != 0 ? "ok" : "bad";
    return format_line(line, line_length,
                       "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32
                       " win=%u len=%zu cksum=%s",
                       source_ip, (unsigned int) tcp.source_port,
                       destination_ip, (unsigned int) tcp.destination_port,
                       flags, tcp.sequence, tcp.acknowledgment,
                       (unsigned int) tcp.window, tcp_payload_length, checksum);
  }

  UdpHeader udp;
  if (parse_udp_header(transport, available_payload_length, ip_payload_length, &udp)
      != HEADER_PARSE_OK)
  {
    return format_line(line, line_length, "malformed UDP");
  }

  const int checksum_valid = udp.checksum == 0 ? 0
    : available_payload_length >= udp.length
      ? ipv4_transport_checksum_valid(ip.source, ip.destination, ip.protocol,
                                      transport, udp.length)
      : -1;
  if (update_flow(flows, ip.protocol, ip.source, udp.source_port,
                  ip.destination, udp.destination_port, record->original_length) == 0)
  {
    return 0;
  }

  const char *checksum = udp.checksum == 0 ? "none"
    : checksum_valid < 0 ? "partial"
    : checksum_valid != 0 ? "ok" : "bad";
  return format_line(line, line_length,
                     "UDP %s:%u > %s:%u len=%u cksum=%s",
                     source_ip, (unsigned int) udp.source_port,
                     destination_ip, (unsigned int) udp.destination_port,
                     (unsigned int) udp.length - 8, checksum);
}

static const char *pcap_error_message(PcapError error)
{
  switch (error)
  {
    case PCAP_ERROR_INVALID_INPUT: return "invalid input";
    case PCAP_ERROR_TOO_SHORT: return "file is shorter than the pcap header";
    case PCAP_ERROR_PCAPNG: return "input is pcapng, not pcap";
    case PCAP_ERROR_BAD_MAGIC: return "invalid pcap magic number";
    case PCAP_ERROR_VERSION: return "unsupported pcap version";
    case PCAP_ERROR_LINK_TYPE: return "pcap link type is not Ethernet";
    case PCAP_ERROR_RECORD_HEADER: return "truncated record header";
    case PCAP_ERROR_RECORD_DATA: return "truncated record data";
    case PCAP_ERROR_CAPTURED_LENGTH: return "captured length exceeds original length";
    case PCAP_ERROR_NONE: break;
  }
  return "unknown pcap error";
}

#ifdef TEST
const char *decode_test_pcap_error_message(int error)
{
  return pcap_error_message((PcapError) error);
}
#endif

static int print_flow(FILE *output, const Flow *flow)
{
  char address_a[16];
  char address_b[16];
  (void) format_ipv4_address(flow->address_a, address_a, sizeof(address_a));
  (void) format_ipv4_address(flow->address_b, address_b, sizeof(address_b));
  const char *protocol = flow->protocol == 6 ? "TCP" : "UDP";
  return fprintf(output, "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",
                 protocol, address_a, (unsigned int) flow->port_a,
                 address_b, (unsigned int) flow->port_b,
                 flow->packets, flow->bytes) >= 0;
}

int report_capture(const uint8_t *data, size_t length, bool summary_only,
                   FILE *output, FILE *errors)
{
  if (output == NULL || errors == NULL)
  {
    return 2;
  }

  PcapReader reader;
  const PcapError init_error = pcap_reader_init(&reader, data, length);
  if (init_error != PCAP_ERROR_NONE)
  {
    (void) fprintf(errors, "pcap error: %s\n", pcap_error_message(init_error));
    return 2;
  }

  FlowTable flows = {NULL, 0, 0};
  uint32_t first_seconds = 0;
  uint32_t first_microseconds = 0;
  bool have_first_timestamp = false;
  PcapRecord record;
  PcapNextResult next_result;
  while ((next_result = pcap_reader_next(&reader, &record)) == PCAP_NEXT_RECORD)
  {
    if (!have_first_timestamp)
    {
      first_seconds = record.timestamp_seconds;
      first_microseconds = record.timestamp_microseconds;
      have_first_timestamp = true;
    }
    const double elapsed = (double) record.timestamp_seconds - (double) first_seconds
      + ((double) record.timestamp_microseconds - (double) first_microseconds) / 1000000.0;

    if (!summary_only)
    {
      char line[256];
      if (decode_frame(&record, &flows, line, sizeof(line)) == 0
          || fprintf(output, "%zu %.6f %s\n", record.number, elapsed, line) < 0)
      {
        free(flows.items);
        (void) fprintf(errors, "output error at frame %zu\n", record.number);
        return 2;
      }
    }
    else
    {
      char ignored_line[256];
      if (decode_frame(&record, &flows, ignored_line, sizeof(ignored_line)) == 0)
      {
        free(flows.items);
        (void) fprintf(errors, "decode error at frame %zu\n", record.number);
        return 2;
      }
    }
  }

  if (next_result == PCAP_NEXT_ERROR)
  {
    (void) fprintf(errors, "pcap error at frame %zu: %s\n",
                   reader.records_read + 1, pcap_error_message(reader.error));
    free(flows.items);
    return 2;
  }
  if (!summary_only && fputc('\n', output) == EOF)
  {
    free(flows.items);
    (void) fprintf(errors, "output error\n");
    return 2;
  }
  for (size_t i = 0; i < flows.count; i++)
  {
    if (print_flow(output, &flows.items[i]) == 0)
    {
      free(flows.items);
      (void) fprintf(errors, "output error\n");
      return 2;
    }
  }
  free(flows.items);
  return 0;
}
