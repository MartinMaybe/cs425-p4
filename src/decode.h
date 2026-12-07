#ifndef DECODE_H
#define DECODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

int report_capture(const uint8_t *data, size_t length, bool summary_only,
                   FILE *output, FILE *errors);

#ifdef TEST
void decode_test_fail_next_flow_allocation(void);
void decode_test_overflow_next_flow_capacity(void);
const char *decode_test_pcap_error_message(int error);
#endif

#endif
