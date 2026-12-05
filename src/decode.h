#ifndef DECODE_H
#define DECODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

int report_capture(const uint8_t *data, size_t length, bool summary_only,
                   FILE *output, FILE *errors);

#endif
