#include "decode.h"

#include <getopt.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef TEST
#define main main_exclude
#endif

static void print_usage(FILE *stream)
{
  (void) fprintf(stream, "Usage: myapp [-s] <capture>\n\n"
                "  -s         print only the flow summary\n"
                "  <capture>  a pcap file of Ethernet frames\n");
}

static int read_capture(const char *path, uint8_t **data, size_t *length)
{
  FILE *file = fopen(path, "rb");
  if (file == NULL)
  {
    (void) fprintf(stderr, "cannot read %s\n", path);
    return 0;
  }

  size_t capacity = 4096;
  size_t used = 0;
  uint8_t *buffer = malloc(capacity);
  if (buffer == NULL)
  {
    (void) fprintf(stderr, "cannot allocate memory for capture\n");
    (void) fclose(file);
    return 0;
  }

  int success = 1;
  for (;;)
  {
    if (used == capacity)
    {
      if (capacity > SIZE_MAX / 2)
      {
        (void) fprintf(stderr, "capture file is too large\n");
        success = 0;
        break;
      }
      const size_t new_capacity = capacity * 2;
      uint8_t *new_buffer = realloc(buffer, new_capacity);
      if (new_buffer == NULL)
      {
        (void) fprintf(stderr, "cannot allocate memory for capture\n");
        success = 0;
        break;
      }
      buffer = new_buffer;
      capacity = new_capacity;
    }

    const size_t count = fread(buffer + used, 1, capacity - used, file);
    used += count;
    if (count == 0)
    {
      if (ferror(file) != 0)
      {
        (void) fprintf(stderr, "cannot read %s\n", path);
        success = 0;
      }
      break;
    }
  }

  if (fclose(file) != 0)
  {
    (void) fprintf(stderr, "cannot read %s\n", path);
    success = 0;
  }
  if (success == 0)
  {
    free(buffer);
    return 0;
  }

  *data = buffer;
  *length = used;
  return 1;
}

int main(int argc, char **argv)
{
  if (argc == 1)
  {
    print_usage(stdout);
    return 0;
  }

  bool summary_only = false;
  opterr = 0;
  int option;
  while ((option = getopt(argc, argv, "s")) != -1)
  {
    if (option != 's' || summary_only)
    {
      print_usage(stderr);
      return 1;
    }
    summary_only = true;
  }

  if (optind + 1 != argc)
  {
    print_usage(stderr);
    return 1;
  }

  uint8_t *capture = NULL;
  size_t capture_length = 0;
  if (read_capture(argv[optind], &capture, &capture_length) == 0)
  {
    return 2;
  }

  const int result = report_capture(capture, capture_length, summary_only, stdout, stderr);
  free(capture);
  return result;
}
