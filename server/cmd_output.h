#ifndef CMD_OUTPUT_H
#define CMD_OUTPUT_H

#include <stdio.h>

/* Thread-local output stream. NULL means stdout. */
extern __thread FILE *cmd_output_stream;

/* Write to the thread-local stream if set, otherwise to stdout.
 * Drop-in replacement for printf in command handler code. */
#define cmd_printf(...) \
    fprintf(cmd_output_stream ? cmd_output_stream : stdout, __VA_ARGS__)

#endif