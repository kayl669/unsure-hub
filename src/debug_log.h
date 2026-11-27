// Recent debug lines, kept in memory for the status page.
#pragma once

#include <stdint.h>
#include <time.h>

#define DEBUG_LOG_LINES 60
#define DEBUG_LOG_TEXT  280    // a tag and the longest frame (127 bytes) in hex

typedef struct {
    time_t time;       // of the last occurrence
    uint16_t count;    // repeated lines are merged
    char text[DEBUG_LOG_TEXT];
} debug_line_t;

// Records "<tag><detail>". The status page shows the lines without a password: no key in them.
void debug_log_add(const char *tag, const char *detail);
// Copies the lines into out (DEBUG_LOG_LINES entries), oldest first. Returns their number.
int debug_log_copy(debug_line_t *out);
