#include "debug_log.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static debug_line_t s_lines[DEBUG_LOG_LINES];    // ring buffer
static int s_next, s_count;

static bool starts_with(const char *s, const char *prefix)
{
    return !strncmp(s, prefix, strlen(prefix));
}

void debug_log_add(const char *tag, const char *detail)
{
    // sent every 5.56 s or in bursts: only the latest one is kept, with a count
    bool merge = starts_with(tag, "online ") || starts_with(tag, "beaconreq ");

    debug_line_t line = { .time = time(NULL), .count = 1 };
    snprintf(line.text, sizeof line.text, "%s%s", tag, detail);

    taskENTER_CRITICAL(&s_mux);
    debug_line_t *last = &s_lines[(s_next + DEBUG_LOG_LINES - 1) % DEBUG_LOG_LINES];
    if (merge && s_count && starts_with(last->text, tag)) {
        if (last->count < UINT16_MAX) line.count = last->count + 1;
        *last = line;
    } else {
        s_lines[s_next] = line;
        s_next = (s_next + 1) % DEBUG_LOG_LINES;
        if (s_count < DEBUG_LOG_LINES) s_count++;
    }
    taskEXIT_CRITICAL(&s_mux);
}

int debug_log_copy(debug_line_t *out)
{
    taskENTER_CRITICAL(&s_mux);
    int count = s_count;
    for (int i = 0; i < count; i++) {
        out[i] = s_lines[(s_next + DEBUG_LOG_LINES - count + i) % DEBUG_LOG_LINES];
    }
    taskEXIT_CRITICAL(&s_mux);
    return count;
}
