// Embedded bridge: decodes the flap frames and talks MQTT / Home Assistant directly.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "flap.h"

typedef struct {
    flap_t flap;            // snapshot of the protocol state
    bool mqtt_connected;
    bool time_valid;
    char time[20];          // local "YYYY-MM-DD HH:MM:SS"
} bridge_status_t;

// Call once, after esp_netif_init().
void bridge_start(void);

// Non-blocking, safe from any task (ignored before bridge_start).
void bridge_on_frame(const uint8_t *p, int n);
void bridge_on_tx(bool acked);

void bridge_get_status(bridge_status_t *out);
