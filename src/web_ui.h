// Web interface: status, configuration and restart.
#pragma once

// Mounts the pages' own SPIFFS partition ("storage"). Call once, before the first request.
void web_assets_mount(void);

// First boot / recovery: open the "SureFlap-hub" access point with the configuration
// page. Never returns: reboots once saved, or after timeout_sec seconds (0 = no timeout).
void web_setup_portal(int timeout_sec);

// Station mode: start the HTTP server (call after esp_netif_init()).
void web_start(void);
