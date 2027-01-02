idf_component_register(
    SRCS "main.c" "hub_config.c" "flap.c" "bridge.c" "web_ui.c" "ota.c" "captive_dns.c" "debug_log.c" "status_led.c"
         "listen.c" "record.c" "capture.c" "rawdump.c" "surenet_key.c"
    INCLUDE_DIRS "."
    # web pages; read from their own SPIFFS partition at request time (web_ui.c), not embedded
    REQUIRES nvs_flash esp_wifi esp_netif esp_event ieee802154 lwip app_update esp_coex esp_timer esp_hw_support
             mqtt json esp_http_server mbedtls mdns led_strip spiffs
)
