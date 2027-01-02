// SureFlap Local Hub for ESP32-C5 (ESP-IDF v5.5+)
//
// Universal, NVS-configurable IEEE 802.15.4 / MiWi coordinator for SureFlap Microchip
// Pet Door / Cat Flap Connect on Channel 15 (PAN 0x3421).
//
// This file is the radio side. The protocol is decoded on board (flap.c) and published
// directly to MQTT / Home Assistant (bridge.c); settings are on the web interface
// (web_ui.c) and firmware updates use the ArduinoOTA protocol (ota.c).
//
// First boot (empty NVS):
//   Starts open Wi-Fi AP "SureFlap-hub" -> http://192.168.4.1/ to configure
//   Wi-Fi, MQTT and time zone (persisted in NVS across OTAs).

#include <string.h>
#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "esp_log.h"
#include "esp_rom_sys.h"    // esp_rom_printf: locks none of newlib's, safe from any context
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_mac.h"
#include "nvs_flash.h"
#include "esp_ieee802154.h"
#include "esp_coexist.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_rom_sys.h"
#include "esp_task_wdt.h"
#include "esp_ota_ops.h"
#include "esp_app_desc.h"
#include "esp_random.h"

#include "bridge.h"
#include "debug_log.h"
#include "hub.h"
#include "hub_config.h"
#include <time.h>

#include "capture.h"
#include "listen.h"
#include "ota.h"
#include "status_led.h"
#include "web_ui.h"

#define HUB_PAN     0x3421
#define HUB_CHANNEL 15
// the flap misses a reply sent at once: it did not associate with 0 ms, it did with 3 ms
#define TX_DELAY_US 3000
// from the 0x09 which keeps the flap awake to the command, inside its ~200 ms window
#define COMMAND_DELAY_MS 15
// the flap checks in every 5 s: heard again after this long, it has connected anew
#define RECONNECT_US 120000000LL
// a read-only command's ack or data frame, while listening (listen_frame): past this since it
// was sent, a late one is no longer answered -- it is more likely of some exchange of the
// other hub's own than of this one, now abandoned
#define LISTEN_READ_DEADLINE_US 10000000LL

static const char *TAG = "sureflap_hub";

typedef struct {
    uint8_t len;
    int8_t rssi;
    uint8_t d[127];
} rxf_t;

static QueueHandle_t q;
static volatile uint32_t dropped, total;
static volatile bool wifi_up = false;
static int fails;
static RTC_NOINIT_ATTR volatile uint8_t fail5, fail5_magic;    // boots without Wi-Fi
static RTC_NOINIT_ATTR volatile uint8_t crumb[4];
static uint8_t prev_crumb[4];
static RTC_NOINIT_ATTR volatile uint8_t disc_last, disc_cnt;
static uint8_t prev_disc[2];

static uint8_t hub_mac[8] = { 0x80, 0x1f, 0x12, 0xff, 0xfe, 0x00, 0x01, 0x02 };
static volatile bool r154_started;
// Listening mode: the flap talks to another hub. Nothing is sent, not even the radio
// acknowledgements (promiscuous mode), and the frames of both are logged like our own.
static volatile bool listening;
static listen_t heard;
static portMUX_TYPE heard_mux = portMUX_INITIALIZER_UNLOCKED;
static uint8_t listen_filter[8];     // the hub the log follows, while has_filter
static volatile bool has_filter;
static capture_t capture;            // guarded by heard_mux, like the rest of listening mode
static uint8_t capture_session[2];   // session of the last report heard, while listening
static bool capture_session_valid;   // guarded by heard_mux
static rawdump_t rawdump;            // guarded by heard_mux, like the rest of listening mode

static volatile bool dev_online;
static volatile int64_t last_beacon_us;

static volatile uint32_t tx_ok, tx_fail, tx_acked;
static volatile int64_t tx_start_us;
static volatile int32_t tx_us;    // from the last transmit request to its completion
static volatile int8_t last_rssi;
static uint8_t hub_seq, hub_txseq, dev_ctr;
// The latest MAC sequence number heard from the hub role while listening (listen_frame): this
// hub's own frames share the official hub's address, so to the flap -- which drops a frame as
// a duplicate of one already seen from the same address and sequence number, not knowing two
// senders stand behind it -- hub_seq starting fresh from 0 each boot is almost certain to repeat
// a number the official hub, sending far more often, already used. Caught up to just before a
// readonly request's injection, instead.
static uint8_t hub_dsn_seen;

// Per-session XOR keystream of the register frames.
// Set by the embedded bridge (flap.c) once verified.
static portMUX_TYPE cmd_mux = portMUX_INITIALIZER_UNLOCKED;
static uint8_t sess_hdr[2] = { 0x00, 0x00 };
static uint8_t sess_k[8]   = { 0 };    // keystream of frame bytes 4..11 (REC_KEY_AT)
static uint8_t sess_chk12  = 0x00;
static bool sess_valid = false;

// Outbound command queue (delivered on the flap's next 0x08 check-in after 0x09 stay-awake)
static uint8_t cmd_buf[64];
static int cmd_len = 0;
static uint8_t cmd_listen_seq;    // the sequence byte of this hub's last try while listening
static int cmd_retries = 0;
static bool cmd_waiting_ack = false;
// a command of record.h: sent as the reply to the check-in itself, as an official hub does
static bool cmd_direct = false;
// reading the flap: gives way to any other command, and its progress is not reported
static bool cmd_background = false;
// let through even while listening, riding the flap's own check-in (a state request, or now
// also a curfew write): once sent this way, nothing tells the official hub what number it used
static bool cmd_readonly = false;
// listening: a read-only command was just sent riding the flap's own check-in (see listen_frame),
// so its ack and then its data frame are expected next -- answered the same way hub_handle
// answers its own, or the flap never gets to send what was actually asked for
static bool cmd_listen_waiting_ack = false;
static bool cmd_listen_waiting_data = false;
// TEMP: a checksum-byte sweep for a curfew write (59 bytes), kicked in only once its own normal
// retries (hub_queue_record, readonly) are exhausted with no answer at all. seal() (record.c)
// needs some XOR correction on the checksum byte that this night's notes found specific to each
// session -- rather than guess it, this resends the exact same content with every correction in
// turn until one is genuinely acknowledged, or all 255 are tried. Entirely independent of flap.c's
// own curfew_write bookkeeping, which has already given up by the time this starts.
static uint8_t sweep_cmd[59];
static int sweep_cmd_len = 0;
static bool sweep_active = false;
static unsigned sweep_delta = 0;
static uint8_t sweep_seq = 0;
// TEMP: the delta the sweep last found, kept by session header (txpkt[2..3]) so the next curfew
// write in the same session applies it straight away instead of sweeping all over again.
static bool sweep_cached_valid = false;
static uint8_t sweep_cached_hdr[2] = { 0, 0 };
static uint8_t sweep_cached_delta = 0;
static int64_t cmd_listen_deadline_us = 0;    // either flag above is stale past this: ignored,
                                               // so a lost frame cannot misfire on some later,
                                               // unrelated exchange of the other hub's own

// The command key as flap.c has it, kept current here (hub_sync_key, called every tick) so a
// read-only command queued a while before it is actually sent while listening can have its
// record number and time re-stamped (rec_refresh_number) right then, rather than carry
// whatever was current when it was queued. hdr/raw5 are left zero: rec_refresh_number does not
// use them.
static rec_key_t snap_key = { 0 };

static void log_scan(void)
{
    uint16_t n = 0;
    esp_wifi_scan_get_ap_num(&n);
    if (n > 20) n = 20;
    static wifi_ap_record_t r[20];
    esp_wifi_scan_get_ap_records(&n, r);
    ESP_LOGW(TAG, "scan: %d APs", n);
    for (int i = 0; i < n; i++) {
        ESP_LOGW(TAG, "  ap '%s' ch=%d rssi=%d auth=%d", r[i].ssid, r[i].primary, r[i].rssi, r[i].authmode);
    }
}

void IRAM_ATTR esp_ieee802154_receive_done(uint8_t *frame, esp_ieee802154_frame_info_t *info)
{
    rxf_t f;
    f.len = frame[0] > 127 ? 127 : frame[0];
    f.rssi = info->rssi;
    memcpy(f.d, frame + 1, f.len);
    esp_ieee802154_receive_handle_done(frame);
    BaseType_t hp = pdFALSE;
    if (xQueueSendFromISR(q, &f, &hp) != pdTRUE) dropped++;
    total++;
    if (hp) portYIELD_FROM_ISR();
}

void IRAM_ATTR esp_ieee802154_transmit_done(const uint8_t *frame, const uint8_t *ack, esp_ieee802154_frame_info_t *ack_info)
{
    tx_ok++;
    tx_us = (int32_t)(esp_timer_get_time() - tx_start_us);
    if (ack) {
        tx_acked++;
        esp_ieee802154_receive_handle_done((uint8_t *)ack);
    }
}

void IRAM_ATTR esp_ieee802154_transmit_failed(const uint8_t *frame, esp_ieee802154_tx_error_t error)
{
    tx_fail++;
}

static void start_154(void)
{
    if (r154_started) return;
    r154_started = true;
    // Wi-Fi and 802.15.4 share the only radio: without arbitration, Wi-Fi misses most packets
    ESP_ERROR_CHECK(esp_coex_wifi_i154_enable());
    ESP_ERROR_CHECK(esp_ieee802154_enable());
    // set before the first reception: a listening hub must not even acknowledge a frame
    ESP_ERROR_CHECK(esp_ieee802154_set_promiscuous(listening));
    ESP_ERROR_CHECK(esp_ieee802154_set_panid(HUB_PAN));
    ESP_ERROR_CHECK(esp_ieee802154_set_extended_address(hub_mac));
    ESP_ERROR_CHECK(esp_ieee802154_set_coordinator(true));
    ESP_ERROR_CHECK(esp_ieee802154_set_short_address(0xfffe));
    ESP_ERROR_CHECK(esp_ieee802154_set_rx_when_idle(true));
    esp_ieee802154_set_channel(HUB_CHANNEL);
    esp_ieee802154_receive();
    esp_coex_preference_set(listening ? ESP_COEX_PREFER_BALANCE : ESP_COEX_PREFER_WIFI);
    ESP_LOGW(TAG, "802.15.4 started on ch %u PAN 0x%04x", HUB_CHANNEL, HUB_PAN);
    char t[48];
    snprintf(t, sizeof t, "802.15.4 on ch %u PAN 0x%04x", HUB_CHANNEL, HUB_PAN);
    hub_log_str("started ", t);
    if (listening) hub_log_str("listen ", "on: nothing is sent");
}

bool hub_listening(void)
{
    return listening;
}

int hub_heard(listen_peer_t *out, int max)
{
    taskENTER_CRITICAL(&heard_mux);
    int n = heard.count < max ? heard.count : max;
    memcpy(out, heard.peer, (size_t)n * sizeof *out);
    taskEXIT_CRITICAL(&heard_mux);
    return n;
}

void hub_capture_arm(void)
{
    taskENTER_CRITICAL(&heard_mux);
    capture_arm(&capture);
    taskEXIT_CRITICAL(&heard_mux);
}

bool hub_capture_armed(void)
{
    taskENTER_CRITICAL(&heard_mux);
    bool armed = capture.armed;
    taskEXIT_CRITICAL(&heard_mux);
    return armed;
}

int hub_capture(capture_frame_t *out, int max, bool *armed)
{
    taskENTER_CRITICAL(&heard_mux);
    int n = capture.count < max ? capture.count : max;
    memcpy(out, capture.frames, (size_t)n * sizeof *out);
    *armed = capture.armed;
    taskEXIT_CRITICAL(&heard_mux);
    return n;
}

int hub_rawdump(rawdump_frame_t *out, int from, int max)
{
    taskENTER_CRITICAL(&heard_mux);
    int n = rawdump_copy(&rawdump, out, from, max);
    taskEXIT_CRITICAL(&heard_mux);
    return n;
}

void hub_rawdump_clear(void)
{
    taskENTER_CRITICAL(&heard_mux);
    rawdump_clear(&rawdump);
    taskEXIT_CRITICAL(&heard_mux);
}

bool hub_get_listen_filter(uint8_t out[8])
{
    taskENTER_CRITICAL(&heard_mux);
    bool on = has_filter;
    if (on) memcpy(out, listen_filter, 8);
    taskEXIT_CRITICAL(&heard_mux);
    return on;
}

void hub_set_listen_filter(const uint8_t addr[8])
{
    taskENTER_CRITICAL(&heard_mux);
    has_filter = addr != NULL;
    if (addr) memcpy(listen_filter, addr, 8);
    taskEXIT_CRITICAL(&heard_mux);
    if (addr) {
        char t[17];
        rec_to_hex(addr, 8, t);
        hub_log_str("listen ", t);
    }
}

void hub_get_address(uint8_t out[8])
{
    memcpy(out, hub_mac, 8);
}

void hub_set_address(const uint8_t addr[8])
{
    memcpy(hub_mac, addr, 8);
    memcpy(g_cfg.hub_mac, addr, 8);
    if (r154_started) esp_ieee802154_set_extended_address(hub_mac);
    cfg_save();
    char t[17];
    rec_to_hex(addr, 8, t);
    hub_log_str("address ", t);
}

void hub_set_listening(bool on)
{
    if (on == listening) return;
    if (on) {
        taskENTER_CRITICAL(&heard_mux);
        memset(&heard, 0, sizeof heard);
        has_filter = false;
        // armed from the start: a lost session (listen_frame) rearms it again on its own
        capture_arm(&capture);
        capture_session_valid = false;
        taskEXIT_CRITICAL(&heard_mux);
    }
    listening = on;         // first: nothing may be sent from now on
    taskENTER_CRITICAL(&cmd_mux);
    cmd_retries = 0;
    cmd_waiting_ack = false;
    cmd_listen_waiting_ack = false;
    cmd_listen_waiting_data = false;
    taskEXIT_CRITICAL(&cmd_mux);
    dev_online = false;     // the flap may have joined the other hub meanwhile
    last_beacon_us = 0;     // its next check-in counts as a new connection
    if (r154_started) {     // otherwise start_154 applies it
        esp_ieee802154_set_promiscuous(on);
        esp_ieee802154_receive();
    }
    esp_coex_preference_set(on ? ESP_COEX_PREFER_BALANCE : ESP_COEX_PREFER_WIFI);
    g_cfg.listen = on;      // kept across restarts
    cfg_save();
    hub_log_str("listen ", on ? "on: nothing is sent" : "off: answering the flap");
}

void hub_get_radio(hub_radio_t *out)
{
    *out = (hub_radio_t){
        .started = r154_started,
        .channel = HUB_CHANNEL,
        .last_rssi = last_rssi,
        .frames = total,
        .dropped = dropped,
        .tx_done = tx_ok,
        .tx_failed = tx_fail,
        .tx_acked = tx_acked,
        .last_tx_us = tx_us,
    };
}

static void wifi_ev(void *a, esp_event_base_t b, int32_t id, void *d)
{
    if (b == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_set_band_mode(WIFI_BAND_MODE_5G_ONLY);
        esp_wifi_connect();
    } else if (b == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *e = d;
        wifi_up = false;
        disc_last = e->reason;
        if (disc_cnt < 255) disc_cnt++;
        ESP_LOGW(TAG, "wifi down reason=%d fails=%d", e->reason, fails);
        ++fails;
        if (fails % 3 == 1) esp_wifi_scan_start(NULL, false);
        else esp_wifi_connect();
    } else if (b == WIFI_EVENT && id == WIFI_EVENT_SCAN_DONE) {
        log_scan();
        esp_wifi_connect();
    } else if (b == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        wifi_up = true;
        ip_event_got_ip_t *e = d;
        ESP_LOGW(TAG, "got ip " IPSTR, IP2STR(&e->ip_info.ip));
    }
}

static void wifi_start(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_t *sta = esp_netif_create_default_wifi_sta();
    esp_netif_set_hostname(sta, HUB_HOSTNAME);
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    if (esp_wifi_set_country_code(g_cfg.country, true) != ESP_OK) {
        ESP_LOGW(TAG, "Invalid Wi-Fi country '%s', falling back to GB", g_cfg.country);
        esp_wifi_set_country_code("GB", true);
    }
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_ev, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_ev, NULL));
    wifi_config_t wc = { 0 };
    strncpy((char *)wc.sta.ssid, g_cfg.wifi5_ssid, sizeof(wc.sta.ssid) - 1);
    strncpy((char *)wc.sta.password, g_cfg.wifi5_pass, sizeof(wc.sta.password) - 1);
    wc.sta.threshold.authmode = wc.sta.password[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    // a lost connection was retried via a full scan of every channel, which needs much more
    // uninterrupted air time than 802.15.4 traffic leaves it -- stop at the first AP matching
    // the SSID instead of visiting every channel
    wc.sta.scan_method = WIFI_FAST_SCAN;
    wc.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    wc.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    wc.sta.pmf_cfg.capable = true;
    wc.sta.pmf_cfg.required = false;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    // modem sleep leaves the radio shared with 802.15.4 to it
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_MIN_MODEM));
    ESP_ERROR_CHECK(esp_wifi_start());
}

// False before SNTP has set the clock (bridge.c's own local_now uses the same check): time(NULL)
// answers right away regardless, with whatever default date the RTC starts at (1970, typically),
// which a capture must never record as the frame's real time -- solve()/solve_head() (record.c)
// would derive a key byte from that bogus date and poison it for the rest of the session.
static bool clock_synced(void)
{
    struct tm tm;
    time_t now = time(NULL);
    localtime_r(&now, &tm);
    return tm.tm_year + 1900 >= 2024;
}

static void hub_log(const char *ev, const uint8_t *p, int n)
{
    char hex[DEBUG_LOG_TEXT];
    if (n > (int)(sizeof hex - 1) / 2) n = (int)(sizeof hex - 1) / 2;
    rec_to_hex(p, (size_t)n, hex);
    hub_log_str(ev, hex);
    // the dump keeps this hub's own exchange too; while listening, listen_frame feeds it
    if (!listening && n > 0) {
        bool ours = !strncmp(ev, "tx", 2) && strncmp(ev, "txcmd-ack", 9);
        int64_t now_s = (int64_t)time(NULL);    // a lock: not inside a critical section
        taskENTER_CRITICAL(&heard_mux);
        rawdump_add(&rawdump, ev, ours ? 'H' : 'F', p, (size_t)n, now_s, g_cfg.rawdump_routine);
        taskEXIT_CRITICAL(&heard_mux);
    }
}

// Feeds a capture armed on the listening page (capture.h) from this hub's own commands too, not
// only from one heard while listening: a command of ours reaching further than the command key
// (a curfew, say) needs the same three frames captured whole to solve its deep key.
static void capture_note(const char *tag, const uint8_t *b, size_t n)
{
    if (!clock_synced()) return;    // see clock_synced()
    int64_t now_s = (int64_t)time(NULL);    // a lock: not inside a critical section
    taskENTER_CRITICAL(&heard_mux);
    capture_add(&capture, tag, b, n, now_s);
    taskEXIT_CRITICAL(&heard_mux);
}

void hub_log_str(const char *ev, const char *t)
{
    esp_rom_printf("%s%s\n", ev, t);    // the serial console keeps every line
    if (!tag_is_routine(ev, g_cfg.log_routine)) debug_log_add(ev, t);
}

// A frame from another session means the flap re-paired: the current key is obsolete.
static void check_session(const uint8_t *p, int n)
{
    if (n < 12 || p[0] != 0x01) return;
    taskENTER_CRITICAL(&cmd_mux);
    if (sess_valid && (p[2] != sess_hdr[0] || p[3] != sess_hdr[1])) sess_valid = false;
    taskEXIT_CRITICAL(&cmd_mux);
}

void hub_set_key(const uint8_t hdr[2], const uint8_t k4_11[8], uint8_t chk12)
{
    taskENTER_CRITICAL(&cmd_mux);
    sess_hdr[0] = hdr[0];
    sess_hdr[1] = hdr[1];
    memcpy(sess_k, k4_11, sizeof sess_k);
    sess_chk12 = chk12;
    sess_valid = true;
    taskEXIT_CRITICAL(&cmd_mux);
}

void hub_clear_key(void)
{
    taskENTER_CRITICAL(&cmd_mux);
    sess_valid = false;
    cmd_retries = 0;
    cmd_waiting_ack = false;
    taskEXIT_CRITICAL(&cmd_mux);
}

void hub_sync_key(const uint8_t k[REC_KEY_BYTES], uint16_t number, bool valid)
{
    taskENTER_CRITICAL(&cmd_mux);
    if (valid) memcpy(snap_key.k, k, sizeof snap_key.k);
    snap_key.number = number;
    snap_key.valid = valid;
    taskEXIT_CRITICAL(&cmd_mux);
}

static bool queue_writereg1(uint16_t reg, uint8_t val)
{
    uint8_t pkt[12];
    taskENTER_CRITICAL(&cmd_mux);
    if (!sess_valid || listening) {
        taskEXIT_CRITICAL(&cmd_mux);
        return false;
    }
    pkt[0]  = 0x01;
    pkt[1]  = 0x00;                       // stamped with hub_txseq++ at TX time
    pkt[2]  = sess_hdr[0];
    pkt[3]  = sess_hdr[1];
    pkt[4]  = 10 ^ REC_KEY_AT(sess_k, 4);             // len - 2 = 10
    pkt[5]  = 0x02 ^ REC_KEY_AT(sess_k, 5);           // opcode: write register
    pkt[6]  = (uint8_t)(reg >> 8) ^ REC_KEY_AT(sess_k, 6);
    pkt[7]  = (uint8_t)(reg & 0xff) ^ REC_KEY_AT(sess_k, 7);
    pkt[8]  = 0x00 ^ REC_KEY_AT(sess_k, 8);
    pkt[9]  = 0x01 ^ REC_KEY_AT(sess_k, 9);           // rlen = 1
    pkt[10] = val ^ REC_KEY_AT(sess_k, 10);
    uint8_t x = sess_chk12;
    for (int i = 4; i <= 10; i++) x ^= pkt[i];
    pkt[11] = x;                          // preserves XOR(pkt[4..11]) == sess_chk12
    memcpy(cmd_buf, pkt, 12);
    cmd_len = 12;
    cmd_retries = 3;
    cmd_waiting_ack = false;
    cmd_direct = false;
    cmd_background = false;
    taskEXIT_CRITICAL(&cmd_mux);
    hub_log("cmd-queued ", pkt, 12);
    return true;
}

bool hub_queue_lock(uint8_t mode)
{
    return queue_writereg1(36, mode);
}

bool hub_queue_write(uint16_t reg, uint8_t value)
{
    taskENTER_CRITICAL(&cmd_mux);
    bool busy = cmd_retries > 0;
    taskEXIT_CRITICAL(&cmd_mux);
    return !busy && queue_writereg1(reg, value);
}

bool hub_queue_new_session(void)
{
    uint8_t pkt[18] = { 0x0e, 1 };    // the official hub's own 0x0e always carries 01 here
    for (int i = 0; i < 16; i++) pkt[2 + i] = (uint8_t)esp_random();
    taskENTER_CRITICAL(&cmd_mux);
    bool busy = listening || cmd_retries > 0;
    if (!busy) {
        memcpy(cmd_buf, pkt, sizeof pkt);
        cmd_len = sizeof pkt;
        cmd_retries = 3;
        cmd_waiting_ack = false;
        // no MAC ack requested: the flap's own 03 answer (docs/PROTOCOL.md) already is one,
        // same as for a record command (hub_queue_record)
        cmd_direct = true;
        cmd_background = false;
    }
    taskEXIT_CRITICAL(&cmd_mux);
    if (!busy) hub_log("cmd-queued ", pkt, sizeof pkt);
    return !busy;
}

bool hub_queue_record(const uint8_t *frame, size_t n, bool background, bool readonly)
{
    if (n > sizeof cmd_buf) return false;
    taskENTER_CRITICAL(&cmd_mux);
    bool free = (!listening || readonly) && (cmd_retries == 0 || cmd_background);
    if (free) {
        memcpy(cmd_buf, frame, n);
        cmd_len = (int)n;
        cmd_retries = readonly ? 6 : 3;   // listening: the other hub often wins the check-in
        cmd_waiting_ack = false;
        cmd_direct = true;
        cmd_background = background;
        cmd_readonly = readonly;
    }
    taskEXIT_CRITICAL(&cmd_mux);
    if (free) hub_log("cmd-queued ", frame, (int)n);
    return free;
}

// cca: checks the channel is clear just before transmitting, rather than going out regardless.
// Only readonly's own injection (listen_frame) passes true: while listening, the flap's check-in
// it rides is the one moment another hub, sharing it the same way, may also be transmitting --
// unlike every other reply here, always this hub's own turn alone to answer.
static void hub_tx(uint8_t type, bool ack, const uint8_t *dst, const uint8_t *pl, int n, bool cca)
{
    if (listening && !cmd_readonly) return;
    static uint8_t txb[4][128];
    static unsigned txi;
    uint8_t *f = txb[txi++ & 3];
    int i = 1;
    uint16_t fcf = type | (1 << 14) | (1 << 15);
    if (dst) fcf |= (1 << 6) | (ack ? 1 << 5 : 0) | (3 << 10);
    f[i++] = fcf & 0xff;
    f[i++] = fcf >> 8;
    f[i++] = hub_seq++;
    f[i++] = HUB_PAN & 0xff;
    f[i++] = HUB_PAN >> 8;
    if (dst) { memcpy(f + i, dst, 8); i += 8; }
    memcpy(f + i, hub_mac, 8);
    i += 8;
    memcpy(f + i, pl, n);
    i += n;
    f[0] = i - 1 + 2; // PHR includes 2-byte hardware FCS
    esp_rom_delay_us(TX_DELAY_US);    // the flap is not listening yet just after its own frame
    crumb[0] = 20;
    tx_start_us = esp_timer_get_time();
    esp_ieee802154_transmit(f, cca);
    crumb[0] = 21;
}

// Answer to a periodic check-in: 0x09 stay awake, 0x0a go back to sleep.
static void reply_checkin(const uint8_t *dst, uint8_t type)
{
    uint8_t out[3] = { type, hub_txseq++, dev_ctr };
    hub_tx(1, false, dst, out, 3, false);
}

static void hub_handle(const rxf_t *r)
{
    last_rssi = r->rssi;
    const uint8_t *d = r->d;
    int len = r->len - 2; // strip FCS
    if (len < 4) return;
    uint16_t fcf = d[0] | (d[1] << 8);
    int dam = (fcf >> 10) & 3, sam = (fcf >> 14) & 3, panc = (fcf >> 6) & 1;
    int o = 3;
    if (dam) o += 2 + (dam == 2 ? 2 : 8);
    if (!sam) return;
    if (!panc) o += 2;
    if (sam != 3 || o + 8 > len) return;
    const uint8_t *src = d + o;
    o += 8;
    const uint8_t *p = d + o;
    int n = len - o;
    if (n < 1) return;

    uint8_t out[8];
    if (p[0] == 0x07) { // Beacon Request -> Coordinator Beacon
        dev_online = false;
        uint8_t b[7] = { 0xff, 0x4f, 0x00, 0x00, 0x7e, 0x02, 0x00 };
        if (n > 1 && p[1] == 0x0f) b[5] = 0x01;
        else if (n > 1 && p[1] == 0x2f) b[5] = 0x02;
        hub_tx(0, false, NULL, b, 7, false);
        hub_log("beaconreq ", p, n);
    } else if (p[0] == 0x01 && !dev_online && (fcf & 7) == 3) { // Association Request
        // association response: short address given to the flap, then status
        uint8_t a[4] = { 0x02, 0x01, 0x00, 0x00 };
        hub_tx(3, true, src, a, 4, false);
        hub_log("assoc ", p, n);
    } else if (p[0] == 0x13 && n > 1) { // Session Start -> Online
        dev_online = true;
        dev_ctr = p[1];
        out[0] = 0x14;
        out[1] = hub_txseq++;
        out[2] = p[1];
        out[3] = 0;
        hub_tx(1, true, src, out, 4, false);
        hub_log("start ", p, n);
    } else if (p[0] == 0x08 && n > 2) { // 5.56 s Periodic Online Beacon
        int64_t previous = last_beacon_us;
        last_beacon_us = esp_timer_get_time();
        if (!previous || last_beacon_us - previous > RECONNECT_US) bridge_on_connect();
        dev_online = true;
        uint8_t txpkt[64];
        int txlen = 0;
        bool direct = false, background = false;
        taskENTER_CRITICAL(&cmd_mux);
        if (cmd_retries > 0 && cmd_len > 0) {
            txlen = cmd_len;
            memcpy(txpkt, cmd_buf, txlen);
            direct = cmd_direct;
            background = cmd_background;
            cmd_retries--;
            cmd_waiting_ack = true;
            // TEMP: remember a curfew write's content while it is tried the normal way, so the
            // sweep below can take over with the exact same bytes if it never gets an answer
            if (txlen == 59) {
                memcpy(sweep_cmd, cmd_buf, 59);
                sweep_cmd_len = 59;
                sweep_active = false;
                sweep_delta = 0;
                // the sweep already found this session's correction: no need to sweep again
                if (sweep_cached_valid && sweep_cached_hdr[0] == txpkt[2] && sweep_cached_hdr[1] == txpkt[3]) {
                    txpkt[58] ^= sweep_cached_delta;
                }
            }
        } else if (sweep_cmd_len == 59) {
            // the normal attempt just gave up (cmd_len back to 0): take over with the next
            // checksum-byte correction, skipping 0 (delta tried and already failed)
            if (!sweep_active) { sweep_active = true; sweep_delta = 1; }
            if (sweep_delta < 256) {
                memcpy(txpkt, sweep_cmd, 59);
                txpkt[58] ^= (uint8_t)sweep_delta;
                txlen = 59;
                direct = true;
            } else {
                sweep_cmd_len = 0;    // exhausted: give up quietly
            }
        }
        taskEXIT_CRITICAL(&cmd_mux);

        if (txlen > 0 && direct) {
            txpkt[1] = hub_txseq++;
            if (sweep_active && txlen == 59) {
                sweep_seq = txpkt[1];
                ESP_LOGW("SWEEP", "curfew write check byte delta %02x", sweep_delta);
                sweep_delta++;
            }
            hub_tx(1, false, src, txpkt, txlen, false);
            hub_log("online ", p, n);
            hub_log("txcmd ", txpkt, txlen);
            capture_note("txcmd ", txpkt, (size_t)txlen);
            if (!background) bridge_on_tx(false);
        } else if (txlen > 0) {
            reply_checkin(src, 0x09);
            hub_log("online ", p, n);
            vTaskDelay(pdMS_TO_TICKS(COMMAND_DELAY_MS));
            if (txpkt[0] != 0x0e) txpkt[1] = hub_txseq++;
            hub_tx(1, true, src, txpkt, txlen, false);
            hub_log("txcmd ", txpkt, txlen);
            capture_note("txcmd ", txpkt, (size_t)txlen);
            bridge_on_tx(false);
        } else {
            reply_checkin(src, (p[2] & 1) ? 0x09 : 0x0a);
            hub_log("online ", p, n);
        }
    } else if (p[0] == 0x01 && dev_online && n > 2) { // Flap Data Frame
        dev_ctr = p[1];
        out[0] = 0x02;
        out[1] = hub_txseq++;
        out[2] = p[1];
        out[3] = 0;
        hub_tx(1, false, src, out, 4, false);
        hub_log("data ", p, n);
        capture_note("data ", p, (size_t)n);
        check_session(p, n);
        bridge_on_frame(p, n);
    } else if (p[0] == 0x02 && n > 2) { // Flap MiWi ACK
        dev_online = true;
        bool was_waiting = false, background = false, sweep_found = false;
        unsigned sweep_found_delta = 0;
        uint8_t sweep_found_cmd[59];
        taskENTER_CRITICAL(&cmd_mux);
        if (cmd_waiting_ack) {
            was_waiting = true;
            background = cmd_background;
            cmd_waiting_ack = false;
            cmd_retries = 0;
            // TEMP: a MAC-level ack alone proves nothing (the flap still acks any frame it gets,
            // right or wrong) -- only hear_curfew_write_ack's own real acceptance should stop
            // this, and it already clears curfew_write.pending on its own; nothing to do here.
        }
        // TEMP: p[2] names the sequence of our own frame this acks (main.c's own 02 <our seq>
        // <acked seq> 00 above is the same shape) -- a match against the sweep's last-sent frame
        // is the real stop condition, since the sweep bypasses cmd_waiting_ack entirely.
        if (sweep_active && n > 2 && p[2] == sweep_seq) {
            sweep_found = true;
            sweep_found_delta = sweep_delta - 1;
            memcpy(sweep_found_cmd, sweep_cmd, sizeof sweep_found_cmd);
            // keep it for the next curfew write of this same session: see the dequeue above
            sweep_cached_valid = true;
            sweep_cached_hdr[0] = sweep_cmd[2];
            sweep_cached_hdr[1] = sweep_cmd[3];
            sweep_cached_delta = (uint8_t)sweep_found_delta;
            sweep_active = false;
            sweep_cmd_len = 0;
        }
        taskEXIT_CRITICAL(&cmd_mux);
        // ESP_LOGW takes a lock of its own (vprintf): never inside a critical section, same
        // reason as clock_synced() above -- log it out here instead, now it is safe to.
        if (sweep_found) {
            ESP_LOGW("SWEEP", "curfew write acknowledged with delta %02x", sweep_found_delta);
            bridge_note_curfew_write_swept(sweep_found_delta, sweep_found_cmd, sizeof sweep_found_cmd);
        }
        out[0] = was_waiting ? 0x0a : ((p[2] & 1) ? 0x09 : 0x0a);
        out[1] = hub_txseq++;
        out[2] = dev_ctr;
        out[3] = 0;
        hub_tx(1, false, src, out, 4, false);
        hub_log(was_waiting ? "txcmd-ack " : "ack ", p, n);
        if (was_waiting && !background) bridge_on_tx(true);
        else if (was_waiting) bridge_on_background_ack();
    } else if (p[0] == 0x0a && n > 1) {
        dev_ctr = p[1];
        hub_log("resync ", p, n);
    } else if (p[0] == 0x03 && n > 1) {
        dev_ctr = p[1];
        bool was_bg = false;
        taskENTER_CRITICAL(&cmd_mux);
        if (cmd_waiting_ack) {
            was_bg = cmd_background;
            cmd_waiting_ack = false;
            cmd_retries = 0;
        }
        taskEXIT_CRITICAL(&cmd_mux);
        hub_log("newsession ", p, n);
        if (was_bg) bridge_on_background_ack();
    } else {
        hub_log("unknown ", p, n);
    }
}

// A frame heard in listening mode: logged like those of this hub, and the reports of the
// flap are decoded as usual.
static void listen_frame(const rxf_t *r)
{
    int len = r->len - 2;    // strip FCS
    if (len < 3) return;
    // time() takes a lock: never inside a critical section, where waiting for it aborts
    int64_t now_s = (int64_t)time(NULL);
    taskENTER_CRITICAL(&heard_mux);
    listen_frame_t f = listen_parse(&heard, r->d, (size_t)len, HUB_PAN, now_s);
    bool shown = !has_filter || listen_involves(&f, listen_filter);
    taskEXIT_CRITICAL(&heard_mux);
    if (f.from == LISTEN_IGNORED) return;
    last_rssi = r->rssi;
    // the table of the status page offers its addresses: this tells when a new hub is heard
    if (f.new_hub && shown) hub_log("listen-hub ", f.src, 8);
    if (shown) hub_log(f.tag, f.payload, (int)f.len);
    // the flap's own report, decoded as far as the command key snapshotted for it reaches: so
    // what a chip-list answer or any other report actually says need not stay a hex dump
    if (shown && f.report && snap_key.valid) {
        uint8_t p[REC_KEY_LEN];
        char text[160];
        if (rec_describe_report(&snap_key, f.payload, (size_t)f.len, p, text, sizeof text)) hub_log_str("report ", text);
        rec_setting_t s;
        if (rec_read_report(&snap_key, f.payload, (size_t)f.len, &s) && memcmp(s.target, REC_FLAP, REC_TARGET_LEN)) {
            char chip[FLAP_CHIP_TEXT], line[96];
            flap_format_chip(s.target, chip);
            snprintf(line, sizeof line, "place %u: chip %s, %s", s.place, chip, flap_setting_access_name(s.value));
            hub_log_str("chip ", line);
        }
    }
    // the check-in's clock is sent in clear (docs/PROTOCOL.md): no key needed to read it
    if (shown && !strcmp(f.tag, "online ") && f.len > 5) {
        char line[32];
        snprintf(line, sizeof line, "%02u:%02u ctr=%u flags=%02x", f.payload[4], f.payload[5], f.payload[1],
                 f.payload[2]);
        hub_log_str("checkin ", line);
    }
    // clock_synced() takes a lock of its own (time()/localtime_r()): never inside a critical
    // section, same reason now_s above is read before entering one.
    bool synced = clock_synced();
    taskENTER_CRITICAL(&heard_mux);
    // the flap's own reports carry the session unmodified: losing it (a new one, or the first
    // seen since listening started) means whatever the capture already holds is of a session
    // now gone, so it is armed again right away instead of waiting for the next manual arm
    bool new_session = f.report && f.len >= 4 &&
                       (!capture_session_valid || f.payload[2] != capture_session[0] || f.payload[3] != capture_session[1]);
    if (new_session) {
        capture_session_valid = true;
        capture_session[0] = f.payload[2];
        capture_session[1] = f.payload[3];
        // a command opening the session comes before its first report: keep it (capture_add
        // drops frames of another session by itself)
        if (!capture.armed) capture_arm(&capture);
    }
    if (synced) capture_add(&capture, f.tag, f.payload, f.len, now_s);    // see clock_synced()
    // as heard: nothing decrypts a payload in place here, so this is the untouched one
    rawdump_add(&rawdump, f.tag, f.from == LISTEN_HUB ? 'H' : 'F', f.payload, f.len, now_s,
                g_cfg.rawdump_routine);
    taskEXIT_CRITICAL(&heard_mux);
    if (new_session) bridge_on_session_open(f.payload, (int)f.len);
    if (f.from == LISTEN_HUB && !strcmp(f.tag, "txsession ")) {
        // the flap moves on to the next session: a command built for this one, still being
        // retried, would only be heard by a flap which no longer listens to its key
        taskENTER_CRITICAL(&cmd_mux);
        if (cmd_readonly) cmd_retries = 0;
        taskEXIT_CRITICAL(&cmd_mux);
        cmd_listen_waiting_ack = cmd_listen_waiting_data = false;
    }
    // its commands teach how to send them: see record.h
    if (!strcmp(f.tag, "txcmd ")) {
        bridge_on_hub_frame(f.payload, (int)f.len);
        // a command just heard may be the acknowledgement completing a capture: try at once
        // rather than waiting for a manual Solve
        bridge_solve_further();
    }
    if (f.payload[0] == 0x0a && f.from == LISTEN_FLAP && f.len > 1) dev_ctr = f.payload[1];
    if (f.from == LISTEN_HUB) hub_dsn_seen = f.seq;
    if (f.report) {
        // the data frame actually asked for: without this ack the flap never sends it, no
        // matter how many times the command above is retried -- it is waiting on us, not on
        // the other hub, which heard none of this exchange and so cannot answer it either
        if (cmd_listen_waiting_data && f.from == LISTEN_FLAP && f.len > 2) {
            cmd_listen_waiting_data = false;
            if (esp_timer_get_time() < cmd_listen_deadline_us) {
                dev_ctr = f.payload[1];
                uint8_t out[4] = { 0x02, hub_txseq++, f.payload[1], 0 };
                hub_seq = (uint8_t)(hub_dsn_seen + 1);
                hub_tx(1, false, f.src, out, 4, false);
            }
        }
        check_session(f.payload, (int)f.len);
        bridge_on_frame(f.payload, (int)f.len);
    }
    // the flap's acknowledgement of the command below, which it otherwise never hears answered
    // and so never follows with the data frame that command actually asked for
    if (cmd_listen_waiting_ack && f.from == LISTEN_FLAP && f.payload[0] == 0x02 && f.len > 2) {
        cmd_listen_waiting_ack = false;
        if (f.payload[2] != cmd_listen_seq) {
            // it names the other hub's frame, sent in the same check-in: ours did not get through
            hub_log("otherack ", f.payload, (int)f.len);
        } else if (esp_timer_get_time() < cmd_listen_deadline_us) {
            taskENTER_CRITICAL(&cmd_mux);
            cmd_retries = 0;    // it got through: no more tries
            taskEXIT_CRITICAL(&cmd_mux);
            cmd_listen_waiting_data = true;
            cmd_listen_deadline_us = esp_timer_get_time() + LISTEN_READ_DEADLINE_US;
            uint8_t out[4] = { 0x0a, hub_txseq++, dev_ctr, 0 };
            hub_seq = (uint8_t)(hub_dsn_seen + 1);
            hub_tx(1, false, f.src, out, 4, false);
            hub_log("txcmd-ack ", f.payload, (int)f.len);
        }
    }
    // a read-only command queued meanwhile rides the flap's own check-in, shared by every hub --
    // this one uses the official hub's own address, so to the flap the two are indistinguishable
    // and share one record number, which the official hub keeps advancing on its own. A number
    // that was current when this was queued is refreshed (rec_refresh_number) right below, to
    // one current now instead; still, an answer can go to whichever of the two hubs the flap
    // happens to be replying to, so this tries again on a later check-in rather than giving up
    // on the first -- never while an earlier try is still awaited, so as not to send a second
    // one into the same exchange
    if ((cmd_listen_waiting_ack || cmd_listen_waiting_data) && esp_timer_get_time() >= cmd_listen_deadline_us) {
        cmd_listen_waiting_ack = false;    // its ack or its data frame never came: tried enough
        cmd_listen_waiting_data = false;
    }
    if (cmd_readonly && f.from == LISTEN_FLAP && f.payload[0] == 0x08 && f.len > 2 &&
        !cmd_listen_waiting_ack && !cmd_listen_waiting_data) {
        uint8_t txpkt[64];
        int txlen = 0;
        bool background = false;
        uint16_t number_used = 0;
        int64_t now_s = (int64_t)time(NULL);    // a lock: not inside a critical section
        taskENTER_CRITICAL(&cmd_mux);
        if (cmd_retries > 0 && cmd_len > 0 && cmd_readonly) {
            txlen = cmd_len;
            memcpy(txpkt, cmd_buf, txlen);
            background = cmd_background;
            cmd_retries--;
            cmd_waiting_ack = false;
            // a number and a time fresh for right now, not whatever was current when this was
            // built: the session is shared, and another hub may well have sent one since then,
            // and the flap may check the time for freshness too, not just the number
            if (snap_key.valid) {
                uint16_t number = (uint16_t)(snap_key.number + 1);
                if (rec_refresh_number(&snap_key, number, now_s, txpkt, (size_t)txlen)) {
                    snap_key.number = number;
                    number_used = number;
                }
            }
        }
        taskEXIT_CRITICAL(&cmd_mux);
        if (txlen > 0) {
            txpkt[1] = hub_txseq++;
            cmd_listen_seq = txpkt[1];
            hub_seq = (uint8_t)(hub_dsn_seen + 1);
            hub_tx(1, true, f.src, txpkt, txlen, true);
            hub_log("txcmd ", txpkt, txlen);
            capture_note("txcmd ", txpkt, (size_t)txlen);
            cmd_listen_waiting_ack = true;
            cmd_listen_deadline_us = esp_timer_get_time() + LISTEN_READ_DEADLINE_US;
            if (!background) bridge_on_tx(false);
            if (number_used) bridge_on_number_used(number_used);
        }
    }
}

static volatile uint32_t hb;    // rounds of the frame task, watched by wd_task

static void frame_task(void *a)
{
    rxf_t f;
    for (;;) {
        crumb[0] = 1;
        hb++;
        if (xQueueReceive(q, &f, pdMS_TO_TICKS(10000)) != pdTRUE) continue;
        crumb[0] = 2;
        if (listening) listen_frame(&f);
        else hub_handle(&f);
        crumb[0] = 3;
    }
}

// The flap checks in about every 5 s: it is lost after several silent periods.
static led_state_t link_state(void)
{
    if (!wifi_up) return LED_NO_WIFI;
    if (listening) return LED_LISTENING;
    int64_t last = last_beacon_us;
    return last && esp_timer_get_time() - last < 20000000 ? LED_FLAP : LED_SEARCHING;
}

static void wd_task(void *a)
{
    int down = 0, told = 0;
    esp_task_wdt_add(NULL);
    for (;;) {
        esp_task_wdt_reset();
        crumb[2] = 1;
        vTaskDelay(pdMS_TO_TICKS(5000));
        if (wifi_up && !told) {
            told = 1;
            uint8_t r = (uint8_t)esp_reset_reason();
            hub_log("boot-reset-reason ", &r, 1);
            hub_log("boot-crumbs ", prev_crumb, 4);
            hub_log("prev-wifi-disc ", prev_disc, 2);
            hub_log_str("ver ", esp_app_get_description()->version);
        }
        static uint32_t last_hb;
        static int stuck;
        if (hb != last_hb) { last_hb = hb; stuck = 0; }
        else if ((stuck += 5) >= 90) { crumb[3] = 2; esp_restart(); }

        down = wifi_up ? 0 : down + 5;
        static int up;
        up = wifi_up ? up + 5 : 0;
        if (up >= 10) start_154();
        if (up == 20) { esp_ota_mark_app_valid_cancel_rollback(); fail5 = 0; }
        if (down >= 90) {
            crumb[3] = 1;
            if (fail5 < 250) fail5++;
            esp_restart();
        }
    }
}

void app_main(void)
{
    esp_log_level_set("wifi", ESP_LOG_WARN);    // its own traffic drowns ours on the serial console
    if (fail5_magic != 0xA5 || esp_reset_reason() != ESP_RST_SW) {
        fail5 = 0;
        fail5_magic = 0xA5;
    }
    memcpy(prev_disc, (const void *)&disc_last, 1);
    prev_disc[1] = disc_cnt;
    disc_last = 0;
    disc_cnt = 0;
    memcpy(prev_crumb, (const void *)crumb, 4);
    memset((void *)crumb, 0, 4);
    if (esp_reset_reason() != ESP_RST_SW) memset(prev_crumb, 0, 4);

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);
    web_assets_mount();

    cfg_load();
    memcpy(hub_mac, g_cfg.hub_mac, 8);
    listening = g_cfg.listen;
    if (!cfg_is_ready()) {
        web_setup_portal(0);
    }
    // Recovery guard: after 3 boots without Wi-Fi, open the setup portal for 5 min, so mistyped
    // Wi-Fi credentials can be fixed without USB, while still auto-retrying after outages.
    if (fail5 >= 3) {
        fail5 = 0;
        web_setup_portal(300);
    }

    q = xQueueCreate(64, sizeof(rxf_t));
    wifi_start();
    bridge_start();
    web_start();
    ota_start();
    xTaskCreate(frame_task, "frame", 8192, NULL, 6, NULL);
    xTaskCreate(wd_task, "wd", 5120, NULL, 3, NULL);
    status_led_start(link_state);
}
