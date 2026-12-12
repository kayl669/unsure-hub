// Services of the radio side (main.c) used by the embedded bridge.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "capture.h"
#include "listen.h"
#include "record.h"

// Install the session keystream used to encrypt commands.
void hub_set_key(const uint8_t hdr[2], const uint8_t k4_11[8], uint8_t chk12);
// Queue "write reg 36" for the next flap check-in. False if no session key is set, or in
// listening mode.
bool hub_queue_lock(uint8_t mode);
// Queue a one byte register write. False if no key is set, a command is still waiting, or
// in listening mode.
bool hub_queue_write(uint16_t reg, uint8_t value);
// Forget the session key.
void hub_clear_key(void);
// Queue a command made with record.h, sent as the reply to the next check-in. False if a
// command is still waiting, or in listening mode and readonly is not set. A background
// command gives way to the next one, and its progress is not reported to the bridge. readonly
// says the command cannot change anything the flap keeps (a state request, say): such a one
// is let through even while listening, over a few check-ins if need be, racing the other hub
// for each rather than leaving listening mode.
bool hub_queue_record(const uint8_t *frame, size_t n, bool background, bool readonly);
// Text log line, kept for the status page.
void hub_log_str(const char *ev, const char *t);
// flap.c's current command key, kept on hand so listen_frame can re-stamp a queued readonly
// command's record number (rec_refresh_number) right before it goes out -- see
// flap_record_number_used. k and number are undefined when valid is false.
void hub_sync_key(const uint8_t k[REC_KEY_LEN], uint16_t number, bool valid);

typedef struct {
    bool started;
    uint8_t channel;
    int8_t last_rssi;                // meaningful once a frame was received
    uint32_t frames, dropped;        // received
    uint32_t tx_done, tx_failed;     // sent
    uint32_t tx_acked;               // of tx_done, those a MAC ack came back for
    int32_t last_tx_us;              // time taken by the last transmission
} hub_radio_t;

// State and counters of the 802.15.4 radio.
void hub_get_radio(hub_radio_t *out);

// Listening mode, kept across restarts: the hub sends nothing, and logs the exchanges of
// the flap with another hub.
void hub_set_listening(bool on);
bool hub_listening(void);

// What the listening mode has heard: the radio addresses of the flap and of the hubs, newest
// state. Returns how many entries were copied into out (at most max).
int hub_heard(listen_peer_t *out, int max);
// The hub whose frames the log shows while listening, and the flap's frames to it: false when
// it shows them all. Set with NULL to show them all again. Forgotten when listening starts.
bool hub_get_listen_filter(uint8_t out[8]);
void hub_set_listen_filter(const uint8_t addr[8]);
// The radio address of this hub, whose commands a flap answers: that of another hub takes its
// flap over without pairing. Kept across restarts.
void hub_get_address(uint8_t out[8]);
void hub_set_address(const uint8_t addr[8]);
// The one built from the MAC of the chip, which hub_set_address replaces.
void hub_default_address(uint8_t out[8]);

// Arms the capture (capture.h) that freezes a setting reaching further than the command key.
// Armed from the start of listening and rearmed on its own on a session change (main.c);
// bridge_tick rearms it too whenever the command key is ready and it has stopped (full)
// meanwhile, so nothing manual is needed once a session is being followed.
void hub_capture_arm(void);
// Whether the capture is still waiting for frames (so bridge_tick need not rearm it).
bool hub_capture_armed(void);
// Copies the frames captured so far into out (at most max), and tells through *armed whether
// the capture is still waiting for more. Returns how many were copied.
int hub_capture(capture_frame_t *out, int max, bool *armed);
