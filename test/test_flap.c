// Host unit tests for src/flap.c.
//
//   gcc -std=gnu11 -Wall -Wextra -Werror -I src src/flap.c test/test_flap.c -lm -o test_flap && ./test_flap
#include "flap.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __func__, __LINE__, #c); exit(1); } } while (0)

static const uint8_t HDR[2] = { 0xa1, 0xb2 };
static uint8_t key(int i) { return (uint8_t)(0x37 + i * 13); }

static struct {
    int publishes, pet_publishes, events, keys, locks, failures, writes, revoked;
    int last_lock, last_reg, last_val;
    bool lock_ok, write_ok;
    uint8_t k4_11[8], chk12;
    char reason[128];
} spy;

static void on_publish(void *ctx, flap_pub_t what, int slot)
{
    (void)ctx; (void)slot;
    spy.publishes++;
    if (what == FLAP_PUB_PET) spy.pet_publishes++;
    if (what == FLAP_PUB_EVENT) spy.events++;
}
static bool on_lock(void *ctx, int mode) { (void)ctx; spy.locks++; spy.last_lock = mode; return spy.lock_ok; }
static void on_key(void *ctx, const uint8_t hdr[2], const uint8_t k[8], uint8_t chk)
{
    (void)ctx;
    CHECK(!memcmp(hdr, HDR, 2));
    spy.keys++;
    memcpy(spy.k4_11, k, 8);
    spy.chk12 = chk;
}
static void on_failed(void *ctx, const char *target, const char *reason)
{
    (void)ctx; (void)target;
    spy.failures++;
    snprintf(spy.reason, sizeof spy.reason, "%s", reason);
}

static bool on_write(void *ctx, uint16_t reg, uint8_t val)
{
    (void)ctx;
    if (!spy.write_ok) return false;
    spy.writes++;
    spy.last_reg = reg;
    spy.last_val = val;
    return true;
}
static void on_revoke(void *ctx) { (void)ctx; spy.revoked++; }

static const flap_ops_t OPS = {
    .publish = on_publish, .send_lock = on_lock, .set_key = on_key, .command_failed = on_failed,
    .write_register = on_write, .revoke_key = on_revoke,
};

static flap_t make(bool preload, bool toggle)
{
    memset(&spy, 0, sizeof spy);
    spy.lock_ok = spy.write_ok = true;
    flap_cfg_t cfg = { .toggle_on_in = toggle, .fallback_lock_min = 18 * 60 + 30, .fallback_unlock_min = 6 * 60 };
    CHECK(flap_parse_pets("1:Luna, 2:Milo", cfg.pets));
    flap_t f;
    flap_init(&f, &cfg, &OPS, NULL);
    if (preload) {
        flap_session_t *s = &f.st.sessions[0];
        s->used = s->verified = true;
        memcpy(s->hdr, HDR, 2);
        for (int i = 4; i < FLAP_KEY_LEN; i++) { s->k[i] = key(i); s->known |= 1u << i; }
        f.st.active = 0;
        f.st.next_session = 1;
    }
    return f;
}

static flap_time_t at(int h, int m, int s)
{
    return (flap_time_t){ .valid = true, .hour = (uint8_t)h, .min = (uint8_t)m, .sec = (uint8_t)s };
}

// Build a plaintext frame and XOR it with the session keystream.
static void frame(uint8_t *b, int n, unsigned reg, int rlen)
{
    memset(b, 0, n);
    b[0] = 0x01;
    b[4] = (uint8_t)(n - 2);
    b[5] = 0x84;
    b[6] = (uint8_t)(reg >> 8);
    b[7] = (uint8_t)reg;
    b[9] = (uint8_t)rlen;
}
static void encrypt(uint8_t *b, int n)
{
    memcpy(b + 2, HDR, 2);
    for (int i = 4; i < n; i++) b[i] ^= key(i);
}
static void send(flap_t *f, uint8_t *b, int n, flap_time_t t, int64_t ms)
{
    encrypt(b, n);
    flap_handle_frame(f, b, n, t, ms);
}

static void send_lock_report(flap_t *f, int code, flap_time_t t, int64_t ms, uint8_t *chk)
{
    uint8_t b[12];
    frame(b, 12, 36, 1);
    b[10] = (uint8_t)code;
    uint8_t x = 0;
    for (int i = 4; i < 11; i++) x ^= b[i];
    b[11] = x ^ 0x2C;
    encrypt(b, 12);
    if (chk) { *chk = 0; for (int i = 4; i < 12; i++) *chk ^= b[i]; }
    flap_handle_frame(f, b, 12, t, ms);
}

static void send_movement(flap_t *f, int h, int m, int dir, flap_time_t t, int64_t ms)
{
    uint8_t b[24];
    frame(b, 24, 1024, 13);
    b[11] = (uint8_t)h; b[12] = (uint8_t)m; b[13] = (uint8_t)dir;
    send(f, b, 24, t, ms);
}

static void send_battery(flap_t *f, int adc, int h, int m, flap_time_t t, int64_t ms)
{
    uint8_t b[14];
    frame(b, 14, 33, 3);
    b[10] = (uint8_t)adc; b[11] = (uint8_t)h; b[12] = (uint8_t)m;
    send(f, b, 14, t, ms);
}

static void pet_event(flap_t *f, int h, int m, int slot, int dir, int64_t ms)
{
    send_movement(f, h, m, dir, at(h, m, 0), ms);
    uint8_t b[14];
    frame(b, 14, 528 + 3 * (slot - 1), 3);
    b[12] = (uint8_t)dir;
    send(f, b, 14, at(h, m, 0), ms);
}

static void unknown_exit(flap_t *f, int h, int m, int64_t ms)
{
    uint8_t b[20];
    frame(b, 20, 621, 9);
    b[10] = (uint8_t)h; b[11] = (uint8_t)m;
    send(f, b, 20, at(h, m, 0), ms);
}

static void test_learns_key_and_pushes_after_parity(void)
{
    flap_t f = make(false, false);
    send_movement(&f, 14, 25, 0x61, at(14, 25, 0), 0);
    flap_session_t *s = &f.st.sessions[f.st.active];
    const int learned[] = { 4, 5, 6, 7, 8, 9, 11, 12 };
    for (int i = 0; i < 8; i++) CHECK((s->known & (1u << learned[i])) && s->k[learned[i]] == key(learned[i]));
    CHECK(!(s->known & (1u << 10)) && spy.keys == 0);

    uint8_t chk;
    send_lock_report(&f, FLAP_LOCK_KEEP_IN, at(14, 25, 10), 100, &chk);
    CHECK(s->k[10] == key(10));
    CHECK(f.st.lock_mode == FLAP_LOCK_KEEP_IN);
    CHECK(!s->verified && spy.keys == 0);

    send_battery(&f, 160, 15, 10, at(15, 10, 0), 200);
    CHECK(s->verified && spy.keys == 1 && spy.chk12 == chk);
    for (int i = 0; i < 8; i++) CHECK(spy.k4_11[i] == key(4 + i));
    CHECK(f.dirty);
}

static void test_skips_clock_near_top_of_hour_or_without_time(void)
{
    flap_t f = make(false, false);
    send_movement(&f, 14, 1, 0x61, at(14, 1, 0), 0);
    send_movement(&f, 14, 58, 0x61, at(14, 58, 30), 0);
    send_movement(&f, 14, 30, 0x61, (flap_time_t){ 0 }, 0);
    CHECK(!(f.st.sessions[f.st.active].known & ((1u << 11) | (1u << 12))));
}

static void test_timezone_mismatch_never_pushes_key(void)
{
    flap_t f = make(false, false);
    send_movement(&f, 14, 25, 0x61, at(15, 25, 0), 0);
    send_lock_report(&f, 1, at(15, 25, 10), 100, NULL);
    send_battery(&f, 160, 15, 10, at(16, 10, 0), 200);
    CHECK(!flap_key_verified(&f) && spy.keys == 0);
}

static void test_relearns_corrupt_clock_key(void)
{
    flap_t f = make(true, false);
    flap_session_t *s = &f.st.sessions[0];
    s->verified = false;
    uint8_t chk;
    send_lock_report(&f, 0, at(14, 20, 0), 0, &chk);
    s->k[11] ^= 0x40; s->k[12] ^= 0x40; s->k[10] = 0;
    send_movement(&f, 14, 25, 0x61, at(14, 25, 0), 10);
    CHECK(s->k[11] == key(11) && s->k[12] == key(12) && s->k[10] == key(10) && !s->verified);
}

static void test_resync_key(void)
{
    flap_t f = make(true, false);
    f.st.sessions[0].has_chk12 = true;
    f.st.sessions[0].chk12 = 0x64;
    flap_sync_key(&f);
    CHECK(spy.keys == 1 && spy.chk12 == 0x64);
    // state restored after a reboot pushes the same key
    flap_t g;
    flap_init(&g, &f.cfg, &OPS, &f.st);
    flap_sync_key(&g);
    CHECK(spy.keys == 2);
}

static void test_session_eviction_keeps_active(void)
{
    flap_t f = make(true, false);
    for (int i = 0; i < 20; i++) {
        uint8_t b[12];
        frame(b, 12, 36, 1);
        encrypt(b, 12);
        b[2] = 0x10; b[3] = (uint8_t)i;
        flap_handle_frame(&f, b, 12, at(10, 10, 0), i);
        CHECK(f.st.active >= 0 && f.st.sessions[f.st.active].hdr[1] == i);
    }
}

static void test_lock_report_and_dedup(void)
{
    flap_t f = make(true, false);
    send_lock_report(&f, 0, at(10, 0, 0), 1000000, NULL);
    CHECK(f.st.lock_mode == FLAP_LOCK_UNLOCKED);
    // the 12B report teaches chk12, which does not change on the following frames
    int first = spy.publishes;
    send_lock_report(&f, 0, at(10, 0, 3), 1003000, NULL);
    CHECK(spy.publishes == first);
    send_lock_report(&f, 0, at(10, 0, 6), 1006000, NULL);
    CHECK(spy.publishes > first);
}

static void test_battery(void)
{
    flap_t f = make(true, false);
    send_battery(&f, 160, 19, 0x80 | 45, at(19, 45, 0), 0);
    CHECK(f.st.battery.valid && f.st.battery.adc == 160);
    CHECK(flap_battery_volts(160) > 5.709 && flap_battery_volts(160) < 5.711);
    CHECK(flap_battery_pct(160) == 82);
    CHECK(flap_battery_pct(0) == 0 && flap_battery_pct(255) == 100);
    CHECK(!strcmp(f.st.battery.clock, "19:45"));
}

static void test_16b_battery_updates_lock(void)
{
    flap_t f = make(true, false);
    uint8_t b[16];
    frame(b, 16, 33, 5);
    b[10] = 140; b[11] = 8; b[12] = 5; b[13] = 3;
    send(&f, b, 16, at(8, 5, 0), 0);
    CHECK(f.st.lock_mode == FLAP_LOCK_LOCKED && !strcmp(f.st.battery.clock, "08:05"));
}

static void test_curfew_schedule_and_telemetry(void)
{
    flap_t f = make(true, false);
    uint8_t b[17];
    frame(b, 17, 519, 6);
    b[10] = 2; b[11] = 19; b[12] = 0; b[13] = 6; b[14] = 30;
    send(&f, b, 17, at(12, 0, 0), 0);
    CHECK(f.st.curfew.valid && f.st.curfew.state_code == 2);
    CHECK(f.st.curfew.lock_min == 19 * 60 && f.st.curfew.unlock_min == 6 * 60 + 30);
    uint8_t c[27];
    frame(c, 27, 634, 16);
    c[10] = 0x02;
    send(&f, c, 27, at(22, 0, 0), 10);
    CHECK(f.st.flap_curfew == FLAP_CURFEW_OPEN && !flap_in_curfew(&f, at(22, 0, 0)));
    frame(c, 27, 634, 16);
    c[10] = 0x01;
    send(&f, c, 27, at(12, 0, 0), 20);
    CHECK(f.st.flap_curfew == FLAP_CURFEW_LOCKED && flap_in_curfew(&f, at(12, 0, 0)));
}

static void test_command_status_failures(void)
{
    flap_t f = make(true, false);
    f.st.lock_mode = FLAP_LOCK_CURFEW;
    flap_command_progress(&f, false);
    CHECK(!strcmp(f.cmd_status, "transmitted"));
    flap_command_progress(&f, true);
    CHECK(!strcmp(f.cmd_status, "acked"));

    flap_request_lock(&f, FLAP_LOCK_UNLOCKED, 1000000);
    CHECK(!strcmp(f.cmd_status, "sending Unlocked") && spy.locks == 1 && spy.last_lock == 0);
    flap_tick(&f, at(10, 0, 0), 1000000 + FLAP_CMD_TIMEOUT_MS - 1);
    CHECK(f.pending_target == FLAP_LOCK_UNLOCKED);
    flap_tick(&f, at(10, 0, 0), 1000000 + FLAP_CMD_TIMEOUT_MS);
    CHECK(f.pending_target < 0 && strstr(f.cmd_status, "failed: timeout"));

    flap_request_lock(&f, FLAP_LOCK_KEEP_IN, 2000000);
    send_lock_report(&f, 0, at(10, 0, 0), 2000000, NULL);
    CHECK(!strcmp(f.cmd_status, "failed: flap reported Unlocked instead of Keep In") && spy.failures == 2);

    flap_request_lock(&f, FLAP_LOCK_LOCKED, 3000000);
    send_lock_report(&f, FLAP_LOCK_LOCKED, at(10, 1, 0), 3000000, NULL);
    CHECK(!strcmp(f.cmd_status, "confirmed") && spy.failures == 2);

    spy.lock_ok = false;
    flap_request_lock(&f, FLAP_LOCK_CURFEW, 4000000);
    CHECK(f.pending_target < 0 && spy.failures == 3);

    flap_refuse_lock(&f, FLAP_LOCK_KEEP_OUT, "listening");
    CHECK(!strcmp(f.cmd_status, "failed: listening") && spy.failures == 4 && spy.locks == 4);    // not sent
    flap_refuse_lock(&f, 9, "listening");
    CHECK(spy.failures == 4);
}

static void test_lock_refused_without_verified_key(void)
{
    flap_t f = make(false, false);
    flap_request_lock(&f, FLAP_LOCK_KEEP_IN, 0);
    CHECK(spy.locks == 0 && strstr(f.cmd_status, "waiting for key verification"));
    flap_request_lock(&f, 9, 0);
    CHECK(spy.locks == 0 && spy.failures == 1);
}

static void test_in_out_looked_in(void)
{
    flap_t f = make(true, false);
    f.st.lock_mode = FLAP_LOCK_UNLOCKED;
    pet_event(&f, 10, 0, 1, 0x61, 100000);
    CHECK(f.st.location[0] == FLAP_LOC_INSIDE && f.st.last_event.dir == FLAP_DIR_IN);
    pet_event(&f, 10, 1, 1, 0x40, 200000);
    CHECK(f.st.location[0] == FLAP_LOC_INSIDE && f.st.last_event.dir == FLAP_DIR_LOOKED_IN);
    pet_event(&f, 10, 2, 1, 0x62, 300000);
    CHECK(f.st.location[0] == FLAP_LOC_OUTSIDE && f.st.last_event.dir == FLAP_DIR_OUT);
    char text[80];
    pet_event(&f, 18, 55, 1, 0x61, 400000);
    flap_format_event(&f, &f.st.last_event, text, sizeof text);
    CHECK(!strcmp(text, "Luna in \xc2\xb7 18:55"));
    pet_event(&f, 21, 14, 1, 0x61, 500000);
    flap_format_event(&f, &f.st.last_event, text, sizeof text);
    CHECK(!strcmp(text, "Luna in \xc2\xb7 21:14"));
    CHECK(spy.events == 5);
}

static void test_toggle_on_in(void)
{
    flap_t f = make(true, true);
    f.st.lock_mode = FLAP_LOCK_UNLOCKED;
    f.st.location[0] = f.st.location[1] = FLAP_LOC_INSIDE;
    pet_event(&f, 12, 0, 1, 0x61, 100000);
    CHECK(f.st.location[0] == FLAP_LOC_OUTSIDE && f.st.last_event.dir == FLAP_DIR_OUT);
    pet_event(&f, 12, 10, 1, 0x61, 200000);
    CHECK(f.st.location[0] == FLAP_LOC_INSIDE);
    f.st.lock_mode = FLAP_LOCK_CURFEW;
    pet_event(&f, 20, 0, 1, 0x61, 300000);
    CHECK(f.st.location[0] == FLAP_LOC_INSIDE && f.st.last_event.dir == FLAP_DIR_IN);
    f.st.lock_mode = FLAP_LOCK_KEEP_IN;
    pet_event(&f, 12, 30, 1, 0x61, 400000);
    CHECK(f.st.location[0] == FLAP_LOC_INSIDE && f.st.last_event.dir == FLAP_DIR_IN);
}

static void test_unknown_exit_inference(void)
{
    flap_t f = make(true, true);
    f.st.lock_mode = FLAP_LOCK_UNLOCKED;
    f.st.location[0] = FLAP_LOC_INSIDE;
    f.st.location[1] = FLAP_LOC_OUTSIDE;
    unknown_exit(&f, 11, 15, 100000);
    CHECK(f.st.location[0] == FLAP_LOC_OUTSIDE && f.st.last_event.slot == 1 && f.st.last_event.inferred);
    CHECK(f.pending_unknown_exits == 0);
    f.st.location[0] = f.st.location[1] = FLAP_LOC_INSIDE;
    unknown_exit(&f, 11, 20, 200000);
    CHECK(f.st.last_event.slot == 0 && f.pending_unknown_exits == 1);
    pet_event(&f, 11, 25, 1, 0x61, 300000);
    CHECK(f.st.location[0] == FLAP_LOC_INSIDE && f.st.last_event.dir == FLAP_DIR_IN);
    CHECK(f.pending_unknown_exits == 0);
}

static void test_curfew_wrap_and_tried_to_go_out(void)
{
    flap_t f = make(true, false);
    CHECK(flap_in_curfew(&f, at(18, 30, 0)) && flap_in_curfew(&f, at(23, 59, 0)));
    CHECK(flap_in_curfew(&f, at(0, 0, 0)) && flap_in_curfew(&f, at(5, 59, 0)));
    CHECK(!flap_in_curfew(&f, at(6, 0, 0)) && !flap_in_curfew(&f, at(12, 0, 0)));
    CHECK(!flap_in_curfew(&f, (flap_time_t){ 0 }));
    f.st.curfew.valid = true;
    f.st.curfew.lock_min = 9 * 60;
    f.st.curfew.unlock_min = 17 * 60;
    CHECK(flap_in_curfew(&f, at(9, 0, 0)) && flap_in_curfew(&f, at(16, 59, 0)) && !flap_in_curfew(&f, at(17, 0, 0)));
    f.st.lock_mode = FLAP_LOCK_CURFEW;
    f.st.location[0] = FLAP_LOC_INSIDE;
    pet_event(&f, 10, 0, 1, 0x62, 100000);
    CHECK(f.st.last_event.dir == FLAP_DIR_TRIED_OUT && f.st.location[0] == FLAP_LOC_INSIDE);
}

static void test_flip(void)
{
    flap_t f = make(true, false);
    f.st.location[0] = FLAP_LOC_INSIDE;
    flap_flip_pet(&f, 1, at(1, 2, 3));
    CHECK(f.st.location[0] == FLAP_LOC_OUTSIDE && !strcmp(f.st.since[0], "01:02:03"));
    flap_flip_pet(&f, 1, at(1, 2, 4));
    CHECK(f.st.location[0] == FLAP_LOC_INSIDE && spy.pet_publishes == 2);
    flap_flip_pet(&f, 0, at(1, 2, 5));
    flap_flip_pet(&f, 9, at(1, 2, 5));
    CHECK(spy.pet_publishes == 2);
}

static void test_names_and_parsing(void)
{
    char pets[FLAP_MAX_PETS][FLAP_NAME_LEN];
    CHECK(flap_parse_pets("", pets));
    CHECK(flap_parse_pets(" 2 : Mr Tibbs ,8:Z", pets) && !strcmp(pets[1], "Mr Tibbs") && !strcmp(pets[7], "Z"));
    CHECK(!flap_parse_pets("0:A", pets) && !flap_parse_pets("9:A", pets) && !flap_parse_pets("Luna", pets));
    CHECK(!flap_parse_pets("1:", pets));
    uint16_t m;
    CHECK(flap_parse_hhmm("06:05", &m) && m == 365);
    CHECK(!flap_parse_hhmm("24:00", &m) && !flap_parse_hhmm("12:60", &m) && !flap_parse_hhmm("1200", &m));
    CHECK(flap_lock_from_name("keep in") == 1 && flap_lock_from_name("NotAMode") == -1);
}

// Report the flap clock at host hour h, the flap being off by `offset` hours.
static void clock_report(flap_t *f, int h, int offset, int minute)
{
    send_battery(f, 160, (h + offset) % 24, minute, at(h, minute, 0), h * 3600000LL + minute);
}

// A new session whose key is learned while the flap clock is off by `offset` hours.
static flap_t learned_with_offset(int start, int offset, int hours)
{
    flap_t f = make(false, false);
    send_movement(&f, (start + offset) % 24, 30, 0x61, at(start, 30, 0), 0);
    send_lock_report(&f, 1, at(start, 30, 5), 10, NULL);
    for (int i = 1; i < hours; i++) clock_report(&f, (start + i) % 24, offset, 30);
    return f;
}

static void test_key_proof_needs_enough_hours(void)
{
    // a correct clock is proven within 9 consecutive hours, whatever the start
    for (int start = 0; start < 24; start++) {
        flap_t f = learned_with_offset(start, 0, 2);
        CHECK(flap_key_verified(&f));
        int hours = 2;
        while (!flap_key_proven(&f)) {
            CHECK(hours < 9);
            clock_report(&f, (start + hours++) % 24, 0, 30);
        }
    }
}

static void test_wrong_offset_is_never_proven(void)
{
    // even offsets pass the even/odd check, but must never allow writing the clock
    for (int offset = 1; offset < 24; offset++) {
        for (int start = 0; start < 24; start++) {
            flap_t f = learned_with_offset(start, offset, 1);
            for (int i = 1; i < 48; i++) {
                clock_report(&f, (start + i) % 24, offset, 30);
                flap_tick(&f, at((start + i) % 24, 30, 10), i * 3600000LL);
                CHECK(!flap_key_proven(&f));
            }
            CHECK(spy.writes == 0);
        }
    }
}

static void test_false_verification_is_revoked(void)
{
    flap_t f = learned_with_offset(2, 2, 2);        // 02h and 03h with +2 h: passes parity
    CHECK(flap_key_verified(&f) && spy.keys == 1);
    clock_report(&f, 4, 2, 5);                      // near the top of the hour: ignored
    CHECK(flap_key_verified(&f) && spy.revoked == 0);
    clock_report(&f, 4, 2, 30);
    CHECK(!flap_key_verified(&f) && spy.revoked == 1);
}

static flap_t proven(void)
{
    flap_t f = learned_with_offset(0, 0, 9);
    CHECK(flap_key_proven(&f));
    return f;
}

static void test_clock_sync_sequence(void)
{
    flap_t f = proven();
    int64_t ms = 100000000;
    flap_command_progress(&f, true);
    CHECK(!strcmp(f.cmd_status, "acked"));
    snprintf(f.cmd_status, sizeof f.cmd_status, "confirmed");

    flap_tick(&f, (flap_time_t){ 0 }, ms);          // no time
    flap_tick(&f, at(10, 0, 10), ms);               // too close to the hour change
    flap_tick(&f, at(10, 58, 10), ms);
    flap_tick(&f, at(10, 20, 50), ms);
    CHECK(spy.writes == 0);
    flap_tick(&f, at(10, 20, 10), ms);
    CHECK(spy.writes == 1 && spy.last_reg == FLAP_REG_MINUTE && spy.last_val == 20);
    flap_command_progress(&f, false);               // transmitted: wait for the ack
    flap_tick(&f, at(10, 20, 15), ms + 5000);
    CHECK(spy.writes == 1);
    flap_command_progress(&f, true);
    flap_tick(&f, at(10, 20, 16), ms + 6000);
    CHECK(spy.writes == 2 && spy.last_reg == FLAP_REG_HOUR && spy.last_val == 10);
    CHECK(!f.clock.synced);
    flap_command_progress(&f, true);
    flap_tick(&f, at(10, 20, 22), ms + 12000);
    CHECK(f.clock.synced && !strcmp(f.clock.synced_at, "10:20:22"));
    CHECK(!strcmp(f.cmd_status, "confirmed"));      // lock command status untouched

    // nothing more until the daily resynchronisation
    flap_tick(&f, at(12, 20, 0), ms + 7200000);
    CHECK(spy.writes == 2);
    flap_tick(&f, at(10, 20, 22), ms + 12000 + FLAP_CLOCK_PERIOD_MS);
    CHECK(spy.writes == 3);
}

static void finish_sync(flap_t *f, int h, int m, int64_t ms)
{
    flap_tick(f, at(h, m, 10), ms);
    for (int i = 0; i < 2; i++) {
        flap_command_progress(f, true);
        flap_tick(f, at(h, m, 12), ms + 2000);
    }
    CHECK(f->clock.synced && !f->clock.step);
}

static void test_clock_sync_on_dst_and_wrong_flap_clock(void)
{
    flap_t f = proven();
    int64_t ms = 100000000;
    finish_sync(&f, 1, 30, ms);
    int writes = spy.writes, keys = spy.keys;

    flap_time_t summer = at(3, 30, 0);
    summer.dst = true;
    flap_tick(&f, summer, ms + 600000);             // daylight saving change
    CHECK(spy.writes == writes + 1);

    f = proven();
    finish_sync(&f, 1, 30, ms);
    writes = spy.writes;
    keys = spy.keys;
    clock_report(&f, 14, 1, 30);                    // the flap is one hour off
    CHECK(flap_key_verified(&f) && flap_key_proven(&f));    // a proven key is kept
    CHECK(spy.revoked == 0 && spy.keys == keys && f.clock.flap_wrong);
    flap_tick(&f, at(2, 0 + 15, 0), ms + FLAP_CLOCK_WRONG_MS - 1);
    CHECK(spy.writes == writes);
    flap_tick(&f, at(2, 31, 0), ms + 2000 + FLAP_CLOCK_WRONG_MS);
    CHECK(spy.writes == writes + 1);
}

static void test_clock_sync_failures(void)
{
    flap_t f = proven();
    int64_t ms = 100000000;
    spy.write_ok = false;                           // radio busy
    flap_tick(&f, at(10, 20, 0), ms);
    CHECK(!f.clock.step);
    spy.write_ok = true;
    flap_tick(&f, at(10, 20, 0), ms + FLAP_CLOCK_BUSY_MS - 1);
    CHECK(spy.writes == 0);
    ms += FLAP_CLOCK_BUSY_MS;
    flap_tick(&f, at(10, 21, 0), ms);
    CHECK(spy.writes == 1 && f.clock.step == 1);
    flap_tick(&f, at(10, 21, 40), ms + FLAP_CMD_TIMEOUT_MS);    // no answer
    CHECK(!f.clock.step && !f.clock.synced);
    flap_tick(&f, at(10, 22, 0), ms + FLAP_CLOCK_RETRY_MS - 1);
    CHECK(spy.writes == 1);
    ms += FLAP_CLOCK_RETRY_MS;
    flap_tick(&f, at(10, 31, 0), ms);
    CHECK(spy.writes == 2);
    flap_request_lock(&f, FLAP_LOCK_LOCKED, ms + 1000);          // lock has priority
    CHECK(!f.clock.step && spy.locks == 1);
    flap_command_progress(&f, true);
    CHECK(!strcmp(f.cmd_status, "acked"));
    flap_tick(&f, at(10, 41, 0), ms + FLAP_CLOCK_RETRY_MS);      // lock timed out first
    CHECK(spy.failures == 1);
}

static void test_rename_and_unnamed_pets(void)
{
    flap_t f = make(true, false);
    char name[FLAP_NAME_LEN], list[272], text[80];
    CHECK(flap_pet_known(&f, 1) && flap_pet_known(&f, 2) && !flap_pet_known(&f, 3));
    CHECK(!flap_pet_known(&f, 0) && !flap_pet_known(&f, 9));

    // a pet the flap reports without a configured name appears as "Pet <slot>"
    f.st.lock_mode = FLAP_LOCK_UNLOCKED;
    pet_event(&f, 10, 0, 3, 0x61, 100000);
    CHECK(flap_pet_known(&f, 3));
    flap_pet_name(&f, 3, name, sizeof name);
    CHECK(!strcmp(name, "Pet 3"));

    CHECK(flap_rename_pet(&f, 3, "  Chlo\xc3\xa9: \"the cat\"  "));
    flap_pet_name(&f, 3, name, sizeof name);
    CHECK(!strcmp(name, "Chlo\xc3\xa9: \"the cat\""));
    flap_format_event(&f, &f.st.last_event, text, sizeof text);
    CHECK(!strncmp(text, "Chlo\xc3\xa9", 6));
    CHECK(f.st.location[2] == FLAP_LOC_INSIDE);

    // the stored list round-trips
    flap_format_pets(&f.cfg, list, sizeof list);
    CHECK(!strcmp(list, "1:Luna,2:Milo,3:Chlo\xc3\xa9: \"the cat\""));
    char pets[FLAP_MAX_PETS][FLAP_NAME_LEN];
    CHECK(flap_parse_pets(list, pets) && !memcmp(pets, f.cfg.pets, sizeof pets));

    // refused names leave the pet unchanged
    CHECK(!flap_rename_pet(&f, 1, "a,b") && !flap_rename_pet(&f, 1, "a\nb"));
    CHECK(!flap_rename_pet(&f, 1, "0123456789012345678901234567890x"));
    CHECK(!flap_rename_pet(&f, 0, "x") && !flap_rename_pet(&f, 9, "x"));
    CHECK(!strcmp(f.cfg.pets[0], "Luna"));

    // the longest names of all slots fit in the stored list
    for (int slot = 1; slot <= FLAP_MAX_PETS; slot++)
        CHECK(flap_rename_pet(&f, slot, "0123456789012345678901234567890"));
    flap_format_pets(&f.cfg, list, sizeof list);
    CHECK(strlen(list) == sizeof list - 1 && flap_parse_pets(list, pets));

    // "" or the default name removes the name; a located pet stays known
    CHECK(flap_rename_pet(&f, 3, "") && flap_rename_pet(&f, 4, "Pet 4") && flap_rename_pet(&f, 5, "   "));
    CHECK(flap_pet_known(&f, 3) && !flap_pet_known(&f, 4) && !flap_pet_known(&f, 5));
    CHECK(!f.cfg.pets[3][0]);
}

static void test_garbage_frames_are_safe(void)
{
    flap_t f = make(true, true);
    uint32_t seed = 1;
    for (int i = 0; i < 200000; i++) {
        uint8_t b[127];
        seed = seed * 1103515245u + 12345u;
        int n = (int)((seed >> 16) % sizeof b);
        for (int j = 0; j < n; j++) { seed = seed * 1103515245u + 12345u; b[j] = (uint8_t)(seed >> 16); }
        if (n > 0) b[0] = 0x01;
        if (n > 4 && (i & 1)) { b[2] = HDR[0]; b[3] = HDR[1]; b[4] = (uint8_t)((n - 2) ^ key(4)); }
        flap_handle_frame(&f, b, n, at(i % 24, i % 60, 0), i);
    }
}

int main(void)
{
    test_learns_key_and_pushes_after_parity();
    test_skips_clock_near_top_of_hour_or_without_time();
    test_timezone_mismatch_never_pushes_key();
    test_relearns_corrupt_clock_key();
    test_resync_key();
    test_session_eviction_keeps_active();
    test_lock_report_and_dedup();
    test_battery();
    test_16b_battery_updates_lock();
    test_curfew_schedule_and_telemetry();
    test_command_status_failures();
    test_lock_refused_without_verified_key();
    test_in_out_looked_in();
    test_toggle_on_in();
    test_unknown_exit_inference();
    test_curfew_wrap_and_tried_to_go_out();
    test_flip();
    test_names_and_parsing();
    test_key_proof_needs_enough_hours();
    test_wrong_offset_is_never_proven();
    test_false_verification_is_revoked();
    test_clock_sync_sequence();
    test_clock_sync_on_dst_and_wrong_flap_clock();
    test_clock_sync_failures();
    test_rename_and_unnamed_pets();
    test_garbage_frames_are_safe();
    printf("All flap tests passed\n");
    return 0;
}
