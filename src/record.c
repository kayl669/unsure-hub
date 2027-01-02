#include "record.h"
#include "surenet_key.h"

#include <stdio.h>
#include <string.h>

// record types
#define TYPE_ACK      0x00
#define TYPE_BATTERY  0x0c
#define TYPE_STATUS   0x0d
#define TYPE_SETTING  0x11
#define TYPE_REQUEST  0x01

// lengths of the records of a report: an acknowledgement, the echo of a time or register
// command, a battery, a passage or state, a curfew
#define ACK_RECORD     11
#define ECHO_RECORD    13
#define BATTERY_RECORD 24
#define LONG_RECORD    30
#define CURFEW_RECORD  52
// plausible voltages of the four cells of a flap, in millivolts
#define BATTERY_MIN    1000
#define BATTERY_MAX    10000

// a record of a setting in a report: the length of the bytes after it, then the same as a
// command, the first one starting at byte 6
#define RECORD_LEN    18
// XOR of the plain bytes 4..end of a command, byte 5 left out
#define CHECK         0xb9
#define CURFEW_FLAGS  0x1e    // +2/+6 of an entry, above the hour's bit 4
#define CURFEW_MARK   0x6b    // +3/+7 of an entry
// a command is made a few seconds before it is heard; the clocks may differ a little
#define TIME_BEFORE   30
#define TIME_AFTER    5
// the flap reports a setting at its next check-in, and the hub acknowledges it at once
#define STEP_MAX      20

const uint8_t REC_FLAP[REC_TARGET_LEN] = { 0, 0, 0, 0, 0, 0, 0x07 };

void rec_pack_time(int64_t utc, uint8_t out[4])
{
    int64_t days = utc / 86400, rest = utc % 86400;
    // civil date from the days since 1970 (Howard Hinnant's algorithm)
    int64_t z = days + 719468;
    int64_t era = z / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    unsigned day = doy - (153 * mp + 2) / 5 + 1;
    unsigned month = mp < 10 ? mp + 3 : mp - 9;
    unsigned year = (unsigned)(yoe + era * 400) + (month <= 2);
    uint32_t v = (uint32_t)((year - 2000) & 63) << 26 | (uint32_t)month << 22 | (uint32_t)day << 17 |
                 (uint32_t)(rest / 3600) << 12 | (uint32_t)(rest / 60 % 60) << 6 | (uint32_t)(rest % 60);
    for (int i = 0; i < 4; i++) out[i] = (uint8_t)(v >> (8 * i));
}

int64_t rec_unpack_time(const uint8_t in[4])
{
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) v |= (uint32_t)in[i] << (8 * i);
    int year = 2000 + (int)(v >> 26 & 63), month = (int)(v >> 22 & 15), day = (int)(v >> 17 & 31);
    if (month < 1 || month > 12 || day < 1 || (v >> 12 & 31) > 23 || (v >> 6 & 63) > 59 || (v & 63) > 59) return 0;
    // days since 1970 of a civil date (Howard Hinnant's algorithm)
    int y = year - (month <= 2);
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (unsigned)((153 * (month > 2 ? month - 3 : month + 9) + 2) / 5 + day - 1);
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = (int64_t)era * 146097 + (int64_t)doe - 719468;
    return days * 86400 + (int64_t)(v >> 12 & 31) * 3600 + (int64_t)(v >> 6 & 63) * 60 + (int64_t)(v & 63);
}

void rec_to_hex(const uint8_t *b, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[b[i] >> 4];
        out[2 * i + 1] = digits[b[i] & 0xf];
    }
    out[2 * n] = '\0';
}

// The check byte of the plain bytes 4..n-1 of a command.
static uint8_t checksum(const uint8_t *p, size_t n)
{
    uint8_t x = CHECK;
    for (size_t i = 4; i < n; i++) {
        if (i != 5) x ^= p[i];
    }
    return x;
}

static bool checks(const uint8_t *b, size_t n, const uint8_t k[REC_KEY_BYTES])
{
    uint8_t x = 0;
    for (size_t i = 4; i < n; i++) {
        if (i != 5) x ^= b[i] ^ REC_KEY_AT(k, i);
    }
    return x == CHECK;
}

static bool is_command(const uint8_t *b, size_t n)
{
    return (n == REC_SETTING_LEN || n == REC_ACK_LEN) && b[0] == 0x01;
}

// A command of a hub gives the first byte of the session XORed with 07.
static bool same_session(const uint8_t *command, const uint8_t *report)
{
    return (command[2] ^ 0x07) == report[2] && command[3] == report[3];
}

// Finds the time of a command heard at utc from its lowest byte (minute and second).
static bool find_time(uint8_t low, int64_t utc, uint8_t out[4], int64_t *made)
{
    for (int d = 0; d <= TIME_BEFORE; d++) {
        // the usual delay first, then further from it on either side
        const int delays[2] = { 3 + d, 3 - d };
        for (int i = 0; i < 2; i++) {
            if (delays[i] < -TIME_AFTER || delays[i] > TIME_BEFORE) continue;
            *made = utc - delays[i];
            rec_pack_time(*made, out);
            if (out[0] == low) return true;
        }
    }
    return false;
}

// Whether a decoded setting command is one a hub sends. This tells a key solved with the
// report of an earlier change of the same target, which the checksums let through.
static bool makes_sense(const uint8_t *s, const uint8_t k[REC_KEY_BYTES])
{
    uint8_t p[REC_SETTING_LEN];
    for (int i = 14; i < REC_SETTING_LEN - 1; i++) p[i] = s[i] ^ REC_KEY_AT(k, i);
    if (!memcmp(p + 14, REC_FLAP, REC_TARGET_LEN)) {
        return !p[22] && p[23] == REC_FLAP_END && p[21] >= REC_KEEP_IN && p[21] <= REC_UNLOCKED;
    }
    return !p[23] && p[21] >= REC_OUTDOOR && p[21] <= REC_KEEP_OUT;
}

// What the three frames of a command give whatever its length sn and type: the keystream up to
// byte 16. False if they do not fit each other.
static bool solve_head(const uint8_t *s, size_t sn, int64_t s_at, const uint8_t *r, int64_t r_at,
                       const uint8_t *a, int64_t a_at, uint8_t *k, int64_t *s_made)
{
    // An acknowledgement of an older report would give a wrong key that the checks below may
    // not tell: the three frames have to follow each other.
    if (r_at < s_at || r_at - s_at > STEP_MAX || a_at < r_at || a_at - r_at > STEP_MAX) return false;
    REC_KEY_AT(k, 4) = s[4] ^ (uint8_t)(sn - 2);
    if ((a[4] ^ REC_KEY_AT(k, 4)) != REC_ACK_LEN - 2) return false;
    // an acknowledgement: type 0, a zero, number and time, the acknowledged type, two zeros
    REC_KEY_AT(k, 6) = a[6] ^ TYPE_ACK;
    REC_KEY_AT(k, 7) = a[7];
    REC_KEY_AT(k, 15) = a[15];
    REC_KEY_AT(k, 16) = a[16];
    if (s[7] != REC_KEY_AT(k, 7)) return false;
    uint8_t cmd_type = s[6] ^ REC_KEY_AT(k, 6);
    // the report starts with the record of the command, one byte further: its length (RECORD_LEN
    // for a setting) and the same type
    if ((uint8_t)(r[6] ^ REC_KEY_AT(k, 6)) != (uint8_t)(sn - 7) || (r[7] ^ REC_KEY_AT(k, 7)) != cmd_type) return false;
    REC_KEY_AT(k, 8) = r[8];
    uint8_t date[4];
    rec_pack_time(r_at, date);
    REC_KEY_AT(k, 14) = r[14] ^ date[3];
    // The acknowledgement repeats the number of the record it answers: that of the command,
    // or the next one, of the status following it.
    uint8_t acked = a[14] ^ REC_KEY_AT(k, 14);
    if (acked != cmd_type && acked != TYPE_STATUS) return false;
    unsigned next = acked == TYPE_STATUS;
    REC_KEY_AT(k, 9) = r[9] ^ (uint8_t)((a[8] ^ REC_KEY_AT(k, 8)) - next);
    unsigned number = (unsigned)((a[9] ^ REC_KEY_AT(k, 9)) << 8 | (a[8] ^ REC_KEY_AT(k, 8))) - next;
    REC_KEY_AT(k, 10) = r[10] ^ (uint8_t)(number >> 8);
    uint8_t t[4];
    if (!find_time(s[10] ^ REC_KEY_AT(k, 10), s_at, t, s_made)) return false;
    for (int i = 11; i <= 13; i++) REC_KEY_AT(k, i) = s[i] ^ t[i - 10];
    return true;
}

// The acknowledgement has a time of its own, after that of the command.
static bool ack_time_fits(const uint8_t *a, const uint8_t *k, int64_t a_at, int64_t s_made)
{
    uint8_t t[4], found[4];
    int64_t a_made;
    for (int i = 0; i < 4; i++) t[i] = a[10 + i] ^ REC_KEY_AT(k, 10 + i);
    return find_time(t[0], a_at, found, &a_made) && !memcmp(t, found, 4) && a_made >= s_made;
}

// Solves the keystream from a setting command, the report of the flap answering it and the
// command acknowledging a record of that report. Every guess is then checked against both
// commands.
static bool solve(const uint8_t *s, int64_t s_at, const uint8_t *r, int64_t r_at,
                  const uint8_t *a, int64_t a_at, rec_key_t *key)
{
    uint8_t k[REC_KEY_BYTES] = { 0 };
    int64_t s_made;
    if (!solve_head(s, REC_SETTING_LEN, s_at, r, r_at, a, a_at, k, &s_made) ||
        (s[6] ^ REC_KEY_AT(k, 6)) != REC_SETTING) {
        return false;
    }
    for (int i = 16; i < 23; i++) REC_KEY_AT(k, i + 1) = r[i + 1] ^ s[i] ^ REC_KEY_AT(k, i);
    REC_KEY_AT(k, 24) = r[24];      // the report ends the record with a zero, whatever the command did
    if (!checks(s, REC_SETTING_LEN, k) || !checks(a, REC_ACK_LEN, k) || !makes_sense(s, k)) return false;
    if (!ack_time_fits(a, k, a_at, s_made)) return false;

    memset(key, 0, sizeof *key);
    key->valid = 1;
    memcpy(key->hdr, r + 2, 2);
    key->raw5 = s[5];
    memcpy(key->k, k, sizeof k);
    key->number = (uint16_t)((s[9] ^ REC_KEY_AT(k, 9)) << 8 | (s[8] ^ REC_KEY_AT(k, 8)));
    return true;
}

int rec_first_record(const rec_learn_t *l, const uint8_t *b, size_t n)
{
    if (!l->head.valid || n < 19 || n > 127 || b[0] != 0x01 || !same_session(l->setting, b) ||
        (uint8_t)(b[4] ^ l->head.k4) != (uint8_t)(n - 2)) {
        return -1;
    }
    uint8_t length = b[6] ^ l->head.k6, type = b[7] ^ l->head.k7;
    if (length == LONG_RECORD && type == REC_PASSAGE) return REC_FIRST_PASSAGE;
    if (length == LONG_RECORD || length == ACK_RECORD || length == ECHO_RECORD || length == RECORD_LEN ||
        length == BATTERY_RECORD || length == CURFEW_RECORD) {
        return REC_FIRST_OTHER;
    }
    return -1;
}

void rec_hear_report(rec_learn_t *l, const uint8_t *b, size_t n, int64_t utc)
{
    if (n <= REC_SETTING_LEN || b[0] != 0x01 || !l->has_setting || !same_session(l->setting, b)) return;
    unsigned i = l->next++ % REC_REPORTS;
    memcpy(l->reports[i].b, b, REC_SETTING_LEN);
    l->reports[i].at = utc;
    l->reports[i].used = true;
}

// The bytes 14..24 of the keystream from a setting of the flap itself and a report of it, with no
// acknowledgement. The target there is known, which gives the two bytes the acknowledgement
// gives, and the report repeats the rest. Bytes 9..13 (number, time) stay unknown: the record of
// the report carries the flap's own number, not the command's.
static bool solve_partial(const uint8_t *s, int64_t s_at, const uint8_t *r, int64_t r_at, rec_key_t *key)
{
    if (r_at < s_at || r_at - s_at > STEP_MAX) return false;
    uint8_t k[REC_KEY_BYTES] = { 0 };
    REC_KEY_AT(k, 4) = s[4] ^ (REC_SETTING_LEN - 2);
    REC_KEY_AT(k, 6) = s[6] ^ REC_SETTING;
    REC_KEY_AT(k, 7) = s[7];
    if ((r[6] ^ REC_KEY_AT(k, 6)) != RECORD_LEN || (r[7] ^ REC_KEY_AT(k, 7)) != REC_SETTING) return false;
    REC_KEY_AT(k, 8) = r[8];
    uint8_t date[4];
    rec_pack_time(r_at, date);
    REC_KEY_AT(k, 14) = r[14] ^ date[3];
    for (int i = 14; i < 14 + REC_TARGET_LEN; i++) REC_KEY_AT(k, i) = s[i] ^ REC_FLAP[i - 14];
    if (REC_KEY_AT(k, 14) != (uint8_t)(r[14] ^ date[3])) return false;
    // the report repeats the target one byte further: it has to agree with what is known
    for (int i = 16; i < 14 + REC_TARGET_LEN - 1; i++) {
        if ((uint8_t)(r[i + 1] ^ s[i] ^ REC_KEY_AT(k, i)) != REC_KEY_AT(k, i + 1)) return false;
    }
    for (int i = 14 + REC_TARGET_LEN - 1; i < 23; i++) REC_KEY_AT(k, i + 1) = r[i + 1] ^ s[i] ^ REC_KEY_AT(k, i);
    REC_KEY_AT(k, 24) = r[24];
    if (!makes_sense(s, k)) return false;

    memset(key, 0, sizeof *key);
    key->valid = 1;
    memcpy(key->hdr, r + 2, 2);
    key->raw5 = s[5];
    memcpy(key->k, k, sizeof k);
    return true;
}

bool rec_partial_key(const rec_learn_t *l, rec_key_t *key)
{
    if (!l->has_setting) return false;
    for (int i = 0; i < REC_REPORTS; i++) {
        if (l->reports[i].used && solve_partial(l->setting, l->setting_at, l->reports[i].b, l->reports[i].at, key)) {
            return true;
        }
    }
    return false;
}

bool rec_hear_command(rec_learn_t *l, const uint8_t *b, size_t n, int64_t utc, rec_key_t *key)
{
    if (!is_command(b, n)) return false;
    if (n == REC_SETTING_LEN) {
        memset(l, 0, sizeof *l);
        memcpy(l->setting, b, REC_SETTING_LEN);
        l->setting_at = utc;
        l->has_setting = true;
        l->head.valid = true;
        l->head.k4 = b[4] ^ (REC_SETTING_LEN - 2);
        l->head.k6 = b[6] ^ REC_SETTING;
        l->head.k7 = b[7];
        return false;
    }
    if (!l->has_setting || b[2] != l->setting[2] || b[3] != l->setting[3]) return false;
    for (int i = 0; i < REC_REPORTS; i++) {
        if (l->reports[i].used && solve(l->setting, l->setting_at, l->reports[i].b, l->reports[i].at,
                                        b, utc, key)) {
            return true;
        }
    }
    return false;
}

bool rec_solve_further(const uint8_t *s, size_t sn, int64_t s_at, const uint8_t *r, size_t rn, int64_t r_at,
                       const uint8_t *a, size_t an, int64_t a_at, rec_deep_key_t *key, uint8_t *type)
{
    // the report repeats the whole command one byte further (same rule as a plain setting), and
    // may run on with other records besides: only a minimum length is asked of it. A shorter
    // command would leave nothing past the acknowledgement to propagate, and REC_DEEP_KEY_LEN
    // bounds the array below
    if (sn < 18 || rn < sn + 1 || sn > REC_DEEP_KEY_LEN || an != REC_ACK_LEN ||
        s[0] != 0x01 || r[0] != 0x01 || a[0] != 0x01 || !same_session(s, r) || s[2] != a[2] || s[3] != a[3]) {
        return false;
    }
    uint8_t k[REC_DEEP_KEY_BYTES] = { 0 };
    int64_t s_made;
    if (!solve_head(s, sn, s_at, r, r_at, a, a_at, k, &s_made)) return false;
    uint8_t cmd_type = s[6] ^ REC_KEY_AT(k, 6);
    // carries the keystream on from byte 16, as far as the command still has a byte to compare
    // against the report: nothing about what either one means is used here, only that they
    // agree. Stops one byte short of the command's own checksum, which solve() shows the flap
    // does not always echo faithfully for the last byte of a plain setting either.
    for (size_t i = 16; i + 2 < sn; i++) REC_KEY_AT(k, i + 1) = r[i + 1] ^ s[i] ^ REC_KEY_AT(k, i);
    if (!checks(a, REC_ACK_LEN, k)) return false;
    if (!ack_time_fits(a, k, a_at, s_made)) return false;

    memset(key, 0, sizeof *key);
    key->valid = 1;
    memcpy(key->hdr, r + 2, 2);
    key->raw5 = s[5];
    memcpy(key->k, k, sizeof k);
    key->reach = (uint8_t)(sn - 1);
    key->number = (uint16_t)((s[9] ^ REC_KEY_AT(k, 9)) << 8 | (s[8] ^ REC_KEY_AT(k, 8)));
    if (type) *type = cmd_type;
    return true;
}

bool rec_read_command(const rec_key_t *key, const uint8_t *b, size_t n, rec_setting_t *out)
{
    if (!key->valid || n != REC_SETTING_LEN || b[0] != 0x01 || (b[2] ^ 0x07) != key->hdr[0] ||
        b[3] != key->hdr[1]) {
        return false;
    }
    uint8_t p[REC_SETTING_LEN];
    for (int i = 4; i < REC_SETTING_LEN; i++) p[i] = b[i] ^ REC_KEY_AT(key->k, i);
    if (p[4] != REC_SETTING_LEN - 2 || p[6] != REC_SETTING || p[7] || !checks(b, n, key->k)) return false;
    memcpy(out->target, p + 14, REC_TARGET_LEN);
    out->value = p[21];
    out->place = p[22];
    out->end = p[23];
    out->number = (uint16_t)(p[9] << 8 | p[8]);
    return true;
}

// Whether b (n bytes) is a curfew command of key's session: just the frame's own header, not
// its curfew-record type (p[4]/p[6], decoded separately by each caller).
static bool curfew_command_header_ok(const rec_key_t *key, const uint8_t *b, size_t n)
{
    return key->valid && n == REC_CURFEW_LEN && b[0] == 0x01 &&
           (uint8_t)(b[2] ^ 0x07) == key->hdr[0] && b[3] == key->hdr[1];
}

bool rec_peek_curfew_number(const rec_key_t *key, const uint8_t *b, size_t n, uint16_t *number)
{
    if (!curfew_command_header_ok(key, b, n)) return false;
    uint8_t p4 = (uint8_t)(b[4] ^ REC_KEY_AT(key->k, 4)), p6 = (uint8_t)(b[6] ^ REC_KEY_AT(key->k, 6));
    if (p4 != REC_CURFEW_LEN - 2 || p6 != REC_CURFEW) return false;
    *number = (uint16_t)((b[9] ^ REC_KEY_AT(key->k, 9)) << 8 | (b[8] ^ REC_KEY_AT(key->k, 8)));
    return true;
}

bool rec_read_report(const rec_key_t *key, const uint8_t *b, size_t n, rec_setting_t *out)
{
    // the key only covers the first record, which is enough
    if (!key->valid || n <= REC_SETTING_LEN || n > 127 || b[0] != 0x01 || b[2] != key->hdr[0] ||
        b[3] != key->hdr[1]) {
        return false;
    }
    uint8_t p[REC_SETTING_LEN];
    for (int i = 4; i < REC_SETTING_LEN; i++) p[i] = b[i] ^ REC_KEY_AT(key->k, i);
    if (p[4] != (uint8_t)(n - 2) || p[6] != RECORD_LEN || p[7] != REC_SETTING || p[8]) return false;
    memcpy(out->target, p + 15, REC_TARGET_LEN);
    out->value = p[22];
    out->place = p[23];
    out->end = p[24];
    out->number = (uint16_t)(p[10] << 8 | p[9]);
    out->time = rec_unpack_time(p + 11);
    return true;
}

bool rec_describe_report(const rec_key_t *key, const uint8_t *b, size_t n, uint8_t p[REC_KEY_LEN], char *text,
                          size_t size)
{
    size_t known = rec_plain(key, b, n, p);
    if (!known) return false;
    // a record of the flap: its length at byte 6, its type at byte 7 (00 = an acknowledgement)
    size_t at = (size_t)snprintf(text, size, "%u bytes, record of %u, type %02x:", (unsigned)n, (unsigned)p[6], p[7]);
    for (size_t i = 4; i < n && at + 4 < size; i++) {
        // the key stops at REC_KEY_LEN: the rest is as received
        at += (size_t)snprintf(text + at, size - at, "%s%02x", i == REC_KEY_LEN ? " | " : i == 4 ? " " : "",
                               i < known ? p[i] : b[i]);
    }
    return true;
}

bool rec_deep_covers(const rec_deep_key_t *deep, const uint8_t hdr[2], size_t i)
{
    if (!deep || !deep->valid || deep->hdr[0] != hdr[0] || deep->hdr[1] != hdr[1]) return false;
    if (i < deep->reach) return true;
    return i >= deep->entries_at && i < (size_t)deep->entries_at + deep->entries_known;
}

// Puts the check byte at the end of the plain command p, then encrypts it into out. Past
// REC_KEY_LEN the keystream comes from deep, 0 (a guess) where it does not reach.
static void seal(const rec_key_t *key, const rec_deep_key_t *deep, uint8_t *p, size_t n, uint8_t *out)
{
    p[n - 1] = checksum(p, n - 1);
    out[0] = 0x01;
    out[1] = 0;
    out[2] = key->hdr[0] ^ 0x07;
    out[3] = key->hdr[1];
    for (size_t i = 4; i < n; i++) {
        uint8_t k = i < REC_KEY_LEN ? REC_KEY_AT(key->k, i)
                  : rec_deep_covers(deep, key->hdr, i) ? REC_KEY_AT(deep->k, i) : 0;
        out[i] = p[i] ^ k;
    }
    out[5] = key->raw5;
}

// A command of a hub: one record without its length, [type][0][number][time][data].
static void build(const rec_key_t *key, uint8_t type, uint16_t number, int64_t utc, const uint8_t *data,
                  size_t size, uint8_t *out)
{
    uint8_t p[REC_SETTING_LEN] = { 0 };
    size_t n = 14 + size + 1;
    p[4] = (uint8_t)(n - 2);
    p[6] = type;
    p[8] = (uint8_t)number;
    p[9] = (uint8_t)(number >> 8);
    rec_pack_time(utc, p + 10);
    memcpy(p + 14, data, size);
    seal(key, NULL, p, n, out);
}

void rec_build(const rec_key_t *key, const rec_setting_t *s, int64_t utc, uint8_t out[REC_SETTING_LEN])
{
    uint8_t data[REC_TARGET_LEN + 3];
    memcpy(data, s->target, REC_TARGET_LEN);
    data[REC_TARGET_LEN] = s->value;
    data[REC_TARGET_LEN + 1] = s->place;
    data[REC_TARGET_LEN + 2] = s->end;
    build(key, REC_SETTING, s->number, utc, data, sizeof data, out);
}

void rec_build_list_request(const rec_key_t *key, uint16_t number, int64_t utc, uint8_t out[REC_REQUEST_LEN])
{
    // the records of the settings, as PetHubLocal asks for them
    const uint8_t data[3] = { REC_SETTING, 0x00, 0xff };
    build(key, TYPE_REQUEST, number, utc, data, sizeof data, out);
}

void rec_build_time(const rec_key_t *key, uint16_t number, int64_t utc, uint8_t out[REC_TIME_LEN])
{
    const uint8_t data[5] = { 0, 0, 0, 0, 0x03 };
    build(key, REC_TIME, number, utc, data, sizeof data, out);
}

// +0..+2 of a start, or +4..+6 of an end: minute & 3 in bits 6-7 of the first byte, the UTC hour
// (5 bits) in bits 4-7 of the second and bit 0 of the third, minute >> 2 in bits 0-3 of the
// second -- see rec_build_curfew.
static void pack_curfew_time(uint8_t hour, uint8_t minute, uint8_t out[3])
{
    out[0] = (uint8_t)((minute & 3) << 6);
    out[1] = (uint8_t)(((hour & 0x0f) << 4) | (minute >> 2 & 0x0f));
    out[2] = (uint8_t)(hour >> 4 & 1);
}

// The 9 bytes of one entry, as rec_build_curfew places them and rec_read_curfew reads them
// back. +2/+6 carry 0x1e above the hour's bit 4, +3/+7 are 0x6b: constants of every entry, found
// by XORing a write with its curfew report (same keystream) in 7 sessions.
static void pack_curfew_entry(const rec_curfew_entry_t *e, uint8_t out[9])
{
    memset(out, 0, 9);
    pack_curfew_time(e->start_hour, e->start_min, out + 0);
    pack_curfew_time(e->end_hour, e->end_min, out + 4);
    out[2] |= CURFEW_FLAGS;
    out[3] = CURFEW_MARK;
    out[6] |= CURFEW_FLAGS;
    out[7] = CURFEW_MARK;
    out[8] = e->on ? 3 : 6;
}

static void pack_curfew_entries(const rec_curfew_entry_t entries[4], uint8_t out[36])
{
    for (int i = 0; i < 4; i++) pack_curfew_entry(&entries[i], out + i * 9);
}

static bool curfew_byte_known(const rec_key_t *key, const rec_deep_key_t *deep, size_t i)
{
    return i < REC_KEY_LEN || rec_deep_covers(deep, key->hdr, i);
}

bool rec_curfew_entry_verified(const rec_key_t *key, const rec_deep_key_t *deep, int n)
{
    if (!key->valid) return false;
    size_t base = 22 + (size_t)n * 9;
    // the meaningful bytes only: start, end, on/off -- +2/+3/+6/+7 are never seen to move
    return curfew_byte_known(key, deep, base) && curfew_byte_known(key, deep, base + 1) &&
           curfew_byte_known(key, deep, base + 4) && curfew_byte_known(key, deep, base + 5) &&
           curfew_byte_known(key, deep, base + 8);
}

void rec_build_curfew(const rec_key_t *key, const rec_deep_key_t *deep, uint16_t number, int64_t utc,
                       const rec_curfew_entry_t entries[4], uint8_t out[REC_CURFEW_LEN])
{
    uint8_t p[REC_CURFEW_LEN] = { 0 };
    p[4] = REC_CURFEW_LEN - 2;
    p[6] = REC_CURFEW;
    p[8] = (uint8_t)number;
    p[9] = (uint8_t)(number >> 8);
    rec_pack_time(utc, p + 10);
    // p[14..21]: zero but for byte 20, 0x07 in every command of the official hub read
    p[20] = 0x07;
    pack_curfew_entries(entries, p + 22);
    seal(key, deep, p, REC_CURFEW_LEN, out);
}

// The reverse of pack_curfew_time; b2 is 0 when the key does not reach it (the hour is then
// right to within 16).
static void unpack_curfew_time(uint8_t b0, uint8_t b1, uint8_t b2, uint8_t *hour, uint8_t *minute)
{
    *minute = (uint8_t)(((b1 & 0x0f) << 2) | (b0 >> 6 & 3));
    *hour = (uint8_t)((b1 >> 4) | (b2 & 1) << 4);
}

// Where a curfew record's entries start (type_at+16: a reserved byte, the record number, the
// time, 8 bytes not understood, then the 4 entries), walking a report's chain of records from
// byte 6 -- each a length then a type, the length counted from the type byte itself to the end
// of that record -- with whatever of k reaches, usually enough for the first record or two (the
// answer to the state request itself is short) even when nothing of the curfew is. False if none
// of type REC_CURFEW turns up before k runs out.
// Byte i of a frame b under the keystream k (REC_KEY_AT).
static uint8_t plain_at(const uint8_t *b, const uint8_t *k, size_t i)
{
    return (uint8_t)(b[i] ^ REC_KEY_AT(k, i));
}

static bool find_curfew_entries_at(const uint8_t *k, size_t k_reach, const uint8_t *b, size_t n,
                                   size_t *entries_at)
{
    size_t at = 6;
    while (at + 1 < n && at + 1 < k_reach) {
        uint8_t len = (uint8_t)(b[at] ^ REC_KEY_AT(k, at));
        size_t type_at = at + 1;
        uint8_t type = (uint8_t)(b[type_at] ^ REC_KEY_AT(k, type_at));
        if (type == REC_CURFEW) {
            *entries_at = type_at + 16;
            return true;
        }
        at = type_at + len;
    }
    return false;
}

bool rec_read_curfew_write(const rec_key_t *key, const rec_deep_key_t *deep, const uint8_t *b, size_t n,
                           rec_curfew_entry_t entries[4], int64_t *utc)
{
    if (!curfew_command_header_ok(key, b, n)) return false;
    if ((uint8_t)(b[4] ^ REC_KEY_AT(key->k, 4)) != REC_CURFEW_LEN - 2 ||
        (uint8_t)(b[6] ^ REC_KEY_AT(key->k, 6)) != REC_CURFEW) {
        return false;
    }
    for (int i = 0; i < 4; i++) {
        size_t base = 22 + (size_t)i * 9;
        if (!rec_curfew_entry_verified(key, deep, i) || !curfew_byte_known(key, deep, base + 2) ||
            !curfew_byte_known(key, deep, base + 6)) {
            return false;
        }
    }
    uint8_t tmp[REC_DEEP_KEY_BYTES];
    for (size_t i = REC_KEY_FIRST; i < REC_KEY_LEN; i++) REC_KEY_AT(tmp, i) = REC_KEY_AT(key->k, i);
    for (size_t i = REC_KEY_LEN; i < REC_DEEP_KEY_LEN; i++) {
        REC_KEY_AT(tmp, i) = rec_deep_covers(deep, key->hdr, i) ? REC_KEY_AT(deep->k, i) : 0;
    }
    uint8_t t[4];
    for (int i = 0; i < 4; i++) t[i] = plain_at(b, tmp, 10 + i);
    *utc = rec_unpack_time(t);
    for (int i = 0; i < 4; i++) {
        size_t base = 22 + (size_t)i * 9;
        unpack_curfew_time(plain_at(b, tmp, base), plain_at(b, tmp, base + 1), plain_at(b, tmp, base + 2),
                            &entries[i].start_hour, &entries[i].start_min);
        unpack_curfew_time(plain_at(b, tmp, base + 4), plain_at(b, tmp, base + 5), plain_at(b, tmp, base + 6),
                            &entries[i].end_hour, &entries[i].end_min);
        entries[i].on = plain_at(b, tmp, base + 8) == 3;
    }
    return true;
}

bool rec_read_curfew(const uint8_t *k, size_t k_reach, const uint8_t *b, size_t n,
                      rec_curfew_entry_t entries[4], uint8_t entries_reach[4])
{
    size_t entries_at;
    if (!find_curfew_entries_at(k, k_reach, b, n, &entries_at)) return false;    // the last reading stays
    memset(entries, 0, 4 * sizeof *entries);
    memset(entries_reach, 0, 4);
    for (int i = 0; i < 4; i++) {
        size_t base = entries_at + (size_t)i * 9;
        size_t avail = 0;
        while (avail < 9 && base + avail < n && base + avail < k_reach) avail++;
        if (avail >= 2) {
            uint8_t b2 = avail >= 3 ? plain_at(b, k, base + 2) : 0;
            unpack_curfew_time(plain_at(b, k, base), plain_at(b, k, base + 1), b2,
                                &entries[i].start_hour, &entries[i].start_min);
        }
        if (avail >= 6) {
            uint8_t b2 = avail >= 7 ? plain_at(b, k, base + 6) : 0;
            unpack_curfew_time(plain_at(b, k, base + 4), plain_at(b, k, base + 5), b2,
                                &entries[i].end_hour, &entries[i].end_min);
        }
        if (avail >= 9) entries[i].on = plain_at(b, k, base + 8) == 3;
        entries_reach[i] = (uint8_t)avail;
    }
    return true;
}

// Starts key over from the command key, unless it is already of that session.
static void start_deep_key(rec_deep_key_t *key, const rec_key_t *command_key)
{
    if (key->valid && key->hdr[0] == command_key->hdr[0] && key->hdr[1] == command_key->hdr[1]) return;
    *key = (rec_deep_key_t){ .valid = 1, .hdr = { command_key->hdr[0], command_key->hdr[1] },
                             .raw5 = command_key->raw5, .reach = REC_KEY_LEN };
    memcpy(key->k, command_key->k, REC_KEY_BYTES);
}

// Learns the keystream from byte at of b, where its plain bytes are want. Returns how many new
// bytes, -1 if one disagrees with what is known.
static int add_entries(rec_deep_key_t *key, size_t at, const uint8_t *b, size_t n, const uint8_t *want,
                       size_t size)
{
    // what is known from another starting byte does not count
    if (key->entries_at != at) key->entries_known = 0;
    key->entries_at = (uint8_t)at;
    int added = 0;
    for (size_t i = 0; i < size; i++) {
        size_t pos = at + i;
        if (pos >= n || pos >= REC_DEEP_KEY_LEN) break;
        uint8_t found = (uint8_t)(b[pos] ^ want[i]);
        if (i < key->entries_known) {
            if (REC_KEY_AT(key->k, pos) != found) return -1;
            continue;
        }
        REC_KEY_AT(key->k, pos) = found;
        key->entries_known = (uint8_t)(i + 1);
        added++;
    }
    return added;
}

int rec_learn_curfew_write(rec_deep_key_t *key, const rec_key_t *command_key, const uint8_t *b, size_t n,
                           const rec_curfew_entry_t entries[4])
{
    if (!curfew_command_header_ok(command_key, b, n)) return 0;
    if ((uint8_t)(b[4] ^ REC_KEY_AT(command_key->k, 4)) != REC_CURFEW_LEN - 2 ||
        (uint8_t)(b[6] ^ REC_KEY_AT(command_key->k, 6)) != REC_CURFEW) {
        return 0;
    }
    uint8_t p[REC_CURFEW_LEN] = { 0 };
    for (size_t i = 4; i < REC_KEY_LEN; i++) p[i] = (uint8_t)(b[i] ^ REC_KEY_AT(command_key->k, i));
    start_deep_key(key, command_key);
    // always byte 22: the 4 entries (36 bytes), then the checksum of the whole body: without
    // it a built command would carry the wrong byte 58, number and date aside (p[8..21], already
    // plain from the shallow key, same as the rest of the header)
    uint8_t want[37];
    pack_curfew_entries(entries, want);
    memcpy(p + 22, want, 36);
    want[36] = checksum(p, REC_CURFEW_LEN - 1);
    return add_entries(key, 22, b, n, want, sizeof want);
}

void rec_build_ack_of(const rec_key_t *key, uint16_t record, int64_t utc, uint8_t type, uint8_t out[REC_ACK_LEN])
{
    const uint8_t data[3] = { type, 0, 0 };
    build(key, TYPE_ACK, record, utc, data, sizeof data, out);
}

bool rec_refresh_number(const rec_key_t *key, uint16_t number, int64_t utc, uint8_t *frame, size_t n)
{
    if (!key->valid || n < 14 || n > REC_KEY_LEN) return false;
    frame[8] = (uint8_t)number ^ REC_KEY_AT(key->k, 8);
    frame[9] = (uint8_t)(number >> 8) ^ REC_KEY_AT(key->k, 9);
    uint8_t t[4];
    rec_pack_time(utc, t);
    for (size_t i = 0; i < 4; i++) frame[10 + i] = t[i] ^ REC_KEY_AT(key->k, 10 + i);
    uint8_t x = CHECK;
    for (size_t i = 4; i < n - 1; i++) {
        if (i != 5) x ^= (uint8_t)(frame[i] ^ REC_KEY_AT(key->k, i));
    }
    frame[n - 1] = x ^ REC_KEY_AT(key->k, n - 1);
    return true;
}

void rec_build_state_request(const rec_key_t *key, uint16_t number, int64_t utc, uint8_t type,
                             uint8_t out[REC_REQUEST_LEN])
{
    const uint8_t data[3] = { type, 0x00, 0xff };
    build(key, TYPE_REQUEST, number, utc, data, sizeof data, out);
}

// The plain bytes of the start of a report of the session, as far as the key goes.
static bool open_report(const rec_key_t *key, const uint8_t *b, size_t n, uint8_t p[REC_KEY_LEN])
{
    if (!key->valid || n < 19 || n > 127 || b[0] != 0x01 || b[2] != key->hdr[0] || b[3] != key->hdr[1]) {
        return false;
    }
    for (size_t i = 4; i < REC_KEY_LEN && i < n; i++) p[i] = b[i] ^ REC_KEY_AT(key->k, i);
    return p[4] == (uint8_t)(n - 2);
}

size_t rec_plain(const rec_key_t *key, const uint8_t *b, size_t n, uint8_t p[REC_KEY_LEN])
{
    if (!open_report(key, b, n, p)) return 0;
    return n < REC_KEY_LEN ? n : REC_KEY_LEN;
}

size_t rec_plain_command(const rec_key_t *key, const uint8_t *b, size_t n, uint8_t p[REC_KEY_LEN])
{
    if (!key->valid || n < 6 || b[0] != 0x01 || (b[2] ^ 0x07) != key->hdr[0] || b[3] != key->hdr[1]) return 0;
    size_t m = n < REC_KEY_LEN ? n : REC_KEY_LEN;
    // k[5] is always left at 0 (checks() skips it, solve() never sets it), so this also copies
    // byte 5 through unchanged, as open_report does for a report
    for (size_t i = 4; i < m; i++) p[i] = (uint8_t)(b[i] ^ REC_KEY_AT(key->k, i));
    return m;
}

bool rec_read_answer(const rec_key_t *key, const uint8_t *b, size_t n, uint16_t number, uint16_t *record)
{
    uint8_t p[REC_KEY_LEN] = { 0 };
    // two records: the acknowledgement of the request, then bytes 18..36
    if (n < 38 || !open_report(key, b, n, p)) return false;
    if (p[6] != ACK_RECORD || p[7] != TYPE_ACK || p[8] || p[9] != (uint8_t)number ||
        p[10] != (uint8_t)(number >> 8) || p[15] != TYPE_REQUEST) {
        return false;
    }
    if (p[18] != RECORD_LEN || p[19] != REC_SETTING || p[20]) return false;
    *record = (uint16_t)(p[22] << 8 | p[21]);
    return true;
}

bool rec_read_ack_of(const rec_key_t *key, const uint8_t *b, size_t n, uint16_t number, uint8_t type)
{
    uint8_t p[REC_KEY_LEN] = { 0 };
    if (n != REC_BARE_ACK_LEN || !open_report(key, b, n, p)) return false;
    return p[6] == ACK_RECORD && p[7] == TYPE_ACK && !p[8] && p[9] == (uint8_t)number &&
           p[10] == (uint8_t)(number >> 8) && p[15] == type;
}

// The curfew write's own acknowledgement. In listening mode it is the same 19-byte short ack as
// any other command of the session (rec_read_ack_of). In normal mode (found only once the
// checksum fix above let a write through, 2026-12-29) it is a longer, 30-byte report instead,
// carrying the exact same ACK_RECORD/TYPE_ACK/number/REC_CURFEW fields at the same positions,
// plus trailing data this does not need to interpret.
bool rec_read_curfew_write_ack(const rec_key_t *key, const uint8_t *b, size_t n, uint16_t number)
{
    if (n != REC_BARE_ACK_LEN && n != 30) return false;
    uint8_t p[REC_KEY_LEN] = { 0 };
    if (!open_report(key, b, n, p)) return false;
    return p[6] == ACK_RECORD && p[7] == TYPE_ACK && !p[8] && p[9] == (uint8_t)number &&
           p[10] == (uint8_t)(number >> 8) && p[15] == REC_CURFEW;
}

int rec_report_type(const rec_key_t *key, const uint8_t *b, size_t n)
{
    uint8_t p[REC_KEY_LEN] = { 0 };
    if (!open_report(key, b, n, p) || p[8]) return -1;
    if (p[6] != ACK_RECORD && p[6] != ECHO_RECORD && p[6] != RECORD_LEN && p[6] != BATTERY_RECORD &&
        p[6] != LONG_RECORD && p[6] != CURFEW_RECORD) {
        return -1;
    }
    return p[7];
}

int rec_read_direction(const rec_key_t *key, const uint8_t *b, size_t n)
{
    uint8_t p[REC_KEY_LEN] = { 0 };
    // header, a whole record and the checksum
    if (n < 6 + 1 + LONG_RECORD + 1 || !open_report(key, b, n, p)) return -1;
    if (p[6] != LONG_RECORD || p[7] != REC_PASSAGE || p[8]) return -1;
    return p[23] << 8 | p[24];
}

bool rec_read_battery(const rec_key_t *key, const uint8_t *b, size_t n, uint16_t *millivolts)
{
    uint8_t p[REC_KEY_LEN] = { 0 };
    if (n < 6 + 1 + BATTERY_RECORD + 1 || !open_report(key, b, n, p)) return false;
    if (p[6] != BATTERY_RECORD || p[7] != TYPE_BATTERY || p[8]) return false;
    // 4 bytes, little endian
    uint32_t value = (uint32_t)p[15] | (uint32_t)p[16] << 8 | (uint32_t)p[17] << 16 | (uint32_t)p[18] << 24;
    if (value < BATTERY_MIN || value > BATTERY_MAX) return false;
    *millivolts = (uint16_t)value;
    return true;
}

void rec_curfew_shift(rec_curfew_entry_t *e, int offset_min)
{
    int s = ((e->start_hour * 60 + e->start_min + offset_min) % 1440 + 1440) % 1440;
    int t = ((e->end_hour * 60 + e->end_min + offset_min) % 1440 + 1440) % 1440;
    e->start_hour = (uint8_t)(s / 60);
    e->start_min = (uint8_t)(s % 60);
    e->end_hour = (uint8_t)(t / 60);
    e->end_min = (uint8_t)(t % 60);
}

void rec_key_from_master(rec_key_t *key, const uint8_t master[16], const uint8_t hdr[2], uint8_t raw5)
{
    memset(key, 0, sizeof *key);
    key->valid = 1;
    key->hdr[0] = hdr[0];
    key->hdr[1] = hdr[1];
    key->raw5 = raw5;
    key->number = 0x0400;
    uint8_t ks[REC_KEY_LEN];
    sn_keystream(ks, REC_KEY_LEN, master);
    for (int i = 4; i < REC_KEY_LEN; i++) REC_KEY_AT(key->k, i) = ks[i - 2];
}

void rec_deep_key_from_master(rec_deep_key_t *key, const uint8_t master[16], const uint8_t hdr[2], uint8_t raw5)
{
    memset(key, 0, sizeof *key);
    key->valid = 1;
    key->hdr[0] = hdr[0];
    key->hdr[1] = hdr[1];
    key->raw5 = raw5;
    key->number = 0x0400;
    uint8_t ks[REC_DEEP_KEY_LEN];
    sn_keystream(ks, REC_DEEP_KEY_LEN, master);
    for (int i = 4; i < REC_DEEP_KEY_LEN; i++) REC_KEY_AT(key->k, i) = ks[i - 2];
    key->reach = REC_DEEP_KEY_LEN;
}

bool rec_key_fits(const rec_key_t *key, const uint8_t *b, size_t n)
{
    if (!key->valid || n <= REC_SETTING_LEN || n > 127 || b[0] != 0x01) return false;
    if (b[2] != key->hdr[0] || b[3] != key->hdr[1]) return false;
    uint8_t len = b[4] ^ REC_KEY_AT(key->k, 4);
    if (len != (uint8_t)(n - 2)) return false;
    uint8_t first = b[6] ^ REC_KEY_AT(key->k, 6);
    if (first < 2 || first > n) return false;
    switch (b[7] ^ REC_KEY_AT(key->k, 7)) {
    case TYPE_ACK: case TYPE_BATTERY: case TYPE_STATUS: case TYPE_SETTING:
    case REC_PASSAGE: case REC_TIME: case REC_REGISTER: case REC_CURFEW: case REC_LEARNT:
        return true;
    default:
        return false;
    }
}
