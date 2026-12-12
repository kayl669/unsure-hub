#include "record.h"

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

static bool checks(const uint8_t *b, size_t n, const uint8_t k[REC_KEY_LEN])
{
    uint8_t x = 0;
    for (size_t i = 4; i < n; i++) {
        if (i != 5) x ^= b[i] ^ k[i];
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
static bool makes_sense(const uint8_t *s, const uint8_t k[REC_KEY_LEN])
{
    uint8_t p[REC_SETTING_LEN];
    for (int i = 14; i < REC_SETTING_LEN - 1; i++) p[i] = s[i] ^ k[i];
    if (!memcmp(p + 14, REC_FLAP, REC_TARGET_LEN)) {
        return !p[22] && p[23] == REC_FLAP_END && p[21] >= REC_KEEP_IN && p[21] <= REC_UNLOCKED;
    }
    return !p[23] && p[21] >= REC_OUTDOOR && p[21] <= REC_KEEP_OUT;
}

// Solves the keystream from a setting command, the report of the flap answering it and the
// command acknowledging a record of that report. Every guess is then checked against both
// commands.
static bool solve(const uint8_t *s, int64_t s_at, const uint8_t *r, int64_t r_at,
                  const uint8_t *a, int64_t a_at, rec_key_t *key)
{
    // An acknowledgement of an older report would give a wrong key that the checks below may
    // not tell: the three frames have to follow each other.
    if (r_at < s_at || r_at - s_at > STEP_MAX || a_at < r_at || a_at - r_at > STEP_MAX) return false;
    uint8_t k[REC_KEY_LEN] = { 0 };
    k[4] = s[4] ^ (REC_SETTING_LEN - 2);
    if ((a[4] ^ k[4]) != REC_ACK_LEN - 2) return false;
    // an acknowledgement: type 0, a zero, number and time, the acknowledged type, two zeros
    k[6] = a[6] ^ TYPE_ACK;
    k[7] = a[7];
    k[15] = a[15];
    k[16] = a[16];
    if ((s[6] ^ k[6]) != TYPE_SETTING || s[7] != k[7]) return false;
    // the report starts with the record of the setting, one byte further
    if ((r[6] ^ k[6]) != RECORD_LEN || (r[7] ^ k[7]) != TYPE_SETTING) return false;
    k[8] = r[8];
    uint8_t date[4];
    rec_pack_time(r_at, date);
    k[14] = r[14] ^ date[3];
    // The acknowledgement repeats the number of the record it answers: that of the setting,
    // or the next one, of the status following it.
    uint8_t acked = a[14] ^ k[14];
    if (acked != TYPE_SETTING && acked != TYPE_STATUS) return false;
    unsigned next = acked == TYPE_STATUS;
    k[9] = r[9] ^ (uint8_t)((a[8] ^ k[8]) - next);
    unsigned number = (unsigned)((a[9] ^ k[9]) << 8 | (a[8] ^ k[8])) - next;
    k[10] = r[10] ^ (uint8_t)(number >> 8);
    uint8_t t[4];
    int64_t s_made, a_made;
    if (!find_time(s[10] ^ k[10], s_at, t, &s_made)) return false;
    for (int i = 11; i <= 13; i++) k[i] = s[i] ^ t[i - 10];
    for (int i = 16; i < 23; i++) k[i + 1] = r[i + 1] ^ s[i] ^ k[i];
    k[24] = r[24];      // the report ends the record with a zero, whatever the command did
    if (!checks(s, REC_SETTING_LEN, k) || !checks(a, REC_ACK_LEN, k) || !makes_sense(s, k)) return false;
    // the acknowledgement has a time of its own, after that of the setting
    for (int i = 0; i < 4; i++) t[i] = a[10 + i] ^ k[10 + i];
    uint8_t found[4];
    if (!find_time(t[0], a_at, found, &a_made) || memcmp(t, found, 4) || a_made < s_made) return false;

    memset(key, 0, sizeof *key);
    key->valid = 1;
    memcpy(key->hdr, r + 2, 2);
    key->raw5 = s[5];
    memcpy(key->k, k, sizeof k);
    key->number = (uint16_t)((s[9] ^ k[9]) << 8 | (s[8] ^ k[8]));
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
    uint8_t k[REC_KEY_LEN] = { 0 };
    k[4] = s[4] ^ (REC_SETTING_LEN - 2);
    k[6] = s[6] ^ TYPE_SETTING;
    k[7] = s[7];
    if ((r[6] ^ k[6]) != RECORD_LEN || (r[7] ^ k[7]) != TYPE_SETTING) return false;
    k[8] = r[8];
    uint8_t date[4];
    rec_pack_time(r_at, date);
    k[14] = r[14] ^ date[3];
    for (int i = 14; i < 14 + REC_TARGET_LEN; i++) k[i] = s[i] ^ REC_FLAP[i - 14];
    if (k[14] != (uint8_t)(r[14] ^ date[3])) return false;
    // the report repeats the target one byte further: it has to agree with what is known
    for (int i = 16; i < 14 + REC_TARGET_LEN - 1; i++) {
        if ((uint8_t)(r[i + 1] ^ s[i] ^ k[i]) != k[i + 1]) return false;
    }
    for (int i = 14 + REC_TARGET_LEN - 1; i < 23; i++) k[i + 1] = r[i + 1] ^ s[i] ^ k[i];
    k[24] = r[24];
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
        l->head.k6 = b[6] ^ TYPE_SETTING;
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
    if (r_at < s_at || r_at - s_at > STEP_MAX || a_at < r_at || a_at - r_at > STEP_MAX) return false;
    uint8_t k[REC_DEEP_KEY_LEN] = { 0 };
    k[4] = s[4] ^ (uint8_t)(sn - 2);
    if ((a[4] ^ k[4]) != REC_ACK_LEN - 2) return false;
    // an acknowledgement: type 0, a zero, number and time, the acknowledged type, two zeros
    k[6] = a[6] ^ TYPE_ACK;
    k[7] = a[7];
    k[15] = a[15];
    k[16] = a[16];
    if (s[7] != k[7]) return false;
    uint8_t cmd_type = s[6] ^ k[6];
    // the report starts with the record of the command, one byte further: its own length (the
    // record length a plain setting's RECORD_LEN generalises to) and the same type
    if ((uint8_t)(r[6] ^ k[6]) != (uint8_t)(sn - 7) || (r[7] ^ k[7]) != cmd_type) return false;
    k[8] = r[8];
    uint8_t date[4];
    rec_pack_time(r_at, date);
    k[14] = r[14] ^ date[3];
    // the acknowledgement repeats the number of the record it answers: that of the command, or
    // the next one, of the status following it
    uint8_t acked = a[14] ^ k[14];
    if (acked != cmd_type && acked != TYPE_STATUS) return false;
    unsigned next = acked == TYPE_STATUS;
    k[9] = r[9] ^ (uint8_t)((a[8] ^ k[8]) - next);
    unsigned number = (unsigned)((a[9] ^ k[9]) << 8 | (a[8] ^ k[8])) - next;
    k[10] = r[10] ^ (uint8_t)(number >> 8);
    uint8_t t[4];
    int64_t s_made, a_made;
    if (!find_time(s[10] ^ k[10], s_at, t, &s_made)) return false;
    for (int i = 11; i <= 13; i++) k[i] = s[i] ^ t[i - 10];
    // carries the keystream on from byte 16, as far as the command still has a byte to compare
    // against the report: nothing about what either one means is used here, only that they
    // agree. Stops one byte short of the command's own checksum, which solve() shows the flap
    // does not always echo faithfully for the last byte of a plain setting either.
    for (size_t i = 16; i + 2 < sn; i++) k[i + 1] = r[i + 1] ^ s[i] ^ k[i];
    if (!checks(a, REC_ACK_LEN, k)) return false;
    // the acknowledgement has a time of its own, after that of the command
    for (int i = 0; i < 4; i++) t[i] = a[10 + i] ^ k[10 + i];
    uint8_t found[4];
    if (!find_time(t[0], a_at, found, &a_made) || memcmp(t, found, 4) || a_made < s_made) return false;

    memset(key, 0, sizeof *key);
    key->valid = 1;
    memcpy(key->hdr, r + 2, 2);
    key->raw5 = s[5];
    memcpy(key->k, k, sizeof k);
    key->reach = (uint8_t)(sn - 1);
    key->number = (uint16_t)((s[9] ^ k[9]) << 8 | (s[8] ^ k[8]));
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
    for (int i = 4; i < REC_SETTING_LEN; i++) p[i] = b[i] ^ key->k[i];
    if (p[4] != REC_SETTING_LEN - 2 || p[6] != TYPE_SETTING || p[7] || !checks(b, n, key->k)) return false;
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
    uint8_t p4 = (uint8_t)(b[4] ^ key->k[4]), p6 = (uint8_t)(b[6] ^ key->k[6]);
    if (p4 != REC_CURFEW_LEN - 2 || p6 != REC_CURFEW) return false;
    *number = (uint16_t)((b[9] ^ key->k[9]) << 8 | (b[8] ^ key->k[8]));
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
    for (int i = 4; i < REC_SETTING_LEN; i++) p[i] = b[i] ^ key->k[i];
    if (p[4] != (uint8_t)(n - 2) || p[6] != RECORD_LEN || p[7] != TYPE_SETTING || p[8]) return false;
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
    uint8_t x = CHECK;
    for (size_t i = 4; i < n - 1; i++) {
        if (i != 5) x ^= p[i];
    }
    p[n - 1] = x;
    out[0] = 0x01;
    out[1] = 0;
    out[2] = key->hdr[0] ^ 0x07;
    out[3] = key->hdr[1];
    for (size_t i = 4; i < n; i++) out[i] = p[i] ^ key->k[i];
    out[5] = key->raw5;
}

void rec_build(const rec_key_t *key, const rec_setting_t *s, int64_t utc, uint8_t out[REC_SETTING_LEN])
{
    uint8_t data[REC_TARGET_LEN + 3];
    memcpy(data, s->target, REC_TARGET_LEN);
    data[REC_TARGET_LEN] = s->value;
    data[REC_TARGET_LEN + 1] = s->place;
    data[REC_TARGET_LEN + 2] = s->end;
    build(key, TYPE_SETTING, s->number, utc, data, sizeof data, out);
}

void rec_build_list_request(const rec_key_t *key, uint16_t number, int64_t utc, uint8_t out[REC_REQUEST_LEN])
{
    // the records of the settings, as PetHubLocal asks for them
    const uint8_t data[3] = { TYPE_SETTING, 0x00, 0xff };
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

// The keystream of byte i (>= REC_KEY_LEN) of a curfew command, from deep if it reaches that
// far for this same session, directly or through its entries; 0 (a guess) otherwise.
static uint8_t deep_byte(const rec_deep_key_t *deep, const uint8_t hdr[2], size_t i)
{
    if (!deep || !deep->valid || deep->hdr[0] != hdr[0] || deep->hdr[1] != hdr[1]) return 0;
    if (i < deep->reach) return deep->k[i];
    if (i >= deep->entries_at && i < (size_t)deep->entries_at + deep->entries_known) return deep->k[i];
    return 0;
}

static bool curfew_byte_known(const rec_key_t *key, const rec_deep_key_t *deep, size_t i)
{
    if (i < REC_KEY_LEN) return true;
    if (!deep || !deep->valid || deep->hdr[0] != key->hdr[0] || deep->hdr[1] != key->hdr[1]) return false;
    if (i < deep->reach) return true;
    return i >= deep->entries_at && i < (size_t)deep->entries_at + deep->entries_known;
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
    uint8_t x = CHECK;
    for (size_t i = 4; i < REC_CURFEW_LEN - 1; i++) {
        if (i != 5) x ^= p[i];
    }
    p[REC_CURFEW_LEN - 1] = x;
    out[0] = 0x01;
    out[1] = 0;
    out[2] = key->hdr[0] ^ 0x07;
    out[3] = key->hdr[1];
    for (size_t i = 4; i < REC_CURFEW_LEN; i++) {
        out[i] = p[i] ^ (i < REC_KEY_LEN ? key->k[i] : deep_byte(deep, key->hdr, i));
    }
    out[5] = key->raw5;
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
static bool find_curfew_entries_at(const uint8_t *k, size_t k_reach, const uint8_t *b, size_t n,
                                   size_t *entries_at)
{
    size_t at = 6;
    while (at + 1 < n && at + 1 < k_reach) {
        uint8_t len = (uint8_t)(b[at] ^ k[at]);
        size_t type_at = at + 1;
        uint8_t type = (uint8_t)(b[type_at] ^ k[type_at]);
        if (type == REC_CURFEW) {
            *entries_at = type_at + 16;
            return true;
        }
        at = type_at + len;
    }
    return false;
}

bool rec_read_curfew(const uint8_t *k, size_t k_reach, const uint8_t *b, size_t n,
                      rec_curfew_entry_t entries[4], uint8_t entries_reach[4])
{
    memset(entries, 0, 4 * sizeof *entries);
    memset(entries_reach, 0, 4);
    size_t entries_at;
    if (!find_curfew_entries_at(k, k_reach, b, n, &entries_at)) return false;
    for (int i = 0; i < 4; i++) {
        size_t base = entries_at + (size_t)i * 9;
        size_t avail = 0;
        while (avail < 9 && base + avail < n && base + avail < k_reach) avail++;
        if (avail >= 2) {
            uint8_t b2 = avail >= 3 ? (uint8_t)(b[base + 2] ^ k[base + 2]) : 0;
            unpack_curfew_time((uint8_t)(b[base] ^ k[base]), (uint8_t)(b[base + 1] ^ k[base + 1]), b2,
                                &entries[i].start_hour, &entries[i].start_min);
        }
        if (avail >= 6) {
            uint8_t b2 = avail >= 7 ? (uint8_t)(b[base + 6] ^ k[base + 6]) : 0;
            unpack_curfew_time((uint8_t)(b[base + 4] ^ k[base + 4]), (uint8_t)(b[base + 5] ^ k[base + 5]), b2,
                                &entries[i].end_hour, &entries[i].end_min);
        }
        if (avail >= 9) entries[i].on = (b[base + 8] ^ k[base + 8]) == 3;
        entries_reach[i] = (uint8_t)avail;
    }
    return true;
}

int rec_extend_curfew_key(rec_deep_key_t *key, const uint8_t *b, size_t n,
                          const rec_curfew_entry_t entries[4])
{
    if (!key->valid) return 0;
    size_t entries_at;
    if (!find_curfew_entries_at(key->k, key->reach, b, n, &entries_at)) return 0;
    uint8_t want[36];
    pack_curfew_entries(entries, want);
    int added = 0;
    for (size_t i = 0; i < sizeof want; i++) {
        size_t pos = entries_at + i;
        if (pos >= n || pos >= REC_DEEP_KEY_LEN) break;
        uint8_t found = (uint8_t)(b[pos] ^ want[i]);
        if (pos < key->reach) {
            if (key->k[pos] != found) return -1;
            continue;
        }
        if (pos != key->reach) break;    // a gap would remain between reach and here
        key->k[pos] = found;
        key->reach = (uint8_t)(pos + 1);
        added++;
    }
    return added;
}

// The keystream of a curfew report's header, bytes 25..34: the record time's upper two bytes
// (year, month, day and the hour's top bit: rec_pack_time's bits 16..31) then 8 bytes read as
// 00 00 00 00 00 00 07 00 in three sessions, whatever the windows. The lower two bytes of the time
// sit in the command key and say which instant it is, within 8 hours of utc, the hub's own clock.
// Only if the key does not already reach past the command key and the report reaches that far.
static void fill_curfew_header(rec_deep_key_t *key, const rec_key_t *command_key, const uint8_t *b, size_t n,
                               int64_t utc)
{
    // a key solved from a capture may stop a byte short of the command key's: same bytes below
    if (!utc || key->reach > REC_KEY_LEN || n < 35) return;
    memcpy(key->k, command_key->k, REC_KEY_LEN);
    uint8_t lo[2] = { (uint8_t)(b[23] ^ command_key->k[23]), (uint8_t)(b[24] ^ command_key->k[24]) };
    uint8_t packed[4];
    for (int64_t d = 0; d <= 8 * 3600; d++) {
        for (int sign = 0; sign < 2; sign++) {
            rec_pack_time(sign ? utc - d : utc + d, packed);
            if (packed[0] != lo[0] || packed[1] != lo[1]) continue;
            uint8_t plain[10] = { packed[2], packed[3], 0, 0, 0, 0, 0, 0, 0x07, 0 };
            for (size_t i = 0; i < sizeof plain; i++) key->k[25 + i] = (uint8_t)(b[25 + i] ^ plain[i]);
            key->reach = 35;
            return;
        }
    }
}

int rec_jump_curfew_key(rec_deep_key_t *key, const rec_key_t *command_key, const uint8_t *b, size_t n,
                        const rec_curfew_entry_t entries[4], int64_t utc)
{
    if (!command_key->valid) return 0;
    size_t entries_at;
    if (!find_curfew_entries_at(command_key->k, REC_KEY_LEN, b, n, &entries_at)) return 0;
    if (entries_at >= REC_DEEP_KEY_LEN) return 0;
    if (!key->valid || key->hdr[0] != command_key->hdr[0] || key->hdr[1] != command_key->hdr[1]) {
        *key = (rec_deep_key_t){ .valid = 1, .hdr = { command_key->hdr[0], command_key->hdr[1] },
                                 .raw5 = command_key->raw5, .reach = REC_KEY_LEN };
        memcpy(key->k, command_key->k, REC_KEY_LEN);
    }
    // a report's own entries never start before byte 35 (find_curfew_entries_at): once something
    // earlier is known (rec_learn_curfew_write, straight from a write actually sent, always at
    // byte 22), a report answering a state request has nothing earlier to add and must not
    // discard it for its own, later start
    if (key->entries_known && entries_at > key->entries_at) return 0;
    if (key->entries_at != entries_at) key->entries_known = 0;
    key->entries_at = (uint8_t)entries_at;
    uint8_t want[36];
    pack_curfew_entries(entries, want);
    int added = 0;
    for (size_t i = 0; i < sizeof want; i++) {
        size_t pos = entries_at + i;
        if (pos >= n || pos >= REC_DEEP_KEY_LEN) break;
        uint8_t found = (uint8_t)(b[pos] ^ want[i]);
        if (i < key->entries_known) {
            if (key->k[pos] != found) return -1;
            continue;
        }
        key->k[pos] = found;
        if ((uint8_t)(i + 1) > key->entries_known) key->entries_known = (uint8_t)(i + 1);
        added++;
    }
    if (entries_at == 35) fill_curfew_header(key, command_key, b, n, utc);
    return added;
}

int rec_learn_curfew_write(rec_deep_key_t *key, const rec_key_t *command_key, const uint8_t *b, size_t n,
                           const rec_curfew_entry_t entries[4])
{
    if (!curfew_command_header_ok(command_key, b, n)) return 0;
    if ((uint8_t)(b[4] ^ command_key->k[4]) != REC_CURFEW_LEN - 2 ||
        (uint8_t)(b[6] ^ command_key->k[6]) != REC_CURFEW) {
        return 0;
    }
    uint8_t p[REC_CURFEW_LEN] = { 0 };
    for (size_t i = 4; i < REC_KEY_LEN; i++) p[i] = (uint8_t)(b[i] ^ command_key->k[i]);
    if (!key->valid || key->hdr[0] != command_key->hdr[0] || key->hdr[1] != command_key->hdr[1]) {
        *key = (rec_deep_key_t){ .valid = 1, .hdr = { command_key->hdr[0], command_key->hdr[1] },
                                 .raw5 = command_key->raw5, .reach = REC_KEY_LEN };
        memcpy(key->k, command_key->k, REC_KEY_LEN);
    }
    // always byte 22, whatever reach or an earlier rec_jump_curfew_key already stand at: never
    // worse than a report's own entries_at (35 at best, find_curfew_entries_at), so always
    // switches to it, same as rec_jump_curfew_key does the other way round when it cannot
    if (key->entries_at != 22) key->entries_known = 0;
    key->entries_at = 22;
    // the 4 entries (36 bytes), then the checksum of the whole body (rec_build_curfew): without
    // it a built command would carry the wrong byte 58, number and date aside (p[8..21], already
    // plain from the shallow key, same as the rest of the header)
    uint8_t want[37];
    pack_curfew_entries(entries, want);
    uint8_t x = CHECK;
    for (size_t i = 4; i < REC_CURFEW_LEN - 1; i++) {
        if (i != 5) x ^= (i < 22 ? p[i] : want[i - 22]);
    }
    want[36] = x;
    int added = 0;
    for (size_t i = 0; i < sizeof want; i++) {
        size_t pos = 22 + i;
        if (pos >= n || pos >= REC_DEEP_KEY_LEN) break;
        uint8_t found = (uint8_t)(b[pos] ^ want[i]);
        if (i < key->entries_known) {
            if (key->k[pos] != found) return -1;
            continue;
        }
        key->k[pos] = found;
        if ((uint8_t)(i + 1) > key->entries_known) key->entries_known = (uint8_t)(i + 1);
        added++;
    }
    return added;
}

void rec_build_ack_of(const rec_key_t *key, uint16_t record, int64_t utc, uint8_t type, uint8_t out[REC_ACK_LEN])
{
    const uint8_t data[3] = { type, 0, 0 };
    build(key, TYPE_ACK, record, utc, data, sizeof data, out);
}

bool rec_refresh_number(const rec_key_t *key, uint16_t number, int64_t utc, uint8_t *frame, size_t n)
{
    if (!key->valid || n < 14 || n > REC_KEY_LEN) return false;
    frame[8] = (uint8_t)number ^ key->k[8];
    frame[9] = (uint8_t)(number >> 8) ^ key->k[9];
    uint8_t t[4];
    rec_pack_time(utc, t);
    for (size_t i = 0; i < 4; i++) frame[10 + i] = t[i] ^ key->k[10 + i];
    uint8_t x = CHECK;
    for (size_t i = 4; i < n - 1; i++) {
        if (i != 5) x ^= (uint8_t)(frame[i] ^ key->k[i]);
    }
    frame[n - 1] = x ^ key->k[n - 1];
    return true;
}

void rec_build_ack(const rec_key_t *key, uint16_t record, int64_t utc, uint8_t out[REC_ACK_LEN])
{
    rec_build_ack_of(key, record, utc, TYPE_SETTING, out);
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
    for (size_t i = 4; i < REC_KEY_LEN && i < n; i++) p[i] = b[i] ^ key->k[i];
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
    for (size_t i = 4; i < m; i++) p[i] = (uint8_t)(b[i] ^ key->k[i]);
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
    if (p[18] != RECORD_LEN || p[19] != TYPE_SETTING || p[20]) return false;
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

bool rec_read_ack(const rec_key_t *key, const uint8_t *b, size_t n, uint16_t number)
{
    return rec_read_ack_of(key, b, n, number, TYPE_SETTING);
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
