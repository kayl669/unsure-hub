// The records of some flaps (see "Records" in docs/PROTOCOL.md): the settings sent to the
// flap, the key of a session needed to send them, learnt while listening to another hub, and
// what that key reads in the reports of the flap.
//
// Plain C without any ESP-IDF dependency, so it is also unit tested on the host
// (test/test_record.c).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define REC_SETTING_LEN  25      // a setting command
#define REC_ACK_LEN      18      // the command acknowledging a record of the flap
#define REC_REQUEST_LEN  18      // the command asking the flap for its memory
#define REC_LIST_LEN     26      // a report holding one record of that memory
#define REC_BARE_ACK_LEN 19      // a report which only acknowledges a command
#define REC_PLACES       32      // chips the flap can hold, from place 1; place 0 is itself
#define REC_PASSAGE      0x13    // type of the record of a passage
// types of the other records the official hub and the flap exchange (see "Records" and
// "Pairing and deleting a pet" in docs/PROTOCOL.md)
#define REC_TIME         0x07    // command, data 00 00 00 00 03: what the hub sends after a change
#define REC_REGISTER     0x09    // command, data 0b f4 01 00 00 seen; the flap echoes it
#define REC_CURFEW       0x12    // command and echo, 4 entries of start, end, state
#define REC_CURFEW_LEN   59      // the command above: header, 8 unread bytes, 4 entries of 9
#define REC_LEARNT       0x16    // sent by the flap when a pet is added with its button
#define REC_TIME_LEN     20      // the command above
#define REC_TARGET_LEN   7       // chip number and chip type, or the flap itself
#define REC_KEY_LEN      25      // keystream bytes of a setting command; 0..3 and 5 unused

// value of a setting of the flap (its lock) or of a chip (its access)
#define REC_KEEP_IN      0x03
#define REC_LOCKED       0x04     // from PetHubLocal
#define REC_KEEP_OUT     0x05
#define REC_UNLOCKED     0x06
#define REC_OUTDOOR      0x02
#define REC_INDOOR       0x03     // as REC_KEEP_IN
// the value of the setting which removes a chip from the memory of the flap, as the official hub
// writes it. Only the XOR of this byte and the last one (0) was read in three captures: it is
// 0x19, taken as the value with a last byte of 0 like any setting of a chip. Sent from this hub
// for the chip of a pet on 2026-12-08, the flap reported the setting with that value, and the
// chip was learnt again when the button of the flap added it back
#define REC_DELETED      0x19
// a chip also takes REC_KEEP_OUT and REC_LOCKED: never seen from another hub, tried from
// this one

// direction of a passage
#define REC_WENT_OUT     0x0000
#define REC_CAME_IN      0x0101
// a pet read at the flap which did not go through: looking out, or kept in
#define REC_STAYED_IN    0x0200
// looking in, or kept out
#define REC_STAYED_OUT   0x0201
#define REC_NO_CHIP      0x02     // its low byte in every record seen without a chip

// the target of the settings of the flap itself, and the byte ending them
extern const uint8_t REC_FLAP[REC_TARGET_LEN];
#define REC_FLAP_END     0x02

typedef struct {
    uint8_t valid;
    uint8_t hdr[2];             // session, as in the frames of the flap
    uint8_t raw5;               // byte 5, the same in every frame of the session
    uint8_t k[REC_KEY_LEN];     // keystream
    uint16_t number;            // of the latest setting command heard or sent
} rec_key_t;

// A key reaching further than a setting's, for a command captured on purpose (a curfew, say)
// or a curfew record's entries jumped straight to (rec_jump_curfew_key): never saved, since a
// session does not survive a reboot any better once this is known. 71 is the most either way
// ever reaches: a curfew command is 59 bytes long (indices 4..58), and the entries of a report
// sit at 35..70 -- nothing decoded by this hub goes any further than that.
#define REC_DEEP_KEY_LEN 71
typedef struct {
    uint8_t valid;
    uint8_t hdr[2];
    uint8_t raw5;
    uint8_t k[REC_DEEP_KEY_LEN];
    uint8_t reach;              // bytes 4..reach-1 of k are known, contiguously from 4
    uint16_t number;
    // A curfew record's entries (rec_jump_curfew_key), known apart from reach: they lie well
    // past it, with a header in between -- an unread timestamp and 8 bytes never seen to move
    // -- that the times and on/off state used to recover them do not cover, so reach itself
    // never grows from this. Zero (entries_known) until rec_jump_curfew_key first succeeds.
    uint8_t entries_at;
    uint8_t entries_known;      // bytes entries_at..entries_at+entries_known-1 of k are known
} rec_deep_key_t;

typedef struct {
    uint8_t target[REC_TARGET_LEN];
    uint8_t value;
    uint8_t place;              // of the chip in the memory of the flap, 0 for the flap
    uint8_t end;                // REC_FLAP_END for the flap, 0 for a chip
    uint16_t number;            // of the command, or of the record of the report
    int64_t time;               // written by the flap in the record of a report (UTC), 0 otherwise
} rec_setting_t;

// What was heard of a change made through another hub. All zero before the first frame.
#define REC_REPORTS 3
typedef struct {
    uint8_t setting[REC_SETTING_LEN];
    int64_t setting_at;
    bool has_setting;
    struct {
        uint8_t b[REC_SETTING_LEN];     // the start of a report that followed the setting
        int64_t at;
        bool used;
    } reports[REC_REPORTS];
    unsigned next;
    struct {                    // what the setting command gives of the key, before it is solved
        bool valid;
        uint8_t k4, k6, k7;     // the bytes hiding the length, the length of the first record and its type
    } head;
} rec_learn_t;

// The first record of a report of the session of the setting command heard last, told without
// the key: a setting command is always a record of type 11, so it gives the bytes of the key
// which hide the length and the type of the first record of the reports of that session. This
// tells a passage from the echo of a setting, which no passage has to be made of.
#define REC_FIRST_PASSAGE 0
#define REC_FIRST_OTHER   1
// -1 if it is not a report of that session, or its first record is of an unknown kind.
int rec_first_record(const rec_learn_t *l, const uint8_t *b, size_t n);
// A report of the flap heard at utc (seconds since 1970).
void rec_hear_report(rec_learn_t *l, const uint8_t *b, size_t n, int64_t utc);
// A command of the other hub heard at utc. True if it completes the key of its session,
// then stored in key: it takes a setting command, the report of the flap answering it and
// the acknowledgement of that report.
bool rec_hear_command(rec_learn_t *l, const uint8_t *b, size_t n, int64_t utc, rec_key_t *key);
// A key for decoding only, from a setting of the flap itself and the report answering it, without
// the acknowledgement (the other hub often opens a new session before sending it). Only bytes
// 4, 6..8 and 14..24 are right; 9..13 and the number stay zero, so it must never be kept or used
// to build a command.
bool rec_partial_key(const rec_learn_t *l, rec_key_t *key);

// Solves the keystream of a command reaching further than a plain setting (a curfew, say), from
// the command itself, the report of the flap answering it, and the hub's acknowledgement of
// that report: a capture made on purpose, of one command whose content need not be known, kept
// whole by the listening page (see capture.h) while nothing else may reach that far. Fills
// key->reach up to the command's own length, less one: the flap does not always echo a
// setting's very last data byte faithfully (see solve() in record.c), which is not assumed to
// hold for an unfamiliar command, so that byte is left out. True if every check this allows
// agrees; type, if not NULL, is set to the type of the command decoded along the way.
bool rec_solve_further(const uint8_t *s, size_t sn, int64_t s_at, const uint8_t *r, size_t rn, int64_t r_at,
                       const uint8_t *a, size_t an, int64_t a_at, rec_deep_key_t *key, uint8_t *type);

// The setting of a command to the flap. False for any other frame or another session.
bool rec_read_command(const rec_key_t *key, const uint8_t *b, size_t n, rec_setting_t *out);
// The number of a curfew write command to the flap, the only part of it rec_read_command
// cannot read (wrong length): so key->number, which only follows a setting command there,
// does not fall behind every time the flap's own hub writes a curfew instead of one.
bool rec_peek_curfew_number(const rec_key_t *key, const uint8_t *b, size_t n, uint16_t *number);
// The setting a report of the flap starts with. False for any other frame or another session.
bool rec_read_report(const rec_key_t *key, const uint8_t *b, size_t n, rec_setting_t *out);
// What a report says as far as the key reaches it: "N bytes, record of M, type XX: " then its
// bytes in hex, decrypted up to where the key covers them, raw past that (after a "|"). p gets
// the decrypted bytes rec_plain itself returns. False (text and p untouched) if key is not
// valid or b is not long enough to hold a report's header.
bool rec_describe_report(const rec_key_t *key, const uint8_t *b, size_t n, uint8_t p[REC_KEY_LEN], char *text,
                          size_t size);
// The command applying a setting, made at utc. Byte 1, its sequence number, is left to zero.
void rec_build(const rec_key_t *key, const rec_setting_t *s, int64_t utc, uint8_t out[REC_SETTING_LEN]);

// The command asking the flap for its memory. It answers with the record of a setting per
// place, from place 0, and sends the next one once the previous one is acknowledged.
void rec_build_list_request(const rec_key_t *key, uint16_t number, int64_t utc, uint8_t out[REC_REQUEST_LEN]);
// The command asking the flap for the state of that type (0b = what it says of itself, 0c = the
// battery...): the data are the type, 00 and ff as for the memory.
void rec_build_state_request(const rec_key_t *key, uint16_t number, int64_t utc, uint8_t type,
                             uint8_t out[REC_REQUEST_LEN]);
// The command acknowledging the record of that number and type, as rec_build_ack does for a setting.
void rec_build_ack_of(const rec_key_t *key, uint16_t record, int64_t utc, uint8_t type, uint8_t out[REC_ACK_LEN]);
// Re-stamps an already built frame (rec_build_list_request or rec_build_state_request) with a
// different record number and time, recomputing the checksum that depends on them the same way
// build() does: for a frame queued a while before it is actually sent, so a number that was
// current when it was built but has since moved on (another hub sharing the session sent one
// meanwhile), and the time built into it alongside, can be made current again right before it
// goes out -- in case the flap checks that time for freshness too, not just the number.
// Everything else about the frame is unchanged. False (frame untouched) if key is not valid, or
// n is too short to hold a time, a number and a checksum.
bool rec_refresh_number(const rec_key_t *key, uint16_t number, int64_t utc, uint8_t *frame, size_t n);
// The plain bytes of a report of the session as far as the key goes (bytes 4 up to REC_KEY_LEN);
// returns how many of them are in p, 0 if the frame is not a report of the session.
size_t rec_plain(const rec_key_t *key, const uint8_t *b, size_t n, uint8_t p[REC_KEY_LEN]);
// The plain bytes of a command of the session (sent by a hub) as far as the key goes, whatever
// its own type or length: for a command no other function here recognizes. Returns how many of
// them are in p, 0 if the frame is not a command of the session.
size_t rec_plain_command(const rec_key_t *key, const uint8_t *b, size_t n, uint8_t p[REC_KEY_LEN]);
// The command acknowledging the record of a setting of that number.
void rec_build_ack(const rec_key_t *key, uint16_t record, int64_t utc, uint8_t out[REC_ACK_LEN]);
// The first answer to the request of that number: its acknowledgement, then the record of
// place 0, of which the key only gives the number, stored in record.
bool rec_read_answer(const rec_key_t *key, const uint8_t *b, size_t n, uint16_t number, uint16_t *record);
// Whether a report only acknowledges the setting command of that number: all the flap
// answers to a setting which changes nothing.
bool rec_read_ack(const rec_key_t *key, const uint8_t *b, size_t n, uint16_t number);
// The same for a command of another type, such as REC_TIME: the flap answers it with that
// acknowledgement, which names the type of the command.
bool rec_read_ack_of(const rec_key_t *key, const uint8_t *b, size_t n, uint16_t number, uint8_t type);
// The type of the first record of a report, -1 if it cannot be read.
int rec_report_type(const rec_key_t *key, const uint8_t *b, size_t n);
// The direction of the passage a report starts with, its bytes 23..24: REC_WENT_OUT,
// REC_CAME_IN, or another value when no pet went through. -1 if the report does not start
// with a passage of the session of the key.
int rec_read_direction(const rec_key_t *key, const uint8_t *b, size_t n);
// The battery voltage a report starts with. False for any other report or another session.
bool rec_read_battery(const rec_key_t *key, const uint8_t *b, size_t n, uint16_t *millivolts);

// The command the official hub sends to the flap after a change of its time zone or of its
// curfew: a record of type REC_TIME whose data are 00 00 00 00 03. The meaning of the last byte
// is not known, and the time of the record is that of the hub, in UTC.
void rec_build_time(const rec_key_t *key, uint16_t number, int64_t utc, uint8_t out[REC_TIME_LEN]);

// One of the four windows of a curfew, as rec_build_curfew places them.
typedef struct {
    uint8_t start_hour, start_min;    // UTC, 0..23, 0..59
    uint8_t end_hour, end_min;
    bool on;                          // the window locks the flap (3) or is unused (6)
} rec_curfew_entry_t;
// The times of a curfew entry are UTC on the air and in everything of this file; this moves an
// entry by offset_min minutes (the zone's offset to show it, its opposite to send a typed one).
void rec_curfew_shift(rec_curfew_entry_t *e, int offset_min);

// A full curfew write, placing the hour and the minute of every window's start and end exactly
// as docs/PROTOCOL.md's "How a full curfew command is built" gives them: the hour is the UTC
// hour on 5 bits. The constants the official hub writes in window 0 (+2) and byte 20 are set;
// the other bytes never seen to move (+2 of windows 1-3, +3, +6, +7, bytes 14..19 and 21) are
// zero, not read from a real command.
// Byte 24 and below use key, the command key, same as any setting. Past it, deep (NULL if none
// solved yet) is used wherever it reaches, directly or through its entries (rec_solve_further,
// rec_jump_curfew_key, rec_extend_curfew_key, of this same session: checked against key->hdr);
// where deep does not reach either, the byte is zero, a guess like any other past byte 24 --
// see rec_curfew_entry_verified for which of the four windows that still leaves unconfirmed.
void rec_build_curfew(const rec_key_t *key, const rec_deep_key_t *deep, uint16_t number, int64_t utc,
                       const rec_curfew_entry_t entries[4], uint8_t out[REC_CURFEW_LEN]);
// Whether entry n (0..3) would be written with its real start, end and on/off byte (rather
// than a zero guess for one of them) by rec_build_curfew's current reach of key and deep.
bool rec_curfew_entry_verified(const rec_key_t *key, const rec_deep_key_t *deep, int n);

// The curfew record of a report of the session (the answer to a state request of type
// REC_CURFEW, 0x12), found by walking the report's records from byte 6 (each a length then a
// type, the length counted from the type byte to the end of that record) until one of that
// type turns up or k runs out. k is the keystream of the session as far as it is known, k_reach
// how far (REC_KEY_LEN for a plain rec_key_t, further for a rec_deep_key_t from
// rec_solve_further): false if no curfew record was found within that reach, true and
// entries_reach[N] set to how many of entry N's 9 bytes were decoded (0, or at least 2 for the
// start, 6 for the start and the end, 9 for the state too) otherwise -- the command key alone
// (REC_KEY_LEN) never reaches a report's entries at all, so entries_reach is all zero with it;
// an entry's start_hour or end_hour, like rec_build_curfew's own, is only known mod 8.
bool rec_read_curfew(const uint8_t *k, size_t k_reach, const uint8_t *b, size_t n,
                      rec_curfew_entry_t entries[4], uint8_t entries_reach[4]);

// Extends a deep key's reach into a curfew record's 4 entries, from a report answering a
// state request (REC_CURFEW) and the times and on/off state the caller already knows to be
// the flap's real ones (set some other way, e.g. through the official hub): the plaintext
// those would give, XORed with the ciphertext the report already carries there, is that byte
// of keystream -- no command that wrote it is needed, unlike rec_solve_further. Only extends
// reach where doing so leaves no gap before it; where a byte is already known, checks that it
// agrees with what entries just gave instead of overwriting it. Returns how many bytes of key
// this newly solved, 0 if key is not valid yet, no curfew record is found within its current
// reach, or the report falls short of where reach would next extend to; -1 if an already-known
// byte disagreed with entries (most likely, the wrong table).
int rec_extend_curfew_key(rec_deep_key_t *key, const uint8_t *b, size_t n,
                          const rec_curfew_entry_t entries[4]);

// Recovers a curfew record's entries directly, the same known-plaintext way as
// rec_extend_curfew_key, but without needing key to already reach anywhere near them: only the
// command key (always enough to find where a state request's own short answer starts, and so
// where a curfew record right after it would be too) is needed to locate them, jumping straight
// there over whatever lies in between -- unread and left alone -- rather than growing key's own
// reach into it a byte at a time, which without a capture providing every byte there never
// happens. First call for a session (or a different report shape within it) starts key fresh,
// discarding whatever an unrelated earlier capture may have solved for it; entries_known then
// grows the same way reach does for rec_extend_curfew_key, verifying what it already covers
// agrees before growing further. Returns how many bytes of the entries this newly solved (up to
// 36, the first time), -1 if one already known disagreed with entries (most likely, the wrong
// table), or 0 if no curfew record is found within command_key's own reach, or the report falls
// short of where the entries would be.
int rec_jump_curfew_key(rec_deep_key_t *key, const rec_key_t *command_key, const uint8_t *b, size_t n,
                        const rec_curfew_entry_t entries[4], int64_t utc);

// Recovers a curfew write command's own entries and checksum (bytes 22..58, always there:
// rec_build_curfew's own layout) straight from one actually captured, with entries known some
// other way to be what it was sent with. No report is involved, so this reaches bytes
// rec_jump_curfew_key never can: a report's own curfew record never starts before byte 35
// (find_curfew_entries_at), always past entry 0 and the start of entry 1, and never carries a
// checksum of its own at all. Jumps straight to entries_at 22 the same way rec_jump_curfew_key
// does to wherever a report's own entries start, and for the same reason never gives it up for a
// later (worse) entries_at once this one is known. Returns how many bytes of the entries and
// checksum this newly solved, -1 if one already known disagreed (the wrong table), or 0 if b is
// not that command for command_key's session.
int rec_learn_curfew_write(rec_deep_key_t *key, const rec_key_t *command_key, const uint8_t *b, size_t n,
                           const rec_curfew_entry_t entries[4]);

// The time as the flap writes it: little endian year-2000:6, month:4, day:5, hour:5,
// minute:6, second:6, in UTC.
void rec_pack_time(int64_t utc, uint8_t out[4]);
// The reverse: seconds since 1970 of a time packed that way, 0 if the bytes are no date.
int64_t rec_unpack_time(const uint8_t in[4]);
// b (n bytes) as lowercase hex into out, 2*n+1 bytes including the NUL.
void rec_to_hex(const uint8_t *b, size_t n, char *out);
