// The key a hub assigns to a flap, and the stream cipher that key drives (see "Assigning the
// command key" in docs/PROTOCOL.md). A session command key can be searched out from the flap's
// own reports (flap.c, keysearch), or -- as the official hub does -- dictated to the flap: the
// hub picks a 16 byte key, sends it to the flap in a key frame (type 0x0e) as the key XORed
// with a fixed mask, and both sides then stream frame type 0x01 with it. Knowing the key, the
// hub computes the keystream itself (sn_keystream) rather than recovering it byte by byte.
//
// Plain C without any ESP-IDF dependency, so it is also unit tested on the host
// (test/test_surenet_key.c).
#pragma once

#include <stddef.h>
#include <stdint.h>

#define SN_KEY_LEN      16
#define SN_KEY_FRAME_LEN 18     // type, number, then the 16 masked key bytes

// The mask the key is XORed with in a key frame. 16 printable bytes.
extern const uint8_t SN_KEY_MASK[SN_KEY_LEN];

// One block of the stream cipher: XTEA with 16 bit words and 32 rounds, keyed by the first 8
// bytes of the key as four little-endian 16 bit words. Encrypting and decrypting a frame both
// only ever run this forward (the cipher is a keystream XOR), so no decrypt block is needed.
uint32_t sn_xtea16(uint32_t block, const uint8_t key8[8]);

// Encrypts or decrypts len bytes of a frame in place (the two are the same XOR operation): the
// keystream is four bytes per block, the block counter in the top byte of the input and the low
// three bytes carried from the previous block's output.
void sn_legacy_stream(uint8_t *data, size_t len, const uint8_t key[SN_KEY_LEN]);

// The first n keystream bytes the key produces (sn_legacy_stream over zeros): ks[p] is the byte
// XORed into frame position p (counting from the first enciphered byte of the payload).
void sn_keystream(uint8_t *ks, size_t n, const uint8_t key[SN_KEY_LEN]);

// The 16 byte body of a key frame: the key XORed with SN_KEY_MASK.
void sn_mask_key(uint8_t out[SN_KEY_LEN], const uint8_t key[SN_KEY_LEN]);

// Builds the whole key frame payload: 0x0e, a zero (the radio stamps the sequence number), then
// the masked key. Returns SN_KEY_FRAME_LEN.
size_t sn_build_key_frame(const uint8_t key[SN_KEY_LEN], uint8_t out[SN_KEY_FRAME_LEN]);
