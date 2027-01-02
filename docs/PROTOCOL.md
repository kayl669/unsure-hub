# SureFlap Cat Flap Connect — Local 802.15.4 / MiWi Protocol Reference

This document summarizes the over-the-air protocol used between a **SureFlap Microchip Cat Flap Connect** (tested: one flap taking [register writes](#frames) and one taking [records](#records); the Pet Door Connect and other SureFlap devices are expected to be similar but untested) and a local coordinator emulated on an **ESP32-C5**.

---

## 1. Radio & Link Layer (IEEE 802.15.4 / MiWi)

* **Standard:** IEEE 802.15.4 (2.4 GHz O-QPSK)
* **Channel:** `15` (2425 MHz)
* **PAN ID:** `0x3421`
* **Coordinator Short Address:** `0xfffe`
* **Coordinator EUI-64:** the flap remembers it, so keep it constant once paired. The first release used `80:1f:12:ff:fe:xx:xx:xx`; an official hub captured later used another prefix. A coordinator using the address of the previous hub takes its flap over without a new pairing; the ESP32-C5 also pairs a flap anew with whatever address it has (by default `80:1f:12:ff:fe` and the last three bytes of its own MAC), after the button of the flap or its batteries.
* **Check-in Cadence:** Once associated, the flap wakes every few seconds (**5.56 s** reported for the first release, about 5 s observed later) and sends a `0x08` online beacon.
* **Reply timing:** the flap misses a reply sent at once. With the ESP32-C5, it did not associate without delay and did with **3 ms** before the reply; the firmware applies this delay to every frame.
* **Radio sharing:** the ESP32-C5 has one radio for Wi-Fi and 802.15.4. Without coexistence arbitration (`esp_coex_wifi_i154_enable`), about half or more of the Wi-Fi packets were lost. The firmware uses it with Wi-Fi modem sleep.

### Pairing & Session Handshake

The beacon and association replies below follow captures of one official hub with one Cat Flap Connect; the first release used `0x45` in the beacon and `{ 0x02, 0xfe, 0xff, 0x00 }` for the association. The check-in and data replies are those of the first release.

1. **Beacon Request (`0x07 0x2f`):** Flap scans on Channel 15 when the settings button is pressed or when its hub is unreachable. Two forms were captured: broadcast (short address `0xffff`), and addressed to the extended address of its hub with a MAC ACK request. Coordinator responds with a beacon `{ 0xff, 0x4f, 0x00, 0x00, 0x7e, 0x02, 0x00 }` (superframe, GTS, pending addresses, 3-byte payload). The firmware answers `0x01` instead of `0x02` to a request ending in `0x0f`.
2. **Association (`0x01 ...`, MAC command frame):** Coordinator responds with `{ 0x02, 0x01, 0x00, 0x00 }` (short address `0x0001`, success).
3. **Start (`0x13 <ctr> ...`):** Coordinator responds with `{ 0x14, <hub_txseq>, <ctr>, 0x00 }`, MAC ACK requested. This step did not appear in the official hub capture.
4. **Periodic Check-in (`0x08 <ctr> <flags> <0xbe|0xbf> <HH> <MM> ...`):** `HH MM` is the flap clock, in clear. A flap set by an official hub showed UTC.
   * Nothing to send and bit 0 of `<flags>` clear: Coordinator replies `0x0a <hub_txseq> <dev_ctr>` (flap returns to sleep).
   * Bit 0 of `<flags>` set, or command pending: Coordinator replies **`0x09 <hub_txseq> <dev_ctr>`** ("stay awake, data pending").
   * Flap stays in RX for ~100–200 ms. Coordinator waits ~15 ms, then sends the `0x01` command frame (MAC ACK requested).
   * Flap acknowledges with a MiWi **`0x02`** frame; coordinator closes the window with `0x0a`.
   * On the next check-in, the flap echoes back the updated register(s) as `0x84` Report frames.
   * [Records](#records) are sent differently: as the reply to the check-in itself.
5. **Data (`0x01 <seq> ...`):** Coordinator acknowledges with `0x02 <hub_txseq> <seq> 0x00`.

**Not understood yet:**

* The official hub answered check-ins with a counter of its own (4 bytes for `0x09`) and ended its data acknowledgement with `0xff`. Copying this made the flap repeat the same report forever.
* Right after the flap rejoined it, and at other times, the official hub sent an 18-byte message starting with `0x0e` (a sequence number and 16 bytes), which this firmware does not send. The flap answered `0x03`, and used another session afterwards.
* The flap used for these captures was not seen sending the 24-byte movement report that completes the key, only [long reports](#long-reports) of 38, 69 and 83 bytes. The 83-byte one is not decoded.

<a id="frames"></a>

## 2. Application Frame Format & Per-Session XOR Obfuscation

Application payloads start with `0x01`. This section and the register map describe the frames reading and writing one register; [long reports](#long-reports) and [records](#records) come after.

```
Byte:   0    1     2    3     4      5      6      7      8      9     10..(L-2)   L-1
      +----+-----+----+----+------+------+------+------+------+------+-----------+-----+
      | 01 | seq | H0 | H1 | len2 |  op  | regH | regL | 0x00 | rlen |  data...  | chk |
      +----+-----+----+----+------+------+------+------+------+------+-----------+-----+
       \____ cleartext ___/ \________________ XORed with session keystream k[4..L-1] ___/
```

* **`0x01`**: Data frame marker.
* **`seq`**: Rolling sequence counter.
* **`H0 H1`**: 2-byte session identifier. Rotates whenever the flap re-pairs (or batteries are pulled), along with the XOR keystream `k[4..]`.
* **`len2`**: `frame_length - 2` (encrypted with `k[4]`).
* **`op`**: Operation code (encrypted with `k[5]`):
  * `0x84` (`132`): Register Report (flap → hub)
  * `0x02` (`2`): Write Register (hub → flap)
* **`regH regL`**: Big-endian 16-bit register address (`k[6]`, `k[7]`).
* **`0x00 rlen`**: Big-endian 16-bit register data length (`k[8]`, `k[9]`).
* **`data...`**: `rlen` bytes of register payload (`k[10..10+rlen-1]`).
* **`chk`**: Single-byte XOR checksum (`k[L-1]`).

### Universal XOR Checksum Invariant

Across all frame lengths `L` and both opcodes (`0x84` report and `0x02` write):

$$\bigoplus_{i=4}^{L-1} \text{plain}[i] = \text{0x2C}$$

Equivalently, for any fixed frame length `L` within a session, the XOR of all ciphertext bytes `raw[4..L-1]` is a constant:

$$\bigoplus_{i=4}^{L-1} \text{raw}[i] = \text{0x2C} \oplus \bigoplus_{i=4}^{L-1} k[i]$$

For 12-byte single-register frames (`rlen = 1`, such as a write of the lock mode), once `chk12 = XOR(raw[4..11])` is observed from any 12-byte report, byte 11 of any outbound 12-byte command is simply:

$$\text{raw}[11] = \text{chk12} \oplus \bigoplus_{i=4}^{10} \text{raw}[i]$$

### Auto-Learning a New Session Keystream

Whenever a flap pairs or rotates `H0 H1`, the keystream bytes `k[4..11]` needed for full decoding and 1-byte register writes can be recovered automatically without knowing the hub's master secret:

1. Any `0x84` report gives `k[4] = raw[4] ^ (L - 2)`, `k[5] = raw[5] ^ 0x84`, `k[8] = raw[8] ^ 0x00`.
2. Any 24-byte movement frame (`reg 1024 = 0x0400`, `rlen = 13`) gives `k[6] = raw[6] ^ 0x04`, `k[7] = raw[7] ^ 0x00`, `k[9] = raw[9] ^ 13`, and `k[11], k[12]` from the local `HH:MM` timestamp.
3. Any 12-byte register frame gives `chk12 = XOR(raw[4..11])`, which then solves `k[10] = chk12 ^ 0x2C ^ XOR(k[4..9], k[11])`.

---

## 3. Verified Register Map (Cat Flap Connect)

| Register | Hex | Length | R/W | Description |
|---:|---|---:|---|---|
| `33` | `0x0021` | 3 or 5 | R | Hourly battery ADC (`V = 2.1075 + adc * 0.0225`), followed by clock `HH`, `MM` (and lock mode + reg 37 in 5-byte form) |
| `34` | `0x0022` | 1 | R/W | Internal clock **Hour** (`0..23`) |
| `35` | `0x0023` | 1 | R/W | Internal clock **Minute** (`0..59`) |
| `36` | `0x0024` | 1 | R/W | **Lock Mode**: `0`=Unlocked, `1`=Keep In, `2`=Keep Out, `3`=Locked Both, `4`=Curfew *(physical rotary dial must be in Position 1)* |
| `40` | `0x0028` | 1 | R | Lock-out / pin status reported after lock state changes |
| `321` | `0x0141` | 6 | R | Stored default/backup curfew block |
| `519` | `0x0207` | 6 | R/W | **Curfew block**: `[state, lock_hr, lock_min, unlock_hr, unlock_min, flag]` (`state`: `1`=off, `2`=on, `3`=paused/overridden) |
| `520` | `0x0208` | 1 | R/W | Curfew **Lock Hour** (`0..23`) |
| `521` | `0x0209` | 1 | R/W | Curfew **Lock Minute** (`0..59`) |
| `522` | `0x020a` | 1 | R/W | Curfew **Unlock Hour** (`0..23`) |
| `523` | `0x020b` | 1 | R/W | Curfew **Unlock Minute** (`0..59`) |
| `528 + 3*(n-1)` | `0x0210+` | 3 | R | Pet slot `n` (`1, 2, ...`) movement follow-up (`HH`, `MM`, direction) |
| `621` | `0x026d` | 9 | R | Unknown / unchipped pet exit (`HH`, `MM`, ...) |
| `634` | `0x027a` | 16 | R | Hourly curfew telemetry (`byte 10 == 0x02` → open, otherwise locked) |
| `1024` | `0x0400` | 13 | R | Movement trigger (24-byte frame with `HH`, `MM`, direction nibble `1`=in, `2`=out) |

> **Tip:** Writing individual 1-byte registers (`520`, `521`, `522`, `523`, `519`) only requires keystream bytes `k[4..11]` and `chk12` — and after each write, the flap echoes back the full 6-byte `reg 519` block so you can verify every byte live.

---

<a id="long-reports"></a>

## 4. Long reports

Observed with one flap over one evening: treat the layout as a working hypothesis. Offsets are those of the application payload (byte 0 = `0x01`).

A report of `7 + 31 × N` bytes (38, 69...) is a 6-byte header, `N` records of 31 bytes and a checksum. Byte 4 is the length (`L - 2`) XORed with `k[4]`, and the XOR of `raw[4..L-1]` is constant for a given length, as for the other reports. Offsets within a record, the first one starting at byte 6:

| Offsets | Content |
|---|---|
| 3..4 | event counter, consecutive |
| 5..8 | time of the flap, packed: `year-2000` (6 bits), month (4), day (5), hour (5), minute (6), second (6), little endian |
| 17..18 | direction: the values of a pet going out and coming in differ by the lowest bit of both bytes |
| 19..24 | chip number, see below |

The records are encrypted with the session keystream, so the same chip or direction has different bytes in the first and in the second record, and after a new pairing. The time of the record is not used (the hub keeps the reception time).

**Chip number.** A record without a chip follows most passages, and its chip bytes are all zero before encryption: as received, they are the key of that position. XORed with it, the chip bytes of a pet give its number:

* a microchip number of 15 digits (3 digit country code, 12 digit number) is the 48-bit value `country × 2^38 + number`, little endian. For example `004000000000001` is `01 00 00 00 00 01`;
* the tag seen with another type is 5 bytes, written as 10 hexadecimal digits, followed by a zero.

This was checked against the numbers of two cats and of one tag. The hub finds the key by itself. With the [command key](#records), which reads the direction of the first record, a first record whose direction ends in `02` has no chip, and gives the key of its position at once. The second record of a report, which that key does not reach, has been one without a chip in every report so far: its chip bytes are taken as the key of its position once they are the same after two different pets went through. Without the command key the hub looks for the received value which, taken as "no chip", turns others into configured numbers. Without them, it needs two others becoming microchip numbers of the home country or of a manufacturer (codes 900 to 998), none more frequent than that value, or a single one much less frequent. A wrong value could otherwise produce numbers that look valid.

**Direction.** The [command key](#records) decrypts it in the first record. For the others, and without that key, the user tells for one passage per record position whether the pet went out or came in, on the status page.

Limits seen so far: without the key, a pet looking through the flap can give the same bytes as a pet going out; a chip moved by hand does not always behave like a pet.

---

<a id="records"></a>

## 5. Records

Worked out from one flap and its official hub over one afternoon (`src/record.c`). Long reports are lists of records; offsets below are those of the application payload (byte 0 = `0x01`), and every byte from 4 on is XORed with the keystream of the session, the same in both directions.

* Byte 4 is the length (`L - 2`), byte 5 is the same in every frame of a session.
* The XOR of the plain bytes `4..L-1`, byte 5 left out, is `0xb9` in a command of the hub and `0xbe` in a report of the flap.
* A command of the hub gives the first byte of the session XORed with `0x07`.

**Report of the flap:** from byte 6, records `[length of what follows][type][0][number, 2 bytes LE][time, 4 bytes][data]`.

**Command of the hub:** one record without its length, from byte 6: `[type][0][number][time][data]`.

| Type | Record | Data |
|---|---|---|
| `0x00` | acknowledgement (length 11) | type of the acknowledged record, two zeros; the number is that of this record |
| `0x01` | request, a command of the hub only | `11 00 ff` asks for the chips of the flap, see below |
| `0x07` | set the time, a command of the hub only (length 20, data of 5 bytes) | seen at pairing and sent from the unsure hub, which the flap acknowledges and follows, see below; read like PetHubLocal's `Time` |
| `0x09` | registers, a command of the hub only (length 20, data of 5 bytes) | seen once, at pairing, see below |
| `0x0c` | battery (length 24) | voltage in mV, 4 bytes LE, at offsets 15..18 of a report starting with it; the rest is not understood |
| `0x0d` | state of the flap (length 30), sent after a change of the lock | one of its bytes follows the lock mode |
| `0x11` | setting (length 18) | target (7 bytes), value, place, end |
| `0x13` | passage (length 30) | see [long reports](#long-reports) |

The time is that of the long reports (year, month, day, hour, minute, second), in UTC.

| Setting | Target | Value | Place | End |
|---|---|---|---|---|
| lock of the flap | `00 00 00 00 00 00 07` | `0x03` Keep In, `0x04` Locked, `0x05` Keep Out, `0x06` Unlocked | `0` | `2` |
| access of a pet | chip number (6 bytes) and type (`1` microchip, `3` other tag) | `0x02` outdoor, `0x03` indoor only, `0x05` keep out, `0x04` locked (the last two never seen from another hub: sent by this firmware and checked at the flap) | the chip's, in the memory of the flap | `0` |

The record types and these values agree with the `0x0c`, `0x11` and `0x13` messages decoded by [PetHubLocal](https://github.com/plambrechtsen/pethublocal), which also gives `0x04`, now seen from the official hub as the lock of the flap (Locked, both ways: target `00 00 00 00 00 00 07`, value `04`, place `0`, last byte `2`; the flap echoed it with value `04` and the usual `0` at the end), and a curfew record `0x12` with four lock and unlock times (not used: the key does not reach that far).

**Direction of a passage:** offsets 23..24 of a report starting with it, `00 00` going out and `01 01` coming in, as PetHubLocal gives them. With a pet's chip, `02 00` was seen when it looked through the flap or could not go out (locked), and `02 01` when it could not come in (kept out); records without a chip end in `02`.

A flap answers a setting with a report starting with the same record, its last byte `0`, followed by acknowledgements. The official hub then acknowledged the setting and state records; the flap did not repeat them when this was left out.

A setting which changes nothing is only acknowledged: a 19 byte report with the acknowledgement of the command (type `0x00`, its number, data `11 00 00`).

**Chips of the flap:** a command of type `0x01` with the data `11 00 ff` (as PetHubLocal asks for them) makes the flap send its memory, one setting record per place from place `0`. The first report holds the acknowledgement of the request (type `0x00`, number of the request, data `01 00 00`) and the record of place `0`; the next ones hold one record each (26 bytes), followed by the record of a passage made meanwhile (57 bytes), which the command key does not reach. The flap sends a record once the previous one is acknowledged: type `0x00`, the number of that record, data `11 00 00`. Place `0` is the flap itself, chips follow from place `1`, and an empty place has the target of the flap. The flap was read up to place `13`; it can hold 32 chips.

**When to send:** the official hub sent a command as the reply to a check-in (`0x08`), which the flap acknowledged (`0x02`) before the hub sent `0x0a`. The flap ignored a command sent after `0x09`.

**Format of the frames, by length** (captures of 2026-12-08, about 1 500 lines, among them a whole pairing with the official hub). A frame using registers is 12, 13, 15, 16 or 24 bytes long. The flap of the records sent 19 to 83 bytes (most often 26, 38 and 69), and the official hub 2, 18, 20, 25 and 59, with no frame of a register length, from the first data after `start` of the pairing (a report of 75 bytes) on. So this flap speaks records only, and the method which learns a key from a register report and a movement frame does not apply to it. No version of its firmware was found in its reports, so whether another flap sold under the same name speaks registers only is not known.

**Asking for a state** (2026-12-09, from the unsure hub, form field `state=0b` of `/command`, a test with no button). The request is the memory request with the type asked for: type `01`, data `<type> 00 ff`. PetHubLocal's site lists `0b` as the boot information of the Cat Flap (hardware, firmware, entity type) and `0c` as the battery. The flap answered `0b` with an acknowledgement (19 bytes, record of 11, type `00`, data `01 00 00`) and a 75-byte report: a record of 67 bytes (`0x43`) of type `0b`, number `0x0029`, whose data start `0b 00 00 00 | 4f 01 00 00 | a6 01 ..` as far as the key reads (bytes up to 24). Read from the type, as the site gives the offsets, that would be hardware `0x0b` = 11 and firmware `0x014f` = 335, then `0x01a6` = 422 (unknown); the offsets are a guess, only the layout of the record and the value 67 match the site. The key stops there, so the entity type (byte 64 of the record) is not read. Acknowledging that record with the wrong type made the flap go on with records of settings (18 bytes, type `11`, numbers `0x2a`, `0x2b`...), as it does when the memory is read; nothing was changed in it. In a report of the flap a record starts with its length (byte 6) then its type (byte 7), number at 9..10.

**Pairing and deleting a pet** (captured with the official hub, this hub listening; the key of each session was rebuilt from the date, the acknowledgements and a known chip).

* The flap asks for a hub with `beaconreq`; the official hub answers with a beacon and an association, then opens sessions with `0x0e` messages, one every 5 to 30 seconds at first. Six sessions followed in the first minute.
* In the first session the hub sent, within seconds, a command of type `0x09`, a request `01` (`11 00 ff`), a command of type `0x07` and acknowledgements, then went on reading the chip memory. The types `0x09` and `0x07` come from the lengths and the numbers (consecutive command numbers); they fit PetHubLocal's "registers" and "Set Time" but were not checked against the flap. The time of the flap was UTC and correct before and after the pairing. Sent from the unsure hub (2026-12-08), the `0x07` command sets the clock of the flap: with the time of the hub moved by -35 minutes the flap, which was right to a few seconds, wrote reports 35 minutes behind (read from the record time, bytes 11 to 14 of the first record of a report, with the command key), and the right time brought it back. The command is acknowledged either way and the clock goes backwards as well. Moving the clock to the supposed curfew (the last one set on the official hub, 06:00-06:10 in UTC+1, so 05:00-05:10 UTC) showed no curfew applied by the flap: with the flap unlocked, no lock mode was reported when its clock went through 05:00, and a pet went out at 05:03 on its clock. The flap either holds no such curfew or does not apply it by itself; which of the two was not told. The data of the `0x07` command read `00 00 00 00 03` in the later sessions (keys rebuilt from a lock command and its echo): the reading `18 00 00` first given for this pairing used key bytes that were not verified and is dropped; what the last byte means is not known. The time zone set on the official hub (Paris, Dublin, Sydney tried) changed neither these data nor the time of the records, which stayed UTC, and the flap clock stayed UTC: the zone is not sent to the flap.
* The records of the hub carry the time in UTC, whatever the time zone shown by a hub.
* **Deleting a pet** is a type `0x11` command of 25 bytes with the same layout as an access: the chip as target, then a profile byte, the place in the memory of the flap (3, 6 and 5 for the three chips deleted), and the last data byte. The profile and the last byte, identical in the three commands, were not read separately: their XOR is `0x19`. An access command of the official hub (Test set to indoor only after it was added again: value `3`, place `3`, last byte `0`) ends in `0`, so a deletion is value `0x19` with the same last byte. Sent from the unsure hub for the chip of one pet (place 3, command key of the session), the flap reported the setting with the value `0x19` five seconds later and the hub took the chip off its access list; adding the chip back with the button of the flap made the hub read the memory of the flap again by itself. The memory of the flap, read to the end (about six minutes: one request every ten seconds, one per place), gave the chip the access Unlocked; the indoor only seen during the reading was a state of the hub, not of the flap. The flap acknowledged each command (type `0x00`, data `11 00 00`) without repeating the record. The number of the commands of the hub went up by 2 between deletions.
* **Adding a pet** is started at the flap with its button (told by the user), not by the hub: the capture holds no type `0x11` command, only one type `0x09` command, whose data is `0b f4 01 00 00` (`f4 01` is 500 little endian, which PetHubLocal also notes for a register of this type) and which the flap echoed in its next report, and acknowledgements. The flap then sent a record of type `0x16` and length 18 (data not understood: it does not hold the chip), and 3 seconds later a type `0x11` record with the chip as target, value `02` (outdoor access) and the place. So the hub does not send the chip when a pet is added: the flap learns it itself and the hub reads it from that report. A report starting with a type `0x16` record was seen only here.
* **Curfew** (type `0x12`, 59 bytes: header, then 8 bytes, then 4 entries of 9 bytes at offsets 22..57): each entry is `[start, 4 bytes][end, 4 bytes][state]`, the times packed like the other record times, in UTC, the state `3` on or `6` off (as PetHubLocal). Read from two commands of the same session, whose keystream cancels out when XORed: `0:00-6:00` then `0:00-0:05` and `1:00-1:05` (hub in UTC+1) differ exactly where UTC times `23:00-05:00`, `23:00-23:05` and `00:00-00:05` would, the second entry going from off to on; an unused entry reads like `12:00-12:05` off. The absolute bytes were not read (the key is known up to byte 16 only). A type `0x07` command (data `00 00 00 00 03`) followed the first and the third curfew command by 2 to 10 seconds and not the second: the time is not sent with every curfew, and what triggers it is not known. The flap acknowledged each curfew command (type `0x00`, data `12 00 00`).
  Four more commands, two pairs each in one session (`3:00-3:05` then `3:10-3:15`; `4:00-4:10` then `5:00-5:10`; `10:00-10:10` then `11:00-11:10`, hub in UTC+1), show how a time is packed, in entry 0 only (start at offsets 22-23, end at 26-27; the XOR of the two commands is independent of the key). The minutes are split: `minute & 3` in the two top bits of the first byte and `minute >> 2` in the low bits of the second (3:00 to 3:10 flips `0x80` and `0x02`). The hour sits in the high bits of the second byte and goes *down* when it goes up: 4 to 5 flips bits 4-6 (`0x70`), 10 to 11 flips bits 4-5 (`0x30`), as a decrement of a field does, so it is stored as a complement (`K - hour`, `K` a multiple of 8). The constant is not known. Every command carries all four entries, whatever the one changed: position N of the official hub is entry N-1, and a modified entry is sent with the others as they are (two commands of the same session, the second setting position 4 after position 3, differ only by the state byte of entry 2, `3` on to `6` off, and by the times and state of entry 3). PetHubLocal writes an unused entry as `00 00 42 00 00 00 42 00 06` (state `6`, off), which would be a known plain text; what the official hub sends for one was not checked against a known key, and the entries it keeps in two commands of one session (entries 2 and 3 identical) fit either a default or a kept value. The key bytes 31 to 57 deduced from that default for three sessions share no shift and no period, so the key is not a window of one table that was found. PetHubLocal does not describe the cipher: its README names a key file (`pethubpacket.xorkey`) which is not in the repository. Deleting every curfew was seen to send only the type `0x09` and `0x07` commands, no type `0x12`. Writing a curfew still needs the key to byte 57, which cannot be learnt without the acknowledgement of the other hub: the hub applies the curfew itself.
* **Positions of all four entries** (2026-12-11, hub in UTC+1, each finding from two or three commands of one session differing in one field only, the official hub's app and this hub's own injected state read both heard while listening): the entry-0 pattern above holds unshifted at `22 + 9N` for entry `N` (`N` = 0..3).
  End time always flips exactly bytes `22 + 9N + 4` and `+5`, never a third byte, including with the minute alone changed (entry 1 `3:30` then `3:20`, same hour, flips only bytes 35-36: `0x80` from `minute & 3`, `0x02` from `minute >> 2` with no leftover, so these two bytes hold the end time cleanly). Checked on: entry 0 (`4:15`/`5:15`, `5:15`/`6:16`), entry 1 (`1:10`/`2:11`, `3:30`/`3:20`), entry 2 (`2:15`/`3:16`), entry 3 (`3:20`/`4:21`).
  Start time flips bytes `22 + 9N` and `+1` with the hour and the minute, exactly as the end time does with its own `+4`/`+5` (below) -- entry 1's `0:06` then `0:16` and `0:06` then `1:07` also flipped byte `22 + 9N + 2`, but see the next paragraph for why that byte is not part of the start time either.
  The hour of a start or an end, read off every pair above (and the end time's own pairs below), always matches `stored = (hour + 7) mod 8` in bits 4-6 of `+1` (start) or `+5` (end) -- the low three bits of the 5-bit hour field found later (see the closing paragraph of this list) -- entry 0's `1:00` then `2:00` (`0x10` on byte 23), entry 1's `2:09` then `3:09` (`0x30` on byte 32), entry 0's `4:15`/`5:15` and `5:15`/`6:16` (`0x70` then `0x10`/`0xc0`/`0x17` on bytes 26-27), entry 2's `2:15`/`3:16` (`0x30` within byte 45's `0x37`), and the other entries' own pairs below: every one of them is exactly the XOR `stored(h1)` XOR `stored(h2)` would give, with no exception and no byte besides `+1`/`+5` needed. The minute fills the rest: `minute & 3` in bits 6-7 of `+0`/`+4`, `minute >> 2` (a full nibble, covering `minute` up to 59) in bits 0-3 of `+1`/`+5` -- six bits in all, the whole of a minute, so nothing of the time is left for a third byte. That reading stops at the low three bits: the two above them are in `+1` bit 7 and `+2` bit 0, see the paragraph closing this list.
  Start and end are otherwise independent fields. `+2` and `+6` hold bit 4 of the start's and the end's hour (see the paragraph closing this list), which is why `+2` moved with entry 1's `0:06` then `1:07`; `+3` and `+7` were never seen to move.
* **How a full curfew command is built**, from everything above (the parts past byte 24 are the shape confirmed by position and checksum, not plain bytes this hub can read or write: see the two caveats closing this list):
  1. Frame bytes 0-3: `01`, the next `hub_seq`, then the 2-byte session header, as for any command.
  2. Byte 4: `0x39` XOR `k[4]` (length, `59 - 2`). Byte 5: raw, unconstrained by the checksum. Byte 6: `0x12` XOR `k[6]` (type). Byte 7: `0 XOR k[7]`. Bytes 8-9: the command number, little-endian, XOR `k[8..9]`. Bytes 10-13: the time, little-endian seconds, XOR `k[10..13]`, as for the other commands of a session.
  3. Bytes 14-21: 8 bytes never seen to vary with a time or state change in any pair captured; their role is unknown. Byte 20 reads `0x07` and the rest `0` in the commands the command key reaches.
  4. Entry `N` (`N` = 0..3) at bytes `22 + 9N` to `22 + 9N + 8`, all four always present and sent together:
     - `+0`, `+1`: the start time -- `minute & 3` in bits 6-7 of `+0`, `(hour + 7) mod 8` in bits 4-6 of `+1`, `minute >> 2` in bits 0-3 of `+1`. Read with the command key straight off a real command of a known time, for entry 0 (the only one its two bytes reach): `minute = (p[23] & 0x0f) << 2 | p[22] >> 6 & 3`, `hour = p[23] >> 4 | (p[24] & 1) << 4` (the UTC hour, see the paragraph closing this list); entries 1-3 follow the same formula at their own `+0`..`+2`, checked only by XOR against other commands of one session, never read in plain bytes.
     - `+2`: bit 0 is bit 4 of the start's hour, the other bits are `0x1e` in every entry (read in entry 0, found for the others by the XOR below); `+3` is `0x6b`.
     - `+4`, `+5`: the end time, the same split as the start time's `+0`/`+1` above, checked the same way (by XOR, never read in plain bytes, since the command key does not reach past byte 24 for any entry's end).
     - `+6`: bit 0 is bit 4 of the end's hour (3 to 19 hours flipped `+2` and `+6` by `0x01` together), the other bits `0x1e`; `+7` is `0x6b`.
     - `+8`: the state, `3` on or `6` off.
  5. Byte 58: the checksum, the XOR of plain bytes `4..57` (byte 5 excluded) with the running XOR of the previous commands of a session, `0xb9`.

  Caveats: first, every byte above byte 24 (so all of bytes 14-21 and the entries but `+0`/`+1` of entry 0) is placed, not read: its offset and how it moves are established from XORing commands of one session against each other, never from a plain byte, so a value could still be built there without knowing `K` or the exact mix on `+1` -- as long as it only needs to be consistent with itself, not with a particular wall-clock time. Second and more basically, nothing above lets this hub build a *working* curfew command on its own: the flap checks a command's checksum and most likely applies what it decodes with its own keystream for bytes past 24, which this hub does not have: sent from here with only the command key, entries built this way are either rejected outright or applied to values this hub cannot predict or verify. A deep key already solved for the session (`rec_solve_further`) lifts this as far as it reaches.
* **Reading a curfew back from a state request** (`rec_read_curfew`, 2026-12-11): the answer to `state=12` is a report, a chain of records from byte 6, each a length then a type, the length counted from the type byte to the end of that record -- the first is the acknowledgement of the request itself (type `0x00`, 11 bytes from its own type byte, matching the fixed `data 12 00 00` of a curfew's own acknowledgement above), the second the curfew (type `0x12`, `0x34` = 52 bytes from its own type byte, on one capture), both found with the command key alone (both type bytes land within its first 25 bytes). The curfew record then follows the same layout as a command's from its own type byte on (a reserved byte, the record number, the time, 8 bytes not understood, the 4 entries), so its entries sit at byte 35 -- past the command key, same as a command's own past entry 0, so nothing of them was read this way either; a deep key reaching that far (`rec_solve_further`, of this same session) would read them exactly as the method above decodes a command's.
  State always flips exactly byte `22 + 9N + 8` by `0x05` (`3` XOR `6`), checked on entry 1 (disabling it after setting its end to `2:11`, same session).
* **Extending the deep key from known times instead of a capture** (`rec_extend_curfew_key`, 2026-12-11): a capture (`rec_solve_further`) is not the only way to a deep key reaching the entries -- if the real times and on/off state of the flap's own curfew are known some other way (typed in by hand, from the official hub's app), reading them back with a state request gives the ciphertext at bytes 35 and up, and XORing it with the plaintext those times and state pack into gives that byte of keystream directly, no command or acknowledgement needed. This only extends a deep key already reaching to where the entries start (byte 35): a gap below that (say, nothing past the command key's own byte 24) is not filled by this, since the 8 bytes of the curfew record's own header (type `19 + 16 = 35` less its own start) are not told by the times at all.
* **Jumping straight to the entries instead** (`rec_jump_curfew_key`, 2026-12-12): the gap `rec_extend_curfew_key` leaves (bytes 24 to 34: an unread timestamp and 8 bytes never seen to move) is never read by the known-plaintext attack above either way -- it XORs ciphertext against plaintext *at the entries themselves* (byte 35 on), never at the gap. So reaching the entries this way never actually needed a deep key already reaching there: the command key alone is enough to find where they start (`19 + 16 = 35` lands well within its first 25 bytes), and the entries can be recovered directly from a single report, with no capture, no existing deep key, and the gap left unknown and unread. `rec_extend_curfew_key` still matters where the command key's own reach is not enough to even find the curfew record (several records ahead of it in the same report): a deep key already reaching further from a real capture locates it where the command key alone could not.
* The checksum rule above held for these commands too: the XOR of all plain bytes `4..L-1`, byte 5 left out, byte `L-1` included, is `0xb9`.
* **The hour is 5 bits** (2026-12-15, commands of the official hub in one session differing in the hour of entry 0's window only, plus the command key reading `0:00` and `3:00` in two sessions): the hour is the **UTC hour** on 5 bits (`0..23`). It looked like `(hour - 1) mod 24` only because the official hub's zone was Paris, UTC+1 in winter: 3:00 typed is 2:00 UTC, 0:00 typed is 23:00 UTC. Its low four bits are in bits 4-7 of `+1` (start) or `+5` (end), bit 4 is bit 0 of `+2` or `+6`. Seen as XORs inside one session: `3:00` to `11:00` flips `0x80` of `+1` and `+5`, `3:00` to `19:00` flips `0x01` of `+2` and `+6`, `3:00` to `8:00` flips `0x50` of `+1` and `0xb0` of `+5`. Read in plain bytes with the command key (bytes 22-24 of entry 0's start, `0:00` and `3:00` typed in Paris, sessions `c38b` and `c7d1`): `3:00` (2:00 UTC) is `00 20 1e`, `0:00` (23:00 UTC) is `00 70 1f`. The app keeps absolute times and shows them in the zone of the household: moving the household from Paris to Adelaide (UTC+10:30 in December) moved the next curfew from 16:00 to 01:30 and sent nothing to the flap. The minute field is also UTC, so a half-hour zone changes it. Read in a frame (Adelaide, window 1 typed 15:30): with the key of the session (`k15`, `k16` from the two acknowledgements agree with the write's zero bytes at 14..19, byte 20 reads `0x07`), byte 23 reads `0x50`, so hour 5 (low 4 bits) and minute 0 (`minute>>2` = 0, `minute&3` = 0): 05:00 UTC, that is 15:30 at UTC+10:30, not 15:30 minus a whole number of hours. `k23` was taken from the setting that taught the key (the end byte of a chip's setting is 0).
  What was not read: whether `+2` is also `0x1e` (upper bits) in entries 1-3 and in the end's `+6`, and whether the hub can leave it zero as `rec_build_curfew` does -- the official hub's own writes carry `0x1e` there and `0x07` at byte 20.

**Command key.** A setting command, the report answering it and the acknowledgement of that report give the keystream of bytes 4 to 24, enough to send settings: the length, the types and zeros of the acknowledgement, the date, the number repeated by the acknowledgement, and the record repeated one byte further by the report. The checksum of both commands and the meaning of the decoded setting check the result.
* **Constants of the entries** (2026-12-15). A write and the curfew report of the same session share a keystream, so their XOR at one position drops the key: the report's entries sit 13 bytes after the write's, hence 4 fields apart (write `+k` against report `+k-4`). Over 7 sessions every time byte matched what the known windows pack to, and the other bytes gave `+2` and `+6` = `0x1e` (above the hour's bit 4), `+3` and `+7` = `0x6b`, in every entry of the write and of the report alike (the last session's windows were set by hand, so their times were known). The checksum cannot tell them: each constant appears an even number of times in the XOR. The flap's acceptance of a write built with them was not tested. Positions 25 to 34 (entry 0 `+3`..`+8`, entry 1 `+0`..`+3`) fall in the report's header, so a keystream taken from a report does not reach them.
* **Header of a curfew report** (2026-12-15, three sessions, a write and its report XORed as above). Bytes 27..34 of the report read `00 00 00 00 00 00 07 00` whatever the windows, like bytes 14..21 of a write (byte 20 is `07` there); bytes 23..26 are the record time (the packed date of `rec_pack_time`), of which the command key reads the lower two and the hub's clock settles the upper two (year, month, day, hour's top bit). So a report with the typed windows gives the keystream from byte 25 up to 70 (`rec_jump_curfew_key`), and a write built with it matched the official one byte for byte over 22..57 in two sessions (byte 58, the checksum, differs only through the number and time of the command).
* **Writing a curfew from this hub: listening mode and normal mode** (2026-12-16).
  * *Listening mode* (the official hub plugged in): the 59-byte write is injected into a check-in the official hub opened. The flap acknowledged it with this hub's sequence number (`02 <flap seq> <seq of our frame> 00`) and answered with a 19-byte report (the type `0x12` echo with our number). If the acknowledgement names another sequence number it is the official hub's frame that was acknowledged, ours did not get through: it is sent again on the next check-in (up to 6 tries), and no longer once acknowledged. A read of the curfew follows an acknowledged write, to confirm the memory.
  * *Normal mode* (no other hub, this one coordinates): the flap joins this hub (beacon, association, `start`) and acknowledges and answers its 18-byte requests, so the command key keeps working. It never acknowledged a 59-byte write built by this hub, whatever was tried: sent as the reply to the check-in with the MAC header `61 cc` (acknowledgement requested) or `41 cc` (as the official hub, none), 3 ms or 0.5 ms after the check-in, 5 to 6 times each. A `0x09` stay-awake before it did not help (the flap ignores a command after it, see above).
  * *Replay*: the 59-byte write of the official hub, sent byte for byte from this hub in normal mode 90 s after the official hub's own, in the same session, **was acknowledged** (`02 <seq> <our seq> 00`) and answered by a 30-byte report. So the radio side (header, timing, length) is not what the flap refuses in normal mode: the content of the frame built by this hub is. The bytes past 24 (the deep key) are the first suspect; the number and the time were not ruled out.
  * *`0x0e`*: the official hub sends `0e 01 <16 random bytes>` right after the association (and again when it opens a session); the flap answers `03 <flap seq> 01 00` and uses a new session. This hub can send one too (with 16 random bytes) and the flap answers the same, but the key of the session it opens is not known: nothing keyed can then be sent in it. 14 pairs of such a message and the session header that followed were compared: no simple relation (the XOR of the first two bytes with the header is not constant), so the session looks derived with a secret this hub does not have. The check-in flags `03` only appear on the first check-in after the association, for the official hub too; then `00` or `01`.
  * *Sessions of the official hub*: while it relays commands from the cloud it opens a new session every 20 to 60 s, and what the app sets reaches it with a delay of up to 10 minutes. A setting (for the command key) and a curfew write (for the deep key) were relayed in the same session only once in about ten tries, so learning both keys is a race. The flap and the official hub sometimes loop, the flap repeating the same report every 5 s whatever the hub acknowledges; it stops by itself after 5 to 10 minutes, or after the power of the official hub is cut for a few seconds.
* **Normal mode finally acknowledged a write, by a checksum fix** (2026-12-29). The write built by `rec_build_curfew` was always refused in normal mode (above), suspected to be the deep key bytes past 24. Byte 58, the checksum, is XORed with `deep->k[58]` alone (`seal()`, only for `i == n-1` of a 59-byte frame): a single wrong byte there is enough, on its own, to make the flap drop the whole frame silently, with no acknowledgement and no report -- indistinguishable, from this hub's side, from every other byte past 24 also being wrong. Resending the same 59 bytes with byte 58 XORed by each of the 255 non-zero deltas in turn (`main.c`'s TEMP sweep, after the normal attempt's retries are exhausted), stopping at the first MAC-level acknowledgement matching the frame sent, found one that worked. So at least for a deep key already reaching the rest of the frame correctly, the checksum byte alone was the problem, not the whole deep key: `rec_learn_curfew_write` (already existed, used when capturing the official hub's own write) can relearn `deep->k[58]` from the delta the sweep found, the same way, by reconstructing the accepted ciphertext (`sent` with its last byte XORed by `delta`) and comparing it to the plaintext checksum this hub computes for the entries it meant to send.
* **The sweep's own limit: it is a one-byte fix, not a general one** (2026-12-30). Tried on a write whose windows 1-3 were brand new content (not reused from an earlier, already-accepted write), the sweep ran all 255 deltas with no acknowledgement at all -- unlike every sweep on reused content, which always found one. A one-byte XOR at a fixed position can only correct a single wrong byte; if the deep key's reach does not yet cover the bytes a *new* window's content lands on (entries 1-3, or any byte beyond what has already been solved), several bytes of the frame come out wrong at once, which no single correction at byte 58 can fix. So the sweep's success or failure is itself a signal: full exhaustion (0/255) means the deep key does not yet reach the content just sent, not that the key or the checksum rule is wrong.
* **The deep key's reach does not survive a session change** (2026-12-31, confirmed on a hub reboot: `/api/status`'s `session.origin` showed the tail of the deep key's reach go from all lowercase (known) to uppercase (not known), and `curfew_memory`'s `reach` for every window dropped with it). The deep key extends only from genuine traffic matching an already-correct guess (`rec_learn_curfew_write`), which is session-keyed like the rest of the frame; a new session starts that reach over, even though the flap's own curfew memory has not changed at all. Left alone with correct entries, ordinary state traffic was enough to recover full reach on its own in under an hour, twice (`CURFEW KEY: solved 36 more bytes of the entries`, 2026-12-31 09:39 and 10:45).
  * *Note (2027-01-01)*: the `rec_extend_curfew_key`, `rec_jump_curfew_key`, `flap_resolve_curfew_key` and `flap_write_curfew_chained` (`curfew_memory=resolve` and `curfew_memory=chain`) code paths described above have been removed. XTEA key assignment (`0x0e`, `surenet_key.c`) derives the full 59-byte keystream from the master key in one step, making the incremental deep-key recovery and chained-write retry loop unnecessary.
* **The web UI's `wo{i}` (on/off) form field is a checkbox, not a value** (2026-12-31, `curfew_entries_of_form` in `web_ui.c`: `entries[i].on = on[0] != 0`). Any non-empty string there, including the literal text `off`, is read as *on*; to mean *off*, the field must be absent from the POST body entirely, the same as an actual unticked HTML checkbox. A curl (or any client) built by hand that sends `wo1=off` writes window 1 *on*.
