---
type: challenge
platform: Hack The Box
category: "misc"
difficulty: "hard"
status: Documents
date_started: 2026-08-11
date_completed: 2026-08-11
tags:
  - htb
  - challenge
---

# Space Ops

## Overview

> [!note] Challenge Scenario
>
> > An SDR modem is available through ZMQ endpoints, but everything beyond the raw radio interface is left up to you.
>
> This is the interactive, two-way capstone of the HackTheBox "SATCOM Security Essentials" pack. Unlike its siblings there is **no client/handout**: only two ZMQ TCP endpoints are exposed per instance. You must modulate CCSDS telecommands into the modem's TX, demodulate the spacecraft's telemetry from the modem's RX, and drive a `BEGIN -> ACK -> GETFLAG -> FLAG` command exchange yourself.
>
> The platform did not display an explicit difficulty label; this task is materially harder than the very-easy/easy siblings and is labeled `hard` here. Two sibling challenges inform it:
>
> - **Signal from Space** (misc, easy) — ships `flag.wav`, teaching the AFSK/FSK physical layer. **This WAV is the Rosetta Stone for Space Ops.**
> - **Baby Frame** (satellite, very easy) — teaches CCSDS Space Packet + TC Transfer Frame construction (SCID/VCID/APID, length = `len-1`, CRC16).

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in the available material.

## Vulnerability

### Step 1 — Interface recon via a raw ZMTP handshake

Two ZMQ TCP endpoints are exposed. Rather than blindly pushing samples, perform a raw **ZMTP 3.1 NULL handshake** and read the peer's `READY` command to learn its `Socket-Type` without transmitting any samples:

- send the greeting `0xff` + eight `0x00` + `0x7f`, version `0x0301`, mechanism `"NULL"` (padded), then a `READY` command advertising our own `Socket-Type`;
- read the peer's `READY` and parse its advertised `Socket-Type`.

Result:

- one port advertises **`Socket-Type = PULL`** — this is the **modem TX input**: we `PUSH` samples to it;
- the other advertises **`Socket-Type = PUSH`** — this is the **modem RX output**: we `PULL` samples from it.

The RX (PUSH) socket emits **nothing** unprompted — no beacon, no noise floor (verified by a 90 s raw ZMTP listen that returned only the 28-byte `READY`). It transmits **only after the spacecraft demodulates a valid uplink command**. So the RX being silent is not proof of a broken uplink format — but a correct uplink is the only thing that makes it speak.

### Step 2 — CCSDS protocol layer

The application contract (shared with the "Baby Frame" / CCSDS siblings): app payloads are literal ASCII `"0xNN:MNEMONIC"`, and a **single global application counter** increments on **every** message in **both** directions:

```
client 0x00:BEGIN  ->  server 0x01:ACK  ->  client 0x02:GETFLAG  ->  server 0x03:<flag>
```

The server's first reply being `0x01` proves the counter is shared, so the client's next message must be `0x02`.

Each command is a CCSDS **Space Packet** (6-byte primary header) wrapped in a CCSDS **TC Transfer Frame** (5-byte header + CRC16/CCITT-FALSE trailer). Exact builder (`ccsds.py`):

```python
def crc16_ccitt(data: bytes) -> int:            # CRC16/CCITT-FALSE, poly=0x1021, init=0xFFFF
    crc = 0xFFFF
    for b in data:
        crc ^= (b << 8)
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc & 0xFFFF                          # test vector: "123456789" -> 0x29B1


def generate_space_packet(apid, packet_count, payload):        # APID=26
    word0 = (0 << 13) | (1 << 12) | (0 << 11) | (apid & 0x7FF) # version0, type1=TC, sechdr0
    word1 = (0b11 << 14) | (packet_count & 0x3FFF)             # seq_flags=11
    data_len = len(payload) - 1                                # length = len - 1
    return word0.to_bytes(2,"big") + word1.to_bytes(2,"big") + data_len.to_bytes(2,"big") + payload

def generate_tc_frame(scid, vcid, tc_packet_count, payload):   # SCID=42, VCID=6
    word0 = scid & 0x3FF
    frame_len = (5 + len(payload) + 2) - 1                      # total octets - 1
    word1 = ((vcid & 0x3F) << 10) | (frame_len & 0x3FF)
    header = word0.to_bytes(2,"big") + word1.to_bytes(2,"big") + (tc_packet_count & 0xFF).to_bytes(1,"big")
    return header + payload + crc16_ccitt(header + payload).to_bytes(2, "big")
```

The two uplink frames (these are protocol/command frames and carry no secret payload):

```
BEGIN   = 002a181600101ac0000009307830303a424547494efcf3       # VCFC=0, SP count=0, "0x00:BEGIN"
GETFLAG = 002a181801101ac001000b307830323a474554464c41479afe   # VCFC=1, SP count=1, "0x02:GETFLAG"
```

Decoding `BEGIN` byte-by-byte confirms the layering: `002a` (TF word0, SCID=42) · `1816` (TF word1, VCID=6, frame_len=22) · `00` (VCFC) · `101a` (SP word0: version0/type1/APID=26) · `c000` (SP word1: seq_flags=11, count=0) · `0009` (data_len=9 → 10-byte payload) · `307830303a424547494e` (`"0x00:BEGIN"`) · `fcf3` (CRC).

### Step 3 — THE CRUX: the waveform is complex I/Q baseband FSK, not real audio

Eight prior sessions of **blind real-audio AFSK** (every rate / format / framing / tone / line-code combination, self-tested and paced) returned **0 RX**. The interface and CCSDS layers were fully solved, yet the demod never locked — because the transport was never real audio.

The breakthrough came from deeply re-analyzing `flag.wav` (the Signal-from-Space reference downlink) instead of brute-forcing. It is `48000 Hz`, `16-bit`, **STEREO** — and the trap is assuming dual-mono AFSK audio. Measuring the two channels (`wav_deepdive.py`) shows they are **not** duplicates:

```python
L, R = arr[0::2].astype(float), arr[1::2].astype(float)   # 16-bit stereo @ 48000 Hz
print(np.corrcoef(L, R)[0, 1])        # ~0.0002  -> channels essentially UNCORRELATED
# both channels share the SAME instantaneous frequency but are 90 degrees apart:
# L behaves like cos, R like sin  =>  this is a complex I/Q (quadrature) signal, not audio
```

So `flag.wav` is a **complex baseband** signal: `I = L` (cos), `Q = R` (sin), positive-frequency convention, `z = L + jR`. Demodulating it as complex FSK via **instantaneous frequency** (phase differentiation) recovers the reference flag, and the _conjugate_ decodes to all `0x00/0xFF`, proving the positive-frequency handedness (`decode_complex.py`):

```python
z = L + 1j*R
print(demod_complex_fsk(z))        # -> b'HTB{...}\n'   (recovers the Signal-from-Space reference flag)
print(demod_complex_fsk(L - 1j*R)) # -> all 0x00 / 0xFF (wrong handedness => confirms +freq I/Q)
```

**Consequence:** the GNU Radio ZMQ modem stream is **`complex64`** (interleaved `float32` I,Q per sample) — i.e. `zeromq.pull_source` with item type _complex_, `vlen=1`, `pass_tags=False`. Real-audio `float32`/`int16` was the wrong item type all along.

## Exploitation

### Step 4 — Reference-exact complex CPFSK modulator/demodulator (`complex_modem.py`)

Modulate a phase-**continuous** complex FSK carrier (constant envelope): mark = 1200 Hz → bit 1, space = 2200 Hz → bit 0, `fs = 48000`, `40` samples/bit, bits MSB-first, raw bytes back-to-back, no framing/preamble/sync.

```python
FS, BAUD, MARK, SPACE = 48000, 1200, 1200, 2200   # Bell-202: mark=bit1, space=bit0
SPS = FS // BAUD                                   # 40 samples/bit

def mod_complex_fsk(data, fs=FS, baud=BAUD, mark=MARK, space=SPACE, amp=1.0):
    sps = fs // baud
    bits = [(byte >> k) & 1 for byte in data for k in range(7, -1, -1)]   # MSB-first
    out = np.empty(len(bits) * sps, dtype=np.complex128)
    phase = idx = 0
    for b in bits:
        dphi = 2 * np.pi * (mark if b == 1 else space) / fs
        for _ in range(sps):
            out[idx] = amp * (np.cos(phase) + 1j*np.sin(phase)); phase += dphi; idx += 1
    return out.astype(np.complex64)   # phase-continuous CPFSK; .tobytes() = interleaved f32 I,Q


def demod_complex_fsk(z, fs=FS, baud=BAUD, mark=MARK, space=SPACE):
    sps = fs // baud
    z = np.asarray(z, dtype=np.complex128)
    inst = np.angle(z[1:] * np.conj(z[:-1])) * fs / (2*np.pi)   # instantaneous frequency
    inst = np.concatenate([inst, inst[-1:]])                    # pad so n-1 diff keeps final bit
    bits = [1 if abs(np.median(inst[i*sps:(i+1)*sps]) - mark) < abs(np.median(inst[i*sps:(i+1)*sps]) - space) else 0
            for i in range(len(inst) // sps)]                   # per-bit median freq -> nearest tone
    out = bytearray()
    for i in range(0, (len(bits)//8)*8, 8):
        byte = 0
        for k in range(8):                                      # MSB-first
            byte = (byte << 1) | bits[i+k]
        out.append(byte)
    return bytes(out)
```

Validation: `mod_complex_fsk` reproduces `flag.wav` byte-exactly; the regenerated first bit matches the reference with a phase-offset std of `8.7e-6` (only an irrelevant constant initial phase differs, which the angle-diff demod ignores). Round-trip modulate→demodulate of an arbitrary frame is exact once the demod pads `inst` by one sample so the `n-1` differentiation does not drop the final byte. `.tobytes()` on the `complex64` array is exactly the little-endian interleaved I/Q payload the PULL/TX port expects.

### Step 5 — SECOND CRUX: sync-markerless continuous deframer (this cost the flag once)

The server demodulates a **continuous bit stream with NO sync marker** (no ASM/`1ACFFC1D`); it reads CCSDS frames back-to-back purely by the frame-length field. Critically, `zeromq.pull_source` **discards ZMQ message boundaries** — every byte we send concatenates into one continuous stream.

**Fatal mistake made first:** appending a `2400`-sample (= 60-bit, **NOT** a multiple of 8) mark-carrier "tail" _between_ BEGIN and GETFLAG. That shifted the stream's byte alignment by 4 bits, so the deframer read a garbage length (word0 `0xFFFF` → a huge phantom frame) and **permanently desynced**. With no sync marker it can never resync — that instance was "poisoned" (0 RX on every subsequent send, even correct ones) and had to be abandoned for a fresh spawn.

**Correct method:** transmit **both frames as ONE phase-continuous, byte-aligned waveform** — a single `mod_complex_fsk(BEGIN + GETFLAG)` call so there is no phase discontinuity and no junk between frames — then append only a small **whole-byte** guard tail _after the last frame_ to protect GETFLAG's final bit against the demod boundary.

```python
def guard_tail(z, nbytes=2):
    n = nbytes * 8 * (FS // 1200)                     # WHOLE bytes of mark carrier (byte-aligned)
    phase0 = np.angle(z[-1]) if len(z) else 0.0       # keep the carrier phase continuous
    dphi = 2 * np.pi * MARK / FS
    k = np.arange(1, n + 1)
    return np.concatenate([z, np.exp(1j*(phase0 + dphi*k)).astype(np.complex64)])
```

### Step 6 — End-to-end exchange (`solve_final.py`)

Send the single byte-aligned stream, then drain the RX PUSH socket and demodulate the **whole concatenated** `complex64` stream (per-message demod fails because the server's separate PUSH messages carry phase discontinuities at message boundaries; demodding the concatenation is clean):

```python
begin   = ccsds.build_tc(42, 6, 26, 0, 0, "0x00:BEGIN")    # VCFC=0, SP count=0
getflag = ccsds.build_tc(42, 6, 26, 1, 1, "0x02:GETFLAG")  # VCFC=1, SP count=1


z = mod_complex_fsk(begin + getflag)     # ONE phase-continuous, byte-aligned waveform
z = guard_tail(z, nbytes=2)              # only a whole-byte guard AFTER the last frame
tx.send(z.astype("<c8").tobytes())       # PUSH complex64 to the modem TX (server PULL) port

total = b"".join(rx_collect(rx))                                   # PULL complex64 from RX
total = total[:len(total)//8*8]                                    # whole complex64 samples
print(demod_complex_fsk(np.frombuffer(total, dtype="<c8")).hex())  # demod the WHOLE stream
```

The reply is a pair of CCSDS **TM (telemetry)** frames. The first is fully shown (it carries no secret):

```
ACK  = 02ac00001800001ac0000007307830313a41434bc3ad          -> "0x01:ACK"
FLAG = 02ac01011800001ac0010022307830333a<FLAG_FRAGMENT_REDACTED>   -> "0x03:HTB{...}"
```

Frame-decode notes:

- `02ac` is the CCSDS **TM** Transfer Frame primary-header word0 (version=0, SCID=42, VCID=6, OCF=0) — a proper downlink.
- The inner Space Packet word0 is `001a`: **TYPE=0 (telemetry)**, APID=26 — versus the uplink's `101a` (TYPE=1, telecommand), confirming direction.
- `307830313a` / `307830333a` are the ASCII app-counter prefixes `"0x01:"` / `"0x03:"`; the redacted portion of the FLAG frame is the 30-byte ASCII flag followed by a 2-byte CRC derived from it.

Receiving `0x01:ACK` proves the complex64-FSK transport, the CCSDS layer, and the shared global counter; the `0x03:` telemetry frame then delivers the flag, completing the two-way uplink/downlink command exchange.

> [!info] Additional Notes
>
> ### Lessons / Key Takeaways
>
> 1. In an SDR/RF context a **"stereo" WAV is often I/Q (complex baseband)**, not dual-mono audio. Always check inter-channel correlation and phase before assuming duplication: `corrcoef ≈ 0` + same instantaneous frequency + 90-degree phase = quadrature I/Q.
> 2. GNU Radio "raw radio" ZMQ streams are **`complex64`** (interleaved `float32` I/Q) by convention; the correct item type is essential and is **not** advertised over ZMTP, so it cannot be discovered by probing — only by matching the reference.
> 3. A **sync-markerless continuous CCSDS deframer is fragile**: never inject non-byte-aligned padding; keep the whole transmission byte-aligned and phase-continuous, and guard only the tail. One 60-bit tail permanently poisoned an instance.
> 4. The provided ground-truth artifact (`flag.wav`) was the **Rosetta Stone**. Exhaustively reverse-engineering it — not blind brute force — revealed the exact modem contract after brute force had failed for eight sessions.

## Flag

`HTB{...}`
