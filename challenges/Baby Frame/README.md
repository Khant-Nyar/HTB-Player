---
type: challenge
platform: Hack The Box
category: "network"
difficulty: "easy"
status: Documents
date_started: 2026-07-08
date_completed: 2026-07-08
tags:
  - htb
  - challenge
---

# Baby Frame

## Overview

**Category:** network
**Difficulty:** easy
**Platform:** Hack The Box
**Date:** 2026-07-08

> [!note] Challenge Scenario
> A recovered experimental spacecraft (spacecraft ID 12) broadcasts a diagnostic app on APID 42 over virtual channel 3. It waits for a single correctly-formatted CCSDS space packet containing the user payload "HEALTHCHECK". Complete the stubbed `generate_space_packet()` and `generate_tc_frame()` in the provided `client.py`. Server at HOST:PORT (TCP).
>
> Specs:
>
> - CCSDS Space Packet Protocol (133.0-B): https://ccsds.org/Pubs/133x0b2e2.pdf
> - CCSDS TC Space Data Link Protocol (232.0-B): https://ccsds.org/Pubs/232x0b4e1c1.pdf
>
> We are given a Python client with two unfinished functions. The spacecraft accepts a single TC transfer frame that carries a CCSDS space packet whose user data is `HEALTHCHECK`. Getting every bit-field right causes the server to respond with the flag.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

Two CCSDS headers must be built precisely, both big-endian.

**CCSDS Space Packet Primary Header (6 bytes)** — CCSDS 133.0-B:

| Field                 | Bits | Value                                 |
| --------------------- | ---- | ------------------------------------- |
| Packet Version Number | 3    | 0                                     |
| Packet Type           | 1    | 1 (TC / telecommand)                  |
| Secondary Header Flag | 1    | 0                                     |
| APID                  | 11   | 42                                    |
| Sequence Flags        | 2    | 0b11 (unsegmented, standalone packet) |
| Packet Sequence Count | 14   | 0                                     |
| Packet Data Length    | 16   | `len(payload) - 1`                    |

Followed by the user data field `b"HEALTHCHECK"` (11 bytes).

**CCSDS TC Transfer Frame Primary Header (5 bytes)** — CCSDS 232.0-B:

| Field                 | Bits | Value                 |
| --------------------- | ---- | --------------------- |
| TF Version Number     | 2    | 0                     |
| Bypass Flag           | 1    | 0                     |
| Control Command Flag  | 1    | 0 (Type-D, data)      |
| Spare                 | 2    | 0                     |
| Spacecraft ID         | 10   | 12                    |
| Virtual Channel ID    | 6    | 3                     |
| Frame Length          | 10   | `(5 + len(data)) - 1` |
| Frame Sequence Number | 8    | 0                     |

Followed by the data field = the entire space packet built above.

The two subtle points that make or break the challenge:

- **The "-1" length convention.** Both `Packet Data Length` and `Frame Length` are defined as _(number of relevant octets) − 1_. Off-by-one here silently produces a rejected frame.
- **Packet Type = 1** for a telecommand, and **Sequence Flags = 0b11** for an unsegmented (self-contained) packet.

## Exploitation

Build the space packet, wrap it in the TC frame, and send the raw bytes over TCP.

Space packet header bytes:

- word0 = `(0<<13)|(1<<12)|(0<<11)|42` = `0x102A`
- word1 = `(0b11<<14)|0` = `0xC000`
- word2 = `len("HEALTHCHECK")-1` = `10` = `0x000A`
- => `102ac000000a` + `HEALTHCHECK`

TC frame header bytes:

- word0 = `(0<<14)|(0<<13)|(0<<12)|(0<<10)|12` = `0x000C`
- word1 = `(3<<10)|((5+17)-1)` = `(3<<10)|21` = `0x0C15`
- frame_seq = `0x00`
- => `000c0c1500` + space packet

Full wire hex:

```
000c0c1500102ac000000a4845414c5448434845434b
```

The server validates the frame, routes the packet to APID 42 on VC 3 of spacecraft 12, sees the `HEALTHCHECK` payload, and replies `SPACECRAFT: HTB{...}`.

```python
#!/usr/bin/env python3
import sys
from pwn import log, remote

def generate_space_packet(apid: int, packet_count: int, payload: bytes) -> bytes:
    # CCSDS 133.0-B Space Packet Primary Header (6 bytes, big-endian)
    version = 0          # 3 bits
    ptype = 1            # 1 bit: 1 = TC (telecommand)
    sec_hdr_flag = 0     # 1 bit
    word0 = (version << 13) | (ptype << 12) | (sec_hdr_flag << 11) | (apid & 0x7FF)


    seq_flags = 0b11     # unsegmented standalone packet
    seq_count = packet_count & 0x3FFF
    word1 = (seq_flags << 14) | seq_count

    data_len = len(payload) - 1  # Packet Data Length = octets - 1

    header = (word0.to_bytes(2, "big")
              + word1.to_bytes(2, "big")
              + data_len.to_bytes(2, "big"))
    return header + payload

def generate_tc_frame(spacecraft_id: int, virtual_channel_id: int,
                      tc_packet_count: int, payload: bytes) -> bytes:
    # CCSDS 232.0-B TC Transfer Frame Primary Header (5 bytes, big-endian)
    tf_version = 0   # 2 bits
    bypass_flag = 0  # 1 bit
    ctrl_cmd = 0     # 1 bit -> Type-D (data)
    spare = 0        # 2 bits
    word0 = ((tf_version << 14) | (bypass_flag << 13) | (ctrl_cmd << 12)
             | (spare << 10) | (spacecraft_id & 0x3FF))


    total_len = 5 + len(payload)     # 5 header octets + data field
    frame_len = total_len - 1        # Frame Length = octets - 1
    word1 = ((virtual_channel_id & 0x3F) << 10) | (frame_len & 0x3FF)

    frame_seq = tc_packet_count & 0xFF

    header = (word0.to_bytes(2, "big")
              + word1.to_bytes(2, "big")
              + bytes([frame_seq]))
    return header + payload

def main():
    HOST = sys.argv[1]
    PORT = int(sys.argv[2])

    space_packet = generate_space_packet(apid=42, packet_count=0, payload=b"HEALTHCHECK")
    frame = generate_tc_frame(spacecraft_id=12, virtual_channel_id=3,
                              tc_packet_count=0, payload=space_packet)


    log.info(f"space_packet: {space_packet.hex()}")
    log.info(f"frame: {frame.hex()}")

    r = remote(HOST, PORT)
    r.send(frame)
    print(r.recv(timeout=5))
    r.close()

if __name__ == "__main__":
    main()
```

> [!info] Tools Used
>
> - `python3`
> - `pwntools`

## Flag

`HTB{...}`
