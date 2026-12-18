---
type: challenge
platform: Hack The Box
category: "hardware"
difficulty: "easy"
status: Documents
date_started: 2026-01-29
date_completed: 2026-01-29
tags:
  - htb
  - challenge
---

# Debugging Interface

## Overview

**Category:** hardware
**Difficulty:** easy
**Platform:** Hack The Box
**Date:** 2026-01-29

> [!note] Challenge Scenario
> A satellite dish debugging interface captured a serial signal during boot. We need to decode the UART signal to find the flag.
>
> **Files provided:**
>
> - `hw_debug.sal` - Saleae Logic 2 capture file (ZIP archive containing digital-0.bin, digital-1.bin, meta.json)

> [!info] Notes
>
> 1. **Use native tools** - For proprietary formats like Saleae Logic 2, the official software is most reliable
> 2. **Standard baud rates** - Start with 115200 for debug interfaces
> 3. **Framing errors = wrong baud** - Adjust baud rate when you see framing errors
> 4. **Boot logs contain secrets** - Debug output often includes sensitive information in CTF challenges
> 5. **Split flags** - Flags may be distributed across multiple log messages

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### Initial Reconnaissance

The `.sal` file is a Saleae Logic 2 capture format. Despite appearing as a single file, it's actually a ZIP archive containing:

- `digital-0.bin` - TX channel data
- `digital-1.bin` - RX channel data
- `meta.json` - Capture metadata (sample rate: 25 MHz)

The challenge involves decoding UART (Universal Asynchronous Receiver-Transmitter) serial communication captured from a satellite dish debugging interface during boot.

### Failed Approaches

1. **Manual binary parsing** - Found ASCII-like codes (AX, AY, C0, C1, etc.) embedded in the file but couldn't extract meaningful data
2. **Bit mapping and frequency analysis** - Various approaches didn't produce readable text
3. **sigrok-cli** - Got framing errors with different baud rates, indicating incorrect settings

### Key Insight

For Saleae Logic 2 captures, using the official software is the most reliable approach. The proprietary format is best handled by the native application.

## Exploitation

### UART Configuration

| Parameter | Value     |
| --------- | --------- |
| Baud Rate | 115200    |
| Data Bits | 8         |
| Stop Bits | 1         |
| Parity    | None      |
| Bit Order | LSB first |

### Boot Sequence

The captured boot sequence showed:

- **BL1** -> **BL2** -> **BL31** -> **U-Boot** -> **Linux kernel**
- Device: "Galaxy Gateway" satellite dish controller
- ARM TrustZone secure boot chain

### Common UART Baud Rates to Try

When encountering unknown UART signals, try these standard rates:

1. 115200 (most common for debug)
2. 9600 (legacy default)
3. 57600
4. 38400
5. 19200

**Tip:** Framing errors indicate wrong baud rate - adjust and retry.

### Step 1: Install Saleae Logic 2

```bash
brew install --cask saleae-logic
```

### Step 2: Open and Configure Analyzer

1. Open `hw_debug.sal` in Saleae Logic 2 GUI
2. Add "Async Serial" analyzer with settings:
   - **Baud Rate:** 115200 (standard UART debug rate)
   - **Bits per Frame:** 8
   - **Stop Bits:** 1
   - **Parity:** None
   - **Bit Order:** LSB first

### Step 3: Export and Parse Data

Export analyzer results to CSV, then convert hex values to ASCII:

```python
#!/usr/bin/env python3
"""
Parse Saleae Logic 2 UART export CSV and convert to ASCII text.
"""
import csv

with open('115200.csv', 'r') as f:
    reader = csv.reader(f)
    next(reader)  # Skip header
    data = []
    for row in reader:
        if len(row) >= 3 and row[2].startswith('0x'):
            data.append(int(row[2], 16))

text = bytes(data).decode('latin-1')
print(text)
```

### Step 4: Flag Extraction

The decoded output revealed a complete boot log from an embedded device (ARM TrustZone bootloader, U-Boot, Linux kernel). The flag was split across warning messages in the boot sequence:

```
WARNING: The deep space observatory is offline HTB{
INFO: Communication systems are offline reference code: 547311173_
WARNING: Unauthorized subroutines detected! reference code: n37w02k_
WARNING: The satellite dish can not sync with the swarm. reference code: c0mp20m153d}
```

> [!info] Tools Used
>
> - `python3`
> - `saleae_logic_2`

## Flag

`HTB{...}`

## 📚 References

- [Saleae Logic 2 Documentation](https://support.saleae.com/logic-software/sw-download)
- [UART Protocol Basics](https://learn.sparkfun.com/tutorials/serial-communication)
- [sigrok - Open Source Signal Analysis](https://sigrok.org/)
