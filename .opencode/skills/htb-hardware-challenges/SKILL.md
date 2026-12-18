---
name: HTB Hardware Challenges
description: Solve HTB hardware/IoT challenges (logic analyzer captures, I2C/SPI/UART, LCD/PCF8574, LED matrix multiplexing, Gerber PCB tracing, AVR firmware, U-Boot consoles, EEPROM dumps) by decoding signals and correlating with firmware/board data.
metadata:
  category: htb
  triggers: hardware challenge, i2c, spi, uart, logic analyzer, saleae, gerber, avr, firmware, eeprom, u-boot, pcb, htb hardware
---

# HTB Hardware Challenges

## When to use
Use when the challenge provides logic captures (`.logicdata`, `.sal`, `.csv`), firmware (`.hex`/`.elf`/`.bin`), PCB files (Gerber), or a hardware console/CLI (U-Boot, EEPROM/I2C).

## Triage
```bash
file *
ls -la
head -n 5 *.csv 2>/dev/null
strings firmware.* | head -30
```
Identify capture format, chip/protocol, and whether a device console is exposed (U-Boot/I2C commands).

## Technique map

| Evidence | Method |
|---|---|
| `.logicdata` | Saleae Logic **1.x** (legacy 1.2.40); NOT Logic 2 / sigrok |
| `.sal` | Saleae Logic 2 or sigrok/PulseView |
| I2C to LCD backpack | PCF8574 `0x27`; extract nibbles where EN is set, combine high+low, separate RS=0 commands vs RS=1 chars |
| 16x2 HD44780 display | Reconstruct screen sessions; session with last char visible (rest `*`) reveals each password char |
| 8x8 LED matrix GPIO CSV | Group rows by timing gaps; one-hot column pin + active-LOW row data -> bitmap per frame |
| PCB Gerber files | Trace copper from connector pins to matrix columns/rows using TopLayer + silkscreen |
| AVR firmware | Extract `.data`/`.rodata` table via `objdump`; XOR/transform frames with prompt password |
| SPI flash dump | Find struct/chunks (asset header, map, textures); parse endianness |
| U-Boot console | `help`, `printenv`, `env_offset`, `i2c bus/dev/probe/md`; dump EEPROMs |
| EEPROM `i2c md` | Two-byte addressing needs `.2`; dump key/IV/ciphertext across buses |
| Glitch/fault challenge | Analyze timing/conditions where check differs; reproduce input sequence |
| Serial/UART log | Decode baud/frame, reconstruct boot log or flag string |

## Workflow
1. **Identify hardware**: photo/silkscreen/chip marking, board layout, protocol.
2. **Decode signals**: use analyzer export (CSV); write parser for the actual framing.
3. **Correlate** firmware/schematic with captured data; verify with a quick redraw.
4. **Solve**: reconstruct password/flag/decrypted EEPROM; verify output format.
5. Save scripts under `exploit/` (no flags committed to skills).

## Pitfalls
- Wrong Saleae version cannot open `.logicdata`; legacy tool required.
- PCF8574 bit mapping varies; confirm RS/EN/D4-D7 wiring from the photo/schematic.
- Active-LOW vs active-HIGH row/column logic flips bits; check the observed pattern.
- Session boundaries: use time gaps (~100ms) when grouping multi-frame captures.
- U-Boot EEPROM CRC failure does not mean data is gone — look at `env_offset` redundant copy.
- Confirm chip addresses (`i2c probe`) before dumping.

## Output
Board/protocol, exact parser/commands, recovered secret/flag, artifact paths, confidence.

## Cross-links
`htb-reverse-challenges`, `htb-forensics-challenges`, `evidence-management`.
