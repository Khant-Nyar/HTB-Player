---
type: challenge
platform: Hack The Box
category: "misc"
difficulty: "medium"
status: Documents
date_started: 2026-08-07
date_completed: 2026-08-07
tags:
  - htb
  - challenge
---

# First Contact

## Overview

**Category:** misc
**Difficulty:** medium
**Platform:** Hack The Box
**Date:** 2026-08-07

> [!note] Challenge Scenario
>
> > A software update knocked the ground station's automated pass prediction system offline just before a scheduled communications window. The operations team still has the satellite's latest TLEs and the station's coordinates, but they need you to manually determine when the satellite will be above the horizon and visible from the ground station. Calculate the visibility windows so contact can be re-established before the next scheduled transmission is missed.
>
> English summary: A remote netcat service (`154.57.164.72:31519`) presents several rounds. Each round provides a satellite's **TLE (Two-Line Element set)** and a ground station's `(Lat,Long)` in decimal degrees. For each satellite we must compute the **rise and set times of every visibility window in the next 24 hours**, where "visible" means the satellite is **above 30 degrees elevation** from the station. Answer with space-separated ISO-8601 UTC timestamps (rise then set, ordered, starting with the first future window; the current in-progress window may be skipped). All rounds correct → the service prints the flag.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

The service banner explains the protocol:

- "Welcome to the HTB Space Center."
- You receive pairs of TLEs for satellites and locations of ground stations.
- "Input the rise and set times for the next 24h (you can skip the current window)."
- Answers are space-separated ISO-8601 UTC timestamps, e.g.
  `2026-08-07T09:07:37Z 2026-08-07T09:10:37Z 2026-08-07T21:01:30Z 2026-08-07T21:02:37Z`,
  ordered rise-then-set, starting with the first _future_ visibility.
- "Assume that a satellite is visible if it is above 30 degrees in the horizon."

Each round ("Challenge Sat 1", "Challenge Sat 2", ...) provides a TLE for satellite
`DIGITWIN HTB`, NORAD id 01337, and a station location, then prompts
`When will it be visible next?>`. A correct answer is acknowledged with `Correct!`.

Example round data:

```
DIGITWIN HTB
1 01337U 00000A   26218.89598032+.00000000  00000-0  30481-5 0 877  3
2 01337  50.9262  92.7032 0016707 120.1324  12.9229 15.78326095120337
(Lat,Long): <lat>,<lon>
```

Two important, non-obvious details:

1. **Non-standard TLE line length.** The two TLE lines carry a couple of extra
   trailing characters after the standard 69-column format (e.g. a trailing ` 3`).
   `sgp4`/`skyfield` expect exactly the 69-column layout, so each line must be
   truncated with `line[:69]` before parsing, otherwise the checksum/column parse
   breaks.

2. **Time synchronization.** The TLE epoch (`26218.897...` ≈ 2026-08-06T21:30Z)
   matches the connection time. The server generates fresh TLEs at connect time and
   evaluates against its own "now", with a generous (seconds-level) tolerance, so
   using the client's local `datetime.now(timezone.utc)` as `t0` is close enough.

This is a straightforward **SGP4 satellite pass prediction** task: propagate the
orbit, find rise/culminate/set events relative to the observer with a 30° minimum
elevation, and pair them into visibility windows.

## Exploitation

Standard pass prediction with the `skyfield` library:

1. Set up a venv and install `skyfield sgp4 numpy pwntools`.
2. For each round parse the two TLE lines (truncate to `[:69]`), the satellite name,
   and the ground station latitude/longitude.
3. Build `EarthSatellite(l1, l2, name, ts)` and observer `wgs84.latlon(lat, lon)`
   (elevation 0).
4. Set `t0 = now(UTC)` (matches TLE epoch) and `t1 = t0 + ~26h`.
5. Compute events with `sat.find_events(obs, t0, t1, altitude_degrees=30)`. Event
   codes: `0 = rise` above 30°, `1 = culminate`, `2 = set` below 30°.
6. Pair each rise (event 0) with the following set (event 2) into a window. A
   trailing set with no preceding rise means the satellite was already above 30° at
   `t0` (the in-progress "current window") and is skipped.
7. Format timestamps as `%Y-%m-%dT%H:%M:%SZ` (drop microseconds). Emit all rise/set
   pairs in the 24h window as one space-separated line.
8. Automate with pwntools: recv until `When will it be visible next?>`, parse,
   compute, `sendline`, repeat until all rounds acknowledge `Correct!` and the flag
   appears.

### Standalone window computation

```python
#!/usr/bin/env python3
from datetime import datetime, timedelta, timezone
from skyfield.api import load, wgs84, EarthSatellite

ts = load.timescale()

def visibility_windows(name, l1, l2, lat, lon, min_alt=30.0, hours=26):
    # Non-standard TLEs carry extra trailing chars -> slice to 69 columns.
    l1, l2 = l1[:69], l2[:69]
    sat = EarthSatellite(l1, l2, name, ts)
    obs = wgs84.latlon(lat, lon)  # elevation 0

    now = datetime.now(timezone.utc)          # ~= TLE epoch on this server
    t0 = ts.from_datetime(now)
    t1 = ts.from_datetime(now + timedelta(hours=hours))


    times, events = sat.find_events(obs, t0, t1, altitude_degrees=min_alt)

    # Pair rise (0) with the following set (2); skip a set with no prior rise.
    windows, open_rise = [], None
    for t, e in zip(times, events):
        dt = t.utc_datetime().replace(microsecond=0)
        if e == 0:               # rise
            open_rise = dt
        elif e == 2:             # set
            if open_rise is not None:
                windows.append((open_rise, dt))
                open_rise = None
            # else: in-progress current window at t0 -> skipped
    return windows


def fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

if __name__ == "__main__":
    NAME = "DIGITWIN HTB"
    L1 = "1 01337U 00000A   26218.89598032+.00000000  00000-0  30481-5 0 877"
    L2 = "2 01337  50.9262  92.7032 0016707 120.1324  12.9229 15.78326095120337"
    for rise, set_ in visibility_windows(NAME, L1, L2, 51.5074, -0.1278):
        print(fmt(rise), fmt(set_))
```

### pwntools interactive solver

```python
#!/usr/bin/env python3
import re
from datetime import datetime, timedelta, timezone
from pwn import remote
from skyfield.api import load, wgs84, EarthSatellite


HOST, PORT = "154.57.164.72", 31519
ts = load.timescale()

def fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

def compute(name, l1, l2, lat, lon, min_alt=30.0, hours=26):
    sat = EarthSatellite(l1[:69], l2[:69], name, ts)
    obs = wgs84.latlon(lat, lon)
    now = datetime.now(timezone.utc)
    t0 = ts.from_datetime(now)
    t1 = ts.from_datetime(now + timedelta(hours=hours))
    times, events = sat.find_events(obs, t0, t1, altitude_degrees=min_alt)

    out, open_rise = [], None
    for t, e in zip(times, events):
        dt = t.utc_datetime().replace(microsecond=0)
        if e == 0:
            open_rise = dt
        elif e == 2 and open_rise is not None:
            out.append(fmt(open_rise)); out.append(fmt(dt))
            open_rise = None
    return " ".join(out)


def main():
    io = remote(HOST, PORT)
    while True:
        data = io.recvuntil(b"When will it be visible next?>", timeout=30).decode(errors="replace")

        # Parse TLE name + two lines.
        m1 = re.search(r"^(1 .+)$", data, re.M)
        m2 = re.search(r"^(2 .+)$", data, re.M)
        # Satellite name is the non-empty line preceding line "1 ..."
        name_m = re.search(r"([^\n]+)\n1 ", data)
        name = name_m.group(1).strip() if name_m else "DIGITWIN HTB"

        # Parse "(Lat,Long): <lat>,<lon>"
        ll = re.search(r"\(Lat,Long\):\s*([-\d.]+)\s*,\s*([-\d.]+)", data)
        lat, lon = float(ll.group(1)), float(ll.group(2))


        answer = compute(name, m1.group(1), m2.group(1), lat, lon)
        io.sendline(answer.encode())

        resp = io.recvline(timeout=30).decode(errors="replace")
        if "HTB{" in resp or "HTB{" in data:
            break
        # loop continues to the next "Challenge Sat N"
    print(io.recvall(timeout=10).decode(errors="replace"))

if __name__ == "__main__":
    main()
```

Running the pwntools solver answered all rounds `Correct!` on the first live run and
the server printed the flag.

> [!info] Tools Used
>
> - `python3`
> - `netcat`
> - `pwntools`
> - `numpy`
> - `skyfield`
> - `sgp4`

## Flag

`HTB{...}`
