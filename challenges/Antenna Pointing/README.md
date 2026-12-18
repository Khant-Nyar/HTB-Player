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

# Antenna Pointing

## Overview

> [!note] Challenge Scenario
>
> > Your manual pass predictions restored the ground station's schedule, but the automatic tracking system is still offline. The next pass is approaching, and the antenna must be steered manually until the automated tracking system can take over. Use the satellite's TLEs to predict its azimuth and elevation throughout the first minute of contact so the ground station can maintain lock.
>
> Stage 2 of an "HTB Space Center" initiation. An interactive TCP service (`154.57.164.72:30994`) presents, for each of 3 satellites in sequence, a Two-Line Element set (TLE) plus a ground control station's `(Lat,Long)`. For each satellite you must output the satellite's sky position as space-separated `altitude:azimuth` pairs (elevation first, then azimuth) for each second of the first minute of the next contact window (60 values). A satellite counts as visible when it is above 30 degrees elevation. Three correct answers in a row yield the flag.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

The server prompt per satellite looks like:

```
Challenge Sat 1
TLE:
DIGITWIN HTB
1 01337U 00000A   26218.90078935+.00000000  00000-0  34452-3 0 233  6
2 01337  97.3260 113.9820 0026392 137.7832  57.0314 15.28769240374198
Station location:
(Lat,Long): -8.682126985393703,20.151231880679944

Where will it be next?>
```

The banner requires: 60 space-separated `altitude:azimuth` values (elevation first), one per second, for the first minute of the next pass with elevation >= 30 degrees. A worked example line the server prints has the shape `30.0025:272.9817 30.261:272.8856 ...` (60 values, ~0.29 deg/s increments), confirming the ordering is `elevation:azimuth` and the step is 1 second.

This is not a vulnerability challenge — it is a "reproduce the reference implementation's exact numbers" challenge. The correct toolchain is standard satellite propagation: parse the TLE, run SGP4, and compute a **topocentric** azimuth/elevation from the station. The reference is `skyfield` (which wraps `sgp4`), so matching it is straightforward — provided the exact time grid and modeling choices match.

The server gives element-wise feedback on failure:

- `Deviation found: alt: <x>, az: <y>` — the raw per-element difference between your value and the expected value.
- `Incorrect!` when the answer is rejected.
- `Excepted: list index out of range` appears as a benign artifact of the example flow, not an error in your submission.

The deviation feedback is the whole game: it lets you tune the model empirically until deviations collapse below the tolerance (< ~0.1 degree).

## Exploitation

### Core computation (skyfield / SGP4)

```python
from skyfield.api import EarthSatellite, load, wgs84
from datetime import timedelta

ts = load.timescale()
sat = EarthSatellite(l1, l2, 'sat', ts)      # l1, l2 = the two TLE lines
station = wgs84.latlon(lat, lon)             # ground station coordinates

# first WHOLE UTC second >= TLE epoch
ep = sat.epoch.utc_datetime()
start = ep.replace(microsecond=0) + (timedelta(seconds=1) if ep.microsecond else timedelta(0))


def altaz(dt):
    t = ts.from_datetime(dt)
    alt, az, _ = (sat - station).at(t).altaz()   # topocentric, NO refraction
    return alt.degrees, az.degrees
```

### Full algorithm (working method)

1. **Parse** the two TLE lines (regex `^1 \d` and `^2 \d`) and the station `(Lat,Long)` from the prompt.
2. **Build** `EarthSatellite(l1, l2, 'sat', ts)` and `wgs84.latlon(lat, lon)`.
3. **Find the window start** = the first WHOLE UTC second (aligned to the UTC wall clock, `HH:MM:SS.000` — i.e. the `ceil` of the exact 30-degree rise time) at or after the TLE epoch where topocentric elevation >= 30 degrees. Practically:
   - Begin at the first integer UTC second >= TLE epoch.
   - Coarse-scan integer seconds (step 5 s) to bracket the crossing where `prev < 30 <= alt`.
   - Refine down to the exact **integer** second whose `alt >= 30`.
4. **Sample 60 consecutive integer UTC seconds** from that rise second. For each, compute `(sat - station).at(t).altaz()` and emit `round(elevation, 4):round(azimuth, 4)`.
5. **Send** the 60-value space-separated line. On `Correct!`, advance to the next satellite. After Sat 3, the server prints `Correct!` and the flag.

### The key insight — integer-UTC-second grid alignment

The single decision that makes the numbers match is **where the 60-second window starts**. The reference implementation samples on the integer UTC-second grid, using the `ceil` of the exact 30-degree rise time (the first whole UTC second at which elevation >= 30). It does **not** sample from the exact fractional 30.0000-degree crossing, and it does **not** count integer seconds forward from the TLE epoch. Getting this one alignment right drops all 60 deviations under tolerance simultaneously.

The robust way to hit that grid is to scan integer UTC seconds directly for the first `alt >= 30`, rather than computing the fractional rise from `find_events` and rounding — a naive `ceil` of a `find_events` rise can land 1 second off on fast passes when the true crossing sits right on an integer boundary.

### Modeling details discovered from server feedback

- **No atmospheric refraction** — plain topocentric alt/az. Refraction would shift altitude but not azimuth, so a nonzero `alt` deviation with zero `az` deviation is the tell.
- The deviation check is a **raw element-wise difference (not modular)**, so an azimuth near the 0/360 boundary can report a ~360 deviation even when the direction is physically identical — a pure wrap-around artifact, not a real error.
- **Tolerance is tight (< ~0.1 degree).** On a fast near-zenith pass the azimuth changes quickly, so a 1-second misalignment of the window start produces ~0.5 degree azimuth deviation — immediately visible in the feedback.

### Failed / disproven approaches

| Approach                                                                        | Symptom                                                     | Verdict                             |
| ------------------------------------------------------------------------------- | ----------------------------------------------------------- | ----------------------------------- |
| Integer seconds counted **from the TLE epoch**                                  | Consistent ~0.4-0.5 deg deviations                          | Wrong grid origin                   |
| Sampling from the **exact fractional** 30.0000-deg crossing                     | Altitude off by ~0.18 deg                                   | Not on the integer-second grid      |
| skyfield `find_events` rise + stepping by TT Julian-date increments (`1/86400`) | Lands on a fractional grid, ~0.5 deg deviations             | Wrong time base (TT vs UTC seconds) |
| `ceil` of a `find_events` rise to an integer UTC second                         | Works on slow passes, intermittently 1 s off on fast passes | Fragile near integer boundaries     |
| **Direct integer-second scan for first `alt >= 30`** (chosen)                   | Deviations collapse under tolerance                         | Correct and robust                  |

### Residual limitation

On fast near-zenith passes, roughly 1/3 of runs land the rise-second 1 second off the server's when the exact crossing lies extremely close to an integer boundary, producing a ~0.5 deg azimuth deviation. Reconnecting/retrying succeeds (~2/3 success rate). A precise integer-boundary tie-break would make it fully deterministic.

> [!info] Tools Used
>
> - `python3`
> - `netcat`
> - `socket`
> - `skyfield`
> - `sgp4`

## Flag

`HTB{...}`
