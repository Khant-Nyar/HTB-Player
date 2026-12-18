---
type: challenge
platform: Hack The Box
category: "osint"
difficulty: "easy"
status: Documents
date_started: 2026-01-26
date_completed: 2026-01-26
tags:
  - htb
  - challenge
---

# The Puppet Master

## Overview

**Category:** osint
**Difficulty:** easy
**Platform:** Hack The Box
**Date:** 2026-01-26

> [!note] Challenge Scenario
> The Puppet Master is an OSINT challenge that requires conducting an investigation based on data found in a web application and identifying military equipment.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

1. Upon examining the challenge website, it was discovered that it is built on React.
2. In the JavaScript source code (via DevTools), a direct link to an image used in the application was found:
   `https://www.nzdf.mil.nz/assets/Uploads/BannerImages/20230525_NZDF_P1061532_025__FocusFillWyIwLjAwIiwiMC4wMCIsNjAwLDQwMF0.JPG`
3. The link leads to the official New Zealand Defence Force (NZDF) website.

## Exploitation

### Step 1: Vehicle Identification

The image shows an armored vehicle. Searching the NZDF website and visual comparison allowed identification of it as the **Bushmaster Protected Mobility Vehicle** (NZ5.5 variant), used by NZDF.

### Step 2: Gathering Specifications

To complete the 5-stage investigation on the challenge website, the following vehicle data was required:

- **Vehicle:** Bushmaster
- **Manufacturer:** Thales Australia
- **First service:** 1997
- **Origin:** Australia
- **Capacity:** 10 people (9 passengers + 1 driver)

### Step 3: Obtaining the Flag

After entering all specifications into the form on the challenge website, the final flag was unlocked.

> [!info] Tools Used
>
> - `browser_devtools`
> - `search_engines`

## Flag

`HTB{...}`
