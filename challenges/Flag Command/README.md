---
type: challenge
platform: Hack The Box
category: Web
difficulty: Very Easy
status: active
date_started: 2023-05-31
date_completed: 16th June, 2026
tags:
  - htb
  - challenge
  - htb/challenge
---

## Overview


> [!note] Challenge Scenario
> 
> Embark on the "Dimensional Escape Quest" where you wake up in a mysterious forest maze that's not quite of this world. Navigate singing squirrels, mischievous nymphs, and grumpy wizards in a whimsical labyrinth that may lead to otherworldly surprises. Will you conquer the enchanted maze or find yourself lost in a different dimension of magical challenges? The journey unfolds in this mystical escape!

## Enumeration

The interface interacts like a terminal. We can type commands, and the game responds. But before playing the game blindly, let’s look under the hood to see how it works.It is actually a game in JavaScript, using an API to get available commands from `/api/options`. If we check these, we see 4 steps, and commands for each of the steps:

![[challenges/Flag Command/_attachments/8ccc38b1a9d62c32cb3795ebc53195a6_MD5.jpg]]

in the network tab we can see a get route that is fetching api(JSON) response

![[challenges/Flag Command/_attachments/3c37adcd00b9d771619eb97f964a36a0_MD5.jpg]]

## Vulnerability

### Client-Side Information Disclosure

The application exposes the `secret` command through the `/api/options` endpoint and `/api/monitor` to send user choose command.

Since this information is delivered to the browser, anyone interacting with the challenge can inspect the API response and recover the hidden command.

The application is therefore relying on **client-side logic and data that should not have been exposed to the user**.

![[challenges/Flag Command/_attachments/7b2350137269cd3eb85db65c41360c30_MD5.jpg]]

## Exploitation
From the `/api/options` response, we can retrieve the command stored under the `secret` field.

We then submit this command directly through the web terminal instead of following the normal maze sequence.

![[challenges/Flag Command/_attachments/12d3d3c02c43c0457398715c68c89787_MD5.jpg]]

The application accepts the secret command and returns the flag.
## Flag

```
HTB{D3v3l0p3r_t00l5_4r3_b35t__t0015_wh4t_d0_y0u_Th1nk??}
```
