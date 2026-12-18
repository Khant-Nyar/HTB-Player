---
name: HTB GamePwn Challenges
description: Solve HTB game-pwn challenges (Unity IL2CPP, Godot PCK, custom asset formats, game state/anti-cheat, waypoint/sprite/asset extraction, socket.io flooding) by parsing game data and reversing the engine logic.
metadata:
  category: htb
  triggers: gamepwn, game pwn, unity game, godot, il2cpp, pck, asset dump, anti-cheat, raycast, sokoban, htb game
---

# HTB GamePwn Challenges

## When to use
Use when the challenge ships a game build (Unity/Godot/custom engine), asset dump, save file, or a live game server requiring state manipulation.

## Triage
```bash
file game game_Data/* 2>/dev/null
strings -n 6 game | grep -Ei 'Unity|Godot|IL2CPP|Mono|assembly'
ls -R game_Data 2>/dev/null | head
```
Identify engine, managed code path (`Assembly-CSharp.dll`, `GameAssembly.dll`, `global-metadata.dat`, `.pck`, `assets.dmp`), and win condition.

## Technique map

| Evidence | Method |
|---|---|
| Unity IL2CPP | Run `Il2CppDumper` with `GameAssembly.dll` + `global-metadata.dat` (match the Unity version); inspect `DummyDll` class/method names, then match in disassembly |
| Godot `.pck` | Locate AES-256 key/IV in the executable or config; decrypt PCK (`godotpcktool` / custom script), read `.gd` scripts and `.tscn` scenes; `strings` on `kernel`/scripts reveals logic |
| Custom chunked asset file | Parse chunk headers (`uint32 id`, sizes), map structures (positions, map grid, textures); search for known magic bytes and float/double runs |
| Raycast maze + wall textures | Reconstruct map (`x*height+y`), read wall type -> texture name, follow arrows/waypoints to order flag chars |
| Waypoint/trajectory encoding | Parse double-precision points/segments; render to an image or list coordinates; read glyphs/arrows from plotted output |
| Sokoban/puzzle game | Implement a BFS/DFS solver for the board; reproduce the move sequence against the service, or derive the decryption key from the solved board |
| Anti-cheat/state authentication | Find the check logic (client-side or server-side), patch or build a valid request/session; recover the cookie/session auth token |
| Live game socket protocol | Inspect client JS/network (`socket.io` packets: `42["event",payload]`); identify the message format; flood score/state requests over one persistent connection |
| Sprite/asset ordering | Recover order from metadata/enum values; match the expected texture sequence (asset names vs. enum table) |
| Memory/state dump | Locate score/flag fields in process memory or save file; validate structure before trusting |

## Workflow
1. **Engine/asset ID** first (`file`, `strings`, directory listing).
2. **Parse assets** into structured data; visualize or print tables.
3. **Understand win condition** (recover key, solve puzzle, reach state).
4. **Automate** solution in Python; verify locally or against the live service.
5. **Validate** reported result/flag; document.

## Pitfalls
- Don't hardcode player start / map dimensions; parse from the asset header. These differ per build.
- Coordinate systems/major ordering (`x*height+y` vs `y*width+x`) differ; verify against a known cell.
- Textures may be indexed (`wall_type-1`) — off-by-one changes every character.
- Unity version matters for `Il2CppDumper`; version mismatch yields garbage field names.
- Live game servers reset or are replaced on respawn; keep exploits deterministic and capture the flag immediately.
- Some `.pck` files store the AES key/IV as plaintext strings or base64/hex blobs near the PCK loader — grep the binary for 32/16-byte candidates.

## Output
Engine, asset format, parser/solver path, observed flag/result, confidence.

## Cross-links
`htb-reverse-challenges`, `htb-pwn-challenges`, `htb-mobile-challenges`, `evidence-management`.
