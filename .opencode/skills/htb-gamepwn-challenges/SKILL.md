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
| Unity IL2CPP | `Il2CppDumper` on `GameAssembly.dll` + `global-metadata.dat`; inspect class/method names |
| Godot `.pck` | Recover AES-256 key/IV from executable, decrypt PCK, read `.gd` scripts (`GameLoader`) |
| Custom chunked asset file | Parse chunk headers (`uint32 id`, sizes), map structures (positions, map grid, textures) |
| Raycast maze + wall textures | Reconstruct map (`x*height+y`), read wall type -> texture name, follow arrows/waypoints to order flag chars (`NoClip`) |
| Waypoint/trajectory encoding | Parse double-precision points/segments; render or read glyphs (`NoRadar`, `NoMap3D`) |
| Sokoban/puzzle game | Implement solver for the board; reproduce move sequence or decrypt with derived key (`SokobanHTB`) |
| Anti-cheat/state authentication | Find check logic, patch/build valid request; recover cookie/session auth (`StayInTheBoxCorp`) |
| Live game socket protocol | Inspect client JS/network; identify message format; flood/score request (`Outrun`, `LightningFast`) |
| Sprite/asset ordering | Recover order from metadata; match expected sequence (IL2CPP enums, texture names) |
| Memory/state dump | Locate score/flag fields in process memory or save file; validate structure |

## Workflow
1. **Engine/asset ID** first.
2. **Parse assets** into structured data; visualize or print tables.
3. **Understand win condition** (recover key, solve puzzle, reach state).
4. **Automate** solution in Python; verify locally or against live service.
5. **Validate** reported result/flag; document.

## Pitfalls
- Don't hardcode player start / map dimensions; parse from the asset header.
- Coordinate systems/major ordering (`x*height+y`) differ; verify against known cell.
- Textures may be indexed (`wall_type-1`) — off-by-one changes every character.
- Unity version matters for IL2CPP dumpers.
- Live game servers reset; keep exploits deterministic and capture the flag immediately.

## Output
Engine, asset format, parser/solver path, observed flag/result, confidence.

## Cross-links
`htb-reverse-challenges`, `htb-pwn-challenges`, `htb-mobile-challenges`, `evidence-management`.
