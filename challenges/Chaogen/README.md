---
type: challenge
platform: Hack The Box
category: "coding"
difficulty: "medium"
status: Documents
date_started: 2026-06-20
date_completed: 2026-06-20
tags:
  - htb
  - challenge
---

# Chaogen

## Overview

**Category:** coding
**Difficulty:** medium
**Platform:** Hack The Box
**Date:** 2026-06-20

> [!note] Challenge Scenario
>
> > A rogue biologist has engineered a multiregional mutation simulator. A square petri-dish is divided into four equal quadrants. Each quadrant follows different rule-sets mapping is unknown. Can you find it and predict the outcome and prove your skill?
>
> A coding challenge served via a web interface with a Monaco code editor. You submit Python/C/C++/Rust code that reads from stdin and writes to stdout. The challenge implements a cellular automaton simulation with 3 cell states on a toroidal NxN grid divided into 4 quadrants, each governed by a different rule-set. The mapping of rules to quadrants is hidden and must be deduced.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### Input Format

1. Grid size N (multiple of 4, 8 ≤ N ≤ 44)
2. Initial NxN grid (characters 0/1/2)
3. Four rule-sets in `Bx/Sy/Mz/Vw` format
4. Snapshot of the grid at generation 3
5. Target generation T (5 ≤ T ≤ 15)

### Cell States

- **0** = dead cell
- **1** = alive cell
- **2** = mutated cell

### Quadrant Layout

The grid is split into 4 equal quadrants at `N/2`:

- TL (top-left), TR (top-right), BL (bottom-left), BR (bottom-right)

### Rule Format (`Bx/Sy/Mz/Vw`)

Each digit after the letter is a neighbor count that triggers that condition. Neighbor counting uses Moore neighborhood (8 surrounding cells) on a toroidal (wrapping) grid, counting all non-zero neighbors.

### Cell Update Rules (parallel — all cells computed from same previous state)

- **Dead (0)**: becomes alive (1) if alive-neighbor count ∈ B
- **Alive (1)**: becomes mutated (2) if count ∈ M (**M takes priority over S**); stays alive (1) if count ∈ S; otherwise dies (0)
- **Mutated (2)**: stays mutated (2) if count ∈ M or S; otherwise dies (0)

### Virus Effect

After all cell updates, mutated cells (2) in the **OLD** (pre-update) grid whose pre-update neighbor count ∈ V trigger a virus effect: the top and bottom neighbor's value in the **new** grid is decreased by 1 (capped at 0). Virus effects are cumulative but do not chain within the same generation.

### Key Subtlety

The virus effect checks the **OLD grid** for mutated cells and uses **pre-update neighbor counts**. The description says "The triggering condition is evaluated using pre-update neighbor counts" — this applies to both the cell's mutated state AND the neighbor counts. Getting this wrong (checking the new grid instead) produces close-but-wrong results (e.g., 4 cell differences on the example).

### Approach

Since there are only 4! = 24 possible rule-to-quadrant mappings, brute-force all permutations:

1. For each permutation, simulate 3 generations from the initial grid
2. Compare against the provided gen-3 snapshot
3. The matching permutation is the correct mapping
4. Simulate from the initial grid to generation T using the correct mapping

## Exploitation

```python
#!/usr/bin/env python3
import sys
from itertools import permutations

def parse_rule(s):
    parts = s.strip().split('/')
    rule = {}
    for p in parts:
        key = p[0]
        vals = set(int(c) for c in p[1:])
        rule[key] = vals
    return rule

def count_neighbors(grid, r, c, N):
    count = 0
    for dr in [-1, 0, 1]:
        for dc in [-1, 0, 1]:
            if dr == 0 and dc == 0:
                continue
            nr = (r + dr) % N
            nc = (c + dc) % N
            if grid[nr][nc] != 0:
                count += 1
    return count


def get_quadrant(r, c, N):
    half = N // 2
    if r < half:
        if c < half:
            return 0  # TL
        else:
            return 1  # TR
    else:
        if c < half:
            return 2  # BL
        else:
            return 3  # BR

def simulate_one_gen(grid, N, rules_mapping):
    # Pre-compute all neighbor counts from current (old) grid
    neighbor_counts = [[0]*N for _ in range(N)]
    for r in range(N):
        for c in range(N):
            neighbor_counts[r][c] = count_neighbors(grid, r, c, N)

    # Cell updates (parallel)
    new_grid = [[0]*N for _ in range(N)]
    for r in range(N):
        for c in range(N):
            q = get_quadrant(r, c, N)
            rule = rules_mapping[q]
            cell = grid[r][c]
            nc = neighbor_counts[r][c]

            if cell == 0:
                if nc in rule['B']:
                    new_grid[r][c] = 1
            elif cell == 1:
                if nc in rule['M']:       # M takes priority over S
                    new_grid[r][c] = 2
                elif nc in rule['S']:
                    new_grid[r][c] = 1
            elif cell == 2:
                if nc in rule['M'] or nc in rule['S']:
                    new_grid[r][c] = 2

    # Virus effect: check OLD grid for mutated cells with pre-update counts
    virus_decrements = [[0]*N for _ in range(N)]
    for r in range(N):
        for c in range(N):
            if grid[r][c] == 2:  # Check OLD grid, not new_grid
                q = get_quadrant(r, c, N)
                rule = rules_mapping[q]
                nc = neighbor_counts[r][c]  # Pre-update counts
                if nc in rule['V']:
                    top_r = (r - 1) % N
                    bot_r = (r + 1) % N
                    virus_decrements[top_r][c] += 1
                    virus_decrements[bot_r][c] += 1

    for r in range(N):
        for c in range(N):
            if virus_decrements[r][c] > 0:
                new_grid[r][c] = max(0, new_grid[r][c] - virus_decrements[r][c])

    return new_grid


def simulate(grid, N, rules_mapping, generations):
    current = [row[:] for row in grid]
    for _ in range(generations):
        current = simulate_one_gen(current, N, rules_mapping)
    return current

def grids_equal(g1, g2, N):
    for r in range(N):
        for c in range(N):
            if g1[r][c] != g2[r][c]:
                return False
    return True

def main():
    input_data = sys.stdin.read().split('\n')
    idx = 0
    N = int(input_data[idx]); idx += 1

    initial_grid = []
    for i in range(N):
        row = [int(c) for c in input_data[idx]]
        initial_grid.append(row)
        idx += 1

    rules = []
    for i in range(4):
        rules.append(parse_rule(input_data[idx]))
        idx += 1

    snapshot = []
    for i in range(N):
        row = [int(c) for c in input_data[idx]]
        snapshot.append(row)
        idx += 1

    T = int(input_data[idx]); idx += 1

    # Brute-force all 24 permutations to find correct rule→quadrant mapping
    correct_mapping = None
    for perm in permutations(range(4)):
        rules_mapping = [rules[perm[0]], rules[perm[1]], rules[perm[2]], rules[perm[3]]]
        result = simulate(initial_grid, N, rules_mapping, 3)
        if grids_equal(result, snapshot, N):
            correct_mapping = rules_mapping
            break

    if correct_mapping is None:
        correct_mapping = rules  # Fallback (should not happen)

    # Simulate to target generation
    final_grid = simulate(initial_grid, N, correct_mapping, T)

    for row in final_grid:
        print(''.join(str(c) for c in row))


if __name__ == '__main__':
    main()
```

### Debugging Journey

1. **Attempt 1**: Virus effect checked the **new** grid for mutated cells → 4 cell differences on the example snapshot
2. **Attempt 2**: Tried different M/S priority variants (S-first, both-check) → reduced to 2 diffs but still wrong
3. **Attempt 3**: Changed virus to check the **OLD** grid for mutated cells and use pre-update neighbor counts → perfect match (0 diffs)
4. **Submission**: All test cases passed, flag returned

> [!info] Tools Used
>
> - `python3`

## Flag

`HTB{...}`
