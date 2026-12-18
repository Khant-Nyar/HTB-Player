---
type: challenge
platform: Hack The Box
category: "reverse"
difficulty: "hard"
status: Documents
date_started: 2026-06-21
date_completed: 2026-06-21
tags:
  - htb
  - challenge
---

# dudidudida

## Overview

> [!note] Challenge Scenario
>
> > A software company claims to have invented a new way to protect their applications. They released a small binary as a proof of concept, confident that no one can break the secret. Your task is simple: make the program return Success.
>
> PE32+ x86-64 Windows binary (~1MB), written in D language. Prompts "Enter flag:" and prints "Success" if the correct 56-character flag is provided.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in the available material.

## Vulnerability

### Binary Overview

The binary contains 224 node functions that form a directed graph. The 56-character flag is converted to binary (448 bits), where each 2-bit pair encodes a direction index (0-3) selecting which edge to follow at each node. Success requires visiting ALL 224 nodes exactly once — a Hamiltonian path.

### Graph Structure

- **224 node functions**: each writes to a validation array `DAT_1400d9aa0[value]` to mark itself visited
- **Final check** (`FUN_14003edd0`): verifies all 224 entries are non-negative (all nodes visited)
- Each node has a unique "value" byte (0-223) and up to 4 outgoing edges (indexed 0-3); some lead to ERROR
- **196 standard nodes** (1055 bytes): inherit the current direction mapping
- **28 checkpoint nodes** (1626 bytes): change the direction mapping AND verify a BigInt accumulator

### Direction Mapping (Stateful Encoding)

A global direction mapping determines which 2-bit pattern maps to which edge index (0-3):

- Initial mapping: `{0:"00", 1:"01", 2:"10", 3:"11"}`
- Each checkpoint node changes this mapping (e.g., `{0:"00", 1:"11", 2:"01", 3:"10"}`)
- This makes the bit-to-direction translation stateful — the same 2-bit pattern means different edges depending on which checkpoint was last visited

### BigInt Accumulation (The Key Constraint)

At EVERY node: `accumulator += SHA256(node_value_byte)` (256-bit integer addition)

At each of 28 checkpoints: verify `accumulator % MODULUS == expected_value`, then reset accumulator to 0.

- **MODULUS** = `0xdb126f29a64916cef3e758521f690176636946656cffaa60373ea46115884a6f` (256-bit prime)
- **Expected values**: 76-77 digit decimal strings stored in `.rdata`
- Each segment has exactly 8 nodes (224 / 28 = 8)
- The SHA256 constraint makes each segment's solution **unique** — only one 8-node path produces the correct sum mod prime

### Key Functions

| Function        | Purpose                                        |
| --------------- | ---------------------------------------------- |
| `FUN_14004afa0` | Send message to target node (graph transition) |
| `FUN_140048a10` | ERROR handler (invalid edge)                   |
| `FUN_14004aee0` | Direction lookup from global mapping           |
| `FUN_14003fa40` | D runtime memory allocator (GC)                |
| `FUN_140049930` | SHA-256 hash computation                       |
| `FUN_14004ae30` | BigInt addition to accumulator                 |
| `FUN_14003edd0` | Final validation (all nodes visited)           |

## Exploitation

### Step 1: Extract Graph Structure

Parse all 224 node functions using Ghidra scripts to build the adjacency map — which direction indices lead to which target nodes, and which lead to ERROR.

### Step 2: Extract Metadata

For each node, extract:

- Unique value byte (0-223)
- Direction mappings (for checkpoint nodes)
- BigInt expected values from `.rdata` (FULL 76-77 character decimal strings — initial extraction was truncated to 32 chars, which was the main blocker)

### Step 3: Trace Known Prefix

The flag starts with "HTB{" which determines the first 16 transitions (32 bits / 2 bits per step), giving the first 17 nodes and confirming the first 2 segments.

### Step 4: Solve Segment-by-Segment

From each checkpoint, enumerate all 8-node paths to remaining checkpoints. Filter by the SHA256 accumulator constraint:

```
sum(SHA256(node_values_in_segment)) % MODULUS == expected
```

The constraint is so strong that almost every segment has exactly 1 valid path. Full solution found in <0.1 seconds via DFS with backtracking.

### Step 5: Convert Path to Flag

Trace the direction mappings along the solved path, converting each transition back to 2 bits, then assembling into ASCII bytes.

### Working Solver

```python
#!/usr/bin/env python3
"""
Solver for dudidudida - segment-by-segment with SHA256 constraints.
Each segment is 8 nodes. DFS from neighbor of prev checkpoint, depth 8.
"""

import hashlib
import time

MODULUS = 0xdb126f29a64916cef3e758521f690176636946656cffaa60373ea46115884a6f

# Precompute SHA256 values for all possible node values (0-223)
sha256_vals = {}
for v in range(224):
    h = hashlib.sha256(bytes([v])).digest()
    sha256_vals[v] = int.from_bytes(h, 'big')


# node_values: dict mapping node_addr -> value (0-223)
# full_expected: dict mapping checkpoint_addr -> expected BigInt
# node_target_map: dict mapping node_addr -> {idx: target_addr}
# adj: dict mapping node_addr -> set of neighbor addrs

# ... (data loaded from extracted files) ...

def find_valid_segments(prev_checkpoint, visited, remaining_cp):
    """Find all valid 8-node segments from prev_checkpoint."""
    results = []
    neighbors = [n for n in adj.get(prev_checkpoint, set()) if n not in visited]

    for first_node in neighbors:
        path_nodes = [first_node]

        def dfs(current, depth):
            if depth == 8:
                if current in remaining_cp:
                    seg_sum = sum(node_sha[n] for n in path_nodes) % MODULUS
                    if seg_sum == full_expected[current]:
                        results.append((list(path_nodes), current))
                return
            for next_node in adj.get(current, set()):
                if next_node not in visited and next_node not in path_nodes:
                    path_nodes.append(next_node)
                    dfs(next_node, depth + 1)
                    path_nodes.pop()

        dfs(first_node, 1)

    return results


def solve(prev_checkpoint, visited, remaining_cp, depth):
    if not remaining_cp:
        return True

    segments = find_valid_segments(prev_checkpoint, visited, remaining_cp)

    for segment_nodes, checkpoint in segments:
        new_visited = visited | set(segment_nodes)
        new_remaining = remaining_cp - {checkpoint}
        solution_segments.append(segment_nodes)

        if solve(checkpoint, new_visited, new_remaining, depth + 1):
            return True

        solution_segments.pop()

    return False


# Start from known first 2 segments (derived from "HTB{" prefix)
# Then solve remaining 26 segments via DFS + SHA256 constraint
result = solve(last_known_checkpoint, visited, remaining_checkpoints, 2)

# Convert solved path to flag via direction mapping state machine
current_mapping = {0: '00', 1: '01', 2: '10', 3: '11'}
bits = ""
for i in range(len(full_path) - 1):
    src, dst = full_path[i], full_path[i + 1]
    if src in checkpoint_mappings:
        current_mapping = checkpoint_mappings[src]
    edge_idx = reverse_lookup(node_target_map[src], dst)
    bits += current_mapping[edge_idx]


flag = bytes(int(bits[j:j+8], 2) for j in range(0, 448, 8)).decode('ascii')
print(f"Flag: {flag}")
```

## Flag

`HTB{...}`
