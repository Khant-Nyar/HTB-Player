---
type: challenge
platform: Hack The Box
category: "misc"
difficulty: "medium"
status: Documents
date_started: 2026-02-01
date_completed: 2026-02-01
tags:
  - htb
  - challenge
---

# Pivot Chain

## Overview

**Category:** misc
**Difficulty:** medium
**Platform:** Hack The Box
**Date:** 2026-02-01

> [!note] Challenge Scenario
> After bypassing CygnusCorp's perimeter defenses and cracking the PIN to gain internal access, you've uncovered a crucial piece of the network: the Core Administration Server. Your goal is to pivot laterally through the internal network to reach the server, but the path is not clear. The network is heavily monitored, and each host you move through carries a detection risk. Can you navigate the network stealthily, identify the safest paths, and reach the Core Administration Server without being detected?
>
> Target: 94.237.120.233:40330

> [!info] Notes
>
> | Algorithm          | When to use                                           |
> | ------------------ | ----------------------------------------------------- |
> | **Dijkstra**       | Non-negative weights, single source                   |
> | **Bellman-Ford**   | Negative weights, detecting negative cycles           |
> | **Floyd-Warshall** | All pairs of vertices, small graph                    |
> | **BFS**            | Unweighted graph (all weights = 1)                    |
> | **A\***            | Heuristic available for estimating distance to target |
>
> - Using `defaultdict(list)` simplifies graph construction
> - Check `curr_risk > dist.get(node, float('inf'))` prunes stale entries in the queue
> - Early exit upon reaching the target saves time
> - For very large graphs, C++ can be used for speed

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### Reconnaissance

- Connected to the service — discovered an HTTP server with a web code editor
- Page title "Pivot Chain" with an interface for solving challenges
- Found API endpoint `/run` for submitting code in Python, C, C++ or Rust

### Challenge Format

- **Input**: N (hosts), M (paths), start host, target host
- Then M lines of edges: source destination risk
- **Output**: minimum total detection risk from start to target
- **Constraints**: 5 <= N <= 150000, 6 <= M <= 10^6
- **Example**: 5 hosts, 6 paths, optimal path host_1→host_2→host_3→host_4→host_5 with total risk 26

### Algorithm Selection

This is a classic shortest path problem in a weighted directed graph:

- **Dijkstra's algorithm** — optimal for finding minimum cost path
- **heapq** from Python — efficient priority queue implementation
- Complexity: O((V + E) log V)

## Exploitation

```python
import sys
import heapq
from collections import defaultdict

def solve():
    input_data = sys.stdin.read().strip().split('\n')

    # Parse first line: N M start target
    first_line = input_data[0].split()
    N = int(first_line[0])
    M = int(first_line[1])
    start = first_line[2]
    target = first_line[3]

    # Build graph
    graph = defaultdict(list)

    for i in range(1, M + 1):
        parts = input_data[i].split()
        src = parts[0]
        dst = parts[1]
        risk = int(parts[2])
        graph[src].append((dst, risk))

    # Dijkstra algorithm
    dist = {start: 0}
    pq = [(0, start)]  # (risk, node)

    while pq:
        curr_risk, node = heapq.heappop(pq)

        if node == target:
            print(curr_risk)
            return

        if curr_risk > dist.get(node, float('inf')):
            continue

        for neighbor, edge_risk in graph[node]:
            new_risk = curr_risk + edge_risk
            if new_risk < dist.get(neighbor, float('inf')):
                dist[neighbor] = new_risk
                heapq.heappush(pq, (new_risk, neighbor))

    print(-1)  # No path found

solve()
```

### Submitting the Solution

```python
import requests

code = '''...'''  # code above

response = requests.post(
    'http://94.237.120.233:40330/run',
    json={'code': code, 'language': 'python'}
)
print(response.json())
# {"challengeCompleted":true,"flag":"HTB{REDACTED}"}
```

> [!info] Tools Used
>
> - `python3`
> - `requests`
> - `heapq`

## Flag

`HTB{...}`
