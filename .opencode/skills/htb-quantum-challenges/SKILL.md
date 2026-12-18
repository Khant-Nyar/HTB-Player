---
name: HTB Quantum Challenges
description: Solve HTB quantum challenges (Qiskit circuits, BB84, teleportation, Bell/EPR pairs, measurement correlations, noisy simulators) by extracting the required circuit/basis/measurement strategy and validating against the live service.
metadata:
  category: htb
  triggers: quantum challenge, qiskit, qubit, bell state, bb84, teleportation, quantum-safe, measurement, pauli
---

# HTB Quantum Challenges

## When to use
Use when a challenge mentions qubits, Qiskit, quantum circuits, BB84, teleportation, entanglement, or a quantum service that accepts circuit operations / measurement results.

## Intake
1. Fetch/review source (`server.py`, circuit builder, `/endpoints`).
2. Note the submission format (e.g. `H:0;CX:0,1;X:2` or a full statevector/measurement list).
3. Identify what the server checks: equality of qubits, anti-correlation, basis measurement, Bell state, or recovered key bits.

## Core patterns

### BB84 / basis recovery
- Encode bits with basis choice (`+`/`x`), then measure in matching basis. When a service leaks or fixes bases, reconstruct the exact basis string and measurement outcomes; anti-correlated pairs invert one bit.
- Verify by replaying the recovered key against the oracle.

### Quantum teleportation
- Prepare EPR pair, Bell-measure the payload, apply Pauli correction (`X` if bit flipped, `Z` if phase) based on measurement, then recover state.
- Automate all rounds; each round's correction depends on the prior measurement.
- Corpus: Flagportation, Global Hyperlink Zone.

### Entanglement / equality / complement patterns
- Build circuits that force target qubits equal or complemented (`CX` chains), then send the operation sequence the checker expects.
- Corpus: Global Hyperlink Zone, QLotto (anti-correlated Bell measurements).

### Noisy / biased results
- If simulator noise biases outcomes, repeat or use majority/statistical decoding; check the noise model parameters from source.
- Corpus: Noisy Vault.

### Quantum-safe / crypto crossover
- Challenges named "Quantum-Safe" may be classical crypto with a quantum theme; triage with `htb-crypto-challenges` first if no Qiskit.

## Workflow
1. **Extract required state** from prompt/source (which qubits must be equal/complemented, which basis).
2. **Build circuit** with `qiskit.QuantumCircuit`; test locally on `Statevector`/`Aer` before remote.
3. **Submit** in the exact wire format the service parses; parse its response/flag.
4. **Validate**: recompute expected measurement distribution locally and compare.

## Pitfalls
- Wire/parameter formats differ per challenge; print the endpoint schema first (`/endpoints`, help, source).
- Qubit indexing (little vs big endian) and `CX` control/target order are common off-by-one sources.
- `QuantumCircuit.measure` collapses state; verify with `statevector` simulation before measuring.
- Don't assume a quantum label means a quantum exploit; verify the artifact type.

## Output
Circuit/sequence, basis/measurement reasoning, solver path, observed verification, confirmed flag, confidence.

## Cross-links
`htb-crypto-challenges`, `htb-misc-challenges`, `evidence-management`.
