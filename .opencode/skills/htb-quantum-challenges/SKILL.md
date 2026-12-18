---
name: HTB Quantum Challenges
description: Solve HTB quantum challenges (Qiskit circuits, BB84, teleportation, Bell/EPR pairs, measurement correlations, noisy simulators) by extracting the required circuit/basis/measurement strategy and validating against the live service.
metadata:
  category: htb
  triggers: quantum challenge, qiskit, qubit, bell state, bb84, teleportation, quantum-safe, measurement, pauli
---

# HTB Quantum Challenges

## When to use
Use when a challenge mentions qubits, Qiskit, quantum circuits, BB84, teleportation, entanglement, or a service that accepts circuit operations / measurement results.

## Intake
1. Fetch/review source (`server.py`, circuit builder, `/endpoints`).
2. Note the submission format (e.g. `H:0;CX:0,1;X:2` or a full statevector/measurement list).
3. Identify what the server checks: equality of qubits, anti-correlation, basis measurement, Bell state, or recovered key bits.

## Core patterns

### BB84 / basis recovery
- Encode bits with basis choice (`+`/`x`), then measure in matching basis.
- When a service leaks or fixes bases, reconstruct the exact basis string and measurement outcomes; anti-correlated pairs invert one bit.
- Verify by replaying the recovered key against the oracle.

### Quantum teleportation
- Prepare an EPR pair (`H` then `CX`), Bell-measure the payload, apply Pauli correction (`X` if bit flipped, `Z` if phase) based on measurement, then recover the state.
- Automate all rounds; each round's correction depends on the prior measurement.

### Entanglement / equality / complement patterns
- Force target qubits equal or complemented with `CX` chains, then send the operation sequence the checker expects.
- Example wire sequence (`H:0;CX:0,1;CX:0,3;CX:0,2;X:2;...`) is built by deriving which qubits must match/complement from the checker.

### Noisy / biased results
- If simulator noise biases outcomes, repeat or use majority/statistical decoding; read the noise model parameters from source.

### Quantum-safe / crypto crossover
- If the challenge is named "quantum-safe" but ships classical ciphertext/params, triage with `htb-crypto-challenges` first.

## Qiskit template
```python
from qiskit import QuantumCircuit
from qiskit.quantum_info import Statevector

qc = QuantumCircuit(3)
qc.h(0); qc.cx(0, 1)      # Bell pair
# ...
sv = Statevector.from_instruction(qc)
print(sv.probabilities_dict())
```
Submit operation strings in the exact format the endpoint parses (inspect `/endpoints` or source).

## Workflow
1. **Extract required state** from prompt/source (which qubits must be equal/complemented, which basis).
2. **Build circuit** with `qiskit.QuantumCircuit`; test locally on `Statevector`/`Aer` before remote.
3. **Submit** in the exact wire format the service parses; parse its response/flag.
4. **Validate**: recompute expected measurement distribution locally and compare.

## Pitfalls
- Wire/parameter formats differ per challenge; print the endpoint schema first.
- Qubit indexing (little vs big endian) and `CX` control/target order cause off-by-one errors.
- `measure` collapses state; verify with `statevector` before measuring.
- Don't assume a quantum label means a quantum exploit; verify the artifact type.

## Output
Circuit/sequence, basis/measurement reasoning, solver path, observed verification, confirmed flag, confidence.

## Cross-links
`htb-crypto-challenges`, `htb-misc-challenges`, `evidence-management`.
