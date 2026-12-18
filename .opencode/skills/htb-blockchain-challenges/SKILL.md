---
name: HTB Blockchain Challenges
description: Solve HTB blockchain/Smart-contract challenges (Solidity review, Foundry/cast, storage inspection, tx.origin, reentrancy, type casting, reorg/nonce, WOTS+/XMSS) and validate isSolved on the live RPC.
metadata:
  category: htb
  triggers: blockchain challenge, solidity, smart contract, foundry, cast, forge, web3, rpc, isSolved, tx.origin, reentrancy, htb blockchain
---

# HTB Blockchain Challenges

## When to use
Use when the challenge provides Solidity contracts (`Setup.sol`, target), an RPC endpoint, and asks to make `isSolved()` return true.

## Workflow
1. **Read contracts** (Setup + target). Identify win condition (`isSolved`) and attacker role.
2. **Connect to RPC**:
   ```bash
   cast chain-id --rpc-url $RPC
   cast balance $PLAYER --rpc-url $RPC
   cast block-number --rpc-url $RPC
   ```
3. **Inspect live state**: `cast storage <addr> <slot>`, `cast call <addr> "<sig>()(types)"`, read constructor-set values (private != secret).
4. **Find the bug** (see matrix) and write an exploit contract / cast sequence.
5. **Execute** with `forge create` / `cast send` using `$PRIVATE_KEY`.
6. **Verify** `isSolved()` returns true, then read the flag via `cast`/HTTP endpoint.

## Technique map

| Evidence | Technique |
|---|---|
| `tx.origin != msg.sender` check | Call the vulnerable function from an intermediary exploit contract so `msg.sender` is the contract and `tx.origin` is the EOA; pre-set any state the target expects with a direct call first |
| `private` storage variable | Visibility is compile-time only; read slot directly: `cast storage <addr> <slot>` (compute slot for mappings/arrays via `keccak256(abi.encode(key, slot))`) |
| Type casts `bytes16`/`uint128`/`bytes8` | Pack fields deliberately: e.g. low 64 bits = owner address / slot, high 64 bits = magic value; compute with `bytes8(uint64(uint160(addr)))` and `bytes8(uint64(magic))` |
| Same-block `blockhash` / `timestamp` / `block.number` dependence | Compute the same value inside the exploit contract in the same transaction |
| Reentrancy (`withdraw`, `sell`, `claim`) | Re-enter from `receive()`/`fallback()` before the balance/state update; loop until target drained |
| Access control on `init`/admin | Check constructors, missing modifiers, uninitialized proxy/implementation, `initialize()` callable by anyone |
| Token balance / allowance / bidding logic | Approval edge cases, `transferFrom` ordering, rounding, zero-address, false-bid state machine |
| Merkle / OTS / WOTS+ / XMSS signatures | Leaf/key reuse, reorg or nonce-bit bias, signature malleability; recover key material from two signatures then sign the target digest |
| `delegatecall` / proxy / upgrade | Inspect storage layout collisions and implementation trust; overwrite `implementation` slot or call `upgradeTo` if unguarded |
| Signature replay / `ecrecover` zero | `ecrecover` returns `address(0)` on invalid signatures; check the target doesn't reject zero-address; replay a valid sig across instances/domains |
| `blockhash` timeout / `anvil_setCode` | Use `anvil` local fork to iterate fast, then replay the exact sequence on the live RPC |

## Local testing

```bash
forge init --force
# put Setup.sol / target in src/
forge test --fork-url $RPC -vvvv
forge create src/Exploit.sol:Exploit --rpc-url $RPC --private-key $PK
cast send <exploit> "attack()" --rpc-url $RPC --private-key $PK
cast call <setup> "isSolved()(bool)" --rpc-url $RPC
```

Forge fuzz/test with `--fork-url` avoids burning live state; only send the final transaction once locally verified.

## Tools
`forge` (build/test/fork tests), `cast` (send/call/storage/abi), `anvil`, `web3py`/`eth-account` for scripted exploits, `solc` for compilation checks.

## Pitfalls
- `private` vs visibility: `private` restricts Solidity access, not chain observers.
- Compute ABI-encoded calldata carefully (`cast interface`, `cast calldata`).
- Confirm RPC chain state before/after; target addresses differ per instance.
- Reorg/nonce/invalid-curve oracles: extract instance-specific parameters from live storage, don't hardcode values from a previous run.
- Gas/block timing: ensure the exploit tx lands before any timeout; use explicit gas limits if estimation fails.
- Always verify `isSolved()` on-chain, not just API flag output.
- Byte order: Solidity packs right-to-left; `bytes8` shifts can silently flip halves.

## Output
Bug class, exploit contract/cast sequence, tx hashes, `isSolved` output, confirmed flag, confidence.

## Cross-links
`htb-crypto-challenges` (signature math), `evidence-management`.
