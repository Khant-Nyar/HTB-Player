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
   ```
3. **Inspect live state**: `cast storage <addr> <slot>`, `cast call`, read constructor-set values (private != secret).
4. **Find the bug** (see matrix) and write an exploit contract / cast sequence.
5. **Execute** with `forge create` / `cast send` using `$PRIVATE_KEY`.
6. **Verify** `isSolved()` returns true, then read the flag via `cast`/HTTP endpoint.

## Technique map

| Evidence | Technique |
|---|---|
| `tx.origin != msg.sender` check | Call through an intermediary exploit contract; pre-set `aggro`/state with a direct call (`Distract and Destroy`) |
| `private` storage variable | Everything is public: read with `cast storage` (`Magic Vault`) |
| Type casts bytes16/uint128/bytes8 | Understand alignment; construct `[owner_low64 | magic64]` |
| Same-block `blockhash`/`timestamp` dependence | Replicate computation inside attacker contract in same tx |
| Reentrancy (`withdraw`, `sellItem`) | Re-enter via receive/fallback before balance update |
| Access control on init/admin | Check constructors, missing modifiers, uninitialized state |
| Token balance / allowance logic | False bidding, approval edge cases, transfer hooks |
| Merkle / WOTS+ / XMSS signatures | Leaf reuse/reorg/nonce bias, recover key, forge for target digest (`Lazarus - Rewind 1`) |
| `anvil_setCode` / local fork | Test exploit locally before live (`anvil`) |
| Upgrade/proxy/delegatecall | Inspect storage layout and implementation trust |

## Tools
`forge` (build/test/fork tests), `cast` (send/call/storage/abi), `anvil`, `web3py`/`eth-account` for scripted exploit.

## Pitfalls
- `private` vs visibility: `private` restricts Solidity access, not chain observers.
- Compute ABI-encoded calldata carefully (`cast interface`, `cast calldata`).
- Confirm RPC chain state before/after; target addresses differ per instance.
- Reorg/nonce/invalid-curve oracles: extract instance-specific parameters from live storage, don't hardcode previous run.
- Gas/block timing: ensure exploit tx lands before any timeout.
- Always verify `isSolved()` on-chain, not just API flag output.

## Output
Bug class, exploit contract/cast sequence, tx hashes, `isSolved` output, confirmed flag, confidence.

## Cross-links
`htb-crypto-challenges` (signature math), `evidence-management`.
