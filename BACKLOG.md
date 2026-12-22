# eth-watchtower — Backend Watcher Backlog

Real-time Ethereum RPC event monitoring + static bytecode analysis. Emits JSONL findings for TUI consumption.

## What it does

Connects to one or more Ethereum RPC endpoints via WebSocket, subscribes to new heads and log topics (Transfer, PairCreated/Swap, FlashLoan, Approval, OwnershipTransferred), performs static EVM bytecode analysis on newly deployed contracts, applies risk scoring and heuristics, and writes findings as JSON Lines to an output file. Persists state (deployer history, code cache) in BoltDB. Exposes Prometheus metrics on `:2112`. Supports RPC failover with circuit breakers, watchdog stall detection, and hot config reload.

## Ready

- [x] `setHeuristicDefaults()` extracted — deduplicated ~50 lines, fixed `reloadConfig` missing defaults (v0.8.0)
- [x] `handleTransfer` split into 5 detect methods (v0.8.0)
- [x] Dust threshold bug fixed: reads config instead of hardcoded 1000 (v0.9.0)
- [x] Data races fixed: `dustRecipientSoft`, `dexPairs`/`dexSwaps` reads under `configLock.RLock()` (v0.9.0)

## In Progress

## Blocked

## Bugs / Logical Errors

- [ ] **Lock safety:** `maxCacheSize` written under `configLock` but read under `codeCacheMu` — different mutexes (TODO.md #1)
- [ ] **Nil `chainID` risk:** `types.Sender(types.LatestSignerForChainID(w.chainID), tx)` called in `subscribeDeployments` before `w.chainID` is guaranteed set — potential nil dereference on first block if RPC handshake hasn't completed
- [ ] **RPC index double-increment:** In `Run()`, `rpcIndex` is incremented both inside the per-RPC loop (circuit-breaker skip) and at the bottom of the outer `for` loop — can skip RPCs or double-advance the rotation
- [ ] **`monitor` block is orphaned:** `config.json` has a `monitor` section with no corresponding Go struct field — either implement daemon monitoring or remove it
- [ ] **`RiskWeight` is dead:** `Config.Contracts.RiskWeight` superseded by `ScoreMultiplier`; kept only for backward compatibility, marked deprecated in docs but not in code
- [ ] **Duplicate transfer processing:** `handleTransfer` (Transfer subscription) and `handleFlashMintBuffer` (combined Transfer+FlashLoan subscription) both process every Transfer log — redundant work on high-volume chains
- [ ] **Silently discarded errors:** `logFile.Close()` at shutdown, `loadConfiguration` file close — errors swallowed, could mask disk-full or permission issues
- [ ] **`ethclient.Dial` leak:** On reconnect cycles, old `ethclient` instances may not be closed on all error paths before `client.Close()` — potential connection/file descriptor leak
- [ ] **`bytesToInt` truncation:** Truncates to 8 bytes — fine for block numbers but any larger values (e.g. large PUSH data interpreted as jump dest) silently truncated
- [ ] **Rug-pull time estimate:** Assumes ~12s per block (`time.Duration(blockDelta) * 12 * time.Second`) — inaccurate post-merge (variable slot times) and on L2s

## Medium-Term — Feature Expansions

- [ ] L2 chain support: detect sequencer updates, canonical bridge deposits/withdrawals, per-chain risk profiles
- [ ] HTTP API server: `GET /findings`, `GET /contracts/:address`, `GET /health` alongside `/metrics`
- [ ] Rate limiting per RPC: replace simple semaphore with token-bucket rate limiter per endpoint
- [ ] Live WebSocket dashboard: push findings/metrics to browser HUD
- [ ] ML scoring integration: webhook for real-time inference, blend into RiskScore
- [ ] Multi-watcher coordination: shared BoltDB state, partitioned RPC assignment, leader election

## Tests

- [ ] Add test for `handleLiquidityOrTrade` routing (dispatch to liquidity vs trade by topic hash)
- [ ] Add race-detector tests (`go test -race`) for concurrent map access on `tracked`, `deployerHistory`, `codeCache`
- [ ] Add test for config reload mid-run (RPC list change, contract add/remove)
- [ ] Add test for circuit breaker open/close transitions

## Notes

- TODO.md v0.4.0–v0.9.0 is the authoritative changelog for completed work; this BACKLOG.md tracks remaining work.
- Version tracking: this submodule has no VERSION file in the root checkout — consider adding one.
