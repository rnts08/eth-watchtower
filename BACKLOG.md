# evm-watchtower — Backend Watcher Backlog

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

- [x] **Lock safety:** `maxCacheSize` written under `configLock` but read under `codeCacheMu` — different mutexes (TODO.md #1) — fixed in v0.0.10: both accesses now use `configLock.RLock()`
- [x] **Nil `chainID` risk:** `types.Sender(types.LatestSignerForChainID(w.chainID), tx)` called without lock — potential data race/nil deref — fixed in v0.0.10: added `chainIDMu` sync.Mutex, all reads/writes protected
- [x] **RPC index double-increment:** In `Run()`, `rpcIndex` was incremented both inside the per-RPC loop and at the bottom of the outer `for` loop — fixed in v0.0.10: removed dead `rpcIndex`, simple round-robin `for i` loop
- [x] **`monitor` block is orphaned:** `config.json` had a `monitor` section with no corresponding Go struct field — removed from `config.json`
- [x] **`RiskWeight` field dead:** used as fallback for `ScoreMultiplier` in `prepareTrackedMap` — fixed in v0.0.10
- [x] **Duplicate transfer processing:** fixed in v0.0.10 — `flashMintActive` flag skips mint-from-zero processing in `handleTransfer` when FlashMint subscription active
- [x] **Silently discarded errors:** `logFile.Close()` at shutdown — errors swallowed — fixed in v0.0.10: errors now logged
- [x] **`ethclient` nil `Close()`:** fixed in v0.0.10 — nil checks added before `client.Close()` at both call sites
- [x] **`bytesToInt` truncation:** fixed in v0.0.10 — removed silent truncation; all bytes are processed naturally via int overflow on 64-bit platforms
- [ ] **Rug-pull time estimate:** partially fixed in v0.0.10 — uses actual `LiquidityTime` tracked in `ContractState`; 12s/block only as fallback when time never recorded

## Medium-Term — Feature Expansions

- [ ] L2 chain support: detect sequencer updates, canonical bridge deposits/withdrawals, per-chain risk profiles
- [ ] HTTP API server: `GET /findings`, `GET /contracts/:address`, `GET /health` alongside `/metrics`
- [ ] Rate limiting per RPC: replace simple semaphore with token-bucket rate limiter per endpoint
- [ ] Live WebSocket dashboard: push findings/metrics to browser HUD
- [ ] ML scoring integration: webhook for real-time inference, blend into RiskScore
- [ ] Multi-watcher coordination: shared BoltDB state, partitioned RPC assignment, leader election

## Tests

- [x] Add test for `handleLiquidityOrTrade` routing (dispatch to liquidity vs trade by topic hash) — v0.9.1
- [ ] Add race-detector tests (`go test -race`) for concurrent map access on `tracked`, `deployerHistory`, `codeCache`
- [x] Add test for config reload mid-run (RPC list change, contract add/remove) — v0.9.1
- [x] Add test for circuit breaker open/close transitions — v0.9.1

## Notes

- TODO.md v0.4.0–v0.9.0 is the authoritative changelog for completed work; this BACKLOG.md tracks remaining work.
- Version tracking: this submodule has no VERSION file in the root checkout — consider adding one.
