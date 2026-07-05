# Kaspad Security Audit Report

**Auditor:** Kaspa Community Promoter
**Repository:** [kaspanet/kaspad](https://github.com/kaspanet/kaspad)
**Language:** Go
**Date:** July 2026
**Severity Scale:** Critical → High → Medium → Low

---

## Summary

| Severity | Count |
|----------|-------|
| Critical | 3 |
| High | 3 |
| Medium | 5 |
| Low | 4 |
| **Total** | **15** |

---

## Critical Findings

### C-01: TLS Completely Disabled on ALL gRPC Connections

**Files:**
- `infrastructure/network/rpcclient/grpcclient/grpcclient.go:36`
- `infrastructure/network/netadapter/server/grpcserver/p2pserver.go:52`
- `infrastructure/network/dnsseed/seed.go:112`
- `cmd/kaspawallet/daemon/client/client.go:21`
- `cmd/kaspawallet/daemon/server/server.go:129`

**Code:**
```go
// RPC client
gRPCConnection, err := grpc.DialContext(ctx, address, grpc.WithInsecure(), grpc.WithBlock())

// P2P server
gRPCClientConnection, err := grpc.DialContext(ctx, address, grpc.WithInsecure(), grpc.WithBlock())

// Wallet daemon server
grpcServer := grpc.NewServer(grpc.MaxSendMsgSize(MaxDaemonSendMsgSize))  // no TLS creds
```

**Impact:** Every gRPC connection in kaspad uses `grpc.WithInsecure()`, which disables TLS entirely. This means:

- RPC client ↔ RPC server communication is plaintext
- P2P node ↔ P2P node communication is plaintext
- Wallet daemon ↔ client communication is plaintext
- DNS seed connections are plaintext

Any attacker on the network path can eavesdrop on all commands, wallet operations, private key material in transit, and P2P messages. Active MITM attacks are trivially possible.

**Aggravating factor:** The config struct at `infrastructure/config/config.go:95-96` defines `RPCCert` and `RPCKey` fields, but these are **never wired to the gRPC server** — they are dead code.

**Fix:** Remove `grpc.WithInsecure()` and configure proper TLS with the existing `RPCCert`/`RPCKey` config options. Use `grpc.WithTransportCredentials()` with proper server certificates.

---

### C-02: 1GB Max Message Size on RPC and P2P Servers (DoS Vector)

**Files:**
- `infrastructure/network/netadapter/server/grpcserver/rpcserver.go:15`
- `infrastructure/network/netadapter/server/grpcserver/p2pserver.go:21`

**Code:**
```go
const RPCMaxMessageSize = 1024 * 1024 * 1024 // 1 GB
const p2pMaxMessageSize = 1024 * 1024 * 1024 // 1 GB
```

**Impact:** A single malicious peer or unauthenticated RPC client can send a 1GB message, forcing the node to allocate 1GB of memory. With multiple concurrent connections, this rapidly exhausts node memory and causes a denial of service. A low-bandwidth attacker with a single connection can crash any kaspad node.

**Fix:** Reduce max message size to a reasonable limit (e.g., 32MB for P2P, 4MB for RPC) and enforce per-connection rate limiting.

---

### C-03: RPC Handlers Accept Unbounded Address Arrays

**Files:**
- `app/rpc/rpchandlers/get_utxos_by_addresses.go:22-41`
- `app/rpc/rpchandlers/get_mempool_entries_by_addresses.go:24-119`
- `app/rpc/rpchandlers/get_balances_by_addresses.go:20-37`
- `app/rpc/rpchandlers/notify_utxos_changed.go:17-29`
- `app/rpc/rpchandlers/stop_notifying_utxos_changed.go:17-18`

**Code pattern:**
```go
for _, addressString := range getUTXOsByAddressesRequest.Addresses {
    // No limit on len(Addresses)
    ...
}
```

**Impact:** An attacker can send RPC requests with thousands or millions of addresses, causing:
- Excessive UTXO database lookups
- Unbounded memory allocation for result slices
- CPU exhaustion from address decoding and script hash derivation
- Effective denial of service against the node

**Fix:** Enforce a maximum limit on the `Addresses` array in all RPC handlers (e.g., max 100 addresses per request).

---

## High Findings

### H-01: Global Map Without Mutex Protection (Data Race)

**File:** `cmd/kaspawallet/keys/keys.go:408-422`

**Code:**
```go
var flockMap = make(map[string]*flock.Flock)

func (d *File) TryLock() error {
    if _, ok := flockMap[d.path]; ok {   // read without lock
        return errors.Errorf("file %s is already locked", d.path)
    }
    ...
    flockMap[d.path] = lockFile          // write without lock
    ...
}
```

**Impact:** `flockMap` is a package-level global map accessed without any mutex. If multiple goroutines call `TryLock` concurrently (e.g., parallel wallet operations), this is a **data race** — concurrent read and write to a Go map causes undefined behavior (program crash or corruption). There is also no cleanup/removal path, causing unbounded map growth.

**Fix:** Add a `sync.Mutex` to protect all `flockMap` access, or use `sync.Map`.

---

### H-02: DAA Score Addition Without Overflow Check

**File:** `domain/consensus/processes/difficultymanager/difficultymanager.go:209`

**Code:**
```go
daaScore = selectedParentDAAScore + uint64(len(daaAddedBlocks))
```

**Impact:** If `selectedParentDAAScore` is near `math.MaxUint64`, adding `len(daaAddedBlocks)` silently wraps to a small value. This is a **consensus-critical arithmetic operation** — an overflow could produce an incorrect DAA score, potentially enabling a difficulty manipulation attack or causing chain splits.

**Fix:** Add an explicit overflow check before the addition, or use `math.AddUint64` from the `math` package with overflow detection.

---

### H-03: Total Fees Accumulation Without Overflow Protection

**File:** `domain/miningmanager/blocktemplatebuilder/txselection.go:146-147`

**Code:**
```go
txsForBlockTemplate.totalMass += selectedTx.Mass   // has overflow check on line 104
txsForBlockTemplate.totalFees += selectedTx.Fee     // NO overflow check
```

**Impact:** While `totalMass` has an overflow guard, `totalFees` does not. An attacker who submits enough high-fee transactions could cause `totalFees` to silently wrap around to a small value, producing an incorrect block template fee total. This could lead to blocks with incorrect fee reporting or mining reward miscalculation.

**Fix:** Add an overflow check for `totalFees` similar to the one on `totalMass`.

---

## Medium Findings

### M-01: Unbuffered OS Signal Channel

**File:** `cmd/kaspawallet/keys/get_password.go:22`

**Code:**
```go
c := make(chan os.Signal)  // unbuffered!
signal.Notify(c, os.Interrupt, os.Kill)
go func() {
    <-c
    _ = term.Restore(int(syscall.Stdin), initialTermState)
    os.Exit(1)
}()
```

**Impact:** Violates Go's own `signal.Notify` documentation which explicitly states: *"Package signal will not block sending to c: the caller must ensure that c has sufficient buffer space to keep up with the expected signal rate."* If a SIGINT arrives during the password prompt but the goroutine is busy (e.g., GC pause), the signal sender blocks indefinitely and the signal is dropped, leaving the terminal in a broken raw mode state (no echo, no line buffering).

**Fix:** Change to `make(chan os.Signal, 1)`.

---

### M-02: Predictable `math/rand` for Address Randomization

**Files:**
- `infrastructure/network/addressmanager/addressrandomize.go:5,20`
- `infrastructure/network/dnsseed/seed.go:10,66`
- `app/protocol/flows/v5/addressexchange/sendaddresses.go:4,45`
- `domain/miningmanager/blocktemplatebuilder/txselection.go:5,91`

**Code pattern:**
```go
import "math/rand"
...
random := rand.New(rand.NewSource(time.Now().UnixNano()))  // predictable seed
```

**Impact:** `math/rand` seeded with `time.Now().UnixNano()` is predictable. An attacker who knows (or can estimate) the node's startup time can:
- Predict which peer addresses will be returned, enabling targeted eclipse attacks (M-02a)
- Predict transaction selection in block templates, enabling front-running (M-02d)

P2P address randomization and transaction selection should use `crypto/rand` for unpredictable results.

**Fix:** Use `crypto/rand` to seed the PRNG, or use `math/rand`'s `New(NewSource(crypto_rand_int))` instead of `time.Now()`.

---

### M-03: Goroutine Lifecycle Management — No Cancellation Mechanism

**Files:**
- `util/panics/panics.go:28-35` (spawn wrapper)
- `infrastructure/network/dnsseed/seed.go:109` (seed goroutines)
- Throughout codebase

**Code pattern:**
```go
func GoroutineWrapperFunc(log *logger.Logger) func(name string, spawnedFunction func()) {
    return func(name string, f func()) {
        go func() {
            handleSpawnedFunction(log, stackTrace, name, f)
        }()
    }
}
```

**Impact:** The `spawn` function starts goroutines without any `context.Context` or cancellation channel. When a connection is closed or the node shuts down, goroutines blocked on channel operations or network I/O leak. Over time, leaked goroutines accumulate memory and file descriptors.

**Fix:** Add context-based cancellation to the goroutine wrapper and ensure all spawned goroutines respect context cancellation.

---

### M-04: Unbounded `invsQueue` Growth in Transaction Relay

**File:** `app/protocol/flows/v5/transactionrelay/handle_relayed_transactions.go:31,113-116`

**Code:**
```go
type handleRelayedTransactionsFlow struct {
    ...
    invsQueue []*appmessage.MsgInvTransaction  // unbounded slice
}
```

**Impact:** The `invsQueue` slice grows without bound when a peer sends many `MsgInvTransaction` messages before the expected transaction arrives. A malicious peer can send millions of inv messages, causing unbounded memory allocation on the receiving node.

**Fix:** Enforce a maximum queue size and reject/drop excess inv messages.

---

### M-05: Wallet Key File Path Uses Network Name Without Sanitization

**File:** `cmd/kaspawallet/keys/keys.go:31-33`

**Code:**
```go
func defaultKeysFile(netParams *dagconfig.Params) string {
    return filepath.Join(defaultAppDir, netParams.Name, "keys.json")
}
```

**Impact:** `netParams.Name` comes from DAG configuration parameters. While predefined constants are safe, the `override-dag-params-file` devnet feature allows loading external JSON that could inject `../` path traversal sequences, causing wallet files to be written to arbitrary locations.

**Fix:** Sanitize or validate `netParams.Name` against a whitelist of known network names.

---

## Low Findings

### L-01: pprof Imported in Production Binary

**Files:**
- `main.go:8`
- `cmd/kaspaminer/main.go:13`

**Code:**
```go
_ "net/http/pprof"
```

**Impact:** `net/http/pprof` registers HTTP handlers on `http.DefaultServeMux`. While the profiling server is only started with `--profile` flag, if any other code starts an HTTP server on the default mux (even unintentionally), pprof endpoints become accessible without authentication.

**Fix:** Only import `net/http/pprof` in debug/profile builds using build tags.

---

### L-02: Ignored Terminal Restore Error in Password Input

**File:** `cmd/kaspawallet/keys/get_password.go:26`

**Code:**
```go
_ = term.Restore(int(syscall.Stdin), initialTermState)
```

**Impact:** If the terminal state restore fails (e.g., stdin is not a terminal after a signal), the error is silently discarded. This could leave the terminal in a non-echoing state, requiring manual `reset` to fix.

**Fix:** Log the error at minimum, or fall back to a brute-force terminal reset.

---

### L-03: Ignored Port Conversion Error

**File:** `infrastructure/network/dnsseed/seed.go:82,147`

**Code:**
```go
intPort, _ := strconv.Atoi(dagParams.DefaultPort)
```

**Impact:** If `DefaultPort` is somehow not a valid integer (e.g., from a malformed `override-dag-params-file`), the port silently defaults to 0, causing connections to fail non-obviously.

**Fix:** Handle or propagate the error from `strconv.Atoi`.

---

### L-04: Ignored Deferred File Close Error

**File:** `util/profiling/profiling.go:69`

**Code:**
```go
f, err := os.Create(heapFile)
defer f.Close()
```

**Impact:** If the heap profile write fails to flush to disk, `f.Close()` returns an error that is silently ignored, potentially losing diagnostic data.

**Fix:** Check and log the `Close()` error.

---

## Appendix: Quick Fix Reference

| ID | File | Line | Fix |
|----|------|------|-----|
| C-01 | Multiple grpc files | — | Remove `WithInsecure()`, add TLS credentials |
| C-02 | `rpcserver.go`, `p2pserver.go` | 15, 21 | Reduce `MaxMessageSize` to reasonable limits (32MB/4MB) |
| C-03 | Multiple RPC handlers | — | Add `maxAddresses` limit (e.g., 100) |
| H-01 | `keys/keys.go` | 408 | Add `sync.Mutex` to protect `flockMap` |
| H-02 | `difficultymanager.go` | 209 | Add overflow check on DAA score addition |
| H-03 | `txselection.go` | 147 | Add overflow check on `totalFees` |
| M-01 | `get_password.go` | 22 | `make(chan os.Signal, 1)` |
| M-02 | Multiple files | — | Use `crypto/rand`-seeded PRNG |
| M-03 | `panics.go` | 28 | Add context cancellation to spawn |
| M-04 | `handle_relayed_transactions.go` | 31 | Cap `invsQueue` size |
| M-05 | `keys/keys.go` | 31 | Sanitize `netParams.Name` |
| L-01 | `main.go` | 8 | Guard pprof import with build tag |
| L-02 | `get_password.go` | 26 | Log terminal restore error |
| L-03 | `seed.go` | 82 | Handle port parse error |
| L-04 | `profiling.go` | 69 | Check `f.Close()` error |
