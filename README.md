# QSBG — post-quantum authentication at a REST-to-gRPC gateway

Experiment code for the paper *Design and Evaluation of Post-Quantum Message Authentication in REST-to-gRPC Gateways*.
It measures what post-quantum authentication costs when a gateway translates
public REST/JSON calls into internal gRPC calls.

Everything builds with **only the Go standard library** (Go 1.24+). No module
downloads are needed, so it also works on lab machines without internet.

## What is inside

| Component | Path | Role |
| --- | --- | --- |
| Gateway | `cmd/gateway` | REST/JSON over TLS 1.3 (HTTP/1.1) in, gRPC over HTTP/2 + mTLS out; configurations C0–C3 |
| Backend | `cmd/backend` | gRPC service `qsbg.eval.Echo/Submit`; verifies signatures (C2) and batch proofs (C3); enforces the 8 KB metadata limit |
| Load generator | `cmd/loadgen` | Closed-loop (N clients) and open-loop (fixed rate, no coordinated omission); writes one JSON file per run |
| Micro-benchmark | `cmd/microbench` | Key generation / sign / verify per operation, incl. uncached ML-DSA-65 (Table 3) |
| Handshake benchmark | `cmd/hsbench` | Cost of one internal mTLS handshake, X25519 vs X25519MLKEM768 (Table 7) |
| ML-DSA-65 | `internal/mldsa` | Pure-Go FIPS 204 implementation, cross-checked against OpenSSL |
| Scripts | `scripts/` | `revision_all.sh` (main campaign), `run_revision2.sh` (backend validation and stall diagnostic), `security_tests.sh`, `run_revision.sh`, `handshake.sh`, `run_one.sh`, `run_matrix.sh`, `netem.sh`, `headroom.sh`, `capture.sh`, `run_pilot.sh` |
| Analysis | `analysis/` | `summarize.py` (tables, tests, figures), `revision2.py` (goodput, validation, stall diagnostic), `paper_figures.py`, `crosscheck_mldsa.py`, `microbench_openssl.py` |
| Security tests | `cmd/backend/auth_test.go` | 28 functional tests: tampering, replay, stale timestamps, wrong key or context, out-of-order / late / lost signature carrier, forged root signature, cache limits (`scripts/security_tests.sh`) |

### Configurations (paper Table 2)

| ID | Internal channel | Message authentication |
| --- | --- | --- |
| C0 | mTLS, X25519 + ECDSA P-256 certificates | none |
| C1 | mTLS, **X25519MLKEM768** key exchange + ECDSA certificates | none |
| C2 | as C0 | ML-DSA-65 signature per request, in `x-qsbg-sig-bin` metadata |
| C3 | as C0 | ML-DSA-65 signature over a Merkle root per batch (window `T`, size `B`) |
| C3a | as C0 | as C3, adaptive window: batch closes after an idle gap `g` (`-batch-idle`, default 200 µs), at `B`, or at `T` |

The public link always uses TLS 1.3 with X25519MLKEM768 (`-public-kex hybrid`).

## Requirements

- Go 1.24 or newer
- Python 3.10+ with `numpy pandas scipy matplotlib` (analysis)
- `cryptography` with ML-DSA support (only for the OpenSSL cross-check and reference benchmark)
- For WAN emulation: Linux, root, `iproute2` (`ip`, `tc`), `sch_netem` module
- Optional: `tcpdump` + `tshark` for segment counts, `taskset` for CPU pinning

## Quick start (one machine, no emulation)

```bash
go build -o bin/ ./cmd/...
./bin/certgen -out certs
scripts/run_one.sh C2 results/test/C2.json -mode closed -c 50 -warmup 5s -duration 20s
python3 analysis/summarize.py results/test
```

Or run the whole pilot (about 25 minutes):

```bash
GW_CPUS=0 GW_PROCS=1 BE_CPUS=1 LG_CPUS=1 scripts/run_pilot.sh results/pilot
```

## Reproducing the paper

1. **Main campaign** (about 4 hours, resumable): `scripts/revision_all.sh results/rev` runs the cross-check,
   micro-benchmarks, handshake benchmark, closed-loop matrix (C0–C3a), open loop up to 10,000 req/s, the full
   3 × 3 batch grid, the C3a idle-gap runs, the connection-churn runs and the headroom test. It skips runs that
   already exist; `DEADLINE=<unix time>` stops it cleanly before the next run.
2. **Security tests**: `scripts/security_tests.sh results/rev2/security_tests.csv`.
3. **Backend validation and stall diagnostic** (about 1 hour): `scripts/run_revision2.sh results/rev2`. It needs the
   original backend in `bin_v1/`: `mkdir -p bin_v1 && cp bin/* bin_v1/ && go build -o bin_v1/backend ./cmd/backend-original`.
4. **Analysis**:
   ```bash
   python3 analysis/summarize.py results/rev --microbench results/rev/microbench_*.json
   python3 analysis/revision2.py results/rev results/rev2
   python3 analysis/paper_figures.py results/rev results/rev/figures
   ```

Do not run anything CPU-heavy on the machine while a campaign is running. Useful switches of `run_one.sh`:
`CHURN=1` (new internal connection per request), `BATCH_IDLE=200us` (C3a idle gap), `LG_PREFIX="nice -n 19"`.

## Data

- `results/rev/` — main campaign (see its README); `summary/goodput.csv` gives, for every configuration and load
  level, goodput (requests completed with gRPC status OK), rejected, timed-out and dropped shares and latency;
  `summary/stats_tests.csv` gives every test with its Holm family, raw and adjusted p-values and effect size.
- `results/rev2/` — security tests, original vs hardened backend (`validation/`, `validation_summary.csv`), and the
  open-loop latency-stall diagnostic with kernel TCP counters (`stall/`, `stall_*.csv`).

## Backend security behaviour

- Signed bytes: method path || 0x00 || Protobuf body || timestamp (8-byte big-endian ms) || request ID (16 bytes);
  ML-DSA-65 (hedged) with context `qsbg-msg-v1` (per request) or `qsbg-batch-v1` (batch root).
- Trust: the backend loads one gateway public key from a file at start-up (`-gateway-pubkey`).
- Replay: timestamp within ±30 s (`-max-skew-ms`); request IDs are stored only after authentication, until their
  timestamp leaves the window; cache bounded by `-max-replay-entries` (default 2,000,000, about 146 bytes each),
  fail closed with RESOURCE_EXHAUSTED when full.
- Batches: a root counts as verified only after a valid signature; an invalid signature is rejected without failing
  the batch; members wait at most `-root-wait` (200 ms) for the signature carrier; at most `-max-batch` (4,096)
  leaves and `-max-roots` (100,000) cached roots, kept 30 s.

## Lab procedure for the paper

1. **Check correctness:** `python3 analysis/crosscheck_mldsa.py ./bin/mldsatool 200`
2. **Fix the hardware:** disable CPU frequency scaling, record CPU model, cores, RAM, kernel, Go version.
   Pin components so they do not share cores, e.g. on 8 cores: `GW_CPUS=0-1 GW_PROCS=2 BE_CPUS=2-3 LG_CPUS=4-7`.
3. **Micro-benchmark (Table 6):** `GOMAXPROCS=2 taskset -c 0-1 ./bin/microbench -out results/microbench_go.json`
   and `python3 analysis/microbench_openssl.py > results/microbench_openssl.json`.
4. **Network emulation:** `./bin/certgen -out certs -hosts localhost,127.0.0.1,10.77.0.1`, then
   `sudo scripts/netem.sh up constrained` (or `fast`). Check with `sudo scripts/netem.sh show`.
5. **Full matrix:** (as root, because the load generator runs inside the network namespace)
   ```bash
   sudo -E env PROFILE=constrained NETNS=1 GW_CPUS=0-1 GW_PROCS=2 BE_CPUS=2-3 LG_CPUS=4-7 \
     RATES="250 500 1000 2000 4000" \
     C3_GRID="1ms:16 1ms:64 1ms:256 5ms:16 5ms:64 5ms:256 10ms:16 10ms:64 10ms:256" \
     scripts/run_matrix.sh results/constrained
   ```
   **Use at least 6 repetitions (`REPS=6`).** With the exact Mann–Whitney test, n = 3 per group
   cannot give p below 0.1, and n = 5 only just survives Holm correction across the six
   configuration pairs (smallest adjusted p ≈ 0.048). n = 6 gives a minimum p of 0.002.
   Repeat with `PROFILE=fast` after `sudo scripts/netem.sh up fast`. Defaults give the paper's design:
   4 configurations × 4 payloads × 4 concurrency levels × 5 repetitions (set `REPS=6`, see above), 60 s warm-up, 300 s
   measurement, in random order. That is long (~2 days per profile); the script skips finished
   runs, so it can be stopped and resumed.
6. **Metadata headroom (Section V-C):** `scripts/headroom.sh results/headroom`
7. **Segments per request (Table 8):** `sudo scripts/capture.sh C2 128 results/capture` for each configuration.
8. **Summarise:** `python3 analysis/summarize.py results/constrained --microbench results/microbench_*.json`

`summarize.py` writes `table7_translation.csv`, `table8_bytes.csv`, `table9_throughput.csv`,
`table10_batch.csv`, `headroom.csv`, `stats_tests.csv` (Kruskal–Wallis + Holm-corrected
Mann–Whitney U with rank-biserial effect sizes), the p99-vs-load and throughput figures, and
`results.json`.

## Known limitations

- **Shared core.** With the default pinning, C0 and C1 throughput is limited by the core shared by the backend and
  load generator, not by the gateway. Each run records the CPU time of the gateway, backend and load generator;
  gateway CPU per request is the fairest measure of cost.
- **Open-loop tail above ~2,000 req/s.** On one 2-vCPU machine, occasional stalls on the internal HTTP/2 connection
  dominate p99 latency of every configuration at high offered load; judge saturation by median latency and
  completed load. Such stalls can also exceed the backend's 200 ms batch-root wait (`-root-wait`).
- **OpenSSL comparison.** OpenSSL re-expands the ML-DSA key on every call; compare it with the
  `mldsa65-gopure-uncached` row of the Go micro-benchmark.

- **ML-DSA implementation.** The default backend is the pure-Go implementation in `internal/mldsa`. It
  passes byte-exact key-generation and two-way signature cross-checks against OpenSSL
  (`analysis/crosscheck_mldsa.py`), but it is not vectorised and not constant-time, so it is suitable for
  benchmarking only. `microbench_openssl.json` gives reference timings from OpenSSL. An optional adapter for
  Cloudflare CIRCL is included (`go get github.com/cloudflare/circl@latest && go build -tags circl -o bin/ ./cmd/...`);
  it is untested, so check that it builds against your CIRCL version.
- **C1 uses post-quantum key exchange only.** Go's TLS stack does not support ML-DSA certificates, so C1 uses
  X25519MLKEM768 with ECDSA certificates. A fully post-quantum-authenticated channel needs TLS endpoints
  with ML-DSA certificate support, such as OpenSSL 3.5 or later.
- **gRPC framing.** gRPC is implemented on Go's `net/http` HTTP/2 stack following the "gRPC over HTTP2"
  specification, rather than with the grpc-go library.
- **Packet loss** in the `constrained` netem profile is applied at 0.2% in each direction.
- **Metadata size.** The gateway's `metadata_bytes_*` figures are computed before Go's HTTP/2 client adds
  `user-agent` and `accept-encoding` (about 111 bytes). The backend's `metadata_bytes_*_received` figures are
  what actually arrives and what the 8 KB limit is checked against; `summarize.py` uses them when present.
- **Single host.** When all components run on one machine, they share memory bandwidth and caches even when
  pinned to separate cores. Running the load generator, gateway and backend on separate hosts avoids this.

## Result file format

Each run writes one JSON file: load-generator settings, throughput, latency summary
(p50/p90/p95/p99/p99.9 in µs), errors, client bytes, and the gateway and backend `/stats`
snapshots over the same measurement window (stage timings, CPU seconds, RSS, metadata size,
bytes on each link, signatures made, verification time, metadata-limit rejections).
