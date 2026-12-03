package main

// Functional security tests of the backend's message authentication (C2) and
// batch authentication (C3/C3a). Each case logs one line
//
//	CASE|<config>|<case>|<expected>|<got>
//
// which scripts/security_tests.sh turns into the table in the paper.

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"qsbg/internal/sig"
	"qsbg/internal/wire"
)

type testKeys struct {
	signer, other sig.Signer
	verifier      sig.Verifier
}

func newKeys(t *testing.T) testKeys {
	t.Helper()
	sch, err := sig.LoadMLDSA("")
	if err != nil {
		t.Fatal(err)
	}
	s1, v1, err := sch.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s2, _, err := sch.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return testKeys{signer: s1, other: s2, verifier: v1}
}

// setFlags sets the backend's flags for one test and restores them afterwards.
func setFlags(t *testing.T, mode string) {
	t.Helper()
	old := []any{*authMode, *skewMs, *rootWait, *maxReplay, *maxRoots, *maxBatch}
	*authMode, *skewMs, *rootWait, *maxReplay, *maxRoots, *maxBatch = mode, 30000, 200*time.Millisecond, 2_000_000, 100_000, 4096
	t.Cleanup(func() {
		*authMode, *skewMs, *rootWait = old[0].(string), old[1].(int64), old[2].(time.Duration)
		*maxReplay, *maxRoots, *maxBatch = old[3].(int64), old[4].(int64), old[5].(int)
	})
}

func newTestServer(k testKeys) *server {
	s := newServer()
	s.verifier = k.verifier
	return s
}

type reqParts struct {
	body []byte
	ts   int64
	rid  []byte
	hdr  map[string]string
}

func newParts(i int) reqParts {
	rid := make([]byte, 16)
	rand.Read(rid)
	p := wire.Payload{TransactionID: int64(i + 1), PayloadVector: fmt.Sprintf("payload-%03d", i), IngressEpochMs: time.Now().UnixMilli()}
	return reqParts{body: p.Marshal(), ts: time.Now().UnixMilli(), rid: rid, hdr: map[string]string{}}
}

func (p reqParts) canon() []byte { return wire.Canonical(wire.Method, p.body, p.ts, p.rid) }

func (p reqParts) request() *http.Request {
	r := httptest.NewRequest(http.MethodPost, wire.Method, nil)
	r.Header.Set(wire.HdrTS, strconv.FormatInt(p.ts, 10))
	r.Header.Set(wire.HdrRID, wire.B64.EncodeToString(p.rid))
	for k, v := range p.hdr {
		r.Header.Set(k, v)
	}
	return r
}

func signMsg(t *testing.T, s sig.Signer, p *reqParts, ctx string) {
	t.Helper()
	sg, err := s.Sign(p.canon(), []byte(ctx))
	if err != nil {
		t.Fatal(err)
	}
	p.hdr[wire.HdrSig] = wire.B64.EncodeToString(sg)
}

func status(code int) string {
	switch code {
	case wire.StatusOK:
		return "accepted"
	case wire.StatusUnauthenticated:
		return "rejected (UNAUTHENTICATED)"
	case wire.StatusResourceExhausted:
		return "rejected (RESOURCE_EXHAUSTED)"
	}
	return fmt.Sprintf("status %d", code)
}

func check(t *testing.T, cfg, name string, want, got int) {
	t.Helper()
	t.Logf("CASE|%s|%s|%s|%s", cfg, name, status(want), status(got))
	if want != got {
		t.Errorf("%s / %s: want %s, got %s", cfg, name, status(want), status(got))
	}
}

func TestMessageAuthentication(t *testing.T) {
	setFlags(t, "msg")
	k := newKeys(t)
	OK, UN := wire.StatusOK, wire.StatusUnauthenticated
	auth := func(s *server, p reqParts) int { c, _ := s.authenticate(p.request(), p.body); return c }

	t.Run("valid", func(t *testing.T) {
		s, p := newTestServer(k), newParts(0)
		signMsg(t, k.signer, &p, wire.CtxMsg)
		check(t, "C2", "Valid signed request", OK, auth(s, p))
	})
	t.Run("tamper", func(t *testing.T) {
		s := newTestServer(k)
		cases := []struct {
			name   string
			modify func(p *reqParts)
		}{
			{"Body changed after signing", func(p *reqParts) { p.body = append([]byte{}, p.body...); p.body[len(p.body)-1] ^= 1 }},
			{"Timestamp changed after signing", func(p *reqParts) { p.ts++ }},
			{"Request ID changed after signing", func(p *reqParts) { p.rid = append([]byte{}, p.rid...); p.rid[0] ^= 1 }},
			{"One bit of the signature flipped", func(p *reqParts) {
				b, _ := wire.B64.DecodeString(p.hdr[wire.HdrSig])
				b[100] ^= 1
				p.hdr[wire.HdrSig] = wire.B64.EncodeToString(b)
			}},
			{"Signature header missing", func(p *reqParts) { delete(p.hdr, wire.HdrSig) }},
		}
		for i, c := range cases {
			p := newParts(i)
			signMsg(t, k.signer, &p, wire.CtxMsg)
			c.modify(&p)
			check(t, "C2", c.name, UN, auth(s, p))
		}
		p := newParts(10)
		signMsg(t, k.other, &p, wire.CtxMsg)
		check(t, "C2", "Signed with another key", UN, auth(s, p))
		p = newParts(11)
		signMsg(t, k.signer, &p, wire.CtxBatch)
		check(t, "C2", "Signed under the batch context string", UN, auth(s, p))
	})
	t.Run("replay", func(t *testing.T) {
		s, p := newTestServer(k), newParts(0)
		signMsg(t, k.signer, &p, wire.CtxMsg)
		auth(s, p)
		check(t, "C2", "Exact replay of an accepted request", UN, auth(s, p))
		old := newParts(1)
		old.ts = time.Now().UnixMilli() - 31_000
		signMsg(t, k.signer, &old, wire.CtxMsg)
		check(t, "C2", "Validly signed, timestamp 31 s old", UN, auth(s, old))
		fut := newParts(2)
		fut.ts = time.Now().UnixMilli() + 31_000
		signMsg(t, k.signer, &fut, wire.CtxMsg)
		check(t, "C2", "Validly signed, timestamp 31 s ahead", UN, auth(s, fut))
		// A forged request must not consume the request ID of a genuine one.
		gen := newParts(3)
		signMsg(t, k.signer, &gen, wire.CtxMsg)
		forged := gen
		forged.hdr = map[string]string{wire.HdrSig: wire.B64.EncodeToString(make([]byte, 3309))}
		auth(s, forged)
		check(t, "C2", "Genuine request after a forged one with the same ID", OK, auth(s, gen))
		// 1,000 forged requests leave the replay cache unchanged.
		before := s.seenN.Load()
		for i := 0; i < 1000; i++ {
			f := newParts(100 + i)
			f.hdr[wire.HdrSig] = wire.B64.EncodeToString(make([]byte, 3309))
			auth(s, f)
		}
		got := OK
		if s.seenN.Load() != before {
			got = UN
		}
		check(t, "C2", "1,000 forged requests do not grow the replay cache", OK, got)
	})
	t.Run("cache_limit", func(t *testing.T) {
		*maxReplay = 3
		s := newTestServer(k)
		for i := 0; i < 3; i++ {
			p := newParts(i)
			signMsg(t, k.signer, &p, wire.CtxMsg)
			auth(s, p)
		}
		p := newParts(9)
		signMsg(t, k.signer, &p, wire.CtxMsg)
		check(t, "C2", "Replay cache full (limit 3 in this test)", wire.StatusResourceExhausted, auth(s, p))
	})
}

// batch builds n requests, a Merkle tree over them and the root signature.
type batch struct {
	parts []reqParts
	sig   []byte
}

func newBatch(t *testing.T, signer sig.Signer, n int, ctx string) batch {
	t.Helper()
	b := batch{parts: make([]reqParts, n)}
	leaves := make([][32]byte, n)
	for i := range b.parts {
		b.parts[i] = newParts(i)
		leaves[i] = wire.LeafHash(b.parts[i].canon())
	}
	root, paths := wire.BuildTree(leaves)
	sg, err := signer.Sign(root[:], []byte(ctx))
	if err != nil {
		t.Fatal(err)
	}
	b.sig = sg
	for i := range b.parts {
		h := b.parts[i].hdr
		h[wire.HdrRoot] = wire.B64.EncodeToString(root[:])
		h[wire.HdrPath] = wire.B64.EncodeToString(wire.PackPath(paths[i]))
		h[wire.HdrIdx] = strconv.Itoa(i)
		h[wire.HdrN] = strconv.Itoa(n)
	}
	b.parts[0].hdr[wire.HdrSig] = wire.B64.EncodeToString(sg) // first request carries the signature
	return b
}

// sendAll sends the requests concurrently, the signature carrier after delay
// (negative: never), and returns the status of every request.
func sendAll(s *server, b batch, delay time.Duration) []int {
	out := make([]int, len(b.parts))
	var wg sync.WaitGroup
	for i, p := range b.parts {
		wg.Add(1)
		go func(i int, p reqParts) {
			defer wg.Done()
			if i == 0 {
				if delay < 0 {
					out[i] = -1
					return
				}
				time.Sleep(delay)
			}
			out[i], _ = s.authenticate(p.request(), p.body)
		}(i, p)
	}
	wg.Wait()
	return out
}

func all(codes []int, from int, want int) bool {
	for _, c := range codes[from:] {
		if c != want {
			return false
		}
	}
	return true
}

func summary(codes []int, from int) int {
	if all(codes, from, wire.StatusOK) {
		return wire.StatusOK
	}
	if all(codes, from, wire.StatusUnauthenticated) {
		return wire.StatusUnauthenticated
	}
	return -2
}

func TestBatchAuthentication(t *testing.T) {
	setFlags(t, "batch")
	*rootWait = 100 * time.Millisecond
	k := newKeys(t)
	OK, UN := wire.StatusOK, wire.StatusUnauthenticated
	auth := func(s *server, p reqParts) int { c, _ := s.authenticate(p.request(), p.body); return c }

	t.Run("in_order", func(t *testing.T) {
		s, b := newTestServer(k), newBatch(t, k.signer, 8, wire.CtxBatch)
		codes := make([]int, 8)
		for i, p := range b.parts {
			codes[i] = auth(s, p)
		}
		check(t, "C3", "Batch of 8, signature carrier first", OK, summary(codes, 0))
	})
	t.Run("out_of_order", func(t *testing.T) {
		s, b := newTestServer(k), newBatch(t, k.signer, 8, wire.CtxBatch)
		codes := sendAll(s, b, 30*time.Millisecond)
		check(t, "C3", "Signature carrier arrives 30 ms after the other 7", OK, summary(codes, 0))
	})
	t.Run("late_beyond_limit", func(t *testing.T) {
		s, b := newTestServer(k), newBatch(t, k.signer, 8, wire.CtxBatch)
		start := time.Now()
		codes := sendAll(s, b, 150*time.Millisecond)
		check(t, "C3", "Signature carrier 150 ms late (limit 100 ms): the other 7", UN, summary(codes, 1))
		check(t, "C3", "Signature carrier 150 ms late (limit 100 ms): the carrier itself", OK, codes[0])
		if el := time.Since(start); el > 400*time.Millisecond {
			t.Errorf("late batch took %v", el)
		}
	})
	t.Run("lost_carrier", func(t *testing.T) {
		s, b := newTestServer(k), newBatch(t, k.signer, 8, wire.CtxBatch)
		start := time.Now()
		codes := sendAll(s, b, -1)
		el := time.Since(start)
		check(t, "C3", "Signature carrier lost: the other 7 rejected after the limit", UN, summary(codes, 1))
		if el < 100*time.Millisecond || el > 300*time.Millisecond {
			t.Errorf("lost-carrier rejection took %v, want about 100 ms", el)
		}
		t.Logf("lost carrier: rejected after %v", el.Round(time.Millisecond))
	})
	t.Run("forged_signature_first", func(t *testing.T) {
		// An attacker races a forged signature for a genuine root; it must not sink the batch.
		s, b := newTestServer(k), newBatch(t, k.signer, 8, wire.CtxBatch)
		f := b.parts[1]
		f.hdr = map[string]string{}
		for kk, v := range b.parts[1].hdr {
			f.hdr[kk] = v
		}
		f.hdr[wire.HdrSig] = wire.B64.EncodeToString(make([]byte, 3309))
		check(t, "C3", "Batch member carrying a forged root signature", UN, auth(s, f))
		codes := sendAll(s, b, 10*time.Millisecond)
		check(t, "C3", "Rest of that batch after the forged signature", OK, summary(codes, 0))
	})
	t.Run("tamper", func(t *testing.T) {
		s, b := newTestServer(k), newBatch(t, k.signer, 8, wire.CtxBatch)
		auth(s, b.parts[0])
		p := b.parts[3]
		p.body = append([]byte{}, p.body...)
		p.body[len(p.body)-1] ^= 1
		check(t, "C3", "Member body changed after batching", UN, auth(s, p))
		q := b.parts[4]
		q.hdr = map[string]string{}
		for kk, v := range b.parts[4].hdr {
			q.hdr[kk] = v
		}
		q.hdr[wire.HdrIdx] = "5"
		check(t, "C3", "Member with a wrong leaf index", UN, auth(s, q))
		check(t, "C3", "Exact replay of an accepted member", UN, func() int { auth(s, b.parts[6]); return auth(s, b.parts[6]) }())
		w := newBatch(t, k.other, 4, wire.CtxBatch)
		check(t, "C3", "Root signed with another key", UN, auth(newTestServer(k), w.parts[0]))
		x := newBatch(t, k.signer, 4, wire.CtxMsg)
		check(t, "C3", "Root signed under the message context string", UN, auth(newTestServer(k), x.parts[0]))
	})
	t.Run("limits", func(t *testing.T) {
		*maxBatch = 4
		b := newBatch(t, k.signer, 8, wire.CtxBatch)
		check(t, "C3", "Batch larger than the limit (4 in this test)", UN, auth(newTestServer(k), b.parts[0]))
		*maxBatch = 4096
		*maxRoots = 2
		s := newTestServer(k)
		for i := 0; i < 2; i++ {
			bb := newBatch(t, k.signer, 2, wire.CtxBatch)
			auth(s, bb.parts[0])
		}
		bb := newBatch(t, k.signer, 2, wire.CtxBatch)
		check(t, "C3", "Batch-root cache full (limit 2 in this test)", wire.StatusResourceExhausted, auth(s, bb.parts[0]))
	})
}

// TestReplayCacheMemory measures the memory one replay-cache entry takes.
func TestReplayCacheMemory(t *testing.T) {
	const n = 1_000_000
	s := newServer()
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	rid := make([]byte, 16)
	for i := 0; i < n; i++ {
		rand.Read(rid)
		s.seen.Store(string(rid), int64(i))
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	per := float64(m1.HeapAlloc-m0.HeapAlloc) / n
	t.Logf("MEM|replay_cache_bytes_per_entry|%.0f", per)
	runtime.KeepAlive(&s.seen)
}
