// hsbench measures the cost of opening one internal mutual-TLS connection,
// as the gateway does when it connects to the backend: full TLS 1.3 handshakes
// (no session resumption) with classical X25519 or hybrid X25519MLKEM768 key
// exchange. It reports latency, client and server CPU time, and bytes per
// handshake.
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"qsbg/internal/stats"
	"qsbg/internal/tlsutil"
)

var (
	addr    = flag.String("addr", "127.0.0.1:9443", "backend address")
	beAdmin = flag.String("backend-admin", "http://127.0.0.1:9901", "backend admin URL")
	certDir = flag.String("certs", "certs", "test PKI directory")
	kex     = flag.String("kex", "classical", "classical|hybrid")
	n       = flag.Int("n", 2000, "handshakes to measure")
	warm    = flag.Int("warmup", 200, "handshakes before measuring")
	rep     = flag.Int("rep", 1, "repetition number (recorded only)")
	out     = flag.String("out", "", "result JSON path (default stdout)")
)

func adminGet(path string, v any) {
	resp, err := http.Get(*beAdmin + path)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		json.NewDecoder(resp.Body).Decode(v)
	} else {
		io.Copy(io.Discard, resp.Body)
	}
}

func main() {
	flag.Parse()
	cfg, err := tlsutil.ClientConfig(*certDir, *kex, "localhost", true, []string{"h2"})
	if err != nil {
		log.Fatal(err)
	}
	cfg.SessionTicketsDisabled = true
	var ctr stats.Counter
	h := stats.NewHistogram()
	one := func(measure bool) {
		c, err := net.Dial("tcp", *addr)
		if err != nil {
			log.Fatal(err)
		}
		c.(*net.TCPConn).SetLinger(0)
		var conn net.Conn = c
		if measure {
			conn = stats.WrapConn(c, &ctr)
		}
		t0 := time.Now()
		tc := tls.Client(conn, cfg)
		if err := tc.Handshake(); err != nil {
			log.Fatal(err)
		}
		if measure {
			h.Record(time.Since(t0))
		}
		c.Close()
	}
	for i := 0; i < *warm; i++ {
		one(false)
	}
	adminGet("/reset", nil)
	cpu0 := stats.CPUSeconds()
	start := time.Now()
	for i := 0; i < *n; i++ {
		one(true)
	}
	elapsed := time.Since(start)
	clientCPU := stats.CPUSeconds() - cpu0
	time.Sleep(200 * time.Millisecond) // let the server finish its side
	var be map[string]any
	adminGet("/stats", &be)
	serverCPU, _ := be["cpu_seconds"].(float64)
	res := map[string]any{
		"kex": *kex, "n": *n, "rep": *rep,
		"latency":                     h.Summary(),
		"handshakes_per_s":            float64(*n) / elapsed.Seconds(),
		"client_cpu_us_per_handshake": 1e6 * clientCPU / float64(*n),
		"server_cpu_us_per_handshake": 1e6 * serverCPU / float64(*n),
		"bytes_client_to_server":      float64(ctr.Written.Load()) / float64(*n),
		"bytes_server_to_client":      float64(ctr.Read.Load()) / float64(*n),
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	if *out == "" {
		os.Stdout.Write(append(b, '\n'))
	} else if err := os.WriteFile(*out, b, 0o644); err != nil {
		log.Fatal(err)
	}
}
