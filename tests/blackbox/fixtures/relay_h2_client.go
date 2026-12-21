// Owned guest caller for the installed relay test. Both requests use the stock
// loopback proxy. Count wire bytes below CONNECT and TLS, separately from bodies.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type wire struct {
	net.Conn
	readMu, writeMu sync.Mutex
	received, sent  int64
	closed          chan struct{}
	closeOnce       sync.Once
}

func (w *wire) Read(p []byte) (int, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()
	n, err := w.Conn.Read(p)
	w.received += int64(n)
	return n, err
}

func (w *wire) Write(p []byte) (int, error) {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	n, err := w.Conn.Write(p)
	w.sent += int64(n)
	return n, err
}

func (w *wire) Close() error {
	err := w.Conn.Close()
	w.closeOnce.Do(func() { close(w.closed) })
	return err
}

// HTTP/2 can finish its TLS shutdown asynchronously after CloseIdleConnections.
// Wait for the socket close and account for any last read or write it unblocked.
func (w *wire) totals() (int64, int64, error) {
	select {
	case <-w.closed:
	case <-time.After(5 * time.Second):
		return 0, 0, fmt.Errorf("HTTP/2 transport did not close the guest socket")
	}
	w.readMu.Lock()
	defer w.readMu.Unlock()
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	return w.received, w.sent, nil
}

func run(authority, ca string) error {
	cert, err := os.ReadFile(ca)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		return fmt.Errorf("invalid test CA")
	}
	proxy := &url.URL{Scheme: "http", Host: "127.0.0.1:8080"}
	var conn atomic.Pointer[wire]
	transport := &http.Transport{
		Proxy: http.ProxyURL(proxy), ForceAttemptHTTP2: true, MaxConnsPerHost: 1,
		TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			socket, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			w := &wire{Conn: socket, closed: make(chan struct{})}
			if !conn.CompareAndSwap(nil, w) {
				socket.Close()
				return nil, fmt.Errorf("second relay connection")
			}
			return w, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	get := func(path string) (*http.Response, error) {
		resp, err := client.Get("https://" + authority + path)
		if err == nil && (resp.ProtoMajor != 2 || resp.StatusCode != 200 || resp.Header.Get("X-SafeYOLO-Request-ID") == "") {
			resp.Body.Close()
			return nil, fmt.Errorf("unexpected response %s %s", resp.Proto, resp.Status)
		}
		return resp, err
	}
	partial, err := get("/h2-cancel")
	if err != nil {
		return err
	}
	defer partial.Body.Close()
	data := make([]byte, len("cancel-partial"))
	if _, err = io.ReadFull(partial.Body, data); err != nil {
		return err
	}
	if string(data) != "cancel-partial" {
		return fmt.Errorf("wrong partial body")
	}
	healthy, err := get("/h2-keep")
	if err != nil {
		return err
	}
	defer healthy.Body.Close()
	if err = partial.Body.Close(); err != nil {
		return err
	}
	body, err := io.ReadAll(healthy.Body)
	if err != nil {
		return err
	}
	if string(body) != "keep-complete" {
		return fmt.Errorf("wrong sibling body")
	}
	if err = healthy.Body.Close(); err != nil {
		return err
	}
	transport.CloseIdleConnections()
	w := conn.Load()
	received, sent, err := w.totals()
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"partial": partial.Header.Get("X-SafeYOLO-Request-ID"), "healthy": healthy.Header.Get("X-SafeYOLO-Request-ID"),
		"client_port": w.LocalAddr().(*net.TCPAddr).Port, "wire_received": received, "wire_sent": sent,
	})
}
func main() {
	if len(os.Args) != 3 {
		panic("expected origin authority and proxy CA file")
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
