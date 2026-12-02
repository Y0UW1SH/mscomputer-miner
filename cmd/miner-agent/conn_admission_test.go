// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

// Over real loopback TLS: a source's stalled handshakes beyond the bound
// close oldest first, the newest stay, and a connection that already
// carried a request never counts, so an honest client is still served.
func TestPendingConnsBoundsStalledHandshakesPerSource(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	server.Config.ConnState = newPendingConns(4).track
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	get := func() {
		t.Helper()
		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	get() // a kept-alive connection that carried a request
	addr := server.Listener.Addr().String()
	var stalled []net.Conn
	for range 6 {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		stalled = append(stalled, conn)
		time.Sleep(20 * time.Millisecond) // accept order = dial order
	}
	time.Sleep(100 * time.Millisecond)
	var closed []bool
	for _, conn := range stalled {
		conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		_, err := conn.Read(make([]byte, 1))
		ne, timeout := err.(net.Error)
		closed = append(closed, !(timeout && ne.Timeout()))
	}
	if want := []bool{true, true, false, false, false, false}; !slices.Equal(closed, want) {
		t.Fatalf("closed %v, want %v", closed, want)
	}
	get()
	client.CloseIdleConnections()
	get()
}
