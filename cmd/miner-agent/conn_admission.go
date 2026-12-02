// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package main

import (
	"container/list"
	"log/slog"
	"net"
	"net/http"
	"sync"
)

// maxPendingPerSource bounds, per source address, the connections of a
// public listener still in the TLS handshake or waiting for their first
// request bytes (http.StateNew). Beyond it the source's oldest such
// connection is closed, so one address cannot hold the listener's
// connections open with stalled handshakes, while the newest connection
// (an honest client's next one) is always kept. Connections that already
// read a request never count; ReadHeaderTimeout bounds the rest.
const maxPendingPerSource = 16

// pendingConns tracks new connections per source for http.Server.ConnState.
type pendingConns struct {
	limit int
	mu    sync.Mutex
	// bySource holds each source's new connections, oldest first; at
	// records where each connection is.
	bySource map[string]*list.List
	at       map[net.Conn]*list.Element
}

func newPendingConns(limit int) *pendingConns {
	return &pendingConns{limit: limit, bySource: map[string]*list.List{}, at: map[net.Conn]*list.Element{}}
}

// track is an http.Server.ConnState hook.
func (p *pendingConns) track(conn net.Conn, state http.ConnState) {
	var evict []net.Conn
	p.mu.Lock()
	switch state {
	case http.StateNew:
		source := connSource(conn)
		queue := p.bySource[source]
		if queue == nil {
			queue = list.New()
			p.bySource[source] = queue
		}
		p.at[conn] = queue.PushBack(conn)
		for queue.Len() > p.limit {
			oldest := queue.Remove(queue.Front()).(net.Conn)
			delete(p.at, oldest)
			evict = append(evict, oldest)
		}
	default:
		p.forget(conn)
	}
	p.mu.Unlock()
	for _, conn := range evict {
		slog.Info("connection closed: too many pending connections from one source", "source", connSource(conn))
		conn.Close()
	}
}

// forget drops conn from its source's queue. The caller holds mu.
func (p *pendingConns) forget(conn net.Conn) {
	elem, ok := p.at[conn]
	if !ok {
		return
	}
	delete(p.at, conn)
	source := connSource(conn)
	if queue := p.bySource[source]; queue != nil {
		queue.Remove(elem)
		if queue.Len() == 0 {
			delete(p.bySource, source)
		}
	}
}

func connSource(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}
