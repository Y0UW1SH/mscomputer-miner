// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package miner

import (
	"testing"
	"time"

	"github.com/misscomputer/mscomputer-miner/pkg/protocol"
)

// One lease holds at most its share of the in-flight ops, bytes and
// retained outcomes, so another lease (a validator's own sandbox, say)
// still gets slots while it is at its share; the slots come back on release.
func TestSandboxOpsPartitionedPerLease(t *testing.T) {
	o := &sandboxOps{config: SandboxOpsConfig{MaxInFlight: 16, MaxInFlightBytes: 4 << 20, MaxOutcomes: 256},
		outcomes: map[string]*opOutcome{}}
	var held []func()
	for range 4 {
		release, ok := o.reserve("heavy", 1)
		if !ok {
			t.Fatal("lease refused within its share")
		}
		held = append(held, release)
	}
	if _, ok := o.reserve("heavy", 1); ok {
		t.Fatal("lease took more than a quarter of the in-flight ops")
	}
	other, ok := o.reserve("other", 1)
	if !ok {
		t.Fatal("another lease refused while the heavy one is at its share")
	}
	other()
	held[0]()
	if release, ok := o.reserve("heavy", 1); !ok {
		t.Fatal("released slot not returned to the lease")
	} else {
		release()
	}
	for _, release := range held[1:] {
		release()
	}
	if len(o.leases) != 0 || o.inflight != 0 || o.bytes != 0 {
		t.Fatalf("idle state not empty: %d leases, %d ops, %d bytes", len(o.leases), o.inflight, o.bytes)
	}

	// Bytes: a lease's first op may use the host-wide byte bound; a second
	// op is held to a quarter of it.
	big, ok := o.reserve("heavy", 3<<20)
	if !ok {
		t.Fatal("one large op refused")
	}
	if _, ok := o.reserve("heavy", 1); ok {
		t.Fatal("lease over its byte share admitted")
	}
	if release, ok := o.reserve("other", 1<<20); !ok {
		t.Fatal("other lease refused bytes")
	} else {
		release()
	}
	big()

	// Retained outcomes: 64 per lease of 256.
	for i := range 64 {
		if _, owner, ok := o.outcome(string(rune('a'+i%26))+time.Duration(i).String(), "heavy"); !ok || !owner {
			t.Fatalf("outcome %d refused within the share", i)
		}
	}
	if _, _, ok := o.outcome("one-more", "heavy"); ok {
		t.Fatal("lease retained more than a quarter of the outcomes")
	}
	slot, owner, ok := o.outcome("other-op", "other")
	if !ok || !owner {
		t.Fatal("other lease refused an outcome slot")
	}
	o.settle("other-op", slot, nil, 0)
	if o.leases["other"] != nil {
		t.Fatal("settled-without-receipt outcome kept its lease share")
	}
	var receipt protocol.SandboxOpReceiptV1
	slot, _, _ = o.outcome("other-op2", "other")
	o.settle("other-op2", slot, &receipt, time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for {
		o.mu.Lock()
		gone := o.leases["other"] == nil
		o.mu.Unlock()
		if gone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expired outcome kept its lease share")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestLeaseShare(t *testing.T) {
	for n, want := range map[int]int{1: 1, 3: 3, 4: 4, 8: 4, 16: 4, 17: 5, 64: 16, 256: 64} {
		if got := leaseShare(n); got != want {
			t.Errorf("leaseShare(%d) = %d, want %d", n, got, want)
		}
	}
}
