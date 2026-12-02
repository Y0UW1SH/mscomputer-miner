// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package durable

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/misscomputer/mscomputer-miner/pkg/protocol"
	"github.com/misscomputer/mscomputer-miner/pkg/sandbox"
)

// Records of an ended lease are kept for the retention window, then
// dropped; a replay after that is refused by its own window, with no effect.
// A running lease and a non-terminal exec keep their records.
func TestPruneEndedOpsKeepsLiveStateAndDropsOnlyOldEndedRecords(t *testing.T) {
	ctx := context.Background()
	f := newOpsFixture(t)
	at := f.clock.read()
	start := f.op(t, sandbox.OpExecStart, 1, at, nil)
	if first, err := f.ops.AdmitOp(ctx, start); err != nil || !first.Start {
		t.Fatalf("admit: %+v %v", first, err)
	}
	if _, err := f.ops.AdmitOp(ctx, f.op(t, sandbox.OpFileStat, 2, at, nil)); err != nil {
		t.Fatal(err)
	}
	prune := func() int {
		t.Helper()
		n, err := f.ops.PruneEndedOps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Running lease, far in the future: nothing goes.
	f.clock.set(at.Add(2 * SandboxOpRetention))
	if n := prune(); n != 0 {
		t.Fatalf("pruned %d records of a lease that is not terminal", n)
	}
	ended := f.clock.read()
	if _, _, err := f.leases.Release(ctx, f.parties.release(t, 1, ended), ended); err != nil {
		t.Fatal(err)
	}
	if err := f.leases.CompleteLeaseCleanup(ctx, leaseIDOf(f), ended); err != nil {
		t.Fatal(err)
	}
	// Terminal lease, but the exec is still admitted: only the file op goes
	// once retention passes; inside retention nothing goes.
	f.clock.set(ended.Add(SandboxOpRetention - time.Second))
	if n := prune(); n != 0 {
		t.Fatalf("pruned %d records inside retention", n)
	}
	f.clock.set(ended.Add(SandboxOpRetention))
	if n := prune(); n != 1 {
		t.Fatalf("pruned %d; want the file op only while the exec is not terminal", n)
	}
	if err := f.ops.RecordExecState(ctx, protocol.SandboxOpIDV1(start), "exited", nil); err != nil {
		t.Fatal(err)
	}
	if n := prune(); n != 1 {
		t.Fatalf("pruned %d; want the ended exec", n)
	}
	if ops, execs := opRows(t, f.store); ops != 0 || execs != 0 {
		t.Fatalf("left %d ops %d execs", ops, execs)
	}
	if _, ok, err := f.leases.Lease(ctx, leaseIDOf(f)); err != nil || !ok {
		t.Fatalf("lease row must survive pruning: %v %v", ok, err)
	}
	if _, err := f.ops.AdmitOp(ctx, start); !errors.Is(err, ErrSandboxOpExpired) {
		t.Fatalf("replay after pruning: %v; want the window refusal", err)
	}
	if ops, _ := opRows(t, f.store); ops != 0 {
		t.Fatal("replay after pruning recorded an op")
	}
}
