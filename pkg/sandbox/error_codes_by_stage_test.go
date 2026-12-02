// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package sandbox

import (
	"bytes"
	"encoding/json"
	"os"
	"sort"
	"testing"
)

const errorCodesByStageVectors = "testdata/error-codes-by-stage.json"

var allOps = []string{OpExecStart, OpExecRun, OpExecRead, OpExecCancel, OpFileWrite, OpFileRead, OpFileStat,
	OpFileList, OpFileRemove, OpFileMkdir, OpLeaseStatus, OpLeaseUsage, OpNetworkSet}

func sortedCodes(table map[string]bool, keep func(string) bool) []string {
	codes := []string{}
	for code := range table {
		if keep(code) {
			codes = append(codes, code)
		}
	}
	sort.Strings(codes)
	return codes
}

func errorCodesByStage() map[string]any {
	lease := map[string][]string{}
	for _, stage := range []string{StageRefused, StageFailed} {
		lease[stage] = sortedCodes(ReceiptErrorAttribution, func(code string) bool { return ReceiptErrorCodeAllowed(stage, code) })
	}
	ops := map[string]map[string][]string{}
	for _, op := range allOps {
		ops[op] = map[string][]string{}
		for _, stage := range []string{OpStageRefused, OpStageFailed, OpStageTimedOut} {
			ops[op][stage] = sortedCodes(OpErrorAttribution, func(code string) bool { return OpErrorCodeAllowed(op, stage, code) })
		}
	}
	return map[string]any{"lease_receipt": lease, "op_receipt": ops}
}

// The vector file is shared with the Python verifiers
// (tests/python/test_sandbox_error_codes.py); regenerate it with
// UPDATE_ERROR_CODE_VECTORS=1 after a deliberate table change.
func TestErrorCodesByStageVectors(t *testing.T) {
	encoded, err := json.MarshalIndent(errorCodesByStage(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	if os.Getenv("UPDATE_ERROR_CODE_VECTORS") == "1" {
		if err := os.WriteFile(errorCodesByStageVectors, encoded, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pinned, err := os.ReadFile(errorCodesByStageVectors)
	if err != nil || !bytes.Equal(pinned, encoded) {
		t.Fatalf("%s is stale (err %v)", errorCodesByStageVectors, err)
	}
}

func TestLateStageCannotClaimReservationRefusal(t *testing.T) {
	for _, code := range []string{"capacity_exhausted", "sandbox_disabled"} {
		if !ReceiptErrorCodeAllowed(StageRefused, code) || ReceiptErrorCodeAllowed(StageFailed, code) {
			t.Fatalf("%s must answer only a reservation", code)
		}
	}
	for _, code := range []string{"runtime_start_failed", "image_unavailable", ImageTooLarge, "lease_expired", "miner_restart"} {
		if !ReceiptErrorCodeAllowed(StageFailed, code) || ReceiptErrorCodeAllowed(StageRefused, code) {
			t.Fatalf("%s must answer only a lease failure", code)
		}
	}
	if ReceiptErrorCodeAllowed(StageReady, "runtime_start_failed") || ReceiptErrorCodeAllowed(StageFailed, "made_up") {
		t.Fatal("code accepted at a non-failing stage or unknown")
	}
}

func TestOpCodesFollowStageAndOp(t *testing.T) {
	cases := []struct {
		op, stage, code string
		want            bool
	}{
		{OpLeaseStatus, OpStageRefused, "sandbox_exited", true},
		{OpLeaseStatus, OpStageFailed, "released", false},
		{OpLeaseStatus, OpStageFailed, OpCodeRuntimeFailed, true},
		{OpLeaseStatus, OpStageRefused, OpCodeRuntimeFailed, false},
		{OpLeaseStatus, OpStageRefused, NetworkPolicyStale, false},
		{OpNetworkSet, OpStageRefused, NetworkPolicyStale, true},
		{OpFileRead, OpStageRefused, "exec_not_found", false},
		{OpExecRead, OpStageRefused, "exec_not_found", true},
		{OpExecStart, OpStageRefused, "exec_limit_exceeded", true},
		{OpFileWrite, OpStageTimedOut, OpCodeDeadline, true},
		{OpFileWrite, OpStageTimedOut, "path_not_found", false},
		{OpFileWrite, OpStageFailed, "path_not_found", false},
		{OpFileWrite, OpStageRefused, "path_not_found", true},
		{OpFileWrite, OpStageCompleted, "path_not_found", false},
		{OpExecRead, OpStageFailed, OpCodeOpsUnsupport, true},
		{OpExecRead, OpStageRefused, OpCodeSandboxFailed, false},
	}
	for _, c := range cases {
		if got := OpErrorCodeAllowed(c.op, c.stage, c.code); got != c.want {
			t.Errorf("OpErrorCodeAllowed(%s, %s, %s) = %v", c.op, c.stage, c.code, got)
		}
	}
}
