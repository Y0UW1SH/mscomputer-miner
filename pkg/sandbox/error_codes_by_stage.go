// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package sandbox

// Fault attribution reads a receipt's error code, so a code is valid only
// at the stage (and, for ops, the op) whose miner path can produce it. A
// lease that failed after it was granted cannot claim a reservation-only
// refusal such as capacity_exhausted, and an op that failed while running
// cannot claim a refusal code. testdata/error-codes-by-stage.json pins
// these tables for the Python verifiers.

// reservationOnlyCodes answer a reservation (stage refused) and never a
// lease or renewal failure.
var reservationOnlyCodes = map[string]bool{"capacity_exhausted": true, "sandbox_disabled": true}

// refusedReceiptCodes are the codes a refused reservation may carry.
var refusedReceiptCodes = map[string]bool{
	"capacity_exhausted": true, "sandbox_disabled": true, "hold_expired": true, "released_before_use": true,
}

// ReceiptErrorCodeAllowed reports whether a sandbox-lease-v1 receipt at
// stage may carry code. Only refused (reservation) and failed (lease and
// renewal) carry codes.
func ReceiptErrorCodeAllowed(stage, code string) bool {
	if _, known := ReceiptErrorAttribution[code]; !known {
		return false
	}
	switch stage {
	case StageRefused:
		return refusedReceiptCodes[code]
	case StageFailed:
		return !reservationOnlyCodes[code]
	}
	return false
}

// opFailedCodes are failures while performing an op; every other code names
// a state that prevented it (stage refused).
var opFailedCodes = map[string]bool{
	OpCodeRuntimeFailed: true, OpCodeSandboxFailed: true, OpCodeResourcesExhausted: true, "miner_restart": true,
}

var execOps = map[string]bool{OpExecStart: true, OpExecRun: true, OpExecRead: true, OpExecCancel: true}

// opScopedCodes are codes only certain ops can produce.
var opScopedCodes = map[string]map[string]bool{
	NetworkChangeUnsupported: {OpNetworkSet: true},
	NetworkPolicyStale:       {OpNetworkSet: true},
	"exec_not_found":         {OpExecRead: true, OpExecCancel: true},
	"exec_limit_exceeded":    {OpExecStart: true, OpExecRun: true},
}

// OpErrorCodeAllowed reports whether a sandbox-ops-v1 receipt for op at
// stage may carry code. A timed-out file op carries op_deadline_exceeded.
// A refusal never carries a failure-while-running code.
func OpErrorCodeAllowed(op, stage, code string) bool {
	if _, known := OpErrorAttribution[code]; !known {
		return false
	}
	if ops, scoped := opScopedCodes[code]; scoped && !ops[op] {
		return false
	}
	switch stage {
	case OpStageFailed:
		// An exec's failed state carries the failure its helper reported,
		// which may be any code; exec reads and runs replay it.
		return opFailedCodes[code] || execOps[op]
	case OpStageRefused:
		return !opFailedCodes[code]
	case OpStageTimedOut:
		return code == OpCodeDeadline
	}
	return false
}
