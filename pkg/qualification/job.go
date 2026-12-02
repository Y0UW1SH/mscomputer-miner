// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package qualification

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Runner refusals. Each is one stable bridge code.
var (
	ErrBusy              = errors.New("qualification_busy")
	ErrIdentity          = errors.New("qualification_identity_mismatch")
	ErrExpired           = errors.New("qualification_challenge_expired")
	ErrReplayed          = errors.New("qualification_challenge_replayed")
	ErrDeadline          = errors.New("qualification_deadline_exceeded")
	ErrMemory            = errors.New("qualification_memory_unavailable")
	ErrFillAbsent        = errors.New("qualification_fill_absent")
	ErrRequestMismatch   = errors.New("qualification_openings_request_mismatch")
	ErrOpeningsExhausted = errors.New("qualification_openings_exhausted")
	ErrOpeningsServed    = errors.New("qualification_openings_served_exhausted")
	ErrPolicy            = errors.New("qualification_policy_refused")
	ErrRateLimited       = errors.New("qualification_rate_limited")
)

// issueSkew is how far in the future a challenge's issued_at may be.
const issueSkew = 30 * time.Second

// DefaultMaxDuration keeps the fill inside the agent's bridge write timeout.
const DefaultMaxDuration = 100 * time.Second

// openingsServedSlack is how many openings beyond the challenge's budget a
// fill serves in total, re-requests included, for retries: one full request.
const openingsServedSlack = MaxOpeningsPerRequest

// MaxOpeningsServed bounds the openings, repeats included, that one fill
// answers, so re-requesting served indices cannot loop. Validators may open
// one index per call; the bound counts openings, not calls.
func MaxOpeningsServed(openings int) int { return openings + openingsServedSlack }

// Server-side policy defaults (PROVISIONAL). An operator may lower them.
const (
	// DefaultMaxFillBlocks is 16 GiB of 16 KiB blocks.
	DefaultMaxFillBlocks = 1 << 20
	// DefaultMaxWindow is the longest challenge window accepted.
	DefaultMaxWindow = MaxWindowSeconds * time.Second
	// DefaultJobsPerValidator jobs per DefaultJobsWindow, per validator.
	DefaultJobsPerValidator = 4
	DefaultJobsWindow       = time.Hour
	// DefaultFirstOpenTimeout frees a committed fill whose validator sends
	// no round-two call in time, so one validator cannot hold the single
	// fill slot for the whole window.
	DefaultFirstOpenTimeout = 30 * time.Second
)

// fillOverheadMiB is reserved beyond the blocks for the tree and the
// process itself when comparing against MemAvailable.
const fillOverheadMiB = 256

// Runner computes one fill at a time, holds it until its challenge expires
// or every opening it allows was served, and signs both rounds. A fill whose
// budget is spent is freed at once (the next challenge is admitted and the
// memory returns to the OS), but its served openings are kept until the
// challenge expires, so a re-request within openingsServedSlack (a resend
// of a call whose answer was lost) is still answered.
type Runner struct {
	Key     ed25519.PrivateKey
	Network string
	NetUID  uint16
	Hotkey  string
	// UID is the miner's configured UID; nil refuses every challenge.
	UID *uint16
	// MaxDuration caps the fill below the challenge expiry; zero means
	// DefaultMaxDuration.
	MaxDuration time.Duration
	// Now and MemAvailableMiB are the clock and /proc/meminfo
	// MemAvailable; nil uses the host's.
	Now             func() time.Time
	MemAvailableMiB func() (int64, error)
	// MaxFillBlocks, MaxWindow and JobsPerValidator (per JobsWindow) are
	// the operator's policy; zero means the PROVISIONAL default.
	MaxFillBlocks    int
	MaxWindow        time.Duration
	JobsPerValidator int
	JobsWindow       time.Duration
	// FirstOpenTimeout is how long a committed fill waits for its first
	// round-two call; zero means DefaultFirstOpenTimeout.
	FirstOpenTimeout time.Duration

	mu   sync.Mutex
	busy bool
	held *heldFill
	// spent is the last fill whose budget was spent: its served openings
	// only, until its challenge expires or the next fill is held.
	spent *heldFill
	seen  map[string]int64
	jobs  map[string][]time.Time
}

func orDefault[T int | time.Duration](value, fallback T) T {
	if value <= 0 {
		return fallback
	}
	return value
}

// rateLimited records one job of validator at now and reports whether it
// exceeds JobsPerValidator in the trailing JobsWindow. Caller holds mu.
func (r *Runner) rateLimited(validator string, now time.Time) bool {
	if r.jobs == nil {
		r.jobs = map[string][]time.Time{}
	}
	window := orDefault(r.JobsWindow, DefaultJobsWindow)
	recent := r.jobs[validator][:0]
	for _, at := range r.jobs[validator] {
		if now.Sub(at) < window {
			recent = append(recent, at)
		}
	}
	if len(recent) >= orDefault(r.JobsPerValidator, DefaultJobsPerValidator) {
		r.jobs[validator] = recent
		return true
	}
	r.jobs[validator] = append(recent, now)
	return false
}

type heldFill struct {
	challenge Challenge
	digest    string
	root      string
	filled    *Filled
	// filledV4 holds a v4 fill instead of filled.
	filledV4 *FilledV4
	served   map[int]bool
	// answered holds each served index's opening (~65 KB each, *Opening or
	// *OpeningV4), kept past the fill's release to answer re-requests of
	// served indices.
	answered map[int]any
	opened   int
	calls    int
	timer    *time.Timer
	idle     *time.Timer
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) memAvailable() (int64, error) {
	if r.MemAvailableMiB != nil {
		return r.MemAvailableMiB()
	}
	return readMemAvailable("/proc/meminfo")
}

// Commit runs round one for callerHotkey (the btauth-verified validator):
// it fills, commits and holds the fill. While a fill runs or is held, every
// other challenge is refused with ErrBusy, never queued.
func (r *Runner) Commit(ctx context.Context, c Challenge, callerHotkey string) (Commitment, error) {
	started, err := r.admit(c, callerHotkey)
	if err != nil {
		return Commitment{}, err
	}
	defer func() {
		r.mu.Lock()
		r.busy = false
		r.mu.Unlock()
	}()
	digest, err := ChallengeSHA256(c)
	if err != nil {
		return Commitment{}, err
	}
	nonce, _ := hex.DecodeString(c.Nonce)
	limit := r.MaxDuration
	if limit <= 0 {
		limit = DefaultMaxDuration
	}
	deadline := time.Unix(c.ExpiresAtUnix, 0)
	if capped := started.Add(limit); capped.Before(deadline) {
		deadline = capped
	}
	fillCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	held := &heldFill{challenge: c, digest: digest, served: map[int]bool{}, answered: map[int]any{}}
	var root [32]byte
	if c.Version() == FillVersionV4 {
		held.filledV4, err = ComputeFillV4(fillCtx, nonce, c.Fill)
		if err == nil {
			root = held.filledV4.Root()
		}
	} else {
		held.filled, err = ComputeFill(fillCtx, nonce, c.Fill)
		if err == nil {
			root = held.filled.Root()
		}
	}
	if err != nil {
		// Return the abandoned buffers now, or the next admission could see
		// a low MemAvailable and refuse.
		go debug.FreeOSMemory()
		return Commitment{}, ErrDeadline
	}
	commitment := Commitment{
		Schema: CommitmentSchema, ChallengeSHA256: digest, ChallengeID: c.ChallengeID, Network: c.Network, NetUID: c.NetUID,
		ValidatorHotkey: c.ValidatorHotkey, MinerHotkey: c.MinerHotkey, ServicePublicKey: signerKey(r.Key),
		Root: hexString(root), Blocks: c.Fill.Blocks(),
		FillElapsedMS: min(max(r.now().Sub(started).Milliseconds(), 0), maxElapsedMS),
	}
	if err := SignCommitment(&commitment, r.Key); err != nil {
		return Commitment{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	held.root = commitment.Root
	held.timer = time.AfterFunc(time.Until(time.Unix(c.ExpiresAtUnix, 0)), func() { r.release(held) })
	held.idle = time.AfterFunc(orDefault(r.FirstOpenTimeout, DefaultFirstOpenTimeout), func() { r.releaseUnopened(held) })
	r.held = held
	r.spent = nil
	return commitment, nil
}

// admit takes the single fill slot after every refusal that needs no work.
func (r *Runner) admit(c Challenge, callerHotkey string) (time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.busy || r.held != nil {
		return time.Time{}, ErrBusy
	}
	if err := c.Validate(); err != nil {
		return time.Time{}, err
	}
	if r.UID == nil || c.ValidatorHotkey != callerHotkey || c.MinerHotkey != r.Hotkey || c.MinerUID != *r.UID ||
		c.Network != r.Network || c.NetUID != r.NetUID {
		return time.Time{}, ErrIdentity
	}
	started := r.now()
	if started.Before(time.Unix(c.IssuedAtUnix, 0).Add(-issueSkew)) || !started.Before(time.Unix(c.ExpiresAtUnix, 0)) {
		return time.Time{}, ErrExpired
	}
	if r.seen == nil {
		r.seen = map[string]int64{}
	}
	for id, expires := range r.seen {
		if expires < started.Unix() {
			delete(r.seen, id)
		}
	}
	if _, replayed := r.seen[c.ChallengeID]; replayed {
		return time.Time{}, ErrReplayed
	}
	if c.FillBytes() > int64(orDefault(r.MaxFillBlocks, DefaultMaxFillBlocks))*BlockSize ||
		time.Duration(c.ExpiresAtUnix-c.IssuedAtUnix)*time.Second > orDefault(r.MaxWindow, DefaultMaxWindow) {
		return time.Time{}, ErrPolicy
	}
	needMiB := (c.FillBytes()+(1<<20)-1)>>20 + fillOverheadMiB
	if c.Version() == FillVersionV4 {
		// The v4 tree: 32-byte leaves plus the levels above, per 4 KiB.
		needMiB += (int64(c.Fill.Blocks())*64 + (1 << 20) - 1) >> 20
	}
	if available, err := r.memAvailable(); err != nil || needMiB > available {
		return time.Time{}, ErrMemory
	}
	if r.rateLimited(c.ValidatorHotkey, started) {
		return time.Time{}, ErrRateLimited
	}
	r.seen[c.ChallengeID] = c.ExpiresAtUnix
	r.busy = true
	return started, nil
}

// release frees held if it is still the held fill.
func (r *Runner) release(held *heldFill) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.spent == held {
		r.spent = nil
	}
	r.releaseLocked(held)
}

// spendLocked frees held's fill now that its budget is spent and keeps its
// served openings, as r.spent, until its expiry timer fires.
func (r *Runner) spendLocked(held *heldFill) {
	if r.held != held || held == nil {
		return
	}
	held.idle.Stop()
	held.filled, held.filledV4 = nil, nil
	r.held = nil
	r.spent = held
	go debug.FreeOSMemory()
}

// releaseUnopened frees held if no round-two call reached it.
func (r *Runner) releaseUnopened(held *heldFill) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if held.calls == 0 {
		r.releaseLocked(held)
	}
}

func (r *Runner) releaseLocked(held *heldFill) {
	if r.held != held || held == nil {
		return
	}
	held.timer.Stop()
	held.idle.Stop()
	held.filled, held.filledV4 = nil, nil
	r.held = nil
	go debug.FreeOSMemory()
}

// Held reports whether a fill is held for challengeID.
func (r *Runner) Held(challengeID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.held != nil && r.held.challenge.ChallengeID == challengeID
}

// Open runs round two: the openings of the requested indices of the held
// fill, for its validator only, until the challenge expires. Indices count
// against the challenge's openings budget once each; the fill is freed
// when the budget is spent, but the served openings stay until the
// challenge expires (or the next fill is held), so resends of served
// indices within openingsServedSlack are still answered.
func (r *Runner) Open(request OpeningsRequest, callerHotkey string) (Openings, error) {
	answer, err := r.Answer(request, callerHotkey)
	if err != nil {
		return Openings{}, err
	}
	openings, ok := answer.(Openings)
	if !ok {
		return Openings{}, ErrRequestMismatch
	}
	return openings, nil
}

func (h *heldFill) hasFill() bool { return h.filled != nil || h.filledV4 != nil }

// Answer is Open for either fill version: an Openings for a v2-fill
// challenge, an OpeningsV2 for a v4 one.
func (r *Runner) Answer(request OpeningsRequest, callerHotkey string) (any, error) {
	if err := request.Validate(); err != nil {
		return Openings{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	held := r.held
	if held == nil || held.challenge.ChallengeID != request.ChallengeID {
		held = r.spent
	}
	if held == nil || held.challenge.ChallengeID != request.ChallengeID {
		return Openings{}, ErrFillAbsent
	}
	if held.challenge.ValidatorHotkey != callerHotkey {
		return Openings{}, ErrIdentity
	}
	held.calls++
	if !r.now().Before(time.Unix(held.challenge.ExpiresAtUnix, 0)) {
		if r.spent == held {
			r.spent = nil
		}
		// A no-op for a spent fill (no longer r.held); frees a held one.
		r.releaseLocked(held)
		return Openings{}, ErrFillAbsent
	}
	if held.opened+len(request.Indices) > MaxOpeningsServed(held.challenge.Openings) {
		return Openings{}, ErrOpeningsServed
	}
	held.opened += len(request.Indices)
	if request.ChallengeSHA256 != held.digest || request.Root != held.root {
		return Openings{}, ErrRequestMismatch
	}
	fresh := 0
	for _, index := range request.Indices {
		if index >= held.challenge.Fill.Blocks() {
			return Openings{}, ErrRequestMismatch
		}
		if !held.served[index] {
			fresh++
		}
	}
	if !held.hasFill() && fresh > 0 {
		// Spent: only served indices can still be answered.
		return Openings{}, ErrFillAbsent
	}
	if len(held.served)+fresh > held.challenge.Openings {
		return Openings{}, ErrOpeningsExhausted
	}
	requestDigest, err := RequestSHA256(request)
	if err != nil {
		return Openings{}, err
	}
	var answer any
	if held.challenge.Version() == FillVersionV4 {
		v4 := OpeningsV2{
			Schema: OpeningsSchemaV2, ChallengeSHA256: held.digest, ChallengeID: held.challenge.ChallengeID,
			ServicePublicKey: signerKey(r.Key), Root: held.root, RequestSHA256: requestDigest,
		}
		for _, index := range request.Indices {
			opening, ok := held.answered[index].(*OpeningV4)
			if !ok {
				fresh := held.filledV4.Open(index)
				opening = &fresh
			}
			v4.Openings = append(v4.Openings, *opening)
		}
		if err := SignOpeningsV2(&v4, r.Key); err != nil {
			return Openings{}, err
		}
		for i, index := range request.Indices {
			held.answered[index] = &v4.Openings[i]
		}
		answer = v4
	} else {
		v2 := Openings{
			Schema: OpeningsSchema, ChallengeSHA256: held.digest, ChallengeID: held.challenge.ChallengeID,
			ServicePublicKey: signerKey(r.Key), Root: held.root, RequestSHA256: requestDigest,
		}
		for _, index := range request.Indices {
			opening, ok := held.answered[index].(*Opening)
			if !ok {
				fresh := held.filled.Open(index)
				opening = &fresh
			}
			v2.Openings = append(v2.Openings, *opening)
		}
		if err := SignOpenings(&v2, r.Key); err != nil {
			return Openings{}, err
		}
		for i, index := range request.Indices {
			held.answered[index] = &v2.Openings[i]
		}
		answer = v2
	}
	for _, index := range request.Indices {
		held.served[index] = true
	}
	if held.hasFill() && len(held.served) == held.challenge.Openings {
		r.spendLocked(held)
	}
	return answer, nil
}

func readMemAvailable(name string) (int64, error) {
	file, err := os.Open(name)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 3 && fields[0] == "MemAvailable:" && fields[2] == "kB" {
			value, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return 0, err
			}
			return value / 1024, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("meminfo lacks MemAvailable")
}
