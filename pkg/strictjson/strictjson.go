// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

// Package strictjson reports JSON spellings that encoding/json accepts but a
// strict reader of signed documents should not: duplicate keys (the last one
// silently wins), keys that differ only by letter case (encoding/json matches
// struct fields case-insensitively), explicit null members and non-canonical
// timestamp spellings (lower-case "t"/"z" or a numeric UTC offset instead of
// "Z").
//
// Signatures are computed over the canonical re-encoding of the decoded value,
// so these spellings are malleability, not forgery. Callers therefore start in
// ModeLog (record and accept) and switch to ModeEnforce once every producer is
// known to be clean. The same cases are pinned for the Python validator by the
// shared corpus in testdata/corpus.json.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/misscomputer/mscomputer-miner/pkg/assignment"
	"io"
	"log"
	"regexp"
	"strings"
	"sync/atomic"
)

// Finding kinds; the Python checker uses the same strings.
const (
	KindDuplicateKey      = "duplicate_key"
	KindCaseVariantKey    = "case_variant_key"
	KindTimestampSpelling = "timestamp_spelling"
	// KindNonCanonical: the decoded value does not re-encode to the members
	// that were sent (missing, extra null, re-typed). Go only; it needs the
	// typed value.
	KindNonCanonical = "non_canonical_members"
)

// Mode selects what Check does with findings.
type Mode int32

const (
	// ModeLog records findings and accepts the document (default).
	ModeLog Mode = iota
	// ModeEnforce refuses documents with findings.
	ModeEnforce
	// ModeOff skips the scan.
	ModeOff
)

var mode atomic.Int32 // zero value = ModeLog

// SetMode sets the process-wide mode.
func SetMode(m Mode) { mode.Store(int32(m)) }

// CurrentMode returns the process-wide mode.
func CurrentMode() Mode { return Mode(mode.Load()) }

// ParseMode parses "log", "enforce" or "off".
func ParseMode(s string) (Mode, error) {
	switch s {
	case "log", "":
		return ModeLog, nil
	case "enforce":
		return ModeEnforce, nil
	case "off":
		return ModeOff, nil
	}
	return ModeLog, fmt.Errorf("strict decode mode must be log, enforce or off, not %q", s)
}

// Finding is one non-strict spelling at a JSON path.
type Finding struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
}

// ErrNotStrict is wrapped by Check in ModeEnforce.
var ErrNotStrict = errors.New("document is not strictly encoded")

// Logf is the log sink for ModeLog; replaceable in tests.
var Logf = log.Printf

// Check scans raw under the current mode; decoded, when non-nil, is the value
// the caller already decoded from raw and is compared member-for-member with
// raw through canonical JSON. It returns an error only in ModeEnforce, and
// never for bytes that are not JSON (the caller's own decoder reports those).
func Check(where string, raw []byte, decoded any) error {
	m := CurrentMode()
	if m == ModeOff {
		return nil
	}
	findings, err := Scan(raw)
	if err != nil {
		return nil
	}
	if decoded != nil && !sameMembers(raw, decoded) {
		findings = append(findings, Finding{Kind: KindNonCanonical, Path: "$"})
	}
	if len(findings) == 0 {
		return nil
	}
	if m == ModeEnforce {
		return fmt.Errorf("%w: %s %s at %s", ErrNotStrict, where, findings[0].Kind, findings[0].Path)
	}
	Logf("strict-decode log-only: %s: %d finding(s), first %s at %s", where, len(findings), findings[0].Kind, findings[0].Path)
	return nil
}

// at most this many findings are collected per document.
const maxFindings = 64

var timestampLike = regexp.MustCompile(`(?i)^\d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}(\.\d+)?(z|[+-]\d{2}:\d{2})$`)
var timestampCanonical = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$`)

// Scan returns all findings in raw (up to an internal cap), or an error when
// raw is not a single JSON value.
func Scan(raw []byte) ([]Finding, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	s := scanner{decoder: decoder}
	if err := s.value("$"); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return s.findings, nil
}

type scanner struct {
	decoder  *json.Decoder
	findings []Finding
	depth    int
}

func (s *scanner) add(kind, path string) {
	if len(s.findings) < maxFindings {
		s.findings = append(s.findings, Finding{Kind: kind, Path: path})
	}
}

func (s *scanner) value(path string) error {
	token, err := s.decoder.Token()
	if err != nil {
		return err
	}
	return s.valueFrom(token, path)
}

func (s *scanner) valueFrom(token json.Token, path string) error {
	switch t := token.(type) {
	case json.Delim:
		s.depth++
		if s.depth > 256 {
			return errors.New("nesting too deep")
		}
		defer func() { s.depth-- }()
		if t == '{' {
			return s.object(path)
		}
		if t == '[' {
			return s.array(path)
		}
		return errors.New("unexpected delimiter")
	case string:
		if timestampLike.MatchString(t) && !timestampCanonical.MatchString(t) {
			s.add(KindTimestampSpelling, path)
		}
	}
	return nil
}

func (s *scanner) object(path string) error {
	seen := map[string]bool{}
	folded := map[string]string{}
	for s.decoder.More() {
		token, err := s.decoder.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok {
			return errors.New("object key is not a string")
		}
		child := path + "." + key
		if seen[key] {
			s.add(KindDuplicateKey, child)
		} else if prior, ok := folded[strings.ToLower(key)]; ok && prior != key {
			s.add(KindCaseVariantKey, child)
		}
		seen[key] = true
		if _, ok := folded[strings.ToLower(key)]; !ok {
			folded[strings.ToLower(key)] = key
		}
		if err := s.value(child); err != nil {
			return err
		}
	}
	_, err := s.decoder.Token() // '}'
	return err
}

func (s *scanner) array(path string) error {
	for i := 0; s.decoder.More(); i++ {
		if err := s.value(fmt.Sprintf("%s[%d]", path, i)); err != nil {
			return err
		}
	}
	_, err := s.decoder.Token() // ']'
	return err
}

func sameMembers(raw []byte, decoded any) bool {
	generic := json.NewDecoder(bytes.NewReader(raw))
	generic.UseNumber()
	var members any
	if err := generic.Decode(&members); err != nil {
		return true
	}
	sent, err := assignment.CanonicalJSON(members)
	if err != nil {
		return true
	}
	typed, err := assignment.CanonicalJSON(decoded)
	if err != nil {
		return true
	}
	return bytes.Equal(sent, typed)
}
