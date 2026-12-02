// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package organic

import (
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"os"
	"testing"
)

type headerBytesVector struct {
	Note       string      `json:"note"`
	Headers    [][2]string `json:"headers_hex"`
	Digest     string      `json:"digest"`
	NeedsBytes bool        `json:"needs_byte_encoding"`
}

// TestReceiptHeaderByteVectors pins the byte-level header encoding shared
// with Python (tests/python/test_response_receipts.py reads the same file):
// UTF-8, invalid UTF-8, control bytes and DEL all have one digest.
func TestReceiptHeaderByteVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/response-receipt-header-bytes-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []headerBytesVector
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, vector := range vectors {
		pairs := make([][2]string, 0, len(vector.Headers))
		header := map[string][]string{}
		for _, pair := range vector.Headers {
			name, errName := hex.DecodeString(pair[0])
			value, errValue := hex.DecodeString(pair[1])
			if errName != nil || errValue != nil {
				t.Fatalf("%s: bad hex", vector.Note)
			}
			pairs = append(pairs, [2]string{string(name), string(value)})
			header[string(name)] = append(header[string(name)], string(value))
		}
		digest := ReceiptHeaderSHA256(pairs)
		if got := hex.EncodeToString(digest[:]); got != vector.Digest {
			t.Errorf("%s: digest %s, want %s", vector.Note, got, vector.Digest)
		}
		if ReceiptHTTPHeaderSHA256(header) != digest {
			t.Errorf("%s: header-map digest differs from pair digest", vector.Note)
		}
		if ReceiptHeadersNeedByteEncoding(header) != vector.NeedsBytes {
			t.Errorf("%s: needs byte encoding = %v", vector.Note, !vector.NeedsBytes)
		}
	}
}

// TestReceiptHeaderCanonicalEqualsLegacyOverASCII: over ASCII the byte
// encoding is exactly the earlier canonical JSON encoding.
func TestReceiptHeaderCanonicalEqualsLegacyOverASCII(t *testing.T) {
	legacy := func(pairs [][2]string) []byte {
		t.Helper()
		generic := make([][]string, len(pairs))
		for i, pair := range pairs {
			generic[i] = []string{pair[0], pair[1]}
		}
		encoded, err := Canonical(generic)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	for b := 0; b < 0x80; b++ {
		pairs := [][2]string{{"content-type", "a" + string(rune(b)) + "z"}}
		if got, want := ReceiptHeaderCanonical(pairs), legacy(pairs); string(got) != string(want) {
			t.Fatalf("byte %#x: %q, legacy %q", b, got, want)
		}
	}
	random := rand.New(rand.NewSource(7))
	for round := 0; round < 2000; round++ {
		pairs := make([][2]string, random.Intn(4))
		for i := range pairs {
			value := make([]byte, random.Intn(24))
			for j := range value {
				value[j] = byte(random.Intn(0x80))
			}
			pairs[i] = [2]string{"set-cookie", string(value)}
		}
		if got, want := ReceiptHeaderCanonical(pairs), legacy(pairs); string(got) != string(want) {
			t.Fatalf("%q: %q, legacy %q", pairs, got, want)
		}
	}
}

// TestReceiptHeaderDigestNeverPlaceholder: every byte value digests, to a
// distinct non-zero digest (bar the whitespace ReceiptHeaderValue folds into
// one space), so no response leaves a zero placeholder.
func TestReceiptHeaderDigestNeverPlaceholder(t *testing.T) {
	seen := map[[32]byte]int{}
	for b := 0; b < 256; b++ {
		if b == '\t' || b == '\n' || b == '\r' {
			continue
		}
		digest := ReceiptHeaderSHA256([][2]string{{"Content-Disposition", "x" + string([]byte{byte(b)}) + "y"}})
		if digest == ([32]byte{}) {
			t.Fatalf("byte %#x: zero digest", b)
		}
		if previous, ok := seen[digest]; ok {
			t.Fatalf("bytes %#x and %#x share a digest", previous, b)
		}
		seen[digest] = b
	}
	if ReceiptHeadersNeedByteEncoding(map[string][]string{"X-Other": {"\xff"}, "Content-Type": {"text/plain"}}) {
		t.Fatal("a non-committed header must not count")
	}
}
