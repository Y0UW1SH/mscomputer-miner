// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package strictjson

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
)

type corpus struct {
	Cases []struct {
		Name     string     `json:"name"`
		Raw      string     `json:"raw"`
		Findings [][]string `json:"findings"`
	} `json:"cases"`
}

func TestSharedCorpus(t *testing.T) {
	data, err := os.ReadFile("testdata/corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Cases) < 10 {
		t.Fatalf("corpus too small: %d", len(c.Cases))
	}
	for _, tc := range c.Cases {
		got, err := Scan([]byte(tc.Raw))
		if err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		if len(got) != len(tc.Findings) {
			t.Fatalf("%s: got %v want %v", tc.Name, got, tc.Findings)
		}
		for i, f := range got {
			if f.Kind != tc.Findings[i][0] || f.Path != tc.Findings[i][1] {
				t.Fatalf("%s: finding %d = %v want %v", tc.Name, i, f, tc.Findings[i])
			}
		}
	}
}

func TestModes(t *testing.T) {
	defer SetMode(ModeLog)
	var logged int
	prior := Logf
	Logf = func(string, ...any) { logged++ }
	defer func() { Logf = prior }()
	dup := []byte(`{"a":1,"a":2}`)

	if CurrentMode() != ModeLog {
		t.Fatal("default mode must be log-only")
	}
	if err := Check("test", dup, nil); err != nil || logged != 1 {
		t.Fatalf("log mode: err=%v logged=%d", err, logged)
	}
	SetMode(ModeEnforce)
	if err := Check("test", dup, nil); !errors.Is(err, ErrNotStrict) {
		t.Fatalf("enforce mode: %v", err)
	}
	if err := Check("test", []byte(`{"a":1}`), nil); err != nil {
		t.Fatalf("clean doc refused: %v", err)
	}
	if err := Check("test", []byte(`{not json`), nil); err != nil {
		t.Fatalf("non-JSON must be left to the caller's decoder: %v", err)
	}
	SetMode(ModeOff)
	if err := Check("test", dup, nil); err != nil || logged != 1 {
		t.Fatalf("off mode: err=%v logged=%d", err, logged)
	}
	for in, want := range map[string]Mode{"": ModeLog, "log": ModeLog, "enforce": ModeEnforce, "off": ModeOff} {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Fatalf("ParseMode(%q)=%v,%v", in, got, err)
		}
	}
	if _, err := ParseMode("strict"); err == nil {
		t.Fatal("ParseMode accepted junk")
	}
}

func TestDecodedValueMustReencodeToTheSentMembers(t *testing.T) {
	defer SetMode(ModeLog)
	SetMode(ModeEnforce)
	type doc struct {
		A string  `json:"a"`
		B *string `json:"b"`
		C string  `json:"c,omitempty"`
	}
	for raw, ok := range map[string]bool{
		`{"a":"x","b":null}`:          true, // null is the canonical form of b
		`{"a":"x","b":"y","c":"z"}`:   true,
		`{"a":"x"}`:                   false, // b missing
		`{"a":"x","b":null,"c":null}`: false, // c dropped on re-encode
		`{"A":"x","b":null}`:          false, // case-folded field match
	} {
		var d doc
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatal(err)
		}
		err := Check("test", []byte(raw), &d)
		if (err == nil) != ok {
			t.Fatalf("%s: err=%v want ok=%v", raw, err, ok)
		}
	}
}
