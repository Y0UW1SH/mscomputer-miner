// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package organic

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

// identityForgery is a signature that verifies for every message under the
// identity public key with a cofactorless verifier: R = identity, S = 0.
func identityForgery() (ed25519.PublicKey, []byte) {
	key := make([]byte, ed25519.PublicKeySize)
	key[0] = 1
	signature := make([]byte, ed25519.SignatureSize)
	signature[0] = 1
	return key, signature
}

func TestTrustedEd25519PublicKeyRejectsEverySmallOrderEncoding(t *testing.T) {
	for _, bad := range smallOrderEd25519Encodings {
		for _, sign := range []byte{0, 0x80} {
			key := bad
			key[31] |= sign
			if TrustedEd25519PublicKey(key[:]) {
				t.Fatalf("small-order key %x accepted", key)
			}
		}
	}
	for _, short := range [][]byte{nil, make([]byte, 31), make([]byte, 33)} {
		if TrustedEd25519PublicKey(short) {
			t.Fatalf("%d-byte key accepted", len(short))
		}
	}
	if !TrustedEd25519PublicKey(vectorKey().Public().(ed25519.PublicKey)) {
		t.Fatal("honest key rejected")
	}
}

func TestIdentityKeyForgeryIsRejectedAtReceiptEntryPoints(t *testing.T) {
	key, forged := identityForgery()
	if !ed25519.Verify(key, []byte("any message"), forged) {
		t.Fatal("precondition: the stdlib verifier accepts the identity forgery")
	}
	batch := signedBatch(t, vectorKey(), 1, zeroBatchDigest, [][32]byte{{1}})
	batch.MinerServiceKey = hex.EncodeToString(key)
	batch.SignatureHex = hex.EncodeToString(forged)
	if err := VerifyResponseReceiptBatch(batch, key); err == nil {
		t.Fatal("receipt batch under the identity key accepted a forged signature")
	}
	if err := VerifyReceiptPull(EdgeRuntimeRequest{}, hex.EncodeToString(forged), key); err == nil {
		t.Fatal("receipt pull under the identity key accepted")
	}
}
