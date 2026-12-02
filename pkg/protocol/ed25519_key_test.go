// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package protocol

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

func identityForgery() (ed25519.PublicKey, string) {
	key := make([]byte, ed25519.PublicKeySize)
	key[0] = 1
	signature := make([]byte, ed25519.SignatureSize)
	signature[0] = 1
	return key, hex.EncodeToString(signature)
}

func TestSmallOrderKeysAreRejectedAtBindingAndSignerEntryPoints(t *testing.T) {
	key, forged := identityForgery()
	if err := VerifyDomainDocument(SandboxOpRequestSigningDomain, map[string]string{"a": "b"}, forged, key); err == nil {
		t.Fatal("domain document under the identity key accepted a forged signature")
	}
	if err := verifyV4Signature(TicketV4{}, forged, key); err == nil {
		t.Fatal("deployment.v4 document under the identity key accepted a forged signature")
	}
	if _, err := hexEd25519Key(hex.EncodeToString(key)); err == nil {
		t.Fatal("direct-file bound key accepted the identity key")
	}
	pin := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	honest := hex.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
	binding := SubnetBinding{
		Network: "test", ValidatorHotkey: "validator", MinerHotkey: "miner", MinerAxonURL: "https://8.8.8.8:8091",
		MinerTransport: "https", MinerTLSCertificateSHA256: &pin, ChainBlock: 1, ExpiresAtBlock: 2,
		ValidatorServicePublicKey: honest, MinerServicePublicKey: honest,
	}
	if err := ValidateSubnetBinding(&binding); err != nil {
		t.Fatalf("honest binding rejected: %v", err)
	}
	binding.MinerServicePublicKey = hex.EncodeToString(key)
	if err := ValidateSubnetBinding(&binding); err == nil {
		t.Fatal("binding with an identity miner service key accepted")
	}
}
