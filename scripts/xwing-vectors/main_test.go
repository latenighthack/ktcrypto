package main

import (
	"os"
	"testing"
)

// TestVectors re-checks the checked-in Go vectors: draft KATs, Go seals and negative cases.
func TestVectors(t *testing.T) {
	var v Vectors
	if err := readJSON("testdata/vectors.json", &v); err != nil {
		t.Fatal(err)
	}
	for i, d := range v.DraftKem {
		if err := checkDraftKem(d); err != nil {
			t.Errorf("draft vector %d: %v", i, err)
		}
	}
	for _, k := range v.Keys {
		pk, err := publicKeyBytes(k.Seed)
		if err != nil || string(pk) != string(k.PublicKey) {
			t.Errorf("%s: public key mismatch", k.Name)
		}
	}
	for _, s := range v.GoSealed {
		if err := checkSealed(s); err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
	}
	for _, k := range v.InvalidPublicKeys {
		if _, err := hpkeNewPublicKey(k.PublicKey); err == nil {
			t.Errorf("invalid public key %q accepted", k.Name)
		}
	}
	for _, n := range v.Negatives {
		if _, err := open(n.Seed, n.Enc, n.Info, n.Aad, n.Ciphertext); err == nil {
			t.Errorf("negative %q opened", n.Name)
		}
	}
}

// TestKotlinSealed opens every message ktcrypto sealed on each platform (testdata/kotlin-sealed.json).
func TestKotlinSealed(t *testing.T) {
	if _, err := os.Stat("testdata/kotlin-sealed.json"); err != nil {
		t.Skip("no testdata/kotlin-sealed.json yet")
	}
	var list []SealedVector
	if err := readJSON("testdata/kotlin-sealed.json", &list); err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Fatal("empty kotlin-sealed.json")
	}
	for _, s := range list {
		if err := checkSealed(s); err != nil {
			t.Errorf("%s/%s: %v", s.Origin, s.Name, err)
		}
	}
}
