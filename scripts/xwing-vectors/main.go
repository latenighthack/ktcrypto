// Command xwing-vectors produces and checks the X-Wing / HPKE interoperability vectors for ktcrypto.
//
// The reference implementation is Go's crypto/hpke with hpke.MLKEM768X25519() (X-Wing, HPKE KEM id
// 0x647a), hpke.HKDFSHA256() and hpke.AES256GCM(). Run it with GOTOOLCHAIN=go1.26.12.
//
//	go run . generate            # writes testdata/vectors.json (Go-made keys, seals and negative cases)
//	go run . verify FILE...      # opens ktcrypto-sealed messages with Go; exits 1 on any failure
//	go run . collect -out testdata/kotlin-sealed.json FILE...   # verify, then merge into a JSON file
//	go run . kotlin -out PATH    # writes the Kotlin commonTest vectors from testdata/*.json
//
// verify and collect accept JSON files (a list of sealed vectors) and any text file (test logs, JUnit
// XML reports) containing lines printed by ktcrypto's HpkeSealSampleTest:
//
//	XWING-HPKE-SEALED origin=JVM name=... seed=HEX info=HEX aad=HEX plaintext=HEX enc=HEX ciphertext=HEX
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"sort"
	"strings"
)

// XWingDraft is the X-Wing specification these vectors pin. Go 1.26 implements the same construction
// (seed expansion with SHAKE256 to d ‖ z ‖ sk_X, combiner SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label)).
const XWingDraft = "draft-connolly-cfrg-xwing-kem-11"

const (
	kemID  = 0x647a
	kdfID  = 0x0001
	aeadID = 0x0002

	seedSize       = 32
	publicKeySize  = 1216
	ciphertextSize = 1120
)

var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c} // `\./` ‖ `/^\`

// Hex is a byte string that marshals to lowercase hex in JSON.
type Hex []byte

func (h Hex) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(h)) }
func (h *Hex) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return err
	}
	*h = b
	return nil
}

// KeyVector is an X-Wing key pair from a fixed 32-byte seed.
type KeyVector struct {
	Name      string `json:"name"`
	Seed      Hex    `json:"seed"`
	PublicKey Hex    `json:"publicKey"`
}

// DraftKemVector is one of the X-Wing draft's Appendix C test vectors.
type DraftKemVector struct {
	Seed         Hex `json:"seed"`
	PublicKey    Hex `json:"pk"`
	Eseed        Hex `json:"eseed"`
	Ciphertext   Hex `json:"ct"`
	SharedSecret Hex `json:"ss"`
}

// HpkePqVector is an X-Wing entry from draft-ietf-hpke-pq's test vectors (as shipped in Go's
// crypto/hpke testdata). Their AEAD is ChaCha20-Poly1305, so ktcrypto checks the KEM and, where the KDF
// is HKDF-SHA256, the key schedule.
type HpkePqVector struct {
	KdfID        int `json:"kdfId"`
	AeadID       int `json:"aeadId"`
	Info         Hex `json:"info"`
	Seed         Hex `json:"skRm"`
	PublicKey    Hex `json:"pkRm"`
	Enc          Hex `json:"enc"`
	SharedSecret Hex `json:"sharedSecret"`
	Key          Hex `json:"key"`
	BaseNonce    Hex `json:"baseNonce"`
}

// SealedVector is a single-shot HPKE base-mode message to the key with Seed.
type SealedVector struct {
	Name       string `json:"name"`
	Origin     string `json:"origin"`
	Seed       Hex    `json:"seed"`
	Info       Hex    `json:"info"`
	Aad        Hex    `json:"aad"`
	Plaintext  Hex    `json:"plaintext"`
	Enc        Hex    `json:"enc"`
	Ciphertext Hex    `json:"ciphertext"`
}

// NegativeVector must fail to open.
type NegativeVector struct {
	Name       string `json:"name"`
	Seed       Hex    `json:"seed"`
	Info       Hex    `json:"info"`
	Aad        Hex    `json:"aad"`
	Enc        Hex    `json:"enc"`
	Ciphertext Hex    `json:"ciphertext"`
}

// Vectors is testdata/vectors.json.
type Vectors struct {
	Comment   string           `json:"comment"`
	XWing     string           `json:"xwing"`
	Suite     string           `json:"suite"`
	Go        string           `json:"go"`
	Keys      []KeyVector      `json:"keys"`
	DraftKem  []DraftKemVector `json:"draftKem"`
	HpkePq    []HpkePqVector   `json:"hpkePq"`
	GoSealed  []SealedVector   `json:"goSealed"`
	Negatives []NegativeVector `json:"negatives"`
	// InvalidPublicKeys are 1216-byte strings that Go's MLKEM768X25519().NewPublicKey rejects.
	InvalidPublicKeys []KeyVector `json:"invalidPublicKeys"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "generate":
		err = cmdGenerate(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "collect":
		err = cmdCollect(os.Args[2:])
	case "kotlin":
		err = cmdKotlin(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: xwing-vectors generate|verify|collect|kotlin [flags] [files]")
	os.Exit(2)
}

// --- HPKE through crypto/hpke ---------------------------------------------------------------------

func privateKey(seed []byte) (hpke.PrivateKey, error) {
	return hpke.MLKEM768X25519().NewPrivateKey(seed)
}

func publicKeyBytes(seed []byte) ([]byte, error) {
	k, err := privateKey(seed)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

func seal(seed, info, aad, plaintext []byte) (enc, ct []byte, err error) {
	sk, err := privateKey(seed)
	if err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(sk.PublicKey(), hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, nil, err
	}
	ct, err = sender.Seal(aad, plaintext)
	return enc, ct, err
}

func open(seed, enc, info, aad, ct []byte) ([]byte, error) {
	sk, err := privateKey(seed)
	if err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, err
	}
	return r.Open(aad, ct)
}

// --- X-Wing composed from crypto/mlkem, crypto/ecdh and crypto/sha3 (for the draft KATs) ----------

type expanded struct {
	dk  *mlkem.DecapsulationKey768
	skX *ecdh.PrivateKey
}

func expand(seed []byte) (*expanded, error) {
	s := sha3.NewSHAKE256()
	s.Write(seed)
	out := make([]byte, 96)
	s.Read(out)
	dk, err := mlkem.NewDecapsulationKey768(out[:64])
	if err != nil {
		return nil, err
	}
	skX, err := ecdh.X25519().NewPrivateKey(out[64:96])
	if err != nil {
		return nil, err
	}
	return &expanded{dk, skX}, nil
}

func (e *expanded) publicKey() []byte {
	return append(e.dk.EncapsulationKey().Bytes(), e.skX.PublicKey().Bytes()...)
}

func combiner(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write(xwingLabel)
	return h.Sum(nil)
}

func encapsulateDerand(pk, eseed []byte) (ss, ct []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(pk[:1184])
	if err != nil {
		return nil, nil, err
	}
	ssM, ctM, err := mlkemtest.Encapsulate768(ek, eseed[:32])
	if err != nil {
		return nil, nil, err
	}
	ekX, err := ecdh.X25519().NewPrivateKey(eseed[32:64])
	if err != nil {
		return nil, nil, err
	}
	pkX, err := ecdh.X25519().NewPublicKey(pk[1184:])
	if err != nil {
		return nil, nil, err
	}
	ssX, err := ekX.ECDH(pkX)
	if err != nil {
		return nil, nil, err
	}
	ctX := ekX.PublicKey().Bytes()
	return combiner(ssM, ssX, ctX, pk[1184:]), append(ctM, ctX...), nil
}

func decapsulate(seed, ct []byte) ([]byte, error) {
	e, err := expand(seed)
	if err != nil {
		return nil, err
	}
	ssM, err := e.dk.Decapsulate(ct[:1088])
	if err != nil {
		return nil, err
	}
	ctX, err := ecdh.X25519().NewPublicKey(ct[1088:])
	if err != nil {
		return nil, err
	}
	ssX, err := e.skX.ECDH(ctX)
	if err != nil {
		return nil, err
	}
	return combiner(ssM, ssX, ct[1088:], e.skX.PublicKey().Bytes()), nil
}

// --- An independent RFC 9180 base-mode key schedule (HKDF-SHA256), to craft vectors Go won't seal --

func suiteID(aead uint16) []byte {
	s := []byte("HPKE")
	s = binary.BigEndian.AppendUint16(s, kemID)
	s = binary.BigEndian.AppendUint16(s, kdfID)
	return binary.BigEndian.AppendUint16(s, aead)
}

func labeledExtract(sid, salt []byte, label string, ikm []byte) []byte {
	in := append([]byte("HPKE-v1"), sid...)
	in = append(in, label...)
	in = append(in, ikm...)
	prk, err := hkdf.Extract(sha256.New, in, salt)
	if err != nil {
		panic(err)
	}
	return prk
}

func labeledExpand(sid, prk []byte, label string, info []byte, length int) []byte {
	in := binary.BigEndian.AppendUint16(nil, uint16(length))
	in = append(in, "HPKE-v1"...)
	in = append(in, sid...)
	in = append(in, label...)
	in = append(in, info...)
	out, err := hkdf.Expand(sha256.New, prk, string(in), length)
	if err != nil {
		panic(err)
	}
	return out
}

func keySchedule(aead uint16, sharedSecret, info []byte, keySize int) (key, baseNonce []byte) {
	sid := suiteID(aead)
	ctx := []byte{0}
	ctx = append(ctx, labeledExtract(sid, nil, "psk_id_hash", nil)...)
	ctx = append(ctx, labeledExtract(sid, nil, "info_hash", info)...)
	secret := labeledExtract(sid, sharedSecret, "secret", nil)
	return labeledExpand(sid, secret, "key", ctx, keySize), labeledExpand(sid, secret, "base_nonce", ctx, 12)
}

func aesGcmSeal(key, nonce, aad, plaintext []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return g.Seal(nil, nonce, plaintext, aad)
}

// lowOrderU lists the X25519 u-coordinates (255-bit, little-endian) whose shared secret is all-zero
// for every private key: 0, 1, p-1, the two points of order 8, and the non-canonical p and p+1.
func lowOrderU() map[string][]byte {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	le := func(n *big.Int) []byte {
		b := n.FillBytes(make([]byte, 32))
		for i, j := 0, 31; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return b
	}
	order8a, _ := new(big.Int).SetString("325606250916557431795983626356110631294008115727848805560023387167927233504", 10)
	order8b, _ := new(big.Int).SetString("39382357235489614581723060781553021112529911719440698176882885853963445705823", 10)
	return map[string][]byte{
		"u=0":       le(big.NewInt(0)),
		"u=1":       le(big.NewInt(1)),
		"u=p-1":     le(new(big.Int).Sub(p, big.NewInt(1))),
		"u=order8a": le(order8a),
		"u=order8b": le(order8b),
		"u=p":       le(p),
		"u=p+1":     le(new(big.Int).Add(p, big.NewInt(1))),
	}
}

// --- generate --------------------------------------------------------------------------------------

func patterned(n int, mul, add byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)*mul + add
	}
	return b
}

func cmdGenerate(args []string) error {
	fs := flag.NewFlagSet("generate", flag.ExitOnError)
	out := fs.String("out", "testdata/vectors.json", "output path")
	fs.Parse(args)

	v := Vectors{
		Comment: "Generated by scripts/xwing-vectors (go run . generate). Seals and negative cases are " +
			"randomized: regenerating changes them. Check the file in once; do not regenerate casually.",
		XWing: XWingDraft,
		Suite: "HPKE RFC 9180 base mode, KEM 0x647a (X-Wing / MLKEM768-X25519), KDF 0x0001 HKDF-SHA256, AEAD 0x0002 AES-256-GCM",
		Go:    "go1.26.12 crypto/hpke",
	}

	// Draft Appendix C KATs, checked against Go's ML-KEM, X25519 and SHA-3.
	if err := readJSON("testdata/draft-connolly-cfrg-xwing-kem-11.json", &v.DraftKem); err != nil {
		return err
	}
	for i, d := range v.DraftKem {
		if err := checkDraftKem(d); err != nil {
			return fmt.Errorf("draft vector %d: %w", i, err)
		}
	}

	// draft-ietf-hpke-pq X-Wing vectors (from Go's crypto/hpke testdata).
	var raw []map[string]any
	if err := readJSON("testdata/draft-ietf-hpke-pq-xwing.json", &raw); err != nil {
		return err
	}
	for i, r := range raw {
		h := func(k string) Hex { b, _ := hex.DecodeString(r[k].(string)); return b }
		pv := HpkePqVector{
			KdfID: int(r["kdf_id"].(float64)), AeadID: int(r["aead_id"].(float64)),
			Info: h("info"), Seed: h("skRm"), PublicKey: h("pkRm"), Enc: h("enc"),
			SharedSecret: h("shared_secret"), Key: h("key"), BaseNonce: h("base_nonce"),
		}
		pk, err := publicKeyBytes(pv.Seed)
		if err != nil || !bytes.Equal(pk, pv.PublicKey) {
			return fmt.Errorf("hpke-pq vector %d: public key mismatch", i)
		}
		ss, err := decapsulate(pv.Seed, pv.Enc)
		if err != nil || !bytes.Equal(ss, pv.SharedSecret) {
			return fmt.Errorf("hpke-pq vector %d: shared secret mismatch", i)
		}
		if pv.KdfID == kdfID {
			key, nonce := keySchedule(uint16(pv.AeadID), ss, pv.Info, len(pv.Key))
			if !bytes.Equal(key, pv.Key) || !bytes.Equal(nonce, pv.BaseNonce) {
				return fmt.Errorf("hpke-pq vector %d: key schedule mismatch", i)
			}
		}
		v.HpkePq = append(v.HpkePq, pv)
	}

	// Key pairs from fixed seeds.
	seeds := []struct {
		name string
		seed []byte
	}{
		{"zero seed", make([]byte, 32)},
		{"seed 00..1f", patterned(32, 1, 0)},
		{"seed ff*32", bytes.Repeat([]byte{0xff}, 32)},
		{"seed sha256(ktcrypto x-wing recipient)", sum256("ktcrypto x-wing recipient")},
	}
	for i, d := range v.DraftKem {
		seeds = append(seeds, struct {
			name string
			seed []byte
		}{fmt.Sprintf("draft-11 appendix C seed %d", i+1), d.Seed})
	}
	for _, s := range seeds {
		pk, err := publicKeyBytes(s.seed)
		if err != nil {
			return err
		}
		e, err := expand(s.seed)
		if err != nil {
			return err
		}
		if !bytes.Equal(pk, e.publicKey()) {
			return fmt.Errorf("%s: crypto/hpke and composed public keys differ", s.name)
		}
		v.Keys = append(v.Keys, KeyVector{s.name, s.seed, pk})
	}

	// Go-sealed messages.
	recipient := v.Keys[3].Seed
	utf8 := []byte("Slowpost ✉️ — «letters» 手紙")
	cases := []struct {
		name                  string
		seed, info, aad, text []byte
	}{
		{"empty info, aad and plaintext", recipient, nil, nil, nil},
		{"short ascii", recipient, []byte("slowpost hpke test"), []byte("aad"), []byte("hello")},
		{"one byte plaintext, aad only", recipient, nil, []byte{0x00}, []byte{0x42}},
		{"utf-8 plaintext, info only", recipient, []byte("info"), nil, utf8},
		{"binary info 0..255, 1000-byte aad, 4096-byte plaintext", recipient, patterned(256, 1, 0), patterned(1000, 7, 3), patterned(4096, 13, 5)},
		{"block-sized plaintext (16 bytes)", recipient, []byte("i"), []byte("a"), patterned(16, 1, 0x30)},
		{"zero-seed recipient", v.Keys[0].Seed, []byte("zero"), []byte("seed"), []byte("to the zero seed")},
		{"draft seed 1 recipient", v.Keys[4].Seed, []byte("draft"), nil, []byte("to the draft seed")},
	}
	for _, c := range cases {
		enc, ct, err := seal(c.seed, c.info, c.aad, c.text)
		if err != nil {
			return err
		}
		v.GoSealed = append(v.GoSealed, SealedVector{c.name, "Go", c.seed, c.info, c.aad, c.text, enc, ct})
	}

	// Negative cases, built from the "short ascii" message.
	base := v.GoSealed[1]
	flip := func(b []byte, i int) []byte { c := bytes.Clone(b); c[(i+len(c))%len(c)] ^= 0x01; return c }
	neg := func(name string, seed, info, aad, enc, ct []byte) {
		v.Negatives = append(v.Negatives, NegativeVector{name, seed, info, aad, enc, ct})
	}
	neg("tampered enc: first ML-KEM ciphertext byte", base.Seed, base.Info, base.Aad, flip(base.Enc, 0), base.Ciphertext)
	neg("tampered enc: last ML-KEM ciphertext byte", base.Seed, base.Info, base.Aad, flip(base.Enc, 1087), base.Ciphertext)
	neg("tampered enc: first X25519 byte", base.Seed, base.Info, base.Aad, flip(base.Enc, 1088), base.Ciphertext)
	neg("tampered enc: last X25519 byte", base.Seed, base.Info, base.Aad, flip(base.Enc, -1), base.Ciphertext)
	neg("truncated enc (1119 bytes)", base.Seed, base.Info, base.Aad, base.Enc[:1119], base.Ciphertext)
	neg("extended enc (1121 bytes)", base.Seed, base.Info, base.Aad, append(bytes.Clone(base.Enc), 0), base.Ciphertext)
	neg("empty enc", base.Seed, base.Info, base.Aad, nil, base.Ciphertext)
	neg("tampered ciphertext: first byte", base.Seed, base.Info, base.Aad, base.Enc, flip(base.Ciphertext, 0))
	neg("tampered ciphertext: last tag byte", base.Seed, base.Info, base.Aad, base.Enc, flip(base.Ciphertext, -1))
	neg("truncated ciphertext (tag cut by 1)", base.Seed, base.Info, base.Aad, base.Enc, base.Ciphertext[:len(base.Ciphertext)-1])
	neg("ciphertext shorter than the tag (15 bytes)", base.Seed, base.Info, base.Aad, base.Enc, base.Ciphertext[:15])
	neg("empty ciphertext", base.Seed, base.Info, base.Aad, base.Enc, nil)
	neg("ciphertext with an extra byte", base.Seed, base.Info, base.Aad, base.Enc, append(bytes.Clone(base.Ciphertext), 0))
	neg("wrong info", base.Seed, []byte("slowpost hpke tesT"), base.Aad, base.Enc, base.Ciphertext)
	neg("empty info instead of info", base.Seed, nil, base.Aad, base.Enc, base.Ciphertext)
	neg("wrong aad", base.Seed, base.Info, []byte("aaD"), base.Enc, base.Ciphertext)
	neg("empty aad instead of aad", base.Seed, base.Info, nil, base.Enc, base.Ciphertext)
	neg("info and aad swapped", base.Seed, base.Aad, base.Info, base.Enc, base.Ciphertext)
	neg("wrong recipient", v.Keys[0].Seed, base.Info, base.Aad, base.Enc, base.Ciphertext)
	empty := v.GoSealed[0]
	neg("empty message: non-empty aad", empty.Seed, empty.Info, []byte{0}, empty.Enc, empty.Ciphertext)
	neg("empty message: non-empty info", empty.Seed, []byte{0}, empty.Aad, empty.Enc, empty.Ciphertext)

	// Low-order X25519 ciphertexts. Go rejects these during decapsulation (all-zero X25519 output), so
	// these messages are well-formed for X-Wing's combiner with ss_X = 0 and still must not open.
	rk, err := expand(recipient)
	if err != nil {
		return err
	}
	pk := rk.publicKey()
	ek, _ := mlkem.NewEncapsulationKey768(pk[:1184])
	names := make([]string, 0)
	lows := lowOrderU()
	for n := range lows {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		ctX := lows[n]
		ssM, ctM := ek.Encapsulate()
		ss := combiner(ssM, make([]byte, 32), ctX, pk[1184:])
		key, nonce := keySchedule(aeadID, ss, base.Info, 32)
		ct := aesGcmSeal(key, nonce, base.Aad, base.Plaintext)
		neg("low-order X25519 enc ("+n+"), AEAD keyed with ss_X = 0", recipient, base.Info, base.Aad, append(ctM, ctX...), ct)
	}

	// A crafted message whose X25519 ciphertext has the (ignored) top bit set: X25519 masks the bit, but
	// the combiner hashes ct_X as sent. Go opens it, so every ktcrypto backend must too.
	{
		ssM, ctM := ek.Encapsulate()
		ekX, err := ecdh.X25519().GenerateKey(nil)
		if err != nil {
			return err
		}
		pkX, _ := ecdh.X25519().NewPublicKey(pk[1184:])
		ssX, err := ekX.ECDH(pkX)
		if err != nil {
			return err
		}
		ctX := ekX.PublicKey().Bytes()
		ctX[31] |= 0x80
		ss := combiner(ssM, ssX, ctX, pk[1184:])
		info, aad, text := []byte("crafted"), []byte("top bit"), []byte("non-canonical X25519 ciphertext")
		key, nonce := keySchedule(aeadID, ss, info, 32)
		v.GoSealed = append(v.GoSealed, SealedVector{"crafted: X25519 ciphertext with the top bit set", "Go (crafted)",
			recipient, info, aad, text, append(ctM, ctX...), aesGcmSeal(key, nonce, aad, text)})
	}

	// Public keys that must be rejected: ML-KEM coefficients >= q, and wrong lengths.
	{
		valid := v.Keys[3].PublicKey
		first := bytes.Clone(valid)
		first[0], first[1] = 0xff, first[1]|0x0f // coefficient 0 = 0xfff
		last := bytes.Clone(valid)
		last[1150], last[1151] = last[1150]|0xf0, 0xff // coefficient 767 = 0xfff
		q := bytes.Clone(valid)
		q[0], q[1] = 0x01, (q[1]&0xf0)|0x0d // coefficient 0 = 3329 = q
		v.InvalidPublicKeys = []KeyVector{
			{"ML-KEM coefficient 0 = 4095", nil, first},
			{"ML-KEM coefficient 767 = 4095", nil, last},
			{"ML-KEM coefficient 0 = q (3329)", nil, q},
			{"truncated (1215 bytes)", nil, valid[:1215]},
			{"extended (1217 bytes)", nil, append(bytes.Clone(valid), 0)},
		}
		for _, k := range v.InvalidPublicKeys {
			if _, err := hpke.MLKEM768X25519().NewPublicKey(k.PublicKey); err == nil {
				return fmt.Errorf("Go accepted invalid public key %q", k.Name)
			}
		}
	}

	// Self-checks: every seal opens in Go and through the independent key schedule; every negative fails.
	for _, s := range v.GoSealed {
		if err := checkSealed(s); err != nil {
			return fmt.Errorf("%s: %w", s.Name, err)
		}
		ss, err := decapsulate(s.Seed, s.Enc)
		if err != nil {
			return err
		}
		key, nonce := keySchedule(aeadID, ss, s.Info, 32)
		if !bytes.Equal(aesGcmSeal(key, nonce, s.Aad, s.Plaintext), s.Ciphertext) {
			return fmt.Errorf("%s: independent key schedule disagrees with crypto/hpke", s.Name)
		}
	}
	for _, n := range v.Negatives {
		if pt, err := open(n.Seed, n.Enc, n.Info, n.Aad, n.Ciphertext); err == nil {
			return fmt.Errorf("negative %q opened in Go: %x", n.Name, pt)
		}
	}

	return writeJSON(*out, v)
}

func sum256(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func checkDraftKem(d DraftKemVector) error {
	pk, err := publicKeyBytes(d.Seed)
	if err != nil {
		return err
	}
	if !bytes.Equal(pk, d.PublicKey) {
		return errors.New("crypto/hpke public key differs from the draft")
	}
	ss, ct, err := encapsulateDerand(d.PublicKey, d.Eseed)
	if err != nil {
		return err
	}
	if !bytes.Equal(ct, d.Ciphertext) || !bytes.Equal(ss, d.SharedSecret) {
		return errors.New("derandomized encapsulation differs from the draft")
	}
	ss, err = decapsulate(d.Seed, d.Ciphertext)
	if err != nil {
		return err
	}
	if !bytes.Equal(ss, d.SharedSecret) {
		return errors.New("decapsulation differs from the draft")
	}
	return nil
}

func checkSealed(s SealedVector) error {
	if len(s.Seed) != seedSize || len(s.Enc) != ciphertextSize {
		return fmt.Errorf("bad sizes: seed %d, enc %d", len(s.Seed), len(s.Enc))
	}
	pt, err := open(s.Seed, s.Enc, s.Info, s.Aad, s.Ciphertext)
	if err != nil {
		return fmt.Errorf("Go could not open it: %w", err)
	}
	if !bytes.Equal(pt, s.Plaintext) {
		return fmt.Errorf("Go opened different plaintext: %x", pt)
	}
	return nil
}

// --- verify / collect -------------------------------------------------------------------------------

const sealedMarker = "XWING-HPKE-SEALED"

// sealedFields matches the key=value pairs after a marker. Some test runners (Karma) join console lines
// without newlines, so the text is split on the marker first.
var sealedFields = regexp.MustCompile(`^((?: [a-zA-Z]+=[^ <&"\]\r\n]*)+)`)

func parseSealed(paths []string) ([]SealedVector, error) {
	var all []SealedVector
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var list []SealedVector
		if json.Unmarshal(data, &list) == nil {
			all = append(all, list...)
			continue
		}
		for _, chunk := range strings.Split(string(data), sealedMarker)[1:] {
			m := sealedFields.FindStringSubmatch(chunk)
			if m == nil {
				continue
			}
			fields := map[string]string{}
			for _, kv := range strings.Fields(m[1]) {
				k, val, _ := strings.Cut(kv, "=")
				fields[k] = val
			}
			h := func(k string) (Hex, error) {
				v, ok := fields[k]
				if !ok {
					return nil, fmt.Errorf("%s: line without %s", p, k)
				}
				return hex.DecodeString(v)
			}
			var s SealedVector
			s.Origin, s.Name = fields["origin"], strings.ReplaceAll(fields["name"], "_", " ")
			for k, dst := range map[string]*Hex{"seed": &s.Seed, "info": &s.Info, "aad": &s.Aad, "plaintext": &s.Plaintext, "enc": &s.Enc, "ciphertext": &s.Ciphertext} {
				if *dst, err = h(k); err != nil {
					return nil, err
				}
			}
			all = append(all, s)
		}
	}
	return all, nil
}

func verifyAll(list []SealedVector) error {
	if len(list) == 0 {
		return errors.New("no sealed messages found")
	}
	failed := 0
	for _, s := range list {
		if err := checkSealed(s); err != nil {
			failed++
			fmt.Printf("FAIL %-8s %s: %v\n", s.Origin, s.Name, err)
		} else {
			fmt.Printf("ok   %-8s %s\n", s.Origin, s.Name)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d messages failed to open in Go", failed, len(list))
	}
	fmt.Printf("all %d messages opened in Go\n", len(list))
	return nil
}

func cmdVerify(args []string) error {
	list, err := parseSealed(args)
	if err != nil {
		return err
	}
	return verifyAll(list)
}

func cmdCollect(args []string) error {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	out := fs.String("out", "testdata/kotlin-sealed.json", "JSON file to merge into")
	fs.Parse(args)
	list, err := parseSealed(fs.Args())
	if err != nil {
		return err
	}
	if err := verifyAll(list); err != nil {
		return err
	}
	var existing []SealedVector
	if _, err := os.Stat(*out); err == nil {
		if err := readJSON(*out, &existing); err != nil {
			return err
		}
	}
	// One message per (origin, name): a newly collected one replaces the old.
	byKey := map[string]SealedVector{}
	for _, s := range append(existing, list...) {
		byKey[s.Origin+"\x00"+s.Name] = s
	}
	merged := make([]SealedVector, 0, len(byKey))
	for _, s := range byKey {
		merged = append(merged, s)
	}
	sort.Slice(merged, func(i, j int) bool {
		if merged[i].Origin != merged[j].Origin {
			return merged[i].Origin < merged[j].Origin
		}
		return merged[i].Name < merged[j].Name
	})
	return writeJSON(*out, merged)
}

// --- helpers ----------------------------------------------------------------------------------------

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func hpkeNewPublicKey(b []byte) (hpke.PublicKey, error) { return hpke.MLKEM768X25519().NewPublicKey(b) }
