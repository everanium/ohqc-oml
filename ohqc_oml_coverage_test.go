package ohqcoml

import (
	"bytes"
	"io"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPublicAPIWrappersAndEdgeCases(t *testing.T) {
	defer func() { _ = SetTier("auto") }()

	// 1. ParamSet metadata & invalid ParamSet branches
	for _, ps := range []ParamSet{OHQCOML1, OHQCOML3, OHQCOML5} {
		if !ps.Valid() {
			t.Fatalf("%v should be valid", ps)
		}
		if ps.String() == "" || strings.HasPrefix(ps.String(), "ParamSet(") {
			t.Fatalf("unexpected String() = %q", ps.String())
		}
		if ps.PublicKeySize() <= 0 || ps.CiphertextSize() <= 0 || ps.CoinsSize() <= 0 {
			t.Fatalf("unexpected sizes for %v", ps)
		}
		if ps.SecretKeySeedSize() != SecretKeySeedSize || ps.SharedSecretSize() != SharedSecretSize {
			t.Fatalf("unexpected seed/ss size for %v", ps)
		}
	}
	badPS := ParamSet(99)
	if badPS.Valid() || badPS.String() != "ParamSet(99)" {
		t.Fatalf("unexpected invalid ParamSet behavior")
	}
	if badPS.PublicKeySize() != 0 || badPS.CiphertextSize() != 0 || badPS.CoinsSize() != 0 ||
		badPS.SecretKeySeedSize() != 0 || badPS.SharedSecretSize() != 0 {
		t.Fatalf("invalid ParamSet sizes must be 0")
	}

	// 2. Tier dispatch, SetTierCode, applyEnvTier, and feature guards
	origPCL, origAVX2, origAVX512, origARM := hasPCLMUL, hasAVX2, hasAVX512, hasARM64
	origCode := atomic.LoadInt32(&activeTierCode)
	defer func() {
		hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = origPCL, origAVX2, origAVX512, origARM
		atomic.StoreInt32(&activeTierCode, origCode)
		_ = SetTier("auto")
	}()

	for _, id := range []TierID{TierAuto, TierPureGo, TierPCLMUL, TierAVX2, TierAVX512, TierARM64, TierID(99)} {
		_ = SetTierCode(id)
	}

	hasAVX512, hasAVX2, hasPCLMUL, hasARM64 = false, true, true, false
	_ = SetTier("auto")
	if err := SetTier("avx512"); err == nil {
		t.Fatalf("expected avx512 error when disabled")
	}
	hasAVX2 = false
	_ = SetTier("auto")
	if err := SetTier("avx2"); err == nil {
		t.Fatalf("expected avx2 error when disabled")
	}
	hasPCLMUL = false
	_ = SetTier("auto")
	if err := SetTier("pclmul"); err == nil {
		t.Fatalf("expected pclmul error when disabled")
	}
	hasARM64 = true
	_ = SetTier("auto")
	_ = AvailableTiers()
	_ = Tier()
	_ = SetTier("arm64") // fails in ohqc.SetTier rollback branch on non-arm64!
	hasARM64 = false
	_ = SetTier("auto")
	if err := SetTier("arm64"); err == nil {
		t.Fatalf("expected arm64 error when disabled")
	}
	hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = origPCL, origAVX2, origAVX512, origARM
	_ = SetTier("auto")

	t.Setenv("OHQC_OML_FORCE_TIER", "purego")
	applyEnvTier()
	if Tier() != "purego" {
		t.Fatalf("expected purego from env, got %s", Tier())
	}
	t.Setenv("OHQC_OML_FORCE_TIER", "invalid-tier-xyz")
	applyEnvTier()
	t.Setenv("OHQC_OML_FORCE_TIER", "")
	_ = SetTier("auto")

	// 3. Polymorphic ParamSet API across OHQCOML1, OHQCOML3, OHQCOML5 + error branches
	var seed [SecretKeySeedSize]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}

	for _, ps := range []ParamSet{OHQCOML1, OHQCOML3, OHQCOML5} {
		pkBytes, dkBytes, err := KeyGenDerand(ps, seed[:])
		if err != nil {
			t.Fatalf("KeyGenDerand(%v): %v", ps, err)
		}
		pub, err := ParsePublicKey(ps, pkBytes)
		if err != nil {
			t.Fatalf("ParsePublicKey(%v): %v", ps, err)
		}
		if pub.ParamSet() != ps || !bytes.Equal(pub.Bytes(), pkBytes) {
			t.Fatalf("PublicKey metadata mismatch for %v", ps)
		}

		ctRand, ssRand, err := pub.Encaps()
		if err != nil || len(ctRand) != ps.CiphertextSize() || len(ssRand) != SharedSecretSize {
			t.Fatalf("pub.Encaps(%v): %v", ps, err)
		}

		coins := make([]byte, ps.CoinsSize())
		ct, ss, err := pub.EncapsDerand(coins)
		if err != nil {
			t.Fatalf("pub.EncapsDerand(%v): %v", ps, err)
		}
		if _, _, err := pub.EncapsDerand(coins[:1]); err == nil {
			t.Fatalf("expected error on short coins for %v", ps)
		}

		sk, err := ExpandSecretKey(ps, dkBytes)
		if err != nil {
			t.Fatalf("ExpandSecretKey(%v): %v", ps, err)
		}
		if sk.ParamSet() != ps || !bytes.Equal(sk.PublicKey().Bytes(), pkBytes) {
			t.Fatalf("ExpandedSecretKey metadata mismatch for %v", ps)
		}
		ssDec, err := sk.Decaps(ct)
		if err != nil || !bytes.Equal(ssDec, ss) {
			t.Fatalf("sk.Decaps(%v) mismatch: %v", ps, err)
		}
		sk.Close()
	}

	// Polymorphic invalid-input guards
	var emptyPub PublicKey
	if emptyPub.Bytes() != nil {
		t.Fatalf("expected nil Bytes on zero PublicKey")
	}
	if _, _, err := emptyPub.Encaps(); err == nil {
		t.Fatalf("expected error on zero PublicKey.Encaps")
	}
	if _, _, err := emptyPub.EncapsDerand(nil); err == nil {
		t.Fatalf("expected error on zero PublicKey.EncapsDerand")
	}
	var emptySK ExpandedSecretKey
	if emptySK.PublicKey() != nil {
		t.Fatalf("expected nil PublicKey on zero ExpandedSecretKey")
	}
	if _, err := emptySK.Decaps(nil); err == nil {
		t.Fatalf("expected error on zero ExpandedSecretKey.Decaps")
	}
	if _, err := ParsePublicKey(badPS, nil); err == nil {
		t.Fatalf("expected error on ParsePublicKey(badPS)")
	}
	for _, ps := range []ParamSet{OHQCOML1, OHQCOML3, OHQCOML5} {
		if _, err := ParsePublicKey(ps, []byte{1}); err == nil {
			t.Fatalf("expected error on short ParsePublicKey(%v)", ps)
		}
	}
	if _, err := ExpandSecretKey(badPS, seed[:]); err == nil {
		t.Fatalf("expected error on ExpandSecretKey(badPS)")
	}
	if _, err := ExpandSecretKey(OHQCOML1, []byte{1}); err == nil {
		t.Fatalf("expected error on short ExpandSecretKey")
	}
	if _, _, err := KeyGen(badPS); err == nil {
		t.Fatalf("expected error on KeyGen(badPS)")
	}
	if _, _, err := KeyGenDerand(badPS, seed[:]); err == nil {
		t.Fatalf("expected error on KeyGenDerand(badPS)")
	}
	if _, _, err := KeyGenDerand(OHQCOML1, []byte{1}); err == nil {
		t.Fatalf("expected error on short KeyGenDerand")
	}
	if _, _, err := Encaps(badPS, nil); err == nil {
		t.Fatalf("expected error on Encaps(badPS)")
	}
	if _, _, err := Encaps(OHQCOML1, []byte{1}); err == nil {
		t.Fatalf("expected error on short Encaps")
	}
	if _, _, err := EncapsDerand(badPS, nil, nil); err == nil {
		t.Fatalf("expected error on EncapsDerand(badPS)")
	}
	if _, _, err := EncapsDerand(OHQCOML1, []byte{1}, nil); err == nil {
		t.Fatalf("expected error on short pk EncapsDerand")
	}
	pk1, _ := KeyGenDerand1(&seed)
	if _, _, err := EncapsDerand(OHQCOML1, pk1[:], []byte{1}); err == nil {
		t.Fatalf("expected error on short coins EncapsDerand")
	}
	if _, err := DecapsFromSeed(badPS, nil, nil); err == nil {
		t.Fatalf("expected error on DecapsFromSeed(badPS)")
	}
	if _, err := DecapsFromSeed(OHQCOML1, []byte{1}, nil); err == nil {
		t.Fatalf("expected error on short seed DecapsFromSeed")
	}
	if _, err := DecapsFromSeed(OHQCOML1, seed[:], []byte{1}); err == nil {
		t.Fatalf("expected error on short ct DecapsFromSeed")
	}
	if _, err := DecapsFromSeed1(&seed, []byte{1}); err == nil {
		t.Fatalf("expected error on short ct DecapsFromSeed1")
	}
	if _, err := DecapsFromSeed3(&seed, []byte{1}); err == nil {
		t.Fatalf("expected error on short ct DecapsFromSeed3")
	}
	if _, err := DecapsFromSeed5(&seed, []byte{1}); err == nil {
		t.Fatalf("expected error on short ct DecapsFromSeed5")
	}

	// Internal pure-Go edge helpers
	_, _, _, _ = scrubGPRs(1, 2, 3, 4, 5, 6, 7, 8, 9)
	var dst [16]byte
	var aShort [5]byte
	var bShort [3]byte
	xorBytesPureGo(dst[:], aShort[:], bShort[:])
	_ = copyBytesScalar(dst[:], aShort[:])
	var polyOut [256]int16
	var polyA [2][256]int16
	var polyB [1][256]int16
	mlkemBaseMulAccPureGo(&polyOut, polyA[:], polyB[:])

	skInner1 := ExpandSecretKey1(&seed)
	skInner1.sk1.Close()
	if _, err := skInner1.Decaps(make([]byte, OHQCOML1CiphertextSize)); err == nil {
		t.Fatalf("expected error on inner-closed skInner1")
	}
	skInner1.Close()

	skInner3 := ExpandSecretKey3(&seed)
	skInner3.sk1.Close()
	if _, err := skInner3.Decaps(make([]byte, OHQCOML3CiphertextSize)); err == nil {
		t.Fatalf("expected error on inner-closed skInner3")
	}
	skInner3.Close()

	skInner5 := ExpandSecretKey5(&seed)
	skInner5.sk1.Close()
	if _, err := skInner5.Decaps(make([]byte, OHQCOML5CiphertextSize)); err == nil {
		t.Fatalf("expected error on inner-closed skInner5")
	}
	skInner5.Close()

	// Strongly-typed Close/ErrClosed + randomized KeyGen/Encaps/DecapsFromSeed roundtrips
	sk1 := ExpandSecretKey1(&seed)
	_ = sk1.PublicKeyBytes()
	sk1.Close()
	if _, err := sk1.Decaps(make([]byte, OHQCOML1CiphertextSize)); err != ErrClosed {
		t.Fatalf("expected ErrClosed on sk1.Decaps, got %v", err)
	}
	sk3 := ExpandSecretKey3(&seed)
	_ = sk3.PublicKeyBytes()
	sk3.Close()
	if _, err := sk3.Decaps(make([]byte, OHQCOML3CiphertextSize)); err != ErrClosed {
		t.Fatalf("expected ErrClosed on sk3.Decaps, got %v", err)
	}
	sk5 := ExpandSecretKey5(&seed)
	_ = sk5.PublicKeyBytes()
	sk5.Close()
	if _, err := sk5.Decaps(make([]byte, OHQCOML5CiphertextSize)); err != ErrClosed {
		t.Fatalf("expected ErrClosed on sk5.Decaps, got %v", err)
	}

	pk1R, dk1R, err := KeyGen1()
	if err != nil {
		t.Fatalf("KeyGen1: %v", err)
	}
	pub1R, err := ParsePublicKey1(pk1R[:])
	if err != nil {
		t.Fatalf("ParsePublicKey1: %v", err)
	}
	ct1R, ss1R, err := pub1R.Encaps()
	if err != nil {
		t.Fatalf("pub1R.Encaps: %v", err)
	}
	ss1DecR, err := DecapsFromSeed1(&dk1R, ct1R[:])
	if err != nil || ss1DecR != ss1R {
		t.Fatalf("DecapsFromSeed1 roundtrip mismatch: %v", err)
	}

	pk3R, dk3R, err := KeyGen3()
	if err != nil {
		t.Fatalf("KeyGen3: %v", err)
	}
	pub3R, err := ParsePublicKey3(pk3R[:])
	if err != nil {
		t.Fatalf("ParsePublicKey3: %v", err)
	}
	ct3R, ss3R, err := pub3R.Encaps()
	if err != nil {
		t.Fatalf("pub3R.Encaps: %v", err)
	}
	ss3DecR, err := DecapsFromSeed3(&dk3R, ct3R[:])
	if err != nil || ss3DecR != ss3R {
		t.Fatalf("DecapsFromSeed3 roundtrip mismatch: %v", err)
	}

	pk5R, dk5R, err := KeyGen5()
	if err != nil {
		t.Fatalf("KeyGen5: %v", err)
	}
	pub5R, err := ParsePublicKey5(pk5R[:])
	if err != nil {
		t.Fatalf("ParsePublicKey5: %v", err)
	}
	ct5R, ss5R, err := pub5R.Encaps()
	if err != nil {
		t.Fatalf("pub5R.Encaps: %v", err)
	}
	ss5DecR, err := DecapsFromSeed5(&dk5R, ct5R[:])
	if err != nil || ss5DecR != ss5R {
		t.Fatalf("DecapsFromSeed5 roundtrip mismatch: %v", err)
	}

	for _, ps := range []ParamSet{OHQCOML1, OHQCOML3, OHQCOML5} {
		pkP, dkP, err := KeyGen(ps)
		if err != nil {
			t.Fatalf("KeyGen(%v): %v", ps, err)
		}
		ctP, ssP, err := Encaps(ps, pkP)
		if err != nil {
			t.Fatalf("Encaps(%v): %v", ps, err)
		}
		ssDecP, err := DecapsFromSeed(ps, dkP, ctP)
		if err != nil || !bytes.Equal(ssDecP, ssP) {
			t.Fatalf("DecapsFromSeed(%v) roundtrip mismatch: %v", ps, err)
		}
	}
}

type partialFailReader struct{}

func (partialFailReader) Read(p []byte) (int, error) {
	half := len(p) / 2
	for i := 0; i < half; i++ {
		p[i] = byte(0xA5 ^ i)
	}
	return half, io.ErrUnexpectedEOF
}

func TestRandFailureZeroizesPartialBuffers(t *testing.T) {
	var seed [SecretKeySeedSize]byte
	for i := range seed {
		seed[i] = byte(0x19 + i*3)
	}
	pk1Raw, _ := KeyGenDerand1(&seed)
	pk3Raw, _ := KeyGenDerand3(&seed)
	pk5Raw, _ := KeyGenDerand5(&seed)

	pub1, err := ParsePublicKey1(pk1Raw[:])
	if err != nil {
		t.Fatalf("ParsePublicKey1: %v", err)
	}
	pub3, err := ParsePublicKey3(pk3Raw[:])
	if err != nil {
		t.Fatalf("ParsePublicKey3: %v", err)
	}
	pub5, err := ParsePublicKey5(pk5Raw[:])
	if err != nil {
		t.Fatalf("ParsePublicKey5: %v", err)
	}
	polyPub1, _ := ParsePublicKey(OHQCOML1, pk1Raw[:])
	polyPub3, _ := ParsePublicKey(OHQCOML3, pk3Raw[:])
	polyPub5, _ := ParsePublicKey(OHQCOML5, pk5Raw[:])

	origRead := csprngRead
	csprngRead = (partialFailReader{}).Read
	defer func() { csprngRead = origRead }()

	if pk, dk, err := KeyGen1(); err == nil || dk != ([SecretKeySeedSize]byte{}) || pk != ([OHQCOML1PublicKeySize]byte{}) {
		t.Fatalf("KeyGen1 expected zeroed outputs on CSPRNG error, got err=%v", err)
	}
	if pk, dk, err := KeyGen3(); err == nil || dk != ([SecretKeySeedSize]byte{}) || pk != ([OHQCOML3PublicKeySize]byte{}) {
		t.Fatalf("KeyGen3 expected zeroed outputs on CSPRNG error, got err=%v", err)
	}
	if pk, dk, err := KeyGen5(); err == nil || dk != ([SecretKeySeedSize]byte{}) || pk != ([OHQCOML5PublicKeySize]byte{}) {
		t.Fatalf("KeyGen5 expected zeroed outputs on CSPRNG error, got err=%v", err)
	}
	for _, ps := range []ParamSet{OHQCOML1, OHQCOML3, OHQCOML5} {
		if pk, dk, err := KeyGen(ps); err == nil || pk != nil || dk != nil {
			t.Fatalf("KeyGen(%v) expected nil outputs on CSPRNG error, got err=%v", ps, err)
		}
	}

	if ct, ss, err := pub1.Encaps(); err == nil || ss != ([SharedSecretSize]byte{}) || ct != ([OHQCOML1CiphertextSize]byte{}) {
		t.Fatalf("PublicKey1.Encaps expected zeroed outputs on CSPRNG error, got err=%v", err)
	}
	if ct, ss, err := pub3.Encaps(); err == nil || ss != ([SharedSecretSize]byte{}) || ct != ([OHQCOML3CiphertextSize]byte{}) {
		t.Fatalf("PublicKey3.Encaps expected zeroed outputs on CSPRNG error, got err=%v", err)
	}
	if ct, ss, err := pub5.Encaps(); err == nil || ss != ([SharedSecretSize]byte{}) || ct != ([OHQCOML5CiphertextSize]byte{}) {
		t.Fatalf("PublicKey5.Encaps expected zeroed outputs on CSPRNG error, got err=%v", err)
	}
	for _, pub := range []*PublicKey{polyPub1, polyPub3, polyPub5} {
		if ct, ss, err := pub.Encaps(); err == nil || ct != nil || ss != nil {
			t.Fatalf("PublicKey(%v).Encaps expected nil outputs on CSPRNG error, got err=%v", pub.ParamSet(), err)
		}
	}
	if ct, ss, err := Encaps(OHQCOML1, pk1Raw[:]); err == nil || ct != nil || ss != nil {
		t.Fatalf("Encaps(OHQCOML1) expected nil outputs on CSPRNG error, got err=%v", err)
	}
	if ct, ss, err := Encaps(OHQCOML3, pk3Raw[:]); err == nil || ct != nil || ss != nil {
		t.Fatalf("Encaps(OHQCOML3) expected nil outputs on CSPRNG error, got err=%v", err)
	}
	if ct, ss, err := Encaps(OHQCOML5, pk5Raw[:]); err == nil || ct != nil || ss != nil {
		t.Fatalf("Encaps(OHQCOML5) expected nil outputs on CSPRNG error, got err=%v", err)
	}
}
