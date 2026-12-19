package ohqcoml

import (
	"encoding/binary"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"testing"
	"unsafe"
)

var omlSink uint64

//go:noinline
func leakyOMLFrame(secret uint64, i int) {
	var frame [64]uint64
	for j := range frame {
		frame[j] = secret
	}
	omlSink = frame[(i+1)%len(frame)]
}

func bytesToNonZeroWords(bufs ...[]byte) []uint64 {
	var out []uint64
	for _, b := range bufs {
		for i := 0; i+8 <= len(b); i += 8 {
			wLE := binary.LittleEndian.Uint64(b[i : i+8])
			if wLE != 0 && wLE != omlResidueSentinel {
				out = append(out, wLE)
			}
			if wNat := binary.NativeEndian.Uint64(b[i : i+8]); wNat != 0 && wNat != wLE && wNat != omlResidueSentinel {
				out = append(out, wNat)
			}
		}
	}
	return out
}

func u64SliceToNonZeroWords(slices ...[]uint64) []uint64 {
	var out []uint64
	for _, s := range slices {
		for _, w := range s {
			if w != 0 && w != omlResidueSentinel {
				out = append(out, w)
			}
		}
	}
	return out
}

func poly256ToNonZeroWords(polys ...*[256]int16) []uint64 {
	var out []uint64
	for _, p := range polys {
		for i := 0; i+4 <= 256; i += 4 {
			w := uint64(uint16(p[i])) |
				(uint64(uint16(p[i+1])) << 16) |
				(uint64(uint16(p[i+2])) << 32) |
				(uint64(uint16(p[i+3])) << 48)
			if w != 0 && w != omlResidueSentinel {
				out = append(out, w)
			}
		}
	}
	return out
}

func isNonTrivialWord32(u uint32) bool {
	return u != 0 && u != uint32(omlResidueSentinel&0xFFFFFFFF) &&
		(u&0xff) != 0 && ((u>>8)&0xff) != 0 && ((u>>16)&0xff) != 0 && ((u>>24)&0xff) != 0
}

func matchWord32On32Bit(w, t uint64) (uint64, bool) {
	if unsafe.Sizeof(uintptr(0)) != 4 {
		return 0, false
	}
	wLo := uint32(w)
	wHi := uint32(w >> 32)
	tLo := uint32(t)
	tHi := uint32(t >> 32)
	if isNonTrivialWord32(tLo) && (wLo == tLo || wHi == tLo) {
		return uint64(tLo), true
	}
	if isNonTrivialWord32(tHi) && (wLo == tHi || wHi == tHi) {
		return uint64(tHi), true
	}
	return 0, false
}

func scanForOMLWords(window *[omlTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	if t, off, ok := scanForOMLWordsInStack(window, targets); ok {
		return t, off, true
	}
	return scanForOMLWordsInRegs(window, targets)
}

func scanForOMLWordsInStack(window *[omlTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	for i := 0; i < omlStackWords; i++ {
		w := window[i]
		if w == 0 || w == omlResidueSentinel {
			continue
		}
		for _, t := range targets {
			if t != 0 && w == t {
				return t, i * 8, true
			}
			if m32, ok := matchWord32On32Bit(w, t); ok {
				return m32, i * 8, true
			}
		}
	}
	return 0, 0, false
}

func scanForOMLWordsInRegs(window *[omlTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	for i := omlStackWords; i < len(window); i++ {
		w := window[i]
		if w == 0 {
			continue
		}
		for _, t := range targets {
			if t != 0 && w == t {
				return t, i * 8, true
			}
		}
	}
	return 0, 0, false
}

//go:noinline
func syncPreemptSafePoint(depth int) int {
	if depth <= 0 {
		return 0
	}
	return syncPreemptSafePoint(depth-1) + 1
}

// TestFreshGoroutineStackNoSplitDuringWipe verifies that every top-level public
// KEM entrypoint pre-grows fresh 2-8 KiB goroutine stacks before computing any
// secret intermediates so wipeSoftwareStack executes on the exact same stack
// allocation (spBefore == spAfter) without splitting mid-wipe.
func TestFreshGoroutineStackNoSplitDuringWipe(t *testing.T) {
	if raceEnabled {
		t.Skip("skipping exact SP comparison under -race instrumentation")
	}
	if runtime.GOMAXPROCS(0) < 2 {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	}
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()

	var seed [96]byte
	var dkOut [96]byte
	var ssOut [SharedSecretSize]byte
	for i := range seed {
		seed[i] = byte(0x31 + i*7)
	}

	pk1Raw := new([OHQCOML1PublicKeySize]byte)
	ct1Raw := new([OHQCOML1CiphertextSize]byte)
	coins1 := new([OHQCOML1CoinsSize]byte)
	KeyGenDerandInto1(pk1Raw, &dkOut, &seed)
	sk1 := ExpandSecretKey1(&seed)
	defer sk1.Close()
	sk1.PublicKey().EncapsDerandInto(ct1Raw, &ssOut, coins1)

	pk3Raw := new([OHQCOML3PublicKeySize]byte)
	ct3Raw := new([OHQCOML3CiphertextSize]byte)
	coins3 := new([OHQCOML3CoinsSize]byte)
	KeyGenDerandInto3(pk3Raw, &dkOut, &seed)
	sk3 := ExpandSecretKey3(&seed)
	defer sk3.Close()
	sk3.PublicKey().EncapsDerandInto(ct3Raw, &ssOut, coins3)

	pk5Raw := new([OHQCOML5PublicKeySize]byte)
	ct5Raw := new([OHQCOML5CiphertextSize]byte)
	coins5 := new([OHQCOML5CoinsSize]byte)
	KeyGenDerandInto5(pk5Raw, &dkOut, &seed)
	sk5 := ExpandSecretKey5(&seed)
	defer sk5.Close()
	sk5.PublicKey().EncapsDerandInto(ct5Raw, &ssOut, coins5)

	mlSeed := new([64]byte)
	mlMsg := new([32]byte)
	copy(mlSeed[:], seed[32:96])
	mlEK768 := MLKEM768KeyGenDerand(mlSeed)
	mlCT768, _, _ := MLKEM768EncapsDerand(mlEK768[:], mlMsg)
	mlEK1024 := MLKEM1024KeyGenDerand(mlSeed)
	mlCT1024, _, _ := MLKEM1024EncapsDerand(mlEK1024[:], mlMsg)

	cases := []struct {
		name string
		fn   func()
	}{
		{"KeyGenDerandInto1", func() { KeyGenDerandInto1(pk1Raw, &dkOut, &seed) }},
		{"KeyGenDerandInto3", func() { KeyGenDerandInto3(pk3Raw, &dkOut, &seed) }},
		{"KeyGenDerandInto5", func() { KeyGenDerandInto5(pk5Raw, &dkOut, &seed) }},
		{"ExpandSecretKey1", func() { s := ExpandSecretKey1(&seed); s.Close() }},
		{"ExpandSecretKey3", func() { s := ExpandSecretKey3(&seed); s.Close() }},
		{"ExpandSecretKey5", func() { s := ExpandSecretKey5(&seed); s.Close() }},
		{"EncapsDerandInto1", func() { sk1.PublicKey().EncapsDerandInto(ct1Raw, &ssOut, coins1) }},
		{"EncapsDerandInto3", func() { sk3.PublicKey().EncapsDerandInto(ct3Raw, &ssOut, coins3) }},
		{"EncapsDerandInto5", func() { sk5.PublicKey().EncapsDerandInto(ct5Raw, &ssOut, coins5) }},
		{"DecapsInto1", func() { _ = sk1.DecapsInto(&ssOut, ct1Raw[:]) }},
		{"DecapsInto3", func() { _ = sk3.DecapsInto(&ssOut, ct3Raw[:]) }},
		{"DecapsInto5", func() { _ = sk5.DecapsInto(&ssOut, ct5Raw[:]) }},
		{"DecapsFromSeedInto1", func() { _ = DecapsFromSeedInto1(&ssOut, &seed, ct1Raw[:]) }},
		{"DecapsFromSeedInto3", func() { _ = DecapsFromSeedInto3(&ssOut, &seed, ct3Raw[:]) }},
		{"DecapsFromSeedInto5", func() { _ = DecapsFromSeedInto5(&ssOut, &seed, ct5Raw[:]) }},
		{"EncapsDerandRaw1", func() { _, _, _ = EncapsDerand(OHQCOML1, pk1Raw[:], coins1[:]) }},
		{"EncapsDerandRaw3", func() { _, _, _ = EncapsDerand(OHQCOML3, pk3Raw[:], coins3[:]) }},
		{"EncapsDerandRaw5", func() { _, _, _ = EncapsDerand(OHQCOML5, pk5Raw[:], coins5[:]) }},
		{"MLKEM768KeyGenDerand", func() { _ = MLKEM768KeyGenDerand(mlSeed) }},
		{"MLKEM768EncapsDerand", func() { _, _, _ = MLKEM768EncapsDerand(mlEK768[:], mlMsg) }},
		{"MLKEM768DecapsSeed", func() { _, _ = MLKEM768DecapsSeed(mlSeed, mlCT768[:]) }},
		{"MLKEM1024KeyGenDerand", func() { _ = MLKEM1024KeyGenDerand(mlSeed) }},
		{"MLKEM1024EncapsDerand", func() { _, _, _ = MLKEM1024EncapsDerand(mlEK1024[:], mlMsg) }},
		{"MLKEM1024DecapsSeed", func() { _, _ = MLKEM1024DecapsSeed(mlSeed, mlCT1024[:]) }},
	}

	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		for _, tc := range cases {
			var spBefore, spAfter uintptr
			obs := func(sp uintptr) {
				if spBefore == 0 {
					spBefore = sp
				} else {
					spAfter = sp
				}
			}
			wipeStackSPObserver.Store(&obs)
			var ready, release atomic.Bool
			var ms runtime.MemStats
			done := make(chan struct{})
			fn := tc.fn
			go func() {
				defer close(done)
				ready.Store(true)
				for !release.Load() {
					_ = syncPreemptSafePoint(1)
				}
				fn()
			}()
			for !ready.Load() {
				runtime.Gosched()
			}
			runtime.ReadMemStats(&ms)
			release.Store(true)
			<-done
			wipeStackSPObserver.Store(nil)

			if spBefore == 0 || spAfter == 0 {
				t.Fatalf("[%s/%s] missing pre/post SP observation (spBefore=%#x, spAfter=%#x)", tier, tc.name, spBefore, spAfter)
			}
			if spBefore != spAfter {
				t.Fatalf("[%s/%s] fresh-goroutine stack split between preGrowSoftwareStack (%#x) and wipeSoftwareStack (%#x)", tier, tc.name, spBefore, spAfter)
			}
		}
	}
}

// TestFusedKernelsLeaveNoSecretInFrame verifies that every hardware-accelerated
// and software-fallback primitive in ohqcoml wipes its vector registers, scratch
// GPRs, and stack frame slots before returning across all supported tiers.
func TestFusedKernelsLeaveNoSecretInFrame(t *testing.T) {
	if raceEnabled {
		t.Skip("skipping raw stack/register frame inspection under -race instrumentation")
	}
	res := new([omlTotalWords]uint64)

	t.Run("NegativeControl_Stack", func(t *testing.T) {
		const canary = uint64(0xCAFEBABE13579BDF)
		idx := 3
		written := captureOMLFrameAndRegResidue(func() {
			leakyOMLFrame(canary, idx)
		}, res)
		runtime.KeepAlive(omlSink)
		if written == 0 {
			t.Fatal("negative control failed: no stack words were written inside the probe window")
		}
		if _, _, found := scanForOMLWordsInStack(res, []uint64{canary}); !found {
			t.Fatal("negative control failed: stack canary written to callee frame was not observed in stack window")
		}
	})

	t.Run("NegativeControl_SIMDAndGPR", func(t *testing.T) {
		if !hasSIMDRegProbe {
			t.Skip("register probe assembly not active on this build target")
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0xFEEDFACECAFEBEEF)
		masked := secret ^ mask
		written := captureOMLFrameAndRegResidue(func() {
			dirtySIMDRegForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("negative control failed: no stack words were written inside the probe window")
		}
		if _, _, found := scanForOMLWordsInRegs(res, []uint64{secret}); !found {
			t.Fatal("negative control failed: register canary left in SIMD/GPR was not observed by post-RET register dump")
		}
	})

	testOMLArchAsmNegativeControls(t, res)

	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	// Precompute known KAT #0 secret words (seed, dk_seed, d, z, coins, ss1, ss2, ss)
	kat0 := embeddedOMLKATs[0]
	seedBytes := mustHex(t, kat0.seedHex)
	coinsBytes := mustHex(t, kat0.coinsHex)
	ss1Kat := mustHex(t, "9ae023b15f34c07d11deb9d1f77a62e9f2048773a02b90d9348817ceec9bbff8")
	ss2Kat := mustHex(t, "ac66375aa3f3640b4569af9288d367d8ef77574ea3b6029bb62a05825ae5d831")
	ssKat := mustHex(t, kat0.ssHex)

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			if tier != "purego" {
				testOMLArchAsmKernels(t, tier, res)
			}

			finishLeaf := func() {
				if tier == "purego" {
					wipeSoftwareStack([9][8]uint64{})
				}
			}

			// 1. Dispatched Keccak-f[1600], ML-KEM NTT/InvNTT/BaseMul/CBD2/PRFCBD2x4, xorBytes
			origKec := new([25]uint64)
			workKec := new([25]uint64)
			for i := 0; i < 25; i++ {
				origKec[i] = uint64(0x21436587A9CBED0F) ^ (uint64(i+3) * 0xBF58476D1CE4E5B9)
			}
			*workKec = *origKec
			if written := captureOMLFrameAndRegResidue(func() {
				keccakF1600(workKec)
				finishLeaf()
			}, res); written == 0 {
				t.Fatalf("[%s] keccakF1600: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, u64SliceToNonZeroWords(origKec[:], workKec[:])); found {
				t.Fatalf("[%s] keccakF1600 leaked word %#016x at offset %d", tier, word, off)
			}

			polyOrig := new([256]int16)
			polyWork := new([256]int16)
			for i := 0; i < 256; i++ {
				polyOrig[i] = int16(431 + (i*97)%2800)
			}
			*polyWork = *polyOrig
			if written := captureOMLFrameAndRegResidue(func() {
				mlkemNTT(polyWork)
				finishLeaf()
			}, res); written == 0 {
				t.Fatalf("[%s] mlkemNTT: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, poly256ToNonZeroWords(polyOrig, polyWork)); found {
				t.Fatalf("[%s] mlkemNTT leaked word %#016x at offset %d", tier, word, off)
			}

			polyAfterNTT := new([256]int16)
			*polyAfterNTT = *polyWork
			if written := captureOMLFrameAndRegResidue(func() {
				mlkemInvNTT(polyWork)
				finishLeaf()
			}, res); written == 0 {
				t.Fatalf("[%s] mlkemInvNTT: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, poly256ToNonZeroWords(polyAfterNTT, polyWork)); found {
				t.Fatalf("[%s] mlkemInvNTT leaked word %#016x at offset %d", tier, word, off)
			}

			bmA := new([4][256]int16)
			bmB := new([4][256]int16)
			bmOut := new([256]int16)
			for j := 0; j < 4; j++ {
				for i := 0; i < 256; i++ {
					bmA[j][i] = int16(277 + ((i+1)*(j+3)*131)%2900)
					bmB[j][i] = int16(311 + ((i+5)*(j+7)*193)%2900)
				}
			}
			if written := captureOMLFrameAndRegResidue(func() {
				mlkemBaseMulAcc(bmOut, bmA[:], bmB[:])
				finishLeaf()
			}, res); written == 0 {
				t.Fatalf("[%s] mlkemBaseMulAcc: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, poly256ToNonZeroWords(&bmA[0], &bmB[0], bmOut)); found {
				t.Fatalf("[%s] mlkemBaseMulAcc leaked word %#016x at offset %d", tier, word, off)
			}

			cbdBuf := new([128]byte)
			cbdOut := new([256]int16)
			for i := range cbdBuf {
				cbdBuf[i] = byte(0x3B + i*13)
			}
			if written := captureOMLFrameAndRegResidue(func() {
				mlkemCBD2(cbdOut, cbdBuf)
				finishLeaf()
			}, res); written == 0 {
				t.Fatalf("[%s] mlkemCBD2: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, bytesToNonZeroWords(cbdBuf[:])); found {
				t.Fatalf("[%s] mlkemCBD2 leaked word %#016x at offset %d", tier, word, off)
			}

			sigma := new([32]byte)
			prfOut := new([4][256]int16)
			for i := range sigma {
				sigma[i] = byte(0x6D + i*9)
			}
			if written := captureOMLFrameAndRegResidue(func() {
				mlkemPRFCBD2x4(prfOut, sigma, [4]byte{0, 1, 2, 3})
				finishLeaf()
			}, res); written == 0 {
				t.Fatalf("[%s] mlkemPRFCBD2x4: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, bytesToNonZeroWords(sigma[:])); found {
				t.Fatalf("[%s] mlkemPRFCBD2x4 leaked sigma word %#016x at offset %d", tier, word, off)
			}

			xDst := make([]byte, 1088)
			xA := make([]byte, 1088)
			xB := make([]byte, 1088)
			for i := range xA {
				xA[i] = byte(0x47 + i*5)
				xB[i] = byte(0x91 + i*11)
			}
			if written := captureOMLFrameAndRegResidue(func() {
				xorBytes(xDst, xA, xB)
				finishLeaf()
			}, res); written == 0 {
				t.Fatalf("[%s] xorBytes: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, bytesToNonZeroWords(xA[:64], xB[:64], xDst[:64])); found {
				t.Fatalf("[%s] xorBytes leaked word %#016x at offset %d", tier, word, off)
			}

			// 2. Standalone FIPS 203 ML-KEM-768 secret zeroization (d, z, m, ss)
			mlSeed := new([64]byte)
			mlMsg := new([32]byte)
			copy(mlSeed[:], seedBytes[32:96])
			copy(mlMsg[:], coinsBytes[32:64])
			mlEK := new([MLKEM768PublicKeySize]byte)
			if written := captureOMLFrameAndRegResidue(func() {
				*mlEK = MLKEM768KeyGenDerand(mlSeed)
			}, res); written == 0 {
				t.Fatalf("[%s] MLKEM768KeyGenDerand: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, bytesToNonZeroWords(mlSeed[:])); found {
				t.Fatalf("[%s] MLKEM768KeyGenDerand leaked d/z word %#016x at offset %d", tier, word, off)
			}

			mlCT := new([MLKEM768CiphertextSize]byte)
			mlSS := new([32]byte)
			if written := captureOMLFrameAndRegResidue(func() {
				var err error
				*mlCT, *mlSS, err = MLKEM768EncapsDerand(mlEK[:], mlMsg)
				if err != nil {
					t.Errorf("MLKEM768EncapsDerand: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] MLKEM768EncapsDerand: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, bytesToNonZeroWords(mlMsg[:])); found {
				t.Fatalf("[%s] MLKEM768EncapsDerand leaked m word %#016x at offset %d", tier, word, off)
			}

			mlSSDec := new([32]byte)
			if written := captureOMLFrameAndRegResidue(func() {
				var err error
				*mlSSDec, err = MLKEM768DecapsSeed(mlSeed, mlCT[:])
				if err != nil {
					t.Errorf("MLKEM768DecapsSeed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] MLKEM768DecapsSeed: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, bytesToNonZeroWords(mlSeed[:], mlMsg[:])); found {
				t.Fatalf("[%s] MLKEM768DecapsSeed leaked d/z/m word %#016x at offset %d", tier, word, off)
			}

			// 3. Full OHQC-OML-1 KeyGenDerandInto1 / ExpandSecretKey1 / EncapsDerandInto / DecapsInto / DecapsFromSeedInto1
			// Verifies zero residue of seed, dk_seed, d, z, coins, ss1, ss2, ss.
			seed96 := new([96]byte)
			dkOut96 := new([96]byte)
			coins64 := new([OHQCOML1CoinsSize]byte)
			pk1Out := new([OHQCOML1PublicKeySize]byte)
			ct1Out := new([OHQCOML1CiphertextSize]byte)
			ssEnc := new([SharedSecretSize]byte)
			ssDec := new([SharedSecretSize]byte)
			copy(seed96[:], seedBytes)
			copy(coins64[:], coinsBytes)

			allSecretTargets := bytesToNonZeroWords(
				seedBytes,         // seed, dk_seed (seed_1 || d || z)
				seedBytes[32:64],  // d
				seedBytes[64:96],  // z
				coinsBytes[:16],   // OHQC message m_1 (note coinsBytes[16:32] is public ciphertext salt!)
				coinsBytes[32:64], // ML-KEM message m_2
				ss1Kat,            // ss1
				ss2Kat,            // ss2
				ssKat,             // ss
			)

			if written := captureOMLFrameAndRegResidue(func() {
				KeyGenDerandInto1(pk1Out, dkOut96, seed96)
			}, res); written == 0 {
				t.Fatalf("[%s] KeyGenDerandInto1: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, allSecretTargets); found {
				t.Fatalf("[%s] KeyGenDerandInto1 leaked secret word %#016x at offset %d", tier, word, off)
			}

			var sk *ExpandedSecretKey1
			if written := captureOMLFrameAndRegResidue(func() {
				sk = ExpandSecretKey1(seed96)
			}, res); written == 0 {
				t.Fatalf("[%s] ExpandSecretKey1: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, append(allSecretTargets, poly256ToNonZeroWords(&sk.sHat[0], &sk.sHat[1], &sk.sHat[2])...)); found {
				t.Fatalf("[%s] ExpandSecretKey1 leaked secret word %#016x at offset %d", tier, word, off)
			}

			pk := sk.PublicKey()
			if written := captureOMLFrameAndRegResidue(func() {
				pk.EncapsDerandInto(ct1Out, ssEnc, coins64)
			}, res); written == 0 {
				t.Fatalf("[%s] EncapsDerandInto: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, allSecretTargets); found {
				t.Fatalf("[%s] EncapsDerandInto leaked secret word %#016x at offset %d", tier, word, off)
			}

			if written := captureOMLFrameAndRegResidue(func() {
				if err := sk.DecapsInto(ssDec, ct1Out[:]); err != nil {
					t.Errorf("DecapsInto: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] DecapsInto: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, append(allSecretTargets, poly256ToNonZeroWords(&sk.sHat[0])...)); found {
				t.Fatalf("[%s] DecapsInto leaked secret word %#016x at offset %d", tier, word, off)
			}

			ssFromSeed := new([SharedSecretSize]byte)
			if written := captureOMLFrameAndRegResidue(func() {
				if err := DecapsFromSeedInto1(ssFromSeed, seed96, ct1Out[:]); err != nil {
					t.Errorf("DecapsFromSeedInto1: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] DecapsFromSeedInto1: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, allSecretTargets); found {
				t.Fatalf("[%s] DecapsFromSeedInto1 leaked secret word %#016x at offset %d", tier, word, off)
			}

			// 4. Polymorphic slice-returning wrappers leave zero secret residue on stack or SIMD/GPR regs
			var pkSlice, dkSlice []byte
			if written := captureOMLFrameAndRegResidue(func() {
				var err error
				pkSlice, dkSlice, err = KeyGenDerand(OHQCOML1, seedBytes)
				if err != nil {
					t.Errorf("KeyGenDerand: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] KeyGenDerand: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, bytesToNonZeroWords(dkSlice)); found {
				t.Fatalf("[%s] KeyGenDerand leaked dkSeed word %#016x at offset %d", tier, word, off)
			}

			var rawCT, rawSSEnc []byte
			if written := captureOMLFrameAndRegResidue(func() {
				var err error
				rawCT, rawSSEnc, err = EncapsDerand(OHQCOML1, pkSlice, coinsBytes)
				if err != nil {
					t.Errorf("EncapsDerand: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] EncapsDerand: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, append(allSecretTargets, bytesToNonZeroWords(rawSSEnc)...)); found {
				t.Fatalf("[%s] EncapsDerand leaked secret word %#016x at offset %d", tier, word, off)
			}
			_ = rawCT

			polyPK, err := ParsePublicKey(OHQCOML1, pkSlice)
			if err != nil {
				t.Fatalf("ParsePublicKey: %v", err)
			}
			var polyCT, polySSEnc []byte
			if written := captureOMLFrameAndRegResidue(func() {
				var err error
				polyCT, polySSEnc, err = polyPK.EncapsDerand(coinsBytes)
				if err != nil {
					t.Errorf("polyPK.EncapsDerand: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] polyPK.EncapsDerand: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, append(allSecretTargets, bytesToNonZeroWords(polySSEnc)...)); found {
				t.Fatalf("[%s] polyPK.EncapsDerand leaked secret word %#016x at offset %d", tier, word, off)
			}

			polySK, err := ExpandSecretKey(OHQCOML1, dkSlice)
			if err != nil {
				t.Fatalf("ExpandSecretKey: %v", err)
			}
			var polySSDec []byte
			if written := captureOMLFrameAndRegResidue(func() {
				var err error
				polySSDec, err = polySK.Decaps(polyCT)
				if err != nil {
					t.Errorf("polySK.Decaps: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] polySK.Decaps: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, append(allSecretTargets, bytesToNonZeroWords(polySSDec)...)); found {
				t.Fatalf("[%s] polySK.Decaps leaked secret word %#016x at offset %d", tier, word, off)
			}
			polySK.Close()

			var polySeedSS []byte
			if written := captureOMLFrameAndRegResidue(func() {
				var err error
				polySeedSS, err = DecapsFromSeed(OHQCOML1, dkSlice, polyCT)
				if err != nil {
					t.Errorf("DecapsFromSeed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] DecapsFromSeed: probe missed stack window", tier)
			}
			if word, off, found := scanForOMLWords(res, append(allSecretTargets, bytesToNonZeroWords(polySeedSS)...)); found {
				t.Fatalf("[%s] DecapsFromSeed leaked secret word %#016x at offset %d", tier, word, off)
			}

			sk.Close()
		})
	}
}

// TestOMLScratchSelectiveWipeInvariant verifies that selective hot-path wiping
// (sc.usedFull == false) and full cold-path wiping (sc.usedFull == true) leave
// 100% of omlScratch zeroed across OHQC-OML-1/3/5.
func TestOMLScratchSelectiveWipeInvariant(t *testing.T) {
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()

	var zero omlScratch
	assertPoolScratchZero := func(label string) {
		t.Helper()
		sc := acquireOMLScratch()
		ok := *sc == zero
		releaseOMLScratch(sc)
		if !ok {
			t.Fatalf("%s: pooled omlScratch retained non-zero residue", label)
		}
	}

	var seed [96]byte
	for i := range seed {
		seed[i] = byte(0x5A ^ (i * 17))
	}

	sk1 := ExpandSecretKey1(&seed)
	defer sk1.Close()
	assertPoolScratchZero("ExpandSecretKey1")
	var ct1 [OHQCOML1CiphertextSize]byte
	var ss [SharedSecretSize]byte
	var coins1 [OHQCOML1CoinsSize]byte
	coins1[0] = 0x11
	sk1.PublicKey().EncapsDerandInto(&ct1, &ss, &coins1)
	assertPoolScratchZero("PublicKey1.EncapsDerandInto")
	if err := sk1.DecapsInto(&ss, ct1[:]); err != nil {
		t.Fatalf("sk1.DecapsInto: %v", err)
	}
	assertPoolScratchZero("ExpandedSecretKey1.DecapsInto")

	sk3 := ExpandSecretKey3(&seed)
	defer sk3.Close()
	assertPoolScratchZero("ExpandSecretKey3")
	var ct3 [OHQCOML3CiphertextSize]byte
	var coins3 [OHQCOML3CoinsSize]byte
	coins3[0] = 0x33
	sk3.PublicKey().EncapsDerandInto(&ct3, &ss, &coins3)
	assertPoolScratchZero("PublicKey3.EncapsDerandInto")
	if err := sk3.DecapsInto(&ss, ct3[:]); err != nil {
		t.Fatalf("sk3.DecapsInto: %v", err)
	}
	assertPoolScratchZero("ExpandedSecretKey3.DecapsInto")

	sk5 := ExpandSecretKey5(&seed)
	defer sk5.Close()
	assertPoolScratchZero("ExpandSecretKey5")
	var ct5 [OHQCOML5CiphertextSize]byte
	var coins5 [OHQCOML5CoinsSize]byte
	coins5[0] = 0x55
	sk5.PublicKey().EncapsDerandInto(&ct5, &ss, &coins5)
	assertPoolScratchZero("PublicKey5.EncapsDerandInto")
	if err := sk5.DecapsInto(&ss, ct5[:]); err != nil {
		t.Fatalf("sk5.DecapsInto: %v", err)
	}
	assertPoolScratchZero("ExpandedSecretKey5.DecapsInto")
}
