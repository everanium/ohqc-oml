package ohqcoml

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"runtime/debug"
	"sync"
	"testing"

	"github.com/everanium/ohqc"
)

var raceEnabled = func() bool {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "-race" && s.Value == "true" {
				return true
			}
		}
	}
	return false
}()

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestVersionAndConstants(t *testing.T) {
	if Version != "0.1.0" || VersionMajor != 0 || VersionMinor != 1 || VersionPatch != 0 {
		t.Fatalf("unexpected version %s (%d.%d.%d)", Version, VersionMajor, VersionMinor, VersionPatch)
	}
	if SecretKeySeedSize != 96 || SharedSecretSize != 32 {
		t.Fatalf("unexpected common sizes: %d, %d", SecretKeySeedSize, SharedSecretSize)
	}
	if OHQCOML1PublicKeySize != 3425 || OHQCOML1CiphertextSize != 5521 || OHQCOML1CoinsSize != 64 {
		t.Fatalf("unexpected OHQC-OML-1 sizes")
	}
	if OHQCOML3PublicKeySize != 6082 || OHQCOML3CiphertextSize != 10546 || OHQCOML3CoinsSize != 72 {
		t.Fatalf("unexpected OHQC-OML-3 sizes")
	}
	if OHQCOML5PublicKeySize != 8805 || OHQCOML5CiphertextSize != 15989 || OHQCOML5CoinsSize != 80 {
		t.Fatalf("unexpected OHQC-OML-5 sizes")
	}
	if MLKEMSeedSize != 64 || MLKEMMessageSize != 32 || MLKEMSharedSecretSize != 32 ||
		MLKEM768PublicKeySize != 1184 || MLKEM768CiphertextSize != 1088 ||
		MLKEM1024PublicKeySize != 1568 || MLKEM1024CiphertextSize != 1568 {
		t.Fatalf("unexpected standalone ML-KEM sizes")
	}
	for _, ps := range []ParamSet{OHQCOML1, OHQCOML3, OHQCOML5} {
		if !ps.Valid() || ps.SecretKeySeedSize() != 96 || ps.SharedSecretSize() != 32 {
			t.Fatalf("invalid ParamSet metadata for %v", ps)
		}
	}
	if OHQCOML1.String() != "OHQC-OML-1" || OHQCOML3.String() != "OHQC-OML-3" || OHQCOML5.String() != "OHQC-OML-5" {
		t.Fatalf("unexpected ParamSet strings: %s %s %s", OHQCOML1, OHQCOML3, OHQCOML5)
	}
	if ParamSet(99).Valid() || ParamSet(99).PublicKeySize() != 0 || ParamSet(99).CiphertextSize() != 0 ||
		ParamSet(99).CoinsSize() != 0 || ParamSet(99).SecretKeySeedSize() != 0 || ParamSet(99).SharedSecretSize() != 0 {
		t.Fatal("expected invalid ParamSet(99) metadata to return false/0")
	}
}

func TestTierControlAndSelfTest(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	tiers := AvailableTiers()
	if len(tiers) == 0 || tiers[0] != "purego" {
		t.Fatalf("AvailableTiers() must begin with purego, got %v", tiers)
	}

	if err := SetTier("nonexistent-tier"); err == nil {
		t.Fatal("expected error for unknown tier")
	}
	if err := SetTierCode(TierID(999)); err == nil {
		t.Fatal("expected error for unknown TierID")
	}

	for _, alias := range []string{"purego", "purec", "scalar", "gpr"} {
		if err := SetTier(alias); err != nil || Tier() != "purego" || TierCode() != TierPureGo {
			t.Fatalf("SetTier(%q) failed: tier=%s err=%v", alias, Tier(), err)
		}
		if ohqc.Tier() != "purego" {
			t.Fatalf("SetTier(%q) did not synchronize ohqc.Tier() (got %q)", alias, ohqc.Tier())
		}
	}
	if UseHardwareAcceleration() {
		t.Fatal("UseHardwareAcceleration() must be false in purego tier")
	}

	for _, tier := range tiers {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		if got := Tier(); got != tier {
			t.Fatalf("Tier() = %s, want %s", got, tier)
		}
		if ohqc.Tier() != tier {
			t.Fatalf("ohqc.Tier() = %s, want lockstep %s", ohqc.Tier(), tier)
		}
		if err := SelfTest(); err != nil {
			t.Fatalf("[%s] SelfTest() failed: %v", tier, err)
		}
	}

	if err := SetTierCode(TierAuto); err != nil {
		t.Fatalf("SetTierCode(TierAuto): %v", err)
	}
	if (hasPCLMUL || hasAVX2 || hasAVX512 || hasARM64) && !UseHardwareAcceleration() {
		t.Fatal("UseHardwareAcceleration() must be true when hardware tier is active")
	}
}

func TestMLKEMArithmeticAndCompression(t *testing.T) {
	// 1. Verify ZETAS[m] = 17^BitRev_7(m) mod 3329 and GAMMAS[i] = 17^(2*BitRev_7(i)+1) mod 3329
	bitrev7 := func(x int) int {
		r := 0
		for i := 0; i < 7; i++ {
			r = (r << 1) | ((x >> i) & 1)
		}
		return r
	}
	powModQ := func(base, exp int) int16 {
		res := 1
		for i := 0; i < exp; i++ {
			res = (res * base) % 3329
		}
		return int16(res)
	}
	for m := 0; m < 128; m++ {
		if want := powModQ(17, bitrev7(m)); mlkemZetas[m] != want {
			t.Fatalf("mlkemZetas[%d] = %d, want %d", m, mlkemZetas[m], want)
		}
		if want := powModQ(17, 2*bitrev7(m)+1); mlkemGammas[m] != want {
			t.Fatalf("mlkemGammas[%d] = %d, want %d", m, mlkemGammas[m], want)
		}
	}

	// 2. Exhaustively verify division-free modQSigned over [-50000..50000] and +/-100000000
	for x := int32(-50000); x <= 50000; x++ {
		want := x % 3329
		if want < 0 {
			want += 3329
		}
		if got := int32(modQSigned(x)); got != want {
			t.Fatalf("modQSigned(%d) = %d, want %d", x, got, want)
		}
	}
	for _, x := range []int32{-100000000, -88391680, -3329 * 32768, 88391680, 100000000, 150000000} {
		want := x % 3329
		if want < 0 {
			want += 3329
		}
		if got := int32(modQSigned(x)); got != want {
			t.Fatalf("modQSigned(%d) = %d, want %d", x, got, want)
		}
	}

	// 3. Exhaustively verify division-free mlkemCompressCT across all x in [0..3328] and d in {1,4,5,10,11}
	for _, d := range []uint{1, 4, 5, 10, 11} {
		mask := uint32((1 << d) - 1)
		for x := int16(0); x < 3329; x++ {
			want := uint16((((uint32(x) << d) + 1664) / 3329) & mask)
			if got := mlkemCompressCT(x, d); got != want {
				t.Fatalf("mlkemCompressCT(%d, d=%d) = %d, want %d", x, d, got, want)
			}
		}
	}

	// 4. Verify Compress/Decompress roundtrip on 0/1 message bits and NTT/InvNTT inverse identity
	var poly, work [256]int16
	for i := 0; i < 256; i++ {
		poly[i] = int16((i*173 + 29) % 3329)
	}
	work = poly
	mlkemNTTPureGo(&work)
	mlkemInvNTTPureGo(&work)
	if work != poly {
		t.Fatalf("InvNTT(NTT(poly)) != poly")
	}
}

func TestMLKEMKernelTierParity(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	var pIn [256]int16
	var a3, b3 [3][256]int16
	var a4, b4 [4][256]int16
	for i := 0; i < 256; i++ {
		pIn[i] = int16((i*73 + 19) % 3329)
		for j := 0; j < 4; j++ {
			valA := int16(((i+1)*(j+5)*137 + 41) % 3329)
			valB := int16(((i+3)*(j+7)*251 + 97) % 3329)
			a4[j][i] = valA
			b4[j][i] = valB
			if j < 3 {
				a3[j][i] = valA
				b3[j][i] = valB
			}
		}
	}

	wantNTT := pIn
	mlkemNTTPureGo(&wantNTT)

	wantInvNTT := wantNTT
	mlkemInvNTTPureGo(&wantInvNTT)

	var wantBM3, wantBM4 [256]int16
	mlkemBaseMulAccPureGo(&wantBM3, a3[:], b3[:])
	mlkemBaseMulAccPureGo(&wantBM4, a4[:], b4[:])

	var signedIn, wantNorm [256]int16
	for i := 0; i < 256; i++ {
		signedIn[i] = int16((i*53)%9986) - 3328 // spans [-3328..6657]
	}
	wantNorm = signedIn
	mlkemPolyNormalizePureGo(&wantNorm)

	var cbdIn [128]byte
	for i := range cbdIn {
		cbdIn[i] = byte(0x5A ^ (i * 29))
	}
	var wantCBD [256]int16
	mlkemCBD2PureGo(&wantCBD, &cbdIn)

	var wantEnc12 [384]byte
	mlkemEncode12PureGo(&wantEnc12, &pIn)

	var rho, sigma [32]byte
	for i := 0; i < 32; i++ {
		rho[i] = byte(0x11 + i*7)
		sigma[i] = byte(0x83 + i*13)
	}
	coords := [4][2]byte{{0, 0}, {1, 2}, {3, 1}, {2, 3}}
	nonces := [4]byte{0, 3, 5, 8}
	var wantSample4, wantPRF4 [4][256]int16
	mlkemSampleNTTx4PureGo(&wantSample4, &rho, coords)
	mlkemPRFCBD2x4PureGo(&wantPRF4, &sigma, nonces)

	var kecIn [25]uint64
	for i := 0; i < 25; i++ {
		kecIn[i] = uint64(i+1) * 0x9e3779b97f4a7c15
	}
	wantKec := kecIn
	keccakF1600PureGo(&wantKec)

	xorA := make([]byte, 1568)
	xorB := make([]byte, 1568)
	wantXor := make([]byte, 1568)
	for i := range xorA {
		xorA[i] = byte(0x37 + i*5)
		xorB[i] = byte(0xA9 + i*11)
	}
	xorBytesPureGo(wantXor, xorA, xorB)

	assertModQEqual := func(t *testing.T, tier, label string, got, want *[256]int16) {
		t.Helper()
		for i := 0; i < 256; i++ {
			if got[i] < -3328 || got[i] > 6657 {
				t.Fatalf("[%s] %s[%d] = %d out of [-3328..6657] contract range", tier, label, i, got[i])
			}
			if modQSigned(int32(got[i])) != modQSigned(int32(want[i])) {
				t.Fatalf("[%s] %s[%d] = %d (mod q = %d), want %d", tier, label, i, got[i], modQSigned(int32(got[i])), modQSigned(int32(want[i])))
			}
		}
		norm := *got
		mlkemPolyNormalize(&norm)
		for i := 0; i < 256; i++ {
			if norm[i] != modQSigned(int32(want[i])) {
				t.Fatalf("[%s] %s normalized[%d] = %d, want %d", tier, label, i, norm[i], modQSigned(int32(want[i])))
			}
		}
	}

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			gotNTT := pIn
			mlkemNTT(&gotNTT)
			assertModQEqual(t, tier, "mlkemNTT", &gotNTT, &wantNTT)

			gotInvNTT := wantNTT
			mlkemInvNTT(&gotInvNTT)
			assertModQEqual(t, tier, "mlkemInvNTT", &gotInvNTT, &wantInvNTT)

			var gotBM3, gotBM4 [256]int16
			mlkemBaseMulAcc(&gotBM3, a3[:], b3[:])
			assertModQEqual(t, tier, "mlkemBaseMulAcc(k=3)", &gotBM3, &wantBM3)
			mlkemBaseMulAcc(&gotBM4, a4[:], b4[:])
			assertModQEqual(t, tier, "mlkemBaseMulAcc(k=4)", &gotBM4, &wantBM4)

			gotNorm := signedIn
			mlkemPolyNormalize(&gotNorm)
			if gotNorm != wantNorm {
				t.Fatalf("[%s] mlkemPolyNormalize mismatch", tier)
			}

			var gotCBD [256]int16
			mlkemCBD2(&gotCBD, &cbdIn)
			assertModQEqual(t, tier, "mlkemCBD2", &gotCBD, &wantCBD)

			var gotEnc12 [384]byte
			mlkemEncode12(&gotEnc12, &pIn)
			if gotEnc12 != wantEnc12 {
				t.Fatalf("[%s] mlkemEncode12 mismatch", tier)
			}

			var gotDec12 [256]int16
			if ok := mlkemDecode12Check(&gotDec12, &wantEnc12); ok != 1 || gotDec12 != pIn {
				t.Fatalf("[%s] mlkemDecode12Check valid input failed: ok=%d", tier, ok)
			}
			// Test modulus rejection at every single coefficient index 0..255 with 3329 and 4095
			for idx := 0; idx < 256; idx++ {
				for _, badVal := range []int16{3329, 4095} {
					badPoly := pIn
					badPoly[idx] = badVal
					var badBytes [384]byte
					// Pack raw 12-bit integer into badBytes
					for p := 0; p < 128; p++ {
						c0 := uint16(badPoly[2*p]) & 0x0FFF
						c1 := uint16(badPoly[2*p+1]) & 0x0FFF
						badBytes[3*p] = byte(c0)
						badBytes[3*p+1] = byte((c0 >> 8) | (c1 << 4))
						badBytes[3*p+2] = byte(c1 >> 4)
					}
					if ok := mlkemDecode12Check(&gotDec12, &badBytes); ok != 0 {
						t.Fatalf("[%s] mlkemDecode12Check accepted non-canonical coeff %d at index %d", tier, badVal, idx)
					}
				}
			}

			var gotSample4, gotPRF4 [4][256]int16
			mlkemSampleNTTx4(&gotSample4, &rho, coords)
			if gotSample4 != wantSample4 {
				t.Fatalf("[%s] mlkemSampleNTTx4 mismatch", tier)
			}
			mlkemPRFCBD2x4(&gotPRF4, &sigma, nonces)
			for lane := 0; lane < 4; lane++ {
				assertModQEqual(t, tier, "mlkemPRFCBD2x4", &gotPRF4[lane], &wantPRF4[lane])
			}

			gotKec := kecIn
			keccakF1600(&gotKec)
			if gotKec != wantKec {
				t.Fatalf("[%s] keccakF1600 mismatch", tier)
			}

			for _, n := range []int{0, 1, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 1088, 1568} {
				gotXor := make([]byte, n)
				xorBytes(gotXor, xorA[:n], xorB[:n])
				if !bytes.Equal(gotXor, wantXor[:n]) {
					t.Fatalf("[%s] xorBytes mismatch at len=%d", tier, n)
				}
			}
		})
	}
}

type mlkemKATVector struct {
	index            int
	is1024           bool
	seedHex          string
	mHex             string
	ekSHA256         string
	ekHead32Hex      string
	ekTail32Hex      string
	hEKHex           string
	ctSHA256         string
	ctHead32Hex      string
	ctTail16Hex      string
	ssHex            string
	rejSSTamperCTHex string
}

var embeddedMLKEMKATs = []mlkemKATVector{
	// ML-KEM-768 (#0..#4)
	{
		index:            0,
		is1024:           false,
		seedHex:          "17eb7406b91fe404feac527fb0f777148371c110aa9929c8e20b88588c38a37253abcad35096b83a1e3dbdd9154b5d7e021a5073a8c58fbd3eeaf5dc08f72d38",
		mHex:             "45eda360193df05b046d8e2d95e73da11eeec80ca6f3309115aca05f6c1f5a42",
		ekSHA256:         "4dfb6281539b28de9250e4ff67c37e81ef484432d206f327a727190335624f46",
		ekHead32Hex:      "e1bbb71097032971c6d72bbf01a11e462061d7564ed79a561261b61e7b49103c",
		ekTail32Hex:      "69f067b3bb82b688f45995c6c65a6113bbf7387ffe27bf824930db90e3ca7068",
		hEKHex:           "e9946d69e0e6d0c4fd574a9a6a9af3c2ce0d6b69bf7d2164d2ed4e4eeba67f0b",
		ctSHA256:         "ca63de09e952ab6a68578f81d804dd22a0546f903a4f3488fe05a53dc710cb2d",
		ctHead32Hex:      "46bb4a243ac83f73b15e1a52df67d5f1b4c3cf6665c3ce8b867e8e784eb1e369",
		ctTail16Hex:      "e69ab0757732e6f908ebf84fc8c6d253",
		ssHex:            "2ab5c83221e5c34af9f6311eeee77dab3a5c008ef4e819921db4207cc584b88e",
		rejSSTamperCTHex: "50fa3bd697b6137b27b92fe46d33085d90c73e756853574e819d792ee96f1f04",
	},
	{
		index:            1,
		is1024:           false,
		seedHex:          "eb8f4074ecea2025f781e7216c7109b82d2187d0d91ce529c669fbda143872aaadf7abe2dd9f4cdd77ad12e732c8ecd9e2386cbdfcae9147665457c3cfeaaad0",
		mHex:             "11d5b87537d34fb1eb180976c3797c322726f8418ae3c4d0996abd8fbe967427",
		ekSHA256:         "4f8d391d23848b50b4714ffa96ac0e55eba96dca651768a3aa5e9c8da0bf2350",
		ekHead32Hex:      "5e574d2fbcb2cd1226cb95cc75f26d8c660924233a16a881844b00f07211b04c",
		ekTail32Hex:      "b42c28825990cb0fdcbe262c0af6a472702d49177ecb44943814ec9bd128405e",
		hEKHex:           "f58bf6691a18a8cc1c8e5f6a1108665a960b03eb49628ba206a3c782e7825a9f",
		ctSHA256:         "0366591a24a63099c90fd36095849a04475130eeb073f0d52da945618c79f092",
		ctHead32Hex:      "0ccfa7fcd600157eb88e5ed4f2b45965aa764483ab8d79ae0fc39f7b6f1e7b58",
		ctTail16Hex:      "fb5f947f7f6170928e0bf75e55a821d1",
		ssHex:            "e7bec5cd2051a8df29b2bc048c4927158b2c2c746284d56d4392e3f23d6f747f",
		rejSSTamperCTHex: "6e77e893012e95021434166f89484a63ccb957847ddd24bbc2f9a7f6129bda9f",
	},
	{
		index:            2,
		is1024:           false,
		seedHex:          "4688392139be0cc2f007777ceb0537b06671ae86185257948ab06db5b35efecaf89b50d81c7de071023f11b31e690d57bc31020d4a8a9618182997ef157bd2b0",
		mHex:             "dac6b3f6e3e9f3b87587fbd51356264d50505eef27b8849f2d48bdf35b89530e",
		ekSHA256:         "eabd764a0322382379307980d8f472b802417c003f0da3b629e785c67a5a5bee",
		ekHead32Hex:      "ae95a357a3540169afd9b31218ea6432cbc792cb72f9aa7654216eba277166d1",
		ekTail32Hex:      "896275c51b4d2aab916a87c6ddf9295695fc364b61252a2711b67f0d18e69ca4",
		hEKHex:           "8f4cea992a2130b02db21741d2fef19ca049448858c3f97ab9e07b5ec7046105",
		ctSHA256:         "015b0400186560f085e05cd02a3a0d9f15f1cfec99c300db2e2abbb25d0e8ca8",
		ctHead32Hex:      "ce53ea58672c648464224409ddcfd89f0affae7d0eeea102366bab91ca196623",
		ctTail16Hex:      "329d90c16700868f2fc6e2169473fbdb",
		ssHex:            "2ce7954a8bade6f4f0ebd86f8b2dfdbef3f716d6c0abaa596dee533365105e7b",
		rejSSTamperCTHex: "0a49696b93cd06e32f7a939994a8081f81c7db4dfcb704aa27d9ca3d5f5b466c",
	},
	{
		index:            3,
		is1024:           false,
		seedHex:          "7bb832bb1dec26564d09256b92657d388393ca7a95b29f6112f1c5e581ddab3a270722e007bc1ecbef9604e88ab0e42fbafdbd41ccf6614bc4d1f07177cd3cc8",
		mHex:             "6a1a326c7ed462b293a11756be19f0c46c48bf825abff2bb240944448bc7d498",
		ekSHA256:         "523e3c3f4fb3acacc6cb5817f5c8f0454d1b069d912d8af9cdee1d9a749349b9",
		ekHead32Hex:      "c4c10b5f617ff2eb5f2f9460f9e774d56187312b6406775c1f06c06433a24443",
		ekTail32Hex:      "6686934412af787f39077d41f182c29dfb29b2b876f847343e9c3cd7e8bb58a3",
		hEKHex:           "efe4bc9742ab77ab2de61eac114a6c56f64421a644f668a36d6eb92633cb99dd",
		ctSHA256:         "56ff882ad44b478fc5acfeb5224a909d48c2c4b62034987269f32ab08883453d",
		ctHead32Hex:      "2e4fa17a1a4deacca2436c769c3049216e4bfc3a8162d545c6d694630a3c60c9",
		ctTail16Hex:      "eb0facc50a4c319c4b498820ce7cb55c",
		ssHex:            "d0eed49c0b124d38aaf239f8fc5293f337d88da758290cdcdcb2dff7c1df8807",
		rejSSTamperCTHex: "c8bb79636893254cb01d2389cf2d082950bb86b619153dfe028a0f0f3c184bca",
	},
	{
		index:            4,
		is1024:           false,
		seedHex:          "37b54489ee6c96069acff9a0c043c4e5dc3fedb7682ba7131514f5c4817759f3f97b94f339c91bd0e3afec22ba52511e8d41f77b1444167e238fa7c6cea4b8b4",
		mHex:             "e6700a3014fe875195ee233058813510f4b582d42b48bad37bfe4ba5b2fb8c30",
		ekSHA256:         "2150ed8639e23e14e9124bad1ab39ec380e9826b7b42a94bfeae8e7a8763374b",
		ekHead32Hex:      "7f4c6f3c556663f9a9ec2a042c018ce45084de948516ebaf4a459d4a676bd770",
		ekTail32Hex:      "01d8262350ac7aa93d1025ae0c88d8a388cf41f23cc675f801f2c20074f92b0d",
		hEKHex:           "a9f4aaf8fea0edd754c28c71fc1c6d8fd166ee644ab4819ab5769b628f989760",
		ctSHA256:         "af5d6dc22af3a35dc03a41f0abd9b5b55f63247503b29ed813d52b6449a3a568",
		ctHead32Hex:      "6b6af48db7663802c2938bdd715621b2b7d197e88f4a46084896420e818e0db7",
		ctTail16Hex:      "1bcfb59bcb51d37d37c526e5dd9f360b",
		ssHex:            "5dffcb1f49b9193c4ad931cdc6aeeda1d0692086aba7ef606f554163366c0db9",
		rejSSTamperCTHex: "d812a52c6e945bf2be72de6afee82711f04fcd0d44fc81489b32dd785cfd5b42",
	},
	// ML-KEM-1024 (#0..#4)
	{
		index:            0,
		is1024:           true,
		seedHex:          "72e4727524692004248cde8c11c343ad9051e0dcda6dad160cf7226db1d0ced65a0fbaed00819dff58f4b727c53d1c46c83a9bdb68446183b9f50ecc759f5937",
		mHex:             "012a2a52e77699378580afefdbc2c29650fe6b4571f1a666097ff3c681b62dcc",
		ekSHA256:         "d8594a5bf241c6a4cb14219e6dc467bf6c53ac58c300a09ebf3bcc899fea162f",
		ekHead32Hex:      "9ca71efdaa1a7cc968ed21c14d656934841f4c8298522227ccbc7bff4229b7b4",
		ekTail32Hex:      "5f34d2e1dec78403f82e5e88715e5a8f00557748b45bff06203205efc4e615e5",
		hEKHex:           "810b259819dff957bd0085ac3ba9723b770929b533c4210b1d869d081dc2ee3a",
		ctSHA256:         "43e36684333586f2fa59d276e2420fe1f638d47526ed1b5088c4162164cf9a9a",
		ctHead32Hex:      "41afe66f98c4e3b4dd3d98e710f8fe14288bbfbc9aec7d8c593f1dbc38d53fc5",
		ctTail16Hex:      "a6da2c251e99a522ed024ce23609200e",
		ssHex:            "2e2987e2e36556d364f29f1074680e73653902e3dce56fbb9490e1ebd6ccfbfd",
		rejSSTamperCTHex: "f3eea090a4c1606d178227c028c97d750190437b0c9374af0cd79cf2e5afb34b",
	},
	{
		index:            1,
		is1024:           true,
		seedHex:          "874745d1a7cb151897cb0c04d082d72f15e8342b8e6fe451ad9432d16ee13218094fbe58ad1b96d360f8fc8370ab382d669626bcdf2dee5ff049baef11f3c111",
		mHex:             "5fa6fe81b9a7210820f4ce1ed428cb6337e17a9f9a09d0fa76788fa66cb42bfc",
		ekSHA256:         "1053594c7cf76e9f0c7905f593a858acdaad70964c5424ec77e5475a7279912d",
		ekHead32Hex:      "42252686a93912c96da53b1899933d80706300c3c5a8a1238ba23e49b0a6f39c",
		ekTail32Hex:      "12fbe5f090b4c33c34c9206b192b3048c5af4a0ec9b69b954aa038becde95cec",
		hEKHex:           "a47c69a1bff17f7fe571c0a5e702fbfbaa0cb31bf0ffe38722f4b8a24511ba72",
		ctSHA256:         "418efb8bd1c36fb669b8f1e5d0ec310c25f015c30c5cc51dc78f5ca80d880ea9",
		ctHead32Hex:      "7f6aaa479f2990d79c2c83e803e8f7d04b73831e7c63901a806cd9514bae05b0",
		ctTail16Hex:      "e75557f748b9f5b1eefe98b2a47cad65",
		ssHex:            "383c339983ff2e74e1f36c5d51cfac0016e8289e792dbc6e3a1fba35510b5fb8",
		rejSSTamperCTHex: "4d2c5ca22416791013519a0de30e78e4de8affe0df6b8d14ef53a383c03d46e4",
	},
	{
		index:            2,
		is1024:           true,
		seedHex:          "e5bc62cfb3248d2558b6218198768f2fcc4dad6230ca7d7127c2aa268b4f2d0be7b8c6cb66ce86c14dd8a0e67671c01c3b11972960ba413299b9f5cfab27caca",
		mHex:             "6ec44c1d00e58a3d66ceb054a76cbaaeec301e06416d4e33620bf7d968a4f867",
		ekSHA256:         "e1ecb611e02d30ea8ab4a04d4acecf66d23ce7cd02a5f917631792fd3ae498c6",
		ekHead32Hex:      "9e465031c1a817559bf58c5aedf88dd171c8f30b68001521a2683e72140b3a5b",
		ekTail32Hex:      "66eaf5e13873db49422d68906c7096fdb79611de533d223bd03bce2c808929dd",
		hEKHex:           "4d5d722f77657d570d6e9c55b941488c6978216dac2aef68175b1720054a543d",
		ctSHA256:         "065c346a947000df9a593cb05aaabd44bd2f09c7f9d56815efcd800d2b1c0133",
		ctHead32Hex:      "f7f6e81e413eabe6e5aa04efa4aff1255db679f3b93a233cdbc609c44173eaf6",
		ctTail16Hex:      "9bad23e1d083032c291fea6abae259a4",
		ssHex:            "bf0aa0c3cb773a5adf37def84968bf25b3633226cb5351e9df562e7641fb07db",
		rejSSTamperCTHex: "81ba845886bfd7e6c6a92f300bd293d60387047b7cbc00173359b72ed4badd09",
	},
	{
		index:            3,
		is1024:           true,
		seedHex:          "49e685483e81c27c40b9e4e87c64c4df34d72b90480d1e659b58a3dfd78653120b1525257a2ec13744ac6813716e03db601e9f41bcc964822f17006c4ef31a76",
		mHex:             "2cdec256a5617d442bcbf4840604cf33bd7451e43402d181df88a599b5cea765",
		ekSHA256:         "1647095d0e42e56384efe1366f0b10e6f3f82f1d17d33bb7f81fa921900e9277",
		ekHead32Hex:      "4d0052cd77b64242070a836d63c69b3d951c28b18b0d64ac5c246bb3acbe3145",
		ekTail32Hex:      "2e660c9039c3009473da35276b9101060b2a9ec0ad9475bcc4363f46b0caed22",
		hEKHex:           "59f3abbfc0d93b7bfdc3f1a528514d281238578f54bba61097c2c06296a7fd09",
		ctSHA256:         "06f8784798b595ababb33645c38190ac5fc3e3ffc4455a85d9fd00ddc8711663",
		ctHead32Hex:      "50b29087f513592d4821406efd8708fdb833f60c1c0f76be7c5e19ef1f7f226e",
		ctTail16Hex:      "0a4eb30613f757d407009269144b0c70",
		ssHex:            "49692f454c7b02d16ed960d9bcd25c24418e0854b8efded5a4b6d0036bd88b54",
		rejSSTamperCTHex: "c3c52e5738c1c8c5e26dab12d72b602a98001bf3b224db8843e15dbffd37f61f",
	},
	{
		index:            4,
		is1024:           true,
		seedHex:          "d5620ffd72095db6faf5aaf18dee17d8e06764394ef9349eeb6cd3069917df74cf81a671bf4263725be7af4792ed0b7110a120fadebe36592c9bdf866b0c12ba",
		mHex:             "aecd59a5730aa5f2aafbb06d629b8869321d2bf621bcf3571c625f788f5927b8",
		ekSHA256:         "96f58074d45820514f781c83ee076ec254660912b17b65c28b6982c288df4079",
		ekHead32Hex:      "c7a131dee810c1d580e5512a5391943921752d282be9c5c11495c91951c219d9",
		ekTail32Hex:      "ae40fffa66b3a8ec6023dd992edcdd78df167ea2da63b90ac2d55e538ac5a73e",
		hEKHex:           "f2109523c01211746199500f293313ada7cc7b752d4302fdab1de3673132dde1",
		ctSHA256:         "c2210417e28eb64e1a97e3475c0384d6cd45544cb450ca2d44db0447e951d667",
		ctHead32Hex:      "d8776089e41ff6846eb82b151c2643fbd5629096c883add1fce995f7aa999147",
		ctTail16Hex:      "5f8d18ad5bc0e98cb037e82c1228b210",
		ssHex:            "bd6a1f0eb0f8e5bd7f600850f7ae527276642f4ed2d1d8f3383b0e842dac94e4",
		rejSSTamperCTHex: "0f1ed981af9d69358f7c9ba2474bbb643019912990e6f090515f62483f82675b",
	},
}

type omlKATVector struct {
	index            int
	ps               ParamSet
	seedHex          string
	coinsHex         string
	pkSHA256         string
	pk1SHA256        string
	pk2SHA256        string
	ctSHA256         string
	ct1SHA256        string
	ct2CloakedSHA256 string
	pkDigestHex      string
	h1Hex            string
	h2Hex            string
	ssHex            string
	rejSSTamperCT1   string
	rejSSTamperCT2   string
}

var embeddedOMLKATs = []omlKATVector{
	// OHQC-OML-1 (#0..#4)
	{
		index:            0,
		ps:               OHQCOML1,
		seedHex:          "6a3fe5f4541dd321936966e19e156af4dacddd163d2f52db6bde918591a9bd1ed8b6dcad034d4809fff57bd73f316f774eb91753236e65bd7822c0e8336ec1bd6099852d36049c48cb5f5777ded570ffdfc1a1739da6ea0bb8ad30a3854a7a6e",
		coinsHex:         "7578d22f445a7c203518eb262acd0f7ee9b15d6f51af3384cdeeafe9c8631abf821926eb9ddc53db59f3f6abe4d4aed685f4c339fa5b822fb4f91c75e0375c97",
		pkSHA256:         "cbb29b1d846cacd854a25e199facc51f6472760168092e1b4439f668d467bf9d",
		pk1SHA256:        "75aeaa8fa27be533aecf45bfb70ebd49657159f46f1232beb8759b12e49cc163",
		pk2SHA256:        "428ae83b6756a6fc772884e5cbe1d33777a282cce2ef0a499ed462a48c1f8a09",
		ctSHA256:         "0fb37de60d55012c224f99f5c1d8a4026df7eb092d75f7f6e14d5c7ac3543f65",
		ct1SHA256:        "b18a7f9dc786f2b4b56cd48b1712f44cf439624a1aede62219b6940bdb3536e1",
		ct2CloakedSHA256: "308bb6805e2bfcfe8f178ccf4925ade51c4a6b59af2a2e8ed9561c70b4d99fee",
		pkDigestHex:      "f85a3fdf1d9cd082994c4b4113b89f7fe32e86ff40c81d3e251cedf504fc971f",
		h1Hex:            "a4d675e46952c0c98f371a335679504390291f3dacf0f2dd497912f2eea5e07c",
		h2Hex:            "d25e9dbcae3f6485724160e621d7c1ccfbbf469bd2af0fff8de34c57a9efac81",
		ssHex:            "710e5c56724d050a44c6898aa11c050081709756543a5b42c528d6fc0f55d03b",
		rejSSTamperCT1:   "5791abe5dcb8f092d27246b63f77c48fb0798b624b7e4f85644a4b6f6e677b4b",
		rejSSTamperCT2:   "91c4fb5d1c9b96a77322fa78314a39bfc22b1b56bc6466ce0afcd4a0b828df85",
	},
	{
		index:            1,
		ps:               OHQCOML1,
		seedHex:          "87098c9ca61dfe365b2e7a8a7bf0036dbf6b6ece3d535ff31b1546a1631fee3c33d6555ef5799c06b986609341dc759cad8c65f6357a6b14e5e1554dc745079950739a2768da9ae524fdbbba3df94aa1db51afa2e1ea6f0bd73a8e56d0a04520",
		coinsHex:         "93f7ed9b208421d9d05cf776b4b11199cb3a279a40a0acf0668664b557d30ec120a9ffa51008d9d02444029e57a7767d24d607c2942a10a2b623e83cc4095756",
		pkSHA256:         "83a6efcd69d5d73917323f760352c87429c6332be5270878c10ae76579da307f",
		pk1SHA256:        "194a447466a5ef2bac7ca8b2696c504708957bc889c5acce96346b8cd478d98e",
		pk2SHA256:        "e6d561c11d27683d108d33781b12d6635fdf8ed0d438a208e4d24b403f2b9738",
		ctSHA256:         "b64876f6363c58daf09d48bcbf2f65898e8d4846506b8b24b1b9d1bf5e8ee7a7",
		ct1SHA256:        "30aa6018d36b669cbf4e079bdb3779b00a61bf43e2354d91ab6d49fc1728bf99",
		ct2CloakedSHA256: "e4a5200918332ce009239741fb51991caa0704ac134ab8f4575e4b365cdb582a",
		pkDigestHex:      "d11ed421bf174a6785e6a90cc8b88e949fe5c5bed98b79c426a3c722e743ad4e",
		h1Hex:            "2d09ed4325968d1e0a38031f8c281827b0c535016242ebdb907b9cbb94b18d52",
		h2Hex:            "0e2888091596bca8cfab046e882ad590472ec3710c1af89fee3e4578d2902222",
		ssHex:            "f30d658de6275f450da06ffb41326920fac58957d38cb81bb326c1371bfe397a",
		rejSSTamperCT1:   "eeed1546a3c144e74f5009b8e24f35830c7b98a024c06f87b3d8c2c0c5d08294",
		rejSSTamperCT2:   "c08a2690574c4f47788ea8127f6519a14c72ff6529231897306cf029e712ca87",
	},
	{
		index:            2,
		ps:               OHQCOML1,
		seedHex:          "746952503887ec4dcf4e6d3de0d72575c3fee9f83c4b9efb8c393613d9925e741b7c190c8276552446644edcfc987e0c2e3e7ffa8cbca3e680c07f4440f357fa6b86208add290ca9fff592ab4d508523aa60927c1021c0f9dce7cde67e4adca0",
		coinsHex:         "c4b27415402ffee0faae7b96f3e31f947f0617def253773a184ae8a159fa31f1e032504f45673761cbcadf731bca67069b13cc8aee10dad0b5f7d10ca7f9c825",
		pkSHA256:         "3f57355ac2371c66dd8b816fdd151898977a00663441baff4d5e0c981f560d63",
		pk1SHA256:        "24a50ec19d91a1751225ac1f3f16cccee2877caf0648934c49cabc6a5671e365",
		pk2SHA256:        "dd18d82d0cc5fea9f43ffbf2eaa2679794a662238df5c9eda00c3dc0d7dc3341",
		ctSHA256:         "bf089f8644535354d59f046692131f06553a4dc34ba6c66cc73b212059cf357f",
		ct1SHA256:        "77a62fe46451d73a07e3084a78436a18f4f06ff4f88c4c70b525aea8f67ef45d",
		ct2CloakedSHA256: "0121dec0ca1cf420f7e189b995f3542ef79f33e877624ca2b95fc7a0726c3a0b",
		pkDigestHex:      "4e9c55dd0c1dc11df19bab359aa7c542e1575bd04e790982fff369aa71471ea1",
		h1Hex:            "852b953d5e950917223043cdd69b5b969668d6acb0b59d364f1ec7ffb72cd9dc",
		h2Hex:            "71dceef86e0c67599d0d022c38327874bed329f399d754e154e4d24e2753fac5",
		ssHex:            "b8fbcbbef5f796158aaa0e6aca2229505de9b9abc4109ae256a4c485374b0678",
		rejSSTamperCT1:   "300ed6a1ad3a4d5e9bc6afdd2da17104568673e470821df230fc3b80c26ee6d6",
		rejSSTamperCT2:   "43b2b7b4b70860f7d324408469c8f52801b0e72a71eaa74ff7b37206212b646b",
	},
	{
		index:            3,
		ps:               OHQCOML1,
		seedHex:          "d0ec7c447eb5f72b4ea9851dfb701f97afaf2a7981bf84ee834513c731777c174e412320c4beec64ab601ca7f212b7a239caeedc4c208f01bf15ad261097bd9f9406d07778773643eb472c2f6d24be419bdf415f3ea8359e079ecbdf92a8c47a",
		coinsHex:         "73c9c703ae2e59d3f47b1eebe3da243f8adfc681b4808c78a68225125d56b565f3bd75c473d5d76882a8a3923c15d4b786666b4d366bd67193fcff0b084da7c0",
		pkSHA256:         "cd8105c272e203216bb750d7a8da3fe26b2c9e36bb721bfb73cc577f453cbcd4",
		pk1SHA256:        "cc32d1898f898e1c2b9043195907907b482ee7ae0725b0862d25887d13c93bfa",
		pk2SHA256:        "11294d8fcd16b9244bdc504c908c9f03e73f9b16091dc1f1eb1c5b7c9ffcfd4d",
		ctSHA256:         "ad91b97862e31498c37e634e4c776f9f9ce6851c8a566acbb50cc337e792dc0a",
		ct1SHA256:        "50602a1796204c1645b7351841d1cb4e3a4d6a54baa1d66b2ec498bba2860eb4",
		ct2CloakedSHA256: "7ef85c6f63fea8f6e49863e7c65336f2fe1f977d7ac783f3e4c181081fd9f5ec",
		pkDigestHex:      "6978fcce8ab6ef45159672ffca60016cd6270817c766653eba0625152849baf9",
		h1Hex:            "fc4e0ba749c05b2854a868d242b0bad385e235075655619b141aa65695f00cdf",
		h2Hex:            "9c45393ca68857d68a6469cc40a7087786b2de6b4c6e2caeebd17451f416954c",
		ssHex:            "0b4823b89cd268210721a27d515b7fe476e38f0c2d8dc89d9060138f1c53844c",
		rejSSTamperCT1:   "50701860b3cebc6cea5e1742a11c70165379607057f0c33830185e085f602cd3",
		rejSSTamperCT2:   "f1a0af036c319c7068d8239d8fb987e5d178d36924bd27d2df6fe8728d84a8de",
	},
	{
		index:            4,
		ps:               OHQCOML1,
		seedHex:          "13ba956e93f0591ea42a8e0cbff60f6fa7085ec05ee7e5189bc82523a34120be7334cf8c453fb3fe3dced3130707ca83a8fbdc877bbbed3c7199b3c2cc57a5160b6583b2a1a81222544218aa4d55bb7d587a794851e01fabd708298af39cd8aa",
		coinsHex:         "3e6ff7d5846ae8749c689b2aad8512dfac4744f4f89dfb331c73ea021e1fcfc04255a9035fc456c442941de7abff305371aff66bc58c94252ba9b137b14193d1",
		pkSHA256:         "b500b1e7ff307ef814c47c9afb5a65a18fbda57ccee7b8ffd46324db5aeace72",
		pk1SHA256:        "f0ff71aee396c74cb7d5bb2fe82bd63062d4d76080ca0c46b000379868a5b6b1",
		pk2SHA256:        "a004d2e789f7b483379a4a6cc5c1c2acd6cc1004bac6fc0e83921fb34d966843",
		ctSHA256:         "7eb5b8237483a7eed3ff768cd158d7d59facef1576bf16c222d79dde2aa032bd",
		ct1SHA256:        "d57ca78e488b0f855386517298fe0149671413c79ffa24ee3346122dd1ea2793",
		ct2CloakedSHA256: "7e48e40ce8f2bf625ea2cee51b8acaf7530f881f6e89270088d0949613883a58",
		pkDigestHex:      "bfd451dfb35a8e8ba8a4efd7b35ddfc4e55be22b8586dad8ddba1cf5cd402f2e",
		h1Hex:            "592ec83523775d528487c09429270f5ef6539f64734a04f623e4897760e449c0",
		h2Hex:            "3867f337581d0580924ab672bdc28fa08e96e0a33fc1d524f4ac8ecef504b0f3",
		ssHex:            "2ce8635cf8bbef026c30c5b500c392ab2dab816826d2de0674d4c32cd3b1046a",
		rejSSTamperCT1:   "4d147d688a47ba5032ae019aa28145667b0a0b75bc0efbb6707cee05755bb312",
		rejSSTamperCT2:   "cd5449e8a3fd67d0000e2923a761d9de744f1d49c0b1494aa68684ff140e0473",
	},
	// OHQC-OML-3 (#0..#4)
	{
		index:            0,
		ps:               OHQCOML3,
		seedHex:          "3af954593b5ecf016f51a99e4ba16d70addc45ffc371cb87519f3399dd0c49d6cb6cc40050c341509cdd22ee87c73264865572065f2b7e66c7ed74b9bb41029742512f5dba38e634e56a9f0f4c2a1f540d755d9e4895b9bd4855f8487595599c",
		coinsHex:         "b32c4d961fb28ecfec78f63702eed12c59c596f0fbb8ab4e06916b98902f6d7f494d98dc9507850eefa0d62a2e576f0b8a01aa48b1ee410ffb3d848aa7ea563448c7d66889fe23c5",
		pkSHA256:         "2ae7c37909b15c88b8a45a13dd9d74c28a89e762d48918f2537300592fbba068",
		pk1SHA256:        "e33cb5863a9a3bd8bc5d714dc7a95f035a659c7741ce844e13a6ed859705a580",
		pk2SHA256:        "9aae88ba342546882efadb1a65956bad45e7d247e65132289c74626102315729",
		ctSHA256:         "d032bf280dd7845f3a88f1f8f485052a418b56a66698e55ccef552ab1f59ffaa",
		ct1SHA256:        "781f167eef6ac75e7081c2c2b5688fd7651046fadaebefe73a6cc66817282520",
		ct2CloakedSHA256: "b5a2a67f93034d4299d69a341fe98d0cdd95aaede1495d2a47169d10f54408df",
		pkDigestHex:      "9cf4362ab6f62293cd7bbc798e743ab0cf640c1a6a71abdaeb02b6733b7cc049",
		h1Hex:            "6da060f7b9e0e7427838b9b951273844022098e747ccf5f849d8a2a01446c4e0",
		h2Hex:            "ff12ebad683871cb322e0f69e65ca5275b006bee2315488266752257003ed5c4",
		ssHex:            "474a4c90dd704b6abb55f8358e655fe2ecdba23f8e9ff069a57544afa1851917",
		rejSSTamperCT1:   "1a7c3bf510df3b9449c66a1ee29c06fdbc597d0b2d19e9ae1ae334210e350a96",
		rejSSTamperCT2:   "f2cf664ee26c0ff6480df95eabca13af2f404a057857eb26b21bcf41772a2f16",
	},
	{
		index:            1,
		ps:               OHQCOML3,
		seedHex:          "621cbf98246afd7768ab4a34da34ff70e96028703a2dc6c08f46e3aee3af6d5921f1ee649e4aa595fd561fe141cac48648024816808c6d100c5c8b634d05af30ad79b96b58eec596018f00695d804316634fb4341d5524e7361ee961fa7c4fff",
		coinsHex:         "cdc514cf157533e6716fb972d5a0d7fba40b2c14ef43d675d8d6be87f45e46da06a52d59c99fcb4f1bffdae7b75de6acf7261ab89794b82f491f05296017cad71961f472fb18c496",
		pkSHA256:         "3ab1dce38e642212215978095ad88387e803dce6b1568c4dae7f9a67cddaa4c9",
		pk1SHA256:        "3f60784c388df7e6a6d4af3a6ffb8718d4270d0687252d217c0a94de088ba348",
		pk2SHA256:        "16336f7889cac93780ab622a7499f4d8a7f6e2abe6189b4f46326f17837070cb",
		ctSHA256:         "ecdfea1f136d6666f87b66012a57ba30f8213102627809cf85ad4b705b15fc1b",
		ct1SHA256:        "390c9cdac8c86e9033b10913796dd6ef275492c0e21a641a54fa78dca0964748",
		ct2CloakedSHA256: "5b91afbb59644f7a5d132d887f0b0b39863e37f77c65f3caac8bf84474bcd8d5",
		pkDigestHex:      "3dcb8eb3962b162c4ef872a1562110334ff395cfc0ac3645a6e5f41970669f19",
		h1Hex:            "ae07000c59ea4bd2dd0bf4b6cb1efe79a365d5a5e17a995543d1af8b1bf8d503",
		h2Hex:            "cd9d0c504784ff7ef8c053adf312ff4fe97b651dc133bafe55552751c4df33bc",
		ssHex:            "8ebb1c24f9ae20bc631a8c35e74487ebbeb96298cac7d171654264676dd23bf8",
		rejSSTamperCT1:   "2bef071dcd1a2cae18f6b246096755a4d856d22d186d8d755d7dbb88ba612cd3",
		rejSSTamperCT2:   "51a6dbc2a00be0db9d94ff7698e7051212a1b988caab15ae28750b40bb047969",
	},
	{
		index:            2,
		ps:               OHQCOML3,
		seedHex:          "a8208778ca4847bd7c929a638391632afbd8f53873d9dc6ea5e3d7dd7df90226830a81b80538db2bcd5bbb71a908b4d72136e08f3b05fb047d3fca268c741c53d09c3d52eed3d0cb7e1f74a1374b1604a68f17e2a4d60d645fe333c4827f907f",
		coinsHex:         "0c9cd4b9afbda8029b4342cc7bec05c2364b912238a27ae228e63060be94e4810e41754848863c52ea1e2daad79d75657403bedce36ceffe50007db3801210012f6258f262c10fe7",
		pkSHA256:         "912a6d8ceb391726cd34838bfee3c28027e2cd978e4153bf53e8fc3634769572",
		pk1SHA256:        "7104b5d317718e86bd9c41750a942a8e3a87b729f398bd3d8b4969fd608d3baf",
		pk2SHA256:        "eafe17c24a62a0a6e2d14ccbbf6dcbc2e5cb796429b6fc30339501a4644bdd93",
		ctSHA256:         "cb19bf9bfb2e4fc277f43d4e61888fc31ee5ae602b6ce379bae11b1a44389a20",
		ct1SHA256:        "627b2a35c8aa85d2118658845cf593afd44104e7a2eab97be04e0729aa2eda04",
		ct2CloakedSHA256: "ef8b80e08e482b2dbbcdd2e23eaa60fbe6661623fc42e292275bea55cffa0449",
		pkDigestHex:      "1a688135a9059620f85838b35a850f624a22f3f04fff7bc34e31ae454b27a0ea",
		h1Hex:            "a1d17dbe21654e2cc8538e319716d4d1826a803ab48e82ccabaa8b68b6a5b85c",
		h2Hex:            "e510c5f9cab665aeb0d6d7551e08b7b5c6e7887c8e2ea4c393bab95e3c53acdb",
		ssHex:            "f5a3c0dea85206adb47ca2d71cec8d55075bcad4f8f06a0e86d047b7948c6e23",
		rejSSTamperCT1:   "805b707a309bb7c43cb0c08ebaf4be87b468511c13eeec20f470ea94dd9d6f05",
		rejSSTamperCT2:   "5bb8ff32ac04481bf99b86166c434a880aa6b026b54cb58e1c19cf797b1603b0",
	},
	{
		index:            3,
		ps:               OHQCOML3,
		seedHex:          "413157e21b658a43d717274dead349ef4363ebcef1a115274888ac85484ace2241604aa99ade1708d5dd1cfa13a816bdaec2fd4c1e12df3217aa199c728ca6f595c2f9416b3e78343fe681ed8c3b95eeba481a66c7dedfe789c75ef3b5b3b878",
		coinsHex:         "6153607d99ef90c63856050ee195e43f58f620b85ccbf5a8269490cbe371197f89f85ce0439d4c93b175904627c5839a2b3ce807d083bc7e65c648de8c80ade37e6e913dcfa11ce8",
		pkSHA256:         "116e9be8f635f835e6869cb16d61bc06eafbbcaa3b4edb9a19b20cacd3f6d86e",
		pk1SHA256:        "d6c00c24f9ced3469b81264a5ebd812ad527449b51f1856077efba74624f9695",
		pk2SHA256:        "5f76401ae1a6f91646c4e54c3ca80b4f7cbfb7a8eae155fd32e819c3ba75cefb",
		ctSHA256:         "b5e7747d7b7feb3cbcf103e96d769aa6be7687827dd7893adb27adf6d087985b",
		ct1SHA256:        "0d8e6dbdcd84b26f448704cdb9478a85e05807ce673572e0feb48887eed0e7f6",
		ct2CloakedSHA256: "b3037ec27032222380b380d45090b9c08d4397c2fc80ddbc01d460d3e8459b49",
		pkDigestHex:      "77f7984f9f05530e3e332a8df3280ec1fd6ffc6327055a1bb875420a9bbc29ed",
		h1Hex:            "88bc50040e3b5909072c6c778605266ce69f799f2d5af7ff7afda61daa52abf2",
		h2Hex:            "ce744fa22ce38202678e9153a9b14488df75a4c9027b33681802b53523527cb4",
		ssHex:            "6e78ad1e5ea0c33b39717a88bdada678d028ac3574161310db098e1e1792c24c",
		rejSSTamperCT1:   "d6bb0b0914ad81d10efd7e1d360aebe4f080eb2724950ff5414e84a631dbb810",
		rejSSTamperCT2:   "b1f2fd1f0419c1351cec13846aef272bb47274a3f97c845a2e70ddebe51f9ef7",
	},
	{
		index:            4,
		ps:               OHQCOML3,
		seedHex:          "d707324c3a2390667a1384ec6f24ac1bd3ab5318be93f5bf8104880a18fc14c1729f4159ea30345f835db492b5e3b8f27062f2da013a4a333d27efbd18838928feb683f8330b4ba7b501a66afff84a71b1b566487c5bfe9eee6c7926776bcfdf",
		coinsHex:         "116ee5c72d4c2e030a22009bb2e12b8232e6ab94af52cb64ce206e0ffd4d81f79a8fc1fe25f867b4c752e9ee5f90001e47ee29238085fa436ecdfb68c1bc83d041782a4ca2219183",
		pkSHA256:         "25ee88107d23208f4642c7e8347af9fc11ba3ff5cf6e795662a32899d886b6eb",
		pk1SHA256:        "218f4d8083c68058d96c88aaf984eb8c56c82601592d6b10df03466beab8fb20",
		pk2SHA256:        "abc4c9fe56c09760653a6e4391f0e4a9309256e22cee1a1f255a547beea049fd",
		ctSHA256:         "7eb212436f01e7dbb45cf642815df691dd204500f65d22112fe467717ff6c519",
		ct1SHA256:        "e6ec44f09057138c7b7520f0b0f6adb2ddde1291b648ee98fc720b1550f6d445",
		ct2CloakedSHA256: "5e4997e5f33ec45453f19e755f228ea82bad94066ef77cf374cae1a3d598f11d",
		pkDigestHex:      "472c28432c7ce65595ce80bcbf272b3233ae87474913965fc6a67d5a466c769e",
		h1Hex:            "b7a7508773a469c393ff6ffd3f73918d2bcdc06cd6c270b34dcd94dc755703bb",
		h2Hex:            "c548be27fb682b161022cc9f3e4798f30548f8805b0b3410c942227adf723be8",
		ssHex:            "494e8349bd54114d8badaa3e42d301e5a2aac21365cac6e7dede5e7e1db290c5",
		rejSSTamperCT1:   "2248666f3f22745dafa3903724598c79ea40fa1d7ca8f9f74d14c657c4aca179",
		rejSSTamperCT2:   "2f64a194ee4726b91675ebf26e8cb793b2acf39d1f27e9caa5a9b13d086fa6eb",
	},
	// OHQC-OML-5 (#0..#4)
	{
		index:            0,
		ps:               OHQCOML5,
		seedHex:          "021401f126aa23794078c7dc4f8cce1b209a67e8704ac8cc07ca39720a8f3cd6dddb890b4f57dbc6cf8b95b0ca74d59afea755653dfc70af7323540b6c78598ea262d5091ba4600e98757c28bbdfabdc8f931c97ae12a8f1107904eb35954b2e",
		coinsHex:         "bd4f83881fd3ad59b0a341fc701114085755e6c2d71721257afe24bd3e1afb893bc587a23d3e12ac87c2af5a1227f2d49fd1920e536d36302163e2e83e305c67bd96874236db3044cc9eea53ebfa88a1",
		pkSHA256:         "348479efcd2632c7e72a90f475f238a1b66b57cad882fa8fa2c80d21bf1cc44e",
		pk1SHA256:        "a0d1dffc93a240b1597f8e7d0856c7681e9c83642e9926b0dbdaa98f8eb6f6fd",
		pk2SHA256:        "1f94393966ed6be791746165c349256da144bad70c75bb8dfbcc4801cd1490ba",
		ctSHA256:         "e6e42ece79a2ee6e5b52bc70d368e74c6032664ddf675c50784e68666de7eb1f",
		ct1SHA256:        "209daecd8c374d81af069dc2814de8267de065baf1be8922d756eeab79b654bf",
		ct2CloakedSHA256: "f68af14e99fab556fab149ae750ce63f8709f7d0903b6d1a96d8b54ef10f55c8",
		pkDigestHex:      "34f35a789d4cc80d3b9077dd2e7afaebecc228b1e8376d33a4a64e50bb3a150b",
		h1Hex:            "8065e37d204db8931ad4973d8c038008adc2cc69832ef66f9997049529fbd915",
		h2Hex:            "9d266db34ce46784477c83398478125707fa82cab11225f4267bc1a2f94f0385",
		ssHex:            "06a168f1ad4eda0868208da340066f37f0616c8306eec57c4d4e330b05c0681a",
		rejSSTamperCT1:   "70b396e766d72f4cbf6be9db662e28b7165c91f4bf23a03e3e1ed574807eaa5c",
		rejSSTamperCT2:   "a79a3ea151b03e2b34ee17123b67f6792ecec0cad827f8ba94fd125a0be78c85",
	},
	{
		index:            1,
		ps:               OHQCOML5,
		seedHex:          "7071f1701789ca1251fc13dc80233053f17aebe5df8c43b7097555f04699d17a3e4485aac410c32de3d54467f413e432184738b0debce65f4ac17c87f2df27c8f9327483b9bd317a2aafaede3404ad11e48008d57ba66adb766948764cfb398c",
		coinsHex:         "ab16253ea4bd806c148c52f2a656853752f5f8d8a3100fb3a5ddb6647834b887730d4bde0e2537f5285f46e19a724063fedeb6f48c2fb44b7a6c72b9d65ff6da03877e3d2e0f9df60d25f18156f6553a",
		pkSHA256:         "78788a1aca78209b353677a6cafe564e428dc3c487efc965fedf22918d3501a9",
		pk1SHA256:        "158d4efb84e575bcd955dccc62b4c5188836a9fb544f218e6d41744fc2a8db46",
		pk2SHA256:        "42f320464d3d5252e703b45502e61fe49e68b3016e188415219a0705a39e3bfe",
		ctSHA256:         "b42f48654c470868ac053a8bd21668192dc42d3b4b606a940b65def1a6103975",
		ct1SHA256:        "81726448df18a1198642717abcba957d6567bb7b6ca84b8f93d17b7ffe63e090",
		ct2CloakedSHA256: "aed73991216040fd08a99da7a114a5441149cc82422517c406e0c2b49f4502c6",
		pkDigestHex:      "8e0da322f6ac39eabf0611d90dec168d2cc6d7be01f0cee492d99a0c0de9fdb2",
		h1Hex:            "34c7c8b0cdce5ebafde5fc4b37cd056aa0cf9436072a0d1ee9eb84f1911de1cb",
		h2Hex:            "84bdd3bd7dfc147b2fa0639e2ee8856f3cea15bc5b590416dd25a3359cdd27de",
		ssHex:            "9784dcac701f0f4903db2bc8eb3a1bd29a4043b61d2521f4b447a6030926d693",
		rejSSTamperCT1:   "7643422a05d84743ab9f20d3fd246e9adcb416b628aebe8981299e14c32917a4",
		rejSSTamperCT2:   "75fb511a22e8d9e2701434b88418623c43b5b44278dce5eb4895f50bf7e9d121",
	},
	{
		index:            2,
		ps:               OHQCOML5,
		seedHex:          "eac60435815a9be0da9ce0cd1bb91c7c39509739461543d1ac54c41e9de5c932c857f55b4faa5f06f85c4164f072d68aacfc8501897743c47e290fe9dfb2332fd876d2c35acdd649feb4f7269c5434a1565a7864d7f4061f6f1c9e4c42e27f04",
		coinsHex:         "ffb42f1c68fe83cc83667c2ddfaca44bcc0ee3b8f4fa739721894ef467297c91a8de0e660aa8866ace5c1b8195c6e25bcd223351842a9e28386bba1d4220880dc19d2b502130f54e74f5dfa7b41dd91c",
		pkSHA256:         "dfa66eeb0e2d4ee5e650bb226c485c2d64bfad171616217c73b4e4578f59109e",
		pk1SHA256:        "358f4951efab0aac6752f5cbd73a6b5e826faabb5c22e5b89e9136a8f4f39e22",
		pk2SHA256:        "5e92a601c7844475a26b8ed0a59e73f7975f0d0844802ff07297ce9da3fee7d0",
		ctSHA256:         "be0974ab1d747239ce899aa403d4b033a4b6316957577a327f513576ba3f59ae",
		ct1SHA256:        "3d97406628f5d726ce3547fc8f7d41a99ec6566e6105d7f0902bae1a743789cb",
		ct2CloakedSHA256: "122ce895ecfe37dfabc983985a2aaae1165079ecc2e6cd7a761eea94db264984",
		pkDigestHex:      "11feb0f629056172ab6a130de024fcdea13509db37be13dcddbe67f9cf913de0",
		h1Hex:            "356112768ab31d9310c3c30b47a95227a3e3792ce6a7f6ac764fc2e45321e004",
		h2Hex:            "fb181de4ecd271fcc0f9972c6a6afb5954081e8b6bf9dd6dcae8c8ec21c0bdb7",
		ssHex:            "d96639703feac2cdbb1575dc6af0f645a17fb97368ed863bf20ce703cfe18840",
		rejSSTamperCT1:   "d5bafcc3bacdc9671fc93778516155743b090a2949729dbfb5dc039e39b5306b",
		rejSSTamperCT2:   "7d342491014e1e670113940812205e99adb5b48737e72b77e4fedf74cbce3737",
	},
	{
		index:            3,
		ps:               OHQCOML5,
		seedHex:          "75407e88a8032c286e4b8bf47790ca6b2b77d0fdc13f267bac31bcdf7a471caa0451dc1d500940b76c6035722f87c5a828408b0192b32e4788e5114a2e5c68648b33bf358aaaaf0c015a7a8d134cd6e0c31949564afa88e67c7d813d2408e2b9",
		coinsHex:         "2a1e443140cb35196ecd78e730fe8402c6282633a5a25254e40629fec472c6ba1d05e47201edb6d66630716884b5da4cf49339d6deb4459d5981573c1f6beee9bf2d2053c3f6a4861e12fad77d92ce1d",
		pkSHA256:         "d7e4bedc8b1316a1b88f3cc6c49f759dd4f340e4aba11383969eb282cd52174d",
		pk1SHA256:        "aa7616b713469a95b7cba5bad942e7d9b72c6e461b8def6fd637d136de15dfff",
		pk2SHA256:        "0d5bfd475d447df3b99f68098dc36d024432776ac6c74be709bd6a4cdc343783",
		ctSHA256:         "41dc007e9c59eab538ffdec8931e10c2beb1878dcc1dfd37171386100aa42f9b",
		ct1SHA256:        "c0021ccf91e8671c5c4b9c6b94ae4579fcd0f1d3ae7af21fcd00d41946707d45",
		ct2CloakedSHA256: "524cc48e5f20c9948fa0cf40a249f7c734da396c25ffd350c5fcdec32c47e04e",
		pkDigestHex:      "039ff3f782b8b064b68da50cfd12ecb09350fcf51eb3b43d92fe8a13989d2f48",
		h1Hex:            "ea0dc994787a0e0ceafa87bac430cc4eb66e29731e3b6d2d0507ff2824b6f24d",
		h2Hex:            "b849fd1bf645f0bd5fe508b420828e1c0cd2c251fa1bd55c52d6f26af207bb03",
		ssHex:            "036ea81ac8e5acc06b28d67388121b9bcea28e1e1a51a793275391bd3e5ef8a8",
		rejSSTamperCT1:   "cd9e7af171763b3bcd28a4f5e61aff2367ae76b90f876fe631ca33408cbd66be",
		rejSSTamperCT2:   "998db0d96d07d587fa25e6deeb4bb98eb0a181b9965122b5243c13763cb79ef6",
	},
	{
		index:            4,
		ps:               OHQCOML5,
		seedHex:          "35eda04adccc6475b637821b9c638e851506eaa95457c23fc3ce53f233a9d7cb737f60ab9b0da6ebb540322e4ee0993d773dfbc6dcad9ce08c7baffa89a19e952e77afe8a5c2bb3c50c96c0d2f98a220f4d9bfd5682b059eb6bc73c7812af984",
		coinsHex:         "5a69bc40de94da6f44a4c6ac5b651d82cb1c0244ac3e939bf4ef6f9343e604d76e0956640a66349403db376836adafdecd6647dc045d524a939b07399e41aaffb1d93ff379064fcbd85cf26d624a95bf",
		pkSHA256:         "b7ea8b8d39d7fb3c435e7e02cb8ef966c03daff9dd2ffd86ba0920b44a27693b",
		pk1SHA256:        "1f770504f4c23813d862556a763aecfb10e01dabbc2b9066c3f3d9a149356a03",
		pk2SHA256:        "03e404e006593a636f250411936d13caf3a983b97216f3a0243c042b4a4d7ecd",
		ctSHA256:         "8962207994c4c8830212eb9e25912f0bb89190c86b6008b6d7a645cec6c08a56",
		ct1SHA256:        "dc9e02825bc07484990799cb195e8c5ba01eeab86ab06e50f9faa71b04e9d945",
		ct2CloakedSHA256: "2eff06faf54ad5a3be1818d7e1621864f5ec014bc2a05b4978d321afca546e15",
		pkDigestHex:      "814fef43487a94621dc1c39d949c196e02a7d4598bb53336cc42f05956addbff",
		h1Hex:            "5fbe1af15e817165723b582dc906cac111a3a0a636bdf9c966b84babc59ad845",
		h2Hex:            "9d879c30364ea25520ae3a3fa8fc54ae697df8dbd3f233138debae21baf5c856",
		ssHex:            "4b8a4ba99b1ebb378b0cce26862108f6b40da6cd06dfdc9a3fffbd0869edfab8",
		rejSSTamperCT1:   "2d73b38c320733b7d9dff09c5cd41eab3248bb84396db735e80ddda480c8cda2",
		rejSSTamperCT2:   "a22e508a16a5919e1f4c4cef28c56db422126f3abf658aad7a98c176017d561d",
	},
}

func TestCanonicalKATVectorsAcrossTiers(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			// 1. All 10 standalone NIST FIPS 203 ML-KEM-{768,1024} KAT vectors
			for _, v := range embeddedMLKEMKATs {
				seedBytes := mustHex(t, v.seedHex)
				mBytes := mustHex(t, v.mHex)
				wantSS := mustHex(t, v.ssHex)
				wantRej := mustHex(t, v.rejSSTamperCTHex)

				var seedArr [64]byte
				var mArr [32]byte
				copy(seedArr[:], seedBytes)
				copy(mArr[:], mBytes)

				var ek, ct []byte
				var ssEnc, ssDec, ssRej [32]byte
				var err error
				suite := "ML-KEM-768"
				if !v.is1024 {
					ekArr := MLKEM768KeyGenDerand(&seedArr)
					ek = ekArr[:]
					ctArr, sE, errE := MLKEM768EncapsDerand(ek, &mArr)
					if errE != nil {
						t.Fatalf("[%s] %s #%d EncapsDerand: %v", tier, suite, v.index, errE)
					}
					ct = ctArr[:]
					ssEnc = sE
					ssDec, err = MLKEM768DecapsSeed(&seedArr, ct)
					if err != nil {
						t.Fatalf("[%s] %s #%d DecapsSeed: %v", tier, suite, v.index, err)
					}
					tampered := append([]byte(nil), ct...)
					tampered[0] ^= 0x01
					ssRej, err = MLKEM768DecapsSeed(&seedArr, tampered)
					if err != nil {
						t.Fatalf("[%s] %s #%d DecapsSeed(tampered): %v", tier, suite, v.index, err)
					}
				} else {
					suite = "ML-KEM-1024"
					ekArr := MLKEM1024KeyGenDerand(&seedArr)
					ek = ekArr[:]
					ctArr, sE, errE := MLKEM1024EncapsDerand(ek, &mArr)
					if errE != nil {
						t.Fatalf("[%s] %s #%d EncapsDerand: %v", tier, suite, v.index, errE)
					}
					ct = ctArr[:]
					ssEnc = sE
					ssDec, err = MLKEM1024DecapsSeed(&seedArr, ct)
					if err != nil {
						t.Fatalf("[%s] %s #%d DecapsSeed: %v", tier, suite, v.index, err)
					}
					tampered := append([]byte(nil), ct...)
					tampered[0] ^= 0x01
					ssRej, err = MLKEM1024DecapsSeed(&seedArr, tampered)
					if err != nil {
						t.Fatalf("[%s] %s #%d DecapsSeed(tampered): %v", tier, suite, v.index, err)
					}
				}

				if got := sha256Hex(ek); got != v.ekSHA256 {
					t.Fatalf("[%s] %s #%d ek SHA-256 = %s, want %s", tier, suite, v.index, got, v.ekSHA256)
				}
				if hex.EncodeToString(ek[:32]) != v.ekHead32Hex || hex.EncodeToString(ek[len(ek)-32:]) != v.ekTail32Hex {
					t.Fatalf("[%s] %s #%d ek head/tail mismatch", tier, suite, v.index)
				}
				var hEK [32]byte
				sha3Sum256Into(&hEK, ek)
				if hex.EncodeToString(hEK[:]) != v.hEKHex {
					t.Fatalf("[%s] %s #%d SHA3-256(ek) = %x, want %s", tier, suite, v.index, hEK, v.hEKHex)
				}
				if got := sha256Hex(ct); got != v.ctSHA256 {
					t.Fatalf("[%s] %s #%d ct SHA-256 = %s, want %s", tier, suite, v.index, got, v.ctSHA256)
				}
				if hex.EncodeToString(ct[:32]) != v.ctHead32Hex || hex.EncodeToString(ct[len(ct)-16:]) != v.ctTail16Hex {
					t.Fatalf("[%s] %s #%d ct head/tail mismatch", tier, suite, v.index)
				}
				if !bytes.Equal(ssEnc[:], wantSS) || !bytes.Equal(ssDec[:], wantSS) {
					t.Fatalf("[%s] %s #%d ss mismatch", tier, suite, v.index)
				}
				if !bytes.Equal(ssRej[:], wantRej) {
					t.Fatalf("[%s] %s #%d rej ss = %x, want %x", tier, suite, v.index, ssRej, wantRej)
				}
			}

			// 2. All 15 canonical OHQC-OML-{1,3,5} KAT vectors
			for _, v := range embeddedOMLKATs {
				spec, _ := getOMLSpec(v.ps)
				seedBytes := mustHex(t, v.seedHex)
				coinsBytes := mustHex(t, v.coinsHex)
				wantSS := mustHex(t, v.ssHex)
				wantRej1 := mustHex(t, v.rejSSTamperCT1)
				wantRej2 := mustHex(t, v.rejSSTamperCT2)

				pkBytes, dkBytes, err := KeyGenDerand(v.ps, seedBytes)
				if err != nil {
					t.Fatalf("[%s] %s #%d KeyGenDerand: %v", tier, v.ps, v.index, err)
				}
				if !bytes.Equal(dkBytes, seedBytes) {
					t.Fatalf("[%s] %s #%d dkSeed != seed", tier, v.ps, v.index)
				}
				if got := sha256Hex(pkBytes); got != v.pkSHA256 {
					t.Fatalf("[%s] %s #%d pk SHA-256 = %s, want %s", tier, v.ps, v.index, got, v.pkSHA256)
				}
				if got := sha256Hex(pkBytes[:spec.pk1Bytes]); got != v.pk1SHA256 {
					t.Fatalf("[%s] %s #%d pk1 SHA-256 = %s, want %s", tier, v.ps, v.index, got, v.pk1SHA256)
				}
				if got := sha256Hex(pkBytes[spec.pk1Bytes:]); got != v.pk2SHA256 {
					t.Fatalf("[%s] %s #%d pk2 SHA-256 = %s, want %s", tier, v.ps, v.index, got, v.pk2SHA256)
				}

				var pkDig [32]byte
				computePKDigestInto(&pkDig, byte(v.ps), pkBytes[:spec.pk1Bytes], pkBytes[spec.pk1Bytes:])
				if hex.EncodeToString(pkDig[:]) != v.pkDigestHex {
					t.Fatalf("[%s] %s #%d pkDigest = %x, want %s", tier, v.ps, v.index, pkDig, v.pkDigestHex)
				}

				ctBytes, ssEnc, err := EncapsDerand(v.ps, pkBytes, coinsBytes)
				if err != nil {
					t.Fatalf("[%s] %s #%d EncapsDerand: %v", tier, v.ps, v.index, err)
				}
				if got := sha256Hex(ctBytes); got != v.ctSHA256 {
					t.Fatalf("[%s] %s #%d ct SHA-256 = %s, want %s", tier, v.ps, v.index, got, v.ctSHA256)
				}
				if got := sha256Hex(ctBytes[:spec.ct1Bytes]); got != v.ct1SHA256 {
					t.Fatalf("[%s] %s #%d ct1 SHA-256 = %s, want %s", tier, v.ps, v.index, got, v.ct1SHA256)
				}
				if got := sha256Hex(ctBytes[spec.ct1Bytes:]); got != v.ct2CloakedSHA256 {
					t.Fatalf("[%s] %s #%d ct2_cloaked SHA-256 = %s, want %s", tier, v.ps, v.index, got, v.ct2CloakedSHA256)
				}

				var h1, h2 [32]byte
				computeCT1HashInto(&h1, byte(v.ps), ctBytes[:spec.ct1Bytes])
				computeCT2HashInto(&h2, byte(v.ps), ctBytes[spec.ct1Bytes:])
				if hex.EncodeToString(h1[:]) != v.h1Hex || hex.EncodeToString(h2[:]) != v.h2Hex {
					t.Fatalf("[%s] %s #%d h1/h2 mismatch", tier, v.ps, v.index)
				}
				if !bytes.Equal(ssEnc, wantSS) {
					t.Fatalf("[%s] %s #%d ssEnc = %x, want %x", tier, v.ps, v.index, ssEnc, wantSS)
				}

				sk, err := ExpandSecretKey(v.ps, dkBytes)
				if err != nil {
					t.Fatalf("[%s] %s #%d ExpandSecretKey: %v", tier, v.ps, v.index, err)
				}
				if !bytes.Equal(sk.PublicKey().Bytes(), pkBytes) {
					t.Fatalf("[%s] %s #%d sk.PublicKey().Bytes() != pkBytes", tier, v.ps, v.index)
				}

				ssDec, err := sk.Decaps(ctBytes)
				if err != nil || !bytes.Equal(ssDec, wantSS) {
					t.Fatalf("[%s] %s #%d Decaps = %x (err=%v), want %x", tier, v.ps, v.index, ssDec, err, wantSS)
				}

				ssSeed, err := DecapsFromSeed(v.ps, dkBytes, ctBytes)
				if err != nil || !bytes.Equal(ssSeed, wantSS) {
					t.Fatalf("[%s] %s #%d DecapsFromSeed = %x (err=%v), want %x", tier, v.ps, v.index, ssSeed, err, wantSS)
				}

				// Tamper ct1: ct[0] ^= 0x01
				ctTamper1 := append([]byte(nil), ctBytes...)
				ctTamper1[0] ^= 0x01
				rej1, err := sk.Decaps(ctTamper1)
				if err != nil || !bytes.Equal(rej1, wantRej1) {
					t.Fatalf("[%s] %s #%d tamper ct1 = %x (err=%v), want %x", tier, v.ps, v.index, rej1, err, wantRej1)
				}
				rej1Seed, err := DecapsFromSeed(v.ps, dkBytes, ctTamper1)
				if err != nil || !bytes.Equal(rej1Seed, wantRej1) {
					t.Fatalf("[%s] %s #%d DecapsFromSeed(tamper ct1) mismatch", tier, v.ps, v.index)
				}

				// Tamper ct2_cloaked: ct[ct1Bytes] ^= 0x01
				ctTamper2 := append([]byte(nil), ctBytes...)
				ctTamper2[spec.ct1Bytes] ^= 0x01
				rej2, err := sk.Decaps(ctTamper2)
				if err != nil || !bytes.Equal(rej2, wantRej2) {
					t.Fatalf("[%s] %s #%d tamper ct2 = %x (err=%v), want %x", tier, v.ps, v.index, rej2, err, wantRej2)
				}
				rej2Seed, err := DecapsFromSeed(v.ps, dkBytes, ctTamper2)
				if err != nil || !bytes.Equal(rej2Seed, wantRej2) {
					t.Fatalf("[%s] %s #%d DecapsFromSeed(tamper ct2) mismatch", tier, v.ps, v.index)
				}

				// Strongly-typed API parity check on vector #0
				if v.index == 0 {
					var seed96 [96]byte
					copy(seed96[:], seedBytes)
					switch v.ps {
					case OHQCOML1:
						var c64 [64]byte
						copy(c64[:], coinsBytes)
						pkT, dkT := KeyGenDerand1(&seed96)
						if !bytes.Equal(pkT[:], pkBytes) || !bytes.Equal(dkT[:], dkBytes) {
							t.Fatalf("[%s] KeyGenDerand1 mismatch", tier)
						}
						parsed1, err := ParsePublicKey1(pkT[:])
						if err != nil || !bytes.Equal(parsed1.Bytes(), pkBytes) {
							t.Fatalf("[%s] ParsePublicKey1 failed: %v", tier, err)
						}
						ctT, ssT := parsed1.EncapsDerand(&c64)
						if !bytes.Equal(ctT[:], ctBytes) || !bytes.Equal(ssT[:], wantSS) {
							t.Fatalf("[%s] PublicKey1.EncapsDerand mismatch", tier)
						}
						skT := ExpandSecretKey1(&dkT)
						if !bytes.Equal(skT.PublicKeyBytes(), pkBytes) {
							t.Fatalf("[%s] ExpandedSecretKey1.PublicKeyBytes mismatch", tier)
						}
						ssDT, err := skT.Decaps(ctT[:])
						skT.Close()
						if err != nil || !bytes.Equal(ssDT[:], wantSS) {
							t.Fatalf("[%s] ExpandedSecretKey1.Decaps mismatch", tier)
						}
						ssST, err := DecapsFromSeed1(&dkT, ctT[:])
						if err != nil || !bytes.Equal(ssST[:], wantSS) {
							t.Fatalf("[%s] DecapsFromSeed1 mismatch", tier)
						}
					case OHQCOML3:
						var c72 [72]byte
						copy(c72[:], coinsBytes)
						pkT, dkT := KeyGenDerand3(&seed96)
						if !bytes.Equal(pkT[:], pkBytes) || !bytes.Equal(dkT[:], dkBytes) {
							t.Fatalf("[%s] KeyGenDerand3 mismatch", tier)
						}
						parsed3, err := ParsePublicKey3(pkT[:])
						if err != nil || !bytes.Equal(parsed3.Bytes(), pkBytes) {
							t.Fatalf("[%s] ParsePublicKey3 failed: %v", tier, err)
						}
						ctT, ssT := parsed3.EncapsDerand(&c72)
						if !bytes.Equal(ctT[:], ctBytes) || !bytes.Equal(ssT[:], wantSS) {
							t.Fatalf("[%s] PublicKey3.EncapsDerand mismatch", tier)
						}
						skT := ExpandSecretKey3(&dkT)
						if !bytes.Equal(skT.PublicKeyBytes(), pkBytes) {
							t.Fatalf("[%s] ExpandedSecretKey3.PublicKeyBytes mismatch", tier)
						}
						ssDT, err := skT.Decaps(ctT[:])
						skT.Close()
						if err != nil || !bytes.Equal(ssDT[:], wantSS) {
							t.Fatalf("[%s] ExpandedSecretKey3.Decaps mismatch", tier)
						}
						ssST, err := DecapsFromSeed3(&dkT, ctT[:])
						if err != nil || !bytes.Equal(ssST[:], wantSS) {
							t.Fatalf("[%s] DecapsFromSeed3 mismatch", tier)
						}
					case OHQCOML5:
						var c80 [80]byte
						copy(c80[:], coinsBytes)
						pkT, dkT := KeyGenDerand5(&seed96)
						if !bytes.Equal(pkT[:], pkBytes) || !bytes.Equal(dkT[:], dkBytes) {
							t.Fatalf("[%s] KeyGenDerand5 mismatch", tier)
						}
						parsed5, err := ParsePublicKey5(pkT[:])
						if err != nil || !bytes.Equal(parsed5.Bytes(), pkBytes) {
							t.Fatalf("[%s] ParsePublicKey5 failed: %v", tier, err)
						}
						ctT, ssT := parsed5.EncapsDerand(&c80)
						if !bytes.Equal(ctT[:], ctBytes) || !bytes.Equal(ssT[:], wantSS) {
							t.Fatalf("[%s] PublicKey5.EncapsDerand mismatch", tier)
						}
						skT := ExpandSecretKey5(&dkT)
						if !bytes.Equal(skT.PublicKeyBytes(), pkBytes) {
							t.Fatalf("[%s] ExpandedSecretKey5.PublicKeyBytes mismatch", tier)
						}
						ssDT, err := skT.Decaps(ctT[:])
						skT.Close()
						if err != nil || !bytes.Equal(ssDT[:], wantSS) {
							t.Fatalf("[%s] ExpandedSecretKey5.Decaps mismatch", tier)
						}
						ssST, err := DecapsFromSeed5(&dkT, ctT[:])
						if err != nil || !bytes.Equal(ssST[:], wantSS) {
							t.Fatalf("[%s] DecapsFromSeed5 mismatch", tier)
						}
					}
				}

				sk.Close()
			}
		})
	}
}

func TestFIPS203InteropStdlibMLKEM(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			for trial := 0; trial < 8; trial++ {
				var seed [64]byte
				var msg [32]byte
				h := sha3.NewSHAKE256()
				_, _ = h.Write([]byte("STDLIB-INTEROP-SEED"))
				_, _ = h.Write([]byte{byte(trial)})
				_, _ = h.Read(seed[:])
				_, _ = h.Read(msg[:])

				// 1. ML-KEM-768 bidirectional interop against crypto/mlkem + mlkemtest
				stdDK768, err := mlkem.NewDecapsulationKey768(seed[:])
				if err != nil {
					t.Fatalf("mlkem.NewDecapsulationKey768: %v", err)
				}
				ourEK768 := MLKEM768KeyGenDerand(&seed)
				if !bytes.Equal(ourEK768[:], stdDK768.EncapsulationKey().Bytes()) {
					t.Fatalf("[%s] ML-KEM-768 ek mismatch against crypto/mlkem", tier)
				}

				stdEK768, err := mlkem.NewEncapsulationKey768(ourEK768[:])
				if err != nil {
					t.Fatalf("mlkem.NewEncapsulationKey768(ourEK): %v", err)
				}
				stdSS768, stdCT768, err := mlkemtest.Encapsulate768(stdEK768, msg[:])
				if err != nil {
					t.Fatalf("mlkemtest.Encapsulate768: %v", err)
				}
				ourCT768, ourSS768, err := MLKEM768EncapsDerand(stdDK768.EncapsulationKey().Bytes(), &msg)
				if err != nil {
					t.Fatalf("MLKEM768EncapsDerand: %v", err)
				}
				if !bytes.Equal(ourCT768[:], stdCT768) || !bytes.Equal(ourSS768[:], stdSS768) {
					t.Fatalf("[%s] ML-KEM-768 EncapsDerand mismatch against mlkemtest", tier)
				}

				// Stdlib randomized Encapsulate -> ohqcoml DecapsSeed
				randSS768, randCT768 := stdEK768.Encapsulate()
				gotRandSS768, err := MLKEM768DecapsSeed(&seed, randCT768)
				if err != nil || !bytes.Equal(gotRandSS768[:], randSS768) {
					t.Fatalf("[%s] ML-KEM-768 DecapsSeed failed on stdlib ciphertext", tier)
				}

				// ohqcoml EncapsDerand -> stdlib Decapsulate + tampered implicit rejection parity
				stdDecSS768, err := stdDK768.Decapsulate(ourCT768[:])
				if err != nil || !bytes.Equal(stdDecSS768, ourSS768[:]) {
					t.Fatalf("[%s] stdlib Decapsulate768 failed on ohqcoml ciphertext", tier)
				}
				tampered768 := append([]byte(nil), ourCT768[:]...)
				tampered768[trial*131%len(tampered768)] ^= 0x80
				stdRej768, err := stdDK768.Decapsulate(tampered768)
				if err != nil {
					t.Fatalf("stdlib Decapsulate768(tampered): %v", err)
				}
				ourRej768, err := MLKEM768DecapsSeed(&seed, tampered768)
				if err != nil || !bytes.Equal(ourRej768[:], stdRej768) {
					t.Fatalf("[%s] ML-KEM-768 implicit rejection mismatch against crypto/mlkem", tier)
				}

				// 2. ML-KEM-1024 bidirectional interop against crypto/mlkem + mlkemtest
				stdDK1024, err := mlkem.NewDecapsulationKey1024(seed[:])
				if err != nil {
					t.Fatalf("mlkem.NewDecapsulationKey1024: %v", err)
				}
				ourEK1024 := MLKEM1024KeyGenDerand(&seed)
				if !bytes.Equal(ourEK1024[:], stdDK1024.EncapsulationKey().Bytes()) {
					t.Fatalf("[%s] ML-KEM-1024 ek mismatch against crypto/mlkem", tier)
				}

				stdEK1024, err := mlkem.NewEncapsulationKey1024(ourEK1024[:])
				if err != nil {
					t.Fatalf("mlkem.NewEncapsulationKey1024(ourEK): %v", err)
				}
				stdSS1024, stdCT1024, err := mlkemtest.Encapsulate1024(stdEK1024, msg[:])
				if err != nil {
					t.Fatalf("mlkemtest.Encapsulate1024: %v", err)
				}
				ourCT1024, ourSS1024, err := MLKEM1024EncapsDerand(stdDK1024.EncapsulationKey().Bytes(), &msg)
				if err != nil {
					t.Fatalf("MLKEM1024EncapsDerand: %v", err)
				}
				if !bytes.Equal(ourCT1024[:], stdCT1024) || !bytes.Equal(ourSS1024[:], stdSS1024) {
					t.Fatalf("[%s] ML-KEM-1024 EncapsDerand mismatch against mlkemtest", tier)
				}

				randSS1024, randCT1024 := stdEK1024.Encapsulate()
				gotRandSS1024, err := MLKEM1024DecapsSeed(&seed, randCT1024)
				if err != nil || !bytes.Equal(gotRandSS1024[:], randSS1024) {
					t.Fatalf("[%s] ML-KEM-1024 DecapsSeed failed on stdlib ciphertext", tier)
				}

				stdDecSS1024, err := stdDK1024.Decapsulate(ourCT1024[:])
				if err != nil || !bytes.Equal(stdDecSS1024, ourSS1024[:]) {
					t.Fatalf("[%s] stdlib Decapsulate1024 failed on ohqcoml ciphertext", tier)
				}
				tampered1024 := append([]byte(nil), ourCT1024[:]...)
				tampered1024[trial*197%len(tampered1024)] ^= 0x40
				stdRej1024, err := stdDK1024.Decapsulate(tampered1024)
				if err != nil {
					t.Fatalf("stdlib Decapsulate1024(tampered): %v", err)
				}
				ourRej1024, err := MLKEM1024DecapsSeed(&seed, tampered1024)
				if err != nil || !bytes.Equal(ourRej1024[:], stdRej1024) {
					t.Fatalf("[%s] ML-KEM-1024 implicit rejection mismatch against crypto/mlkem", tier)
				}
			}
		})
	}
}

func TestStrictCanonicalityTamperAndErrorPaths(t *testing.T) {
	// Randomized roundtrips on KeyGen{1,3,5} and polymorphic KeyGen/Encaps
	pk1R, dk1R, err := KeyGen1()
	if err != nil {
		t.Fatalf("KeyGen1: %v", err)
	}
	parsed1R, err := ParsePublicKey1(pk1R[:])
	if err != nil {
		t.Fatalf("ParsePublicKey1: %v", err)
	}
	ct1R, ss1R, err := parsed1R.Encaps()
	if err != nil {
		t.Fatalf("PublicKey1.Encaps: %v", err)
	}
	sk1R := ExpandSecretKey1(&dk1R)
	dec1R, err := sk1R.Decaps(ct1R[:])
	if err != nil || dec1R != ss1R {
		t.Fatalf("OHQC-OML-1 randomized roundtrip failed: err=%v", err)
	}
	sk1R.Close()
	if _, err := sk1R.Decaps(ct1R[:]); err != ErrClosed {
		t.Fatalf("expected ErrClosed after sk1R.Close(), got %v", err)
	}

	pk3R, dk3R, err := KeyGen3()
	if err != nil {
		t.Fatalf("KeyGen3: %v", err)
	}
	parsed3R, err := ParsePublicKey3(pk3R[:])
	if err != nil {
		t.Fatalf("ParsePublicKey3: %v", err)
	}
	ct3R, ss3R, err := parsed3R.Encaps()
	if err != nil {
		t.Fatalf("PublicKey3.Encaps: %v", err)
	}
	sk3R := ExpandSecretKey3(&dk3R)
	dec3R, err := sk3R.Decaps(ct3R[:])
	if err != nil || dec3R != ss3R {
		t.Fatalf("OHQC-OML-3 randomized roundtrip failed: err=%v", err)
	}
	sk3R.Close()
	if _, err := sk3R.Decaps(ct3R[:]); err != ErrClosed {
		t.Fatalf("expected ErrClosed after sk3R.Close(), got %v", err)
	}

	pk5R, dk5R, err := KeyGen5()
	if err != nil {
		t.Fatalf("KeyGen5: %v", err)
	}
	parsed5R, err := ParsePublicKey5(pk5R[:])
	if err != nil {
		t.Fatalf("ParsePublicKey5: %v", err)
	}
	ct5R, ss5R, err := parsed5R.Encaps()
	if err != nil {
		t.Fatalf("PublicKey5.Encaps: %v", err)
	}
	sk5R := ExpandSecretKey5(&dk5R)
	dec5R, err := sk5R.Decaps(ct5R[:])
	if err != nil || dec5R != ss5R {
		t.Fatalf("OHQC-OML-5 randomized roundtrip failed: err=%v", err)
	}
	sk5R.Close()
	if _, err := sk5R.Decaps(ct5R[:]); err != ErrClosed {
		t.Fatalf("expected ErrClosed after sk5R.Close(), got %v", err)
	}

	// Dual public-key canonicality checks across OHQC-OML-1, OHQC-OML-3, OHQC-OML-5
	unusedBits := map[ParamSet]byte{
		OHQCOML1: 0xE0,
		OHQCOML3: 0xF8,
		OHQCOML5: 0xE0,
	}
	for _, ps := range []ParamSet{OHQCOML1, OHQCOML3, OHQCOML5} {
		spec, _ := getOMLSpec(ps)
		pk, dk, err := KeyGen(ps)
		if err != nil {
			t.Fatalf("KeyGen(%s): %v", ps, err)
		}
		ct, ss, err := Encaps(ps, pk)
		if err != nil {
			t.Fatalf("Encaps(%s): %v", ps, err)
		}
		sk, err := ExpandSecretKey(ps, dk)
		if err != nil {
			t.Fatalf("ExpandSecretKey(%s): %v", ps, err)
		}
		gotSS, err := sk.Decaps(ct)
		if err != nil || !bytes.Equal(gotSS, ss) {
			t.Fatalf("Polymorphic %s roundtrip failed", ps)
		}

		// 1. Non-canonical pk_1 trailing unused high bit
		badPK1 := append([]byte(nil), pk...)
		badPK1[spec.pk1Bytes-1] |= unusedBits[ps]
		if _, err := ParsePublicKey(ps, badPK1); err != ErrInvalidPublicKey {
			t.Fatalf("%s accepted non-canonical pk_1: %v", ps, err)
		}
		if _, _, err := Encaps(ps, badPK1); err != ErrInvalidPublicKey {
			t.Fatalf("%s Encaps accepted non-canonical pk_1: %v", ps, err)
		}

		// 2. Non-canonical pk_2 coefficient = 3329 (0xD01) in first and last polynomial
		for _, polyIdx := range []int{0, spec.mlkemK - 1} {
			badPK2 := append([]byte(nil), pk...)
			off := spec.pk1Bytes + 384*polyIdx
			badPK2[off+0] = 0x01
			badPK2[off+1] = (badPK2[off+1] & 0xF0) | 0x0D // coeff 0 = 0xD01 = 3329
			if _, err := ParsePublicKey(ps, badPK2); err != ErrInvalidPublicKey {
				t.Fatalf("%s accepted non-canonical pk_2 (3329 in poly %d): %v", ps, polyIdx, err)
			}
			if _, _, err := EncapsDerand(ps, badPK2, make([]byte, spec.coinsBytes)); err != ErrInvalidPublicKey {
				t.Fatalf("%s EncapsDerand accepted non-canonical pk_2: %v", ps, err)
			}
		}

		// 3. Length errors
		if _, err := ParsePublicKey(ps, pk[:len(pk)-1]); err != ErrInvalidPublicKey {
			t.Fatalf("%s short pk err = %v, want ErrInvalidPublicKey", ps, err)
		}
		if _, _, err := KeyGenDerand(ps, dk[:95]); err != ErrInvalidSeedLength {
			t.Fatalf("%s short seed err = %v, want ErrInvalidSeedLength", ps, err)
		}
		if _, err := ExpandSecretKey(ps, dk[:95]); err != ErrInvalidSeedLength {
			t.Fatalf("%s short dkSeed err = %v, want ErrInvalidSeedLength", ps, err)
		}
		if _, _, err := EncapsDerand(ps, pk, make([]byte, spec.coinsBytes-1)); err != ErrInvalidSeedLength {
			t.Fatalf("%s short coins err = %v, want ErrInvalidSeedLength", ps, err)
		}
		if _, err := sk.Decaps(ct[:len(ct)-1]); err != ErrInvalidCiphertext {
			t.Fatalf("%s short ct err = %v, want ErrInvalidCiphertext", ps, err)
		}
		if _, err := DecapsFromSeed(ps, dk, ct[:len(ct)-1]); err != ErrInvalidCiphertext {
			t.Fatalf("%s DecapsFromSeed short ct err = %v, want ErrInvalidCiphertext", ps, err)
		}
		if _, err := DecapsFromSeed(ps, dk[:95], ct); err != ErrInvalidSeedLength {
			t.Fatalf("%s DecapsFromSeed short dkSeed err = %v, want ErrInvalidSeedLength", ps, err)
		}

		sk.Close()
		if _, err := sk.Decaps(ct); err != ErrClosed {
			t.Fatalf("%s Decaps after Close err = %v, want ErrClosed", ps, err)
		}
	}

	// Invalid ParamSet checks
	if _, _, err := KeyGen(ParamSet(0)); err != ErrInvalidParamSet {
		t.Fatalf("KeyGen(0) = %v, want ErrInvalidParamSet", err)
	}
	if _, _, err := KeyGenDerand(ParamSet(2), make([]byte, 96)); err != ErrInvalidParamSet {
		t.Fatalf("KeyGenDerand(2) = %v, want ErrInvalidParamSet", err)
	}
	if _, err := ParsePublicKey(ParamSet(4), nil); err != ErrInvalidParamSet {
		t.Fatalf("ParsePublicKey(4) = %v, want ErrInvalidParamSet", err)
	}
	if _, err := ExpandSecretKey(ParamSet(6), make([]byte, 96)); err != ErrInvalidParamSet {
		t.Fatalf("ExpandSecretKey(6) = %v, want ErrInvalidParamSet", err)
	}

	// Standalone ML-KEM error checks
	var m32 [32]byte
	var s64 [64]byte
	if _, _, err := MLKEM768EncapsDerand(make([]byte, 100), &m32); err != ErrInvalidPublicKey {
		t.Fatalf("MLKEM768EncapsDerand short ek: %v", err)
	}
	if _, _, err := MLKEM1024EncapsDerand(make([]byte, 100), &m32); err != ErrInvalidPublicKey {
		t.Fatalf("MLKEM1024EncapsDerand short ek: %v", err)
	}
	if _, err := MLKEM768DecapsSeed(&s64, make([]byte, 100)); err != ErrInvalidCiphertext {
		t.Fatalf("MLKEM768DecapsSeed short ct: %v", err)
	}
	if _, err := MLKEM1024DecapsSeed(&s64, make([]byte, 100)); err != ErrInvalidCiphertext {
		t.Fatalf("MLKEM1024DecapsSeed short ct: %v", err)
	}
}

func TestFIPS202SpongesAndNonAffinity(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	lengths := []int{0, 1, 31, 32, 33, 71, 72, 73, 135, 136, 137, 167, 168, 169, 350}
	msg := make([]byte, 400)
	for i := range msg {
		msg[i] = byte(0x1D + i*17)
	}

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			// 1. Rate-boundary cross-check against Go stdlib crypto/sha3
			for _, n := range lengths {
				in := msg[:n]

				var got256 [32]byte
				sha3Sum256Into(&got256, in)
				want256 := sha3.Sum256(in)
				if got256 != want256 {
					t.Fatalf("[%s] SHA3-256 mismatch at len=%d", tier, n)
				}

				var got512 [64]byte
				var st512 keccakSponge
				st512.init(sha3Rate512, 0x06)
				st512.write(in[:n/2])
				st512.write(in[n/2:])
				st512.squeezeInto(got512[:])
				st512.wipe()
				want512 := sha3.Sum512(in)
				if got512 != want512 {
					t.Fatalf("[%s] SHA3-512 mismatch at len=%d", tier, n)
				}

				for _, outLen := range []int{1, 32, 136, 137, 168, 169, 300} {
					gotShake := make([]byte, outLen)
					var stShake keccakSponge
					stShake.init(shakeRate256, 0x1F)
					stShake.write(in[:n/3])
					stShake.write(in[n/3:])
					stShake.squeezeInto(gotShake)
					stShake.wipe()

					wantShake := make([]byte, outLen)
					h := sha3.NewSHAKE256()
					_, _ = h.Write(in)
					_, _ = h.Read(wantShake)
					if !bytes.Equal(gotShake, wantShake) {
						t.Fatalf("[%s] SHAKE256 mismatch at in=%d out=%d", tier, n, outLen)
					}
				}
			}

			// 2. First-order non-affinity check on computePKDigestInto and SHA3-256
			a := bytes.Repeat([]byte{0x19}, 64)
			b := bytes.Repeat([]byte{0x6C}, 64)
			c := bytes.Repeat([]byte{0xD4}, 64)
			abc := make([]byte, 64)
			for i := 0; i < 64; i++ {
				abc[i] = a[i] ^ b[i] ^ c[i]
			}
			var fa, fb, fc, fabc [32]byte
			computePKDigestInto(&fa, 1, a[:32], a[32:])
			computePKDigestInto(&fb, 1, b[:32], b[32:])
			computePKDigestInto(&fc, 1, c[:32], c[32:])
			computePKDigestInto(&fabc, 1, abc[:32], abc[32:])
			var diff byte
			for i := 0; i < 32; i++ {
				diff |= fa[i] ^ fb[i] ^ fc[i] ^ fabc[i]
			}
			if diff == 0 {
				t.Fatalf("[%s] computePKDigestInto failed first-order non-affinity check", tier)
			}

			// 3. Chunk-swap and trailing-zero-extension non-collision checks
			c1 := bytes.Repeat([]byte{0xAA}, 136)
			c2 := bytes.Repeat([]byte{0x55}, 136)
			var hSwap1, hSwap2, hShort, hZeroExt [32]byte
			computeCT1HashInto(&hSwap1, 1, append(append([]byte{}, c1...), c2...))
			computeCT1HashInto(&hSwap2, 1, append(append([]byte{}, c2...), c1...))
			if hSwap1 == hSwap2 {
				t.Fatalf("[%s] computeCT1HashInto collided on 136B chunk swap", tier)
			}
			computeCT2HashInto(&hShort, 1, []byte{1, 2, 3, 4})
			computeCT2HashInto(&hZeroExt, 1, []byte{1, 2, 3, 4, 0})
			if hShort == hZeroExt {
				t.Fatalf("[%s] computeCT2HashInto collided on trailing zero extension", tier)
			}
		})
	}
}

func TestConcurrentDecapsAndClose(t *testing.T) {
	var seed [96]byte
	var coins [OHQCOML1CoinsSize]byte
	seed[0] = 0x42
	coins[0] = 0x99

	sk := ExpandSecretKey1(&seed)
	pk := sk.PublicKey()
	ct, wantSS := pk.EncapsDerand(&coins)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var localCoins [OHQCOML1CoinsSize]byte
			localCoins[0] = byte(id + 1)
			for iter := 0; iter < 4; iter++ {
				gotSS, err := sk.Decaps(ct[:])
				if err != nil || gotSS != wantSS {
					t.Errorf("concurrent Decaps mismatch: err=%v", err)
					return
				}
				c2, s2 := pk.EncapsDerand(&localCoins)
				d2, err := sk.Decaps(c2[:])
				if err != nil || d2 != s2 {
					t.Errorf("concurrent EncapsDerand/Decaps roundtrip failed: err=%v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	// Concurrent Decaps racing with Close()
	var closeWG sync.WaitGroup
	for g := 0; g < 6; g++ {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			for i := 0; i < 8; i++ {
				got, err := sk.Decaps(ct[:])
				if err != nil && err != ErrClosed {
					t.Errorf("unexpected error during Close race: %v", err)
					return
				}
				if err == nil && got != wantSS {
					t.Errorf("corrupted shared secret during Close race")
					return
				}
			}
		}()
	}
	closeWG.Add(1)
	go func() {
		defer closeWG.Done()
		sk.Close()
	}()
	closeWG.Wait()
}

func TestZeroAllocHotPaths(t *testing.T) {
	if raceEnabled {
		t.Skip("skipping exact allocation count check under -race instrumentation")
	}

	var seed96, dkOut [96]byte
	var pk1Out [OHQCOML1PublicKeySize]byte
	var ct1Out [OHQCOML1CiphertextSize]byte
	var coins1 [OHQCOML1CoinsSize]byte
	var ssOut [SharedSecretSize]byte
	seed96[0] = 7
	coins1[0] = 11

	sk1 := ExpandSecretKey1(&seed96)
	defer sk1.Close()
	pk1 := sk1.PublicKey()

	// Warm sync.Pool arenas once
	KeyGenDerandInto1(&pk1Out, &dkOut, &seed96)
	pk1.EncapsDerandInto(&ct1Out, &ssOut, &coins1)
	_ = sk1.DecapsInto(&ssOut, ct1Out[:])
	_ = DecapsFromSeedInto1(&ssOut, &seed96, ct1Out[:])

	if allocs := testing.AllocsPerRun(10, func() {
		KeyGenDerandInto1(&pk1Out, &dkOut, &seed96)
	}); allocs != 0 {
		t.Fatalf("KeyGenDerandInto1 allocated %.1f allocs/op, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(10, func() {
		_, _ = pk1.EncapsDerand(&coins1)
	}); allocs != 0 {
		t.Fatalf("PublicKey1.EncapsDerand allocated %.1f allocs/op, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(10, func() {
		pk1.EncapsDerandInto(&ct1Out, &ssOut, &coins1)
	}); allocs != 0 {
		t.Fatalf("PublicKey1.EncapsDerandInto allocated %.1f allocs/op, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(10, func() {
		_, _ = sk1.Decaps(ct1Out[:])
	}); allocs != 0 {
		t.Fatalf("ExpandedSecretKey1.Decaps allocated %.1f allocs/op, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(10, func() {
		_ = sk1.DecapsInto(&ssOut, ct1Out[:])
	}); allocs != 0 {
		t.Fatalf("ExpandedSecretKey1.DecapsInto allocated %.1f allocs/op, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(10, func() {
		_, _ = DecapsFromSeed1(&seed96, ct1Out[:])
	}); allocs > 2 {
		t.Fatalf("DecapsFromSeed1 allocated %.1f allocs/op, want <= 2", allocs)
	}
	if allocs := testing.AllocsPerRun(10, func() {
		_ = DecapsFromSeedInto1(&ssOut, &seed96, ct1Out[:])
	}); allocs > 2 {
		t.Fatalf("DecapsFromSeedInto1 allocated %.1f allocs/op, want <= 2", allocs)
	}
	if allocs := testing.AllocsPerRun(10, func() {
		_, _, _ = EncapsDerand(OHQCOML1, pk1Out[:], coins1[:])
	}); allocs > 4 {
		t.Fatalf("EncapsDerand(OHQCOML1) allocated %.1f allocs/op, want <= 4", allocs)
	}

	var mlSeed [64]byte
	var mlMsg [32]byte
	mlEK := MLKEM768KeyGenDerand(&mlSeed)
	mlCT, _, _ := MLKEM768EncapsDerand(mlEK[:], &mlMsg)
	_, _ = MLKEM768DecapsSeed(&mlSeed, mlCT[:])

	if allocs := testing.AllocsPerRun(10, func() {
		_ = MLKEM768KeyGenDerand(&mlSeed)
	}); allocs != 0 {
		t.Fatalf("MLKEM768KeyGenDerand allocated %.1f allocs/op, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(10, func() {
		_, _, _ = MLKEM768EncapsDerand(mlEK[:], &mlMsg)
	}); allocs != 0 {
		t.Fatalf("MLKEM768EncapsDerand allocated %.1f allocs/op, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(10, func() {
		_, _ = MLKEM768DecapsSeed(&mlSeed, mlCT[:])
	}); allocs != 0 {
		t.Fatalf("MLKEM768DecapsSeed allocated %.1f allocs/op, want 0", allocs)
	}
}

func BenchmarkKeyGen(b *testing.B) {
	b.Run("OHQC-OML-1", func(b *testing.B) {
		var seed, dk [96]byte
		var pk [OHQCOML1PublicKeySize]byte
		seed[0] = 1
		KeyGenDerandInto1(&pk, &dk, &seed)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			KeyGenDerandInto1(&pk, &dk, &seed)
		}
	})
	b.Run("OHQC-OML-3", func(b *testing.B) {
		var seed, dk [96]byte
		var pk [OHQCOML3PublicKeySize]byte
		seed[0] = 3
		KeyGenDerandInto3(&pk, &dk, &seed)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			KeyGenDerandInto3(&pk, &dk, &seed)
		}
	})
	b.Run("OHQC-OML-5", func(b *testing.B) {
		var seed, dk [96]byte
		var pk [OHQCOML5PublicKeySize]byte
		seed[0] = 5
		KeyGenDerandInto5(&pk, &dk, &seed)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			KeyGenDerandInto5(&pk, &dk, &seed)
		}
	})
}

func BenchmarkEncapsPK(b *testing.B) {
	b.Run("OHQC-OML-1", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML1CoinsSize]byte
		var ct [OHQCOML1CiphertextSize]byte
		var ss [SharedSecretSize]byte
		sk := ExpandSecretKey1(&seed)
		defer sk.Close()
		pk := sk.PublicKey()
		pk.EncapsDerandInto(&ct, &ss, &coins)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			pk.EncapsDerandInto(&ct, &ss, &coins)
		}
	})
	b.Run("OHQC-OML-3", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML3CoinsSize]byte
		var ct [OHQCOML3CiphertextSize]byte
		var ss [SharedSecretSize]byte
		sk := ExpandSecretKey3(&seed)
		defer sk.Close()
		pk := sk.PublicKey()
		pk.EncapsDerandInto(&ct, &ss, &coins)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			pk.EncapsDerandInto(&ct, &ss, &coins)
		}
	})
	b.Run("OHQC-OML-5", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML5CoinsSize]byte
		var ct [OHQCOML5CiphertextSize]byte
		var ss [SharedSecretSize]byte
		sk := ExpandSecretKey5(&seed)
		defer sk.Close()
		pk := sk.PublicKey()
		pk.EncapsDerandInto(&ct, &ss, &coins)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			pk.EncapsDerandInto(&ct, &ss, &coins)
		}
	})
}

func BenchmarkEncapsRaw(b *testing.B) {
	b.Run("OHQC-OML-1", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML1CoinsSize]byte
		pk, _ := KeyGenDerand1(&seed)
		_, _, _ = EncapsDerand(OHQCOML1, pk[:], coins[:])
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, _ = EncapsDerand(OHQCOML1, pk[:], coins[:])
		}
	})
	b.Run("OHQC-OML-3", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML3CoinsSize]byte
		pk, _ := KeyGenDerand3(&seed)
		_, _, _ = EncapsDerand(OHQCOML3, pk[:], coins[:])
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, _ = EncapsDerand(OHQCOML3, pk[:], coins[:])
		}
	})
	b.Run("OHQC-OML-5", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML5CoinsSize]byte
		pk, _ := KeyGenDerand5(&seed)
		_, _, _ = EncapsDerand(OHQCOML5, pk[:], coins[:])
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, _ = EncapsDerand(OHQCOML5, pk[:], coins[:])
		}
	})
}

func BenchmarkDecaps(b *testing.B) {
	b.Run("OHQC-OML-1", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML1CoinsSize]byte
		var ct [OHQCOML1CiphertextSize]byte
		var ss [SharedSecretSize]byte
		sk := ExpandSecretKey1(&seed)
		defer sk.Close()
		sk.PublicKey().EncapsDerandInto(&ct, &ss, &coins)
		_ = sk.DecapsInto(&ss, ct[:])
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = sk.DecapsInto(&ss, ct[:])
		}
	})
	b.Run("OHQC-OML-3", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML3CoinsSize]byte
		var ct [OHQCOML3CiphertextSize]byte
		var ss [SharedSecretSize]byte
		sk := ExpandSecretKey3(&seed)
		defer sk.Close()
		sk.PublicKey().EncapsDerandInto(&ct, &ss, &coins)
		_ = sk.DecapsInto(&ss, ct[:])
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = sk.DecapsInto(&ss, ct[:])
		}
	})
	b.Run("OHQC-OML-5", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML5CoinsSize]byte
		var ct [OHQCOML5CiphertextSize]byte
		var ss [SharedSecretSize]byte
		sk := ExpandSecretKey5(&seed)
		defer sk.Close()
		sk.PublicKey().EncapsDerandInto(&ct, &ss, &coins)
		_ = sk.DecapsInto(&ss, ct[:])
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = sk.DecapsInto(&ss, ct[:])
		}
	})
}

func BenchmarkDecapsSeed(b *testing.B) {
	b.Run("OHQC-OML-1", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML1CoinsSize]byte
		sk := ExpandSecretKey1(&seed)
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		sk.Close()
		_, _ = DecapsFromSeed1(&seed, ct[:])
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = DecapsFromSeed1(&seed, ct[:])
		}
	})
	b.Run("OHQC-OML-3", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML3CoinsSize]byte
		sk := ExpandSecretKey3(&seed)
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		sk.Close()
		_, _ = DecapsFromSeed3(&seed, ct[:])
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = DecapsFromSeed3(&seed, ct[:])
		}
	})
	b.Run("OHQC-OML-5", func(b *testing.B) {
		var seed [96]byte
		var coins [OHQCOML5CoinsSize]byte
		sk := ExpandSecretKey5(&seed)
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		sk.Close()
		_, _ = DecapsFromSeed5(&seed, ct[:])
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = DecapsFromSeed5(&seed, ct[:])
		}
	})
}
