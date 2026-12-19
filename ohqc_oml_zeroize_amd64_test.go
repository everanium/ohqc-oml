//go:build amd64 && !purego

package ohqcoml

import (
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"
)

//go:noescape
func dumpSIMDRegs(dst *[288]uint64, simdMode uint8)

//go:noescape
func dirtySIMDRegForTest(masked uint64)

//go:noescape
func dirtyYMMUpperForTest(masked uint64)

//go:noescape
func dirtyZMM27ForTest(masked uint64)

const (
	hasSIMDRegProbe    = true
	omlResidueGap      = 1 << 10
	omlResiduePad      = 2 << 10
	omlResidueWindow   = 32 << 10
	omlResidueSentinel = uint64(0x5A5A5A5A5A5A5A5A)
	omlSIMDWords       = 288
	omlStackWords      = omlResidueWindow / 8
	omlTotalWords      = omlStackWords + omlSIMDWords
)

//go:noinline
func omlResidueGrow(i int) byte {
	var pad [4 * omlResidueWindow]byte
	pad[i] = 1
	return pad[(i+1)%len(pad)]
}

//go:noinline
//go:nocheckptr
func omlResidueProbe(fn func(), res []uint64, regs *[omlSIMDWords]uint64, simdMode uint8) {
	var anchor uint64
	top := unsafe.Pointer(uintptr(unsafe.Add(unsafe.Pointer(&anchor), -omlResidueGap)) &^ 7)
	for i := range res {
		*(*uint64)(unsafe.Add(top, -8*(i+1))) = omlResidueSentinel
	}
	omlResidueDeep(fn, 0, regs, simdMode)
	for i := range res {
		res[i] = *(*uint64)(unsafe.Add(top, -8*(i+1)))
	}
}

//go:noinline
func omlResidueDeep(fn func(), i int, regs *[omlSIMDWords]uint64, simdMode uint8) byte {
	var pad [omlResiduePad]byte
	pad[i] = 1
	dumpSIMDRegs(regs, simdMode)
	fn()
	dumpSIMDRegs(regs, simdMode)
	return pad[(i+7)%len(pad)]
}

//go:noinline
func captureOMLFrameAndRegResidue(call func(), dst *[omlTotalWords]uint64) int {
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	var simdMode uint8
	if hasAVX512 && TierCode() >= TierAVX512 {
		simdMode = 2
	} else if hasAVX2 && TierCode() >= TierAVX2 {
		simdMode = 1
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		omlResidueGrow(0)
		var simd [omlSIMDWords]uint64
		omlResidueProbe(call, dst[:omlStackWords], &simd, simdMode)
		copy(dst[omlStackWords:], simd[:])
	}()
	<-done
	written := 0
	for i := 0; i < omlStackWords; i++ {
		if dst[i] != omlResidueSentinel {
			written++
		}
	}
	return written
}

func testOMLArchAsmNegativeControls(t *testing.T, res *[omlTotalWords]uint64) {
	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	t.Run("NegativeControl_YMMUpper", func(t *testing.T) {
		if !hasAVX2 {
			t.Skip("host CPU lacks AVX2")
		}
		if err := SetTier("avx2"); err != nil {
			t.Fatalf("SetTier(avx2): %v", err)
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0xD15EA5ED2468ACE1)
		masked := secret ^ mask
		written := captureOMLFrameAndRegResidue(func() {
			dirtyYMMUpperForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("NegativeControl_YMMUpper: no stack words were written inside the probe window")
		}
		if _, _, inStack := scanForOMLWordsInStack(res, []uint64{secret}); inStack {
			t.Fatal("NegativeControl_YMMUpper: sentinel unexpectedly appeared in stack window instead of Y11[255:128]")
		}
		if _, _, found := scanForOMLWordsInRegs(res, []uint64{secret}); !found {
			t.Fatal("NegativeControl_YMMUpper: sentinel planted ONLY in Y11[255:128] was not detected by dumpVEX")
		}
	})

	t.Run("NegativeControl_ZMM27", func(t *testing.T) {
		if !hasAVX512 {
			t.Skip("host CPU lacks AVX-512")
		}
		if err := SetTier("avx512"); err != nil {
			t.Fatalf("SetTier(avx512): %v", err)
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0xFA11DEAD97531BDF)
		masked := secret ^ mask
		written := captureOMLFrameAndRegResidue(func() {
			dirtyZMM27ForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("NegativeControl_ZMM27: no stack words were written inside the probe window")
		}
		if _, _, inStack := scanForOMLWordsInStack(res, []uint64{secret}); inStack {
			t.Fatal("NegativeControl_ZMM27: sentinel unexpectedly appeared in stack window instead of Z27[511:128]")
		}
		if _, _, found := scanForOMLWordsInRegs(res, []uint64{secret}); !found {
			t.Fatal("NegativeControl_ZMM27: sentinel planted ONLY in Z27[511:128] was not detected by dumpEVEX")
		}
	})
}

func testOMLArchAsmKernels(t *testing.T, tier string, res *[omlTotalWords]uint64) {
	t.Helper()

	probeKernel := func(name string, fn func(), targets []uint64) {
		t.Helper()
		if written := captureOMLFrameAndRegResidue(fn, res); written == 0 {
			t.Fatalf("[%s] %s: probe missed stack window", tier, name)
		}
		if word, off, found := scanForOMLWords(res, targets); found {
			t.Fatalf("[%s] %s leaked word %#016x at offset %d", tier, name, word, off)
		}
	}

	polyIn := new([256]int16)
	polyWork := new([256]int16)
	for i := 0; i < 256; i++ {
		polyIn[i] = int16(389 + (i*109)%2900)
	}

	bmA := new([4][256]int16)
	bmB := new([4][256]int16)
	bmOut := new([256]int16)
	for j := 0; j < 4; j++ {
		for i := 0; i < 256; i++ {
			bmA[j][i] = int16(211 + ((i+3)*(j+5)*149)%3000)
			bmB[j][i] = int16(263 + ((i+7)*(j+11)*179)%3000)
		}
	}

	normIn := new([256]int16)
	normWork := new([256]int16)
	for i := 0; i < 256; i++ {
		normIn[i] = int16((i*79)%6500) - 3200
	}

	cbdBuf := new([128]byte)
	cbdOut := new([256]int16)
	for i := range cbdBuf {
		cbdBuf[i] = byte(0x4D + i*17)
	}

	encOut := new([384]byte)
	decOut := new([256]int16)

	kecOrig := new([25]uint64)
	kecWork := new([25]uint64)
	for i := 0; i < 25; i++ {
		kecOrig[i] = uint64(0x13579BDF2468ACE0) ^ (uint64(i+5) * 0x94D049BB133111EB)
	}

	xDst := make([]byte, 1088)
	xA := make([]byte, 1088)
	xB := make([]byte, 1088)
	for i := range xA {
		xA[i] = byte(0x53 + i*7)
		xB[i] = byte(0xA7 + i*13)
	}

	switch tier {
	case "pclmul":
		*polyWork = *polyIn
		probeKernel("mlkemNTTPCLMUL", func() { mlkemNTTPCLMUL(polyWork) }, poly256ToNonZeroWords(polyIn, polyWork))

		afterNTT := new([256]int16)
		*afterNTT = *polyWork
		probeKernel("mlkemInvNTTPCLMUL", func() { mlkemInvNTTPCLMUL(polyWork) }, poly256ToNonZeroWords(afterNTT, polyWork))

		probeKernel("mlkemBaseMulAccPCLMUL", func() { mlkemBaseMulAccPCLMUL(bmOut, &bmA[0], &bmB[0], 4) }, poly256ToNonZeroWords(&bmA[0], &bmB[0], bmOut))

		*normWork = *normIn
		probeKernel("mlkemPolyNormalizePCLMUL", func() { mlkemPolyNormalizePCLMUL(normWork) }, poly256ToNonZeroWords(normIn, normWork))

		probeKernel("mlkemCBD2PCLMUL", func() { mlkemCBD2PCLMUL(cbdOut, cbdBuf) }, bytesToNonZeroWords(cbdBuf[:]))

		probeKernel("mlkemEncode12PCLMUL", func() { mlkemEncode12PCLMUL(encOut, polyIn) }, append(poly256ToNonZeroWords(polyIn), bytesToNonZeroWords(encOut[:64])...))

		probeKernel("mlkemDecode12CheckPCLMUL", func() { _ = mlkemDecode12CheckPCLMUL(decOut, encOut) }, append(bytesToNonZeroWords(encOut[:64]), poly256ToNonZeroWords(decOut)...))

		*kecWork = *kecOrig
		probeKernel("keccakF1600PCLMUL", func() { keccakF1600PCLMUL(kecWork) }, u64SliceToNonZeroWords(kecOrig[:], kecWork[:]))

		st2Orig := new([25][2]uint64)
		st2Work := new([25][2]uint64)
		var st2Flat []uint64
		for i := 0; i < 25; i++ {
			st2Orig[i][0] = kecOrig[i] ^ 0x1111222233334444
			st2Orig[i][1] = kecOrig[i] ^ 0x5555666677778888
			st2Flat = append(st2Flat, st2Orig[i][0], st2Orig[i][1])
		}
		*st2Work = *st2Orig
		probeKernel("keccakF1600x2PCLMUL", func() { keccakF1600x2PCLMUL(st2Work) }, u64SliceToNonZeroWords(st2Flat))

		probeKernel("xorBytesPCLMUL", func() { xorBytesPCLMUL(&xDst[0], &xA[0], &xB[0], len(xDst)) }, bytesToNonZeroWords(xA[:64], xB[:64], xDst[:64]))

	case "avx2":
		*polyWork = *polyIn
		probeKernel("mlkemNTTAVX2", func() { mlkemNTTAVX2(polyWork) }, poly256ToNonZeroWords(polyIn, polyWork))

		afterNTT := new([256]int16)
		*afterNTT = *polyWork
		probeKernel("mlkemInvNTTAVX2", func() { mlkemInvNTTAVX2(polyWork) }, poly256ToNonZeroWords(afterNTT, polyWork))

		probeKernel("mlkemBaseMulAccAVX2", func() { mlkemBaseMulAccAVX2(bmOut, &bmA[0], &bmB[0], 4) }, poly256ToNonZeroWords(&bmA[0], &bmB[0], bmOut))

		*normWork = *normIn
		probeKernel("mlkemPolyNormalizeAVX2", func() { mlkemPolyNormalizeAVX2(normWork) }, poly256ToNonZeroWords(normIn, normWork))

		probeKernel("mlkemCBD2AVX2", func() { mlkemCBD2AVX2(cbdOut, cbdBuf) }, bytesToNonZeroWords(cbdBuf[:]))

		probeKernel("mlkemEncode12AVX2", func() { mlkemEncode12AVX2(encOut, polyIn) }, append(poly256ToNonZeroWords(polyIn), bytesToNonZeroWords(encOut[:64])...))

		probeKernel("mlkemDecode12CheckAVX2", func() { _ = mlkemDecode12CheckAVX2(decOut, encOut) }, append(bytesToNonZeroWords(encOut[:64]), poly256ToNonZeroWords(decOut)...))

		*kecWork = *kecOrig
		probeKernel("keccakF1600AVX2", func() { keccakF1600AVX2(kecWork) }, u64SliceToNonZeroWords(kecOrig[:], kecWork[:]))

		st4Orig := new([25][4]uint64)
		st4Work := new([25][4]uint64)
		var st4Flat []uint64
		for i := 0; i < 25; i++ {
			for l := 0; l < 4; l++ {
				w := kecOrig[i] ^ (uint64(l+1) * 0x3C6EF372FE94F82B)
				st4Orig[i][l] = w
				st4Flat = append(st4Flat, w)
			}
		}
		*st4Work = *st4Orig
		probeKernel("keccakF1600x4AVX2", func() { keccakF1600x4AVX2(st4Work) }, u64SliceToNonZeroWords(st4Flat))

		sigma := new([32]byte)
		nonces := new([4]byte)
		prfOut := new([4][256]int16)
		for i := range sigma {
			sigma[i] = byte(0x73 + i*19)
		}
		*nonces = [4]byte{0, 1, 2, 3}
		probeKernel("mlkemPRFCBD2x4AVX2", func() { mlkemPRFCBD2x4AVX2(prfOut, sigma, nonces) }, append(bytesToNonZeroWords(sigma[:]), poly256ToNonZeroWords(&prfOut[0], &prfOut[1], &prfOut[2], &prfOut[3])...))

		probeKernel("xorBytesAVX2", func() { xorBytesAVX2(&xDst[0], &xA[0], &xB[0], len(xDst)) }, bytesToNonZeroWords(xA[:64], xB[:64], xDst[:64]))

	case "avx512":
		*polyWork = *polyIn
		probeKernel("mlkemNTTAVX512", func() { mlkemNTTAVX512(polyWork) }, poly256ToNonZeroWords(polyIn, polyWork))

		afterNTT := new([256]int16)
		*afterNTT = *polyWork
		probeKernel("mlkemInvNTTAVX512", func() { mlkemInvNTTAVX512(polyWork) }, poly256ToNonZeroWords(afterNTT, polyWork))

		probeKernel("mlkemBaseMulAccAVX512", func() { mlkemBaseMulAccAVX512(bmOut, &bmA[0], &bmB[0], 4) }, poly256ToNonZeroWords(&bmA[0], &bmB[0], bmOut))

		*normWork = *normIn
		probeKernel("mlkemPolyNormalizeAVX512", func() { mlkemPolyNormalizeAVX512(normWork) }, poly256ToNonZeroWords(normIn, normWork))

		probeKernel("mlkemCBD2AVX512", func() { mlkemCBD2AVX512(cbdOut, cbdBuf) }, bytesToNonZeroWords(cbdBuf[:]))

		probeKernel("mlkemEncode12AVX512", func() { mlkemEncode12AVX512(encOut, polyIn) }, append(poly256ToNonZeroWords(polyIn), bytesToNonZeroWords(encOut[:64])...))

		probeKernel("mlkemDecode12CheckAVX512", func() { _ = mlkemDecode12CheckAVX512(decOut, encOut) }, append(bytesToNonZeroWords(encOut[:64]), poly256ToNonZeroWords(decOut)...))

		*kecWork = *kecOrig
		probeKernel("keccakF1600AVX512", func() { keccakF1600AVX512(kecWork) }, u64SliceToNonZeroWords(kecOrig[:], kecWork[:]))

		st4Orig := new([25][4]uint64)
		st4Work := new([25][4]uint64)
		var st4Flat []uint64
		for i := 0; i < 25; i++ {
			for l := 0; l < 4; l++ {
				w := kecOrig[i] ^ (uint64(l+1) * 0xA54FF53A5F1D36F1)
				st4Orig[i][l] = w
				st4Flat = append(st4Flat, w)
			}
		}
		*st4Work = *st4Orig
		probeKernel("keccakF1600x4AVX512", func() { keccakF1600x4AVX512(st4Work) }, u64SliceToNonZeroWords(st4Flat))

		sigma := new([32]byte)
		nonces := new([4]byte)
		prfOut := new([4][256]int16)
		for i := range sigma {
			sigma[i] = byte(0x9B + i*23)
		}
		*nonces = [4]byte{4, 5, 6, 7}
		probeKernel("mlkemPRFCBD2x4AVX512", func() { mlkemPRFCBD2x4AVX512(prfOut, sigma, nonces) }, append(bytesToNonZeroWords(sigma[:]), poly256ToNonZeroWords(&prfOut[0], &prfOut[1], &prfOut[2], &prfOut[3])...))

		probeKernel("xorBytesAVX512", func() { xorBytesAVX512(&xDst[0], &xA[0], &xB[0], len(xDst)) }, bytesToNonZeroWords(xA[:64], xB[:64], xDst[:64]))
	}
}
