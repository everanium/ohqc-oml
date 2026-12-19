//go:build arm64 && !purego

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
func omlResidueProbe(fn func(), res []uint64, regs *[omlSIMDWords]uint64) {
	var anchor uint64
	top := unsafe.Pointer(uintptr(unsafe.Add(unsafe.Pointer(&anchor), -omlResidueGap)) &^ 7)
	for i := range res {
		*(*uint64)(unsafe.Add(top, -8*(i+1))) = omlResidueSentinel
	}
	omlResidueDeep(fn, 0, regs)
	for i := range res {
		res[i] = *(*uint64)(unsafe.Add(top, -8*(i+1)))
	}
}

//go:noinline
func omlResidueDeep(fn func(), i int, regs *[omlSIMDWords]uint64) byte {
	var pad [omlResiduePad]byte
	pad[i] = 1
	dumpSIMDRegs(regs, 0)
	fn()
	dumpSIMDRegs(regs, 0)
	return pad[(i+7)%len(pad)]
}

//go:noinline
func captureOMLFrameAndRegResidue(call func(), dst *[omlTotalWords]uint64) int {
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	done := make(chan struct{})
	go func() {
		defer close(done)
		omlResidueGrow(0)
		var simd [omlSIMDWords]uint64
		omlResidueProbe(call, dst[:omlStackWords], &simd)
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
	_ = t
	_ = res
}

func testOMLArchAsmKernels(t *testing.T, tier string, res *[omlTotalWords]uint64) {
	t.Helper()
	if tier != "arm64" {
		return
	}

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
	*polyWork = *polyIn
	probeKernel("mlkemNTTARM64", func() { mlkemNTTARM64(polyWork) }, poly256ToNonZeroWords(polyIn, polyWork))

	afterNTT := new([256]int16)
	*afterNTT = *polyWork
	probeKernel("mlkemInvNTTARM64", func() { mlkemInvNTTARM64(polyWork) }, poly256ToNonZeroWords(afterNTT, polyWork))

	bmA := new([4][256]int16)
	bmB := new([4][256]int16)
	bmOut := new([256]int16)
	for j := 0; j < 4; j++ {
		for i := 0; i < 256; i++ {
			bmA[j][i] = int16(211 + ((i+3)*(j+5)*149)%3000)
			bmB[j][i] = int16(263 + ((i+7)*(j+11)*179)%3000)
		}
	}
	probeKernel("mlkemBaseMulAccARM64", func() { mlkemBaseMulAccARM64(bmOut, &bmA[0], &bmB[0], 4) }, poly256ToNonZeroWords(&bmA[0], &bmB[0], bmOut))

	normIn := new([256]int16)
	normWork := new([256]int16)
	for i := 0; i < 256; i++ {
		normIn[i] = int16((i*79)%6500) - 3200
	}
	*normWork = *normIn
	probeKernel("mlkemPolyNormalizeARM64", func() { mlkemPolyNormalizeARM64(normWork) }, poly256ToNonZeroWords(normIn, normWork))

	cbdBuf := new([128]byte)
	cbdOut := new([256]int16)
	for i := range cbdBuf {
		cbdBuf[i] = byte(0x4D + i*17)
	}
	probeKernel("mlkemCBD2ARM64", func() { mlkemCBD2ARM64(cbdOut, cbdBuf) }, bytesToNonZeroWords(cbdBuf[:]))

	encOut := new([384]byte)
	decOut := new([256]int16)
	probeKernel("mlkemEncode12ARM64", func() { mlkemEncode12ARM64(encOut, polyIn) }, append(poly256ToNonZeroWords(polyIn), bytesToNonZeroWords(encOut[:64])...))
	probeKernel("mlkemDecode12CheckARM64", func() { _ = mlkemDecode12CheckARM64(decOut, encOut) }, append(bytesToNonZeroWords(encOut[:64]), poly256ToNonZeroWords(decOut)...))

	kecOrig := new([25]uint64)
	kecWork := new([25]uint64)
	for i := 0; i < 25; i++ {
		kecOrig[i] = uint64(0x13579BDF2468ACE0) ^ (uint64(i+5) * 0x94D049BB133111EB)
	}
	*kecWork = *kecOrig
	probeKernel("keccakF1600ARM64", func() { keccakF1600ARM64(kecWork) }, u64SliceToNonZeroWords(kecOrig[:], kecWork[:]))

	st2Orig := new([25][2]uint64)
	st2Work := new([25][2]uint64)
	var st2Flat []uint64
	for i := 0; i < 25; i++ {
		st2Orig[i][0] = kecOrig[i] ^ 0x1111222233334444
		st2Orig[i][1] = kecOrig[i] ^ 0x5555666677778888
		st2Flat = append(st2Flat, st2Orig[i][0], st2Orig[i][1])
	}
	*st2Work = *st2Orig
	probeKernel("keccakF1600x2ARM64", func() { keccakF1600x2ARM64(st2Work) }, u64SliceToNonZeroWords(st2Flat))

	sigma := new([32]byte)
	nonces := new([2]byte)
	prfOut := new([2][256]int16)
	for i := range sigma {
		sigma[i] = byte(0x73 + i*19)
	}
	*nonces = [2]byte{0, 1}
	probeKernel("mlkemPRFCBD2x2ARM64", func() { mlkemPRFCBD2x2ARM64(prfOut, sigma, nonces) }, append(bytesToNonZeroWords(sigma[:]), poly256ToNonZeroWords(&prfOut[0], &prfOut[1])...))

	xDst := make([]byte, 1088)
	xA := make([]byte, 1088)
	xB := make([]byte, 1088)
	for i := range xA {
		xA[i] = byte(0x53 + i*7)
		xB[i] = byte(0xA7 + i*13)
	}
	probeKernel("xorBytesARM64", func() { xorBytesARM64(&xDst[0], &xA[0], &xB[0], len(xDst)) }, bytesToNonZeroWords(xA[:64], xB[:64], xDst[:64]))
}
