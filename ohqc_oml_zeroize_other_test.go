//go:build (!amd64 && !arm64) || purego

package ohqcoml

import (
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"
)

const (
	hasSIMDRegProbe    = false
	omlResidueGap      = 1 << 10
	omlResiduePad      = 2 << 10
	omlResidueWindow   = 32 << 10
	omlResidueSentinel = uint64(0x5A5A5A5A5A5A5A5A)
	omlSIMDWords       = 288
	omlStackWords      = omlResidueWindow / 8
	omlTotalWords      = omlStackWords + omlSIMDWords
)

func dirtySIMDRegForTest(masked uint64) {
	_ = masked
}

//go:noinline
func omlResidueGrow(i int) byte {
	var pad [4 * omlResidueWindow]byte
	pad[i] = 1
	return pad[(i+1)%len(pad)]
}

//go:noinline
//go:nocheckptr
func omlResidueProbe(fn func(), res []uint64) {
	var anchor uint64
	top := unsafe.Pointer(uintptr(unsafe.Add(unsafe.Pointer(&anchor), -omlResidueGap)) &^ 7)
	for i := range res {
		*(*uint64)(unsafe.Add(top, -8*(i+1))) = omlResidueSentinel
	}
	omlResidueDeep(fn, 0)
	for i := range res {
		res[i] = *(*uint64)(unsafe.Add(top, -8*(i+1)))
	}
}

//go:noinline
func omlResidueDeep(fn func(), i int) byte {
	var pad [omlResiduePad]byte
	pad[i] = 1
	fn()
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
		clear(dst[omlStackWords:])
		omlResidueProbe(call, dst[:omlStackWords])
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
	_ = t
	_ = tier
	_ = res
}
