//go:build amd64 && !purego

package ohqcoml

import (
	"sync/atomic"
	"testing"
)

func TestAMD64InternalHelpersCoverage(t *testing.T) {
	defer func() { _ = SetTier("auto") }()

	var out [256]int16
	var a [2][256]int16
	var b [1][256]int16
	mlkemBaseMulAcc(&out, a[:], b[:])
	mlkemBaseMulAcc(&out, nil, nil)

	origCode := atomic.LoadInt32(&activeTierCode)
	atomic.StoreInt32(&activeTierCode, 99)
	mlkemBaseMulAcc(&out, a[:1], b[:1])
	atomic.StoreInt32(&activeTierCode, origCode)

	var d [8]byte
	var s1 [4]byte
	var s2 [2]byte
	xorBytes(d[:], s1[:], s2[:])
	xorBytes(nil, nil, nil)
}
