//go:build arm64 && !purego

package ohqcoml

import (
	"encoding/binary"
	"runtime"
	"sync"
)

//go:noescape
func mlkemNTTARM64(p *[256]int16)

//go:noescape
func mlkemInvNTTARM64(p *[256]int16)

//go:noescape
func mlkemBaseMulAccARM64(out, a, b *[256]int16, k int)

//go:noescape
func mlkemPolyNormalizeARM64(p *[256]int16)

//go:noescape
func mlkemCBD2ARM64(out *[256]int16, buf *[128]byte)

//go:noescape
func mlkemEncode12ARM64(out *[384]byte, p *[256]int16)

//go:noescape
func mlkemDecode12CheckARM64(out *[256]int16, in *[384]byte) uint32

//go:noescape
func keccakF1600ARM64(state *[25]uint64)

//go:noescape
func keccakF1600x2ARM64(state *[25][2]uint64)

//go:noescape
func mlkemPRFCBD2x2ARM64(out *[2][256]int16, sigma *[32]byte, nonces *[2]byte)

//go:noescape
func xorBytesARM64(dst, a, b *byte, n int)

//go:noescape
func clobberScratchGPRs()

func wipeArchRegs() {
	clobberScratchGPRs()
}

type arm64KeccakScratch struct {
	st2  [2][25][2]uint64
	blks [2][shakeRate128]byte
}

var arm64KeccakPool = sync.Pool{
	New: func() any {
		return new(arm64KeccakScratch)
	},
}

func mlkemNTT(p *[256]int16) {
	if TierCode() == TierARM64 {
		mlkemNTTARM64(p)
		return
	}
	mlkemNTTPureGo(p)
}

// mlkemInvNTT transforms p from NTT domain to normal domain (requires canonical
// input coefficients in [0, 3328]).
func mlkemInvNTT(p *[256]int16) {
	if TierCode() == TierARM64 {
		mlkemInvNTTARM64(p)
		return
	}
	mlkemInvNTTPureGo(p)
}

func mlkemBaseMulAcc(out *[256]int16, a, b [][256]int16) {
	k := len(a)
	if len(b) < k {
		k = len(b)
	}
	if k <= 0 {
		clear(out[:])
		return
	}
	if TierCode() == TierARM64 && k <= 64 {
		mlkemBaseMulAccARM64(out, &a[0], &b[0], k)
		return
	}
	mlkemBaseMulAccPureGo(out, a, b)
}

func mlkemPolyNormalize(p *[256]int16) {
	if TierCode() == TierARM64 {
		mlkemPolyNormalizeARM64(p)
		return
	}
	mlkemPolyNormalizePureGo(p)
}

func mlkemCBD2(out *[256]int16, buf *[128]byte) {
	if TierCode() == TierARM64 {
		mlkemCBD2ARM64(out, buf)
		return
	}
	mlkemCBD2PureGo(out, buf)
}

func mlkemEncode12(out *[384]byte, p *[256]int16) {
	if TierCode() == TierARM64 {
		mlkemEncode12ARM64(out, p)
		return
	}
	mlkemEncode12PureGo(out, p)
}

func mlkemDecode12Check(out *[256]int16, in *[384]byte) uint32 {
	if TierCode() == TierARM64 {
		return mlkemDecode12CheckARM64(out, in)
	}
	return mlkemDecode12CheckPureGo(out, in)
}

func mlkemSampleNTTx4(out *[4][256]int16, rho *[32]byte, coords [4][2]byte) {
	if TierCode() != TierARM64 {
		mlkemSampleNTTx4PureGo(out, rho, coords)
		return
	}
	mlkemSampleNTTx4ARM64Body(out, rho, coords)
	clobberScratchGPRs()
}

//go:noinline
func mlkemSampleNTTx4ARM64Body(out *[4][256]int16, rho *[32]byte, coords [4][2]byte) {
	sc := arm64KeccakPool.Get().(*arm64KeccakScratch)
	clear(sc.st2[:])
	r0 := binary.LittleEndian.Uint64(rho[0:8])
	r1 := binary.LittleEndian.Uint64(rho[8:16])
	r2 := binary.LittleEndian.Uint64(rho[16:24])
	r3 := binary.LittleEndian.Uint64(rho[24:32])
	for pair := 0; pair < 2; pair++ {
		for sub := 0; sub < 2; sub++ {
			lane := 2*pair + sub
			sc.st2[pair][0][sub] = r0
			sc.st2[pair][1][sub] = r1
			sc.st2[pair][2][sub] = r2
			sc.st2[pair][3][sub] = r3
			sc.st2[pair][4][sub] = uint64(coords[lane][0]) | (uint64(coords[lane][1]) << 8) | (uint64(0x1F) << 16)
			sc.st2[pair][20][sub] = uint64(0x80) << 56
		}
	}

	for pair := 0; pair < 2; pair++ {
		var c0, c1 int
		for c0 < 256 || c1 < 256 {
			keccakF1600x2ARM64(&sc.st2[pair])
			for sub := 0; sub < 2; sub++ {
				lane := 2*pair + sub
				c := c0
				if sub == 1 {
					c = c1
				}
				if c >= 256 {
					continue
				}
				for w := 0; w < shakeRate128/8; w++ {
					binary.LittleEndian.PutUint64(sc.blks[sub][w*8:w*8+8], sc.st2[pair][w][sub])
				}
				for off := 0; off < shakeRate128 && c < 256; off += 3 {
					d1 := uint16(sc.blks[sub][off]) | (uint16(sc.blks[sub][off+1]&0x0F) << 8)
					d2 := (uint16(sc.blks[sub][off+1]) >> 4) | (uint16(sc.blks[sub][off+2]) << 4)
					if d1 < mlkemQ {
						out[lane][c] = int16(d1)
						c++
					}
					if c < 256 && d2 < mlkemQ {
						out[lane][c] = int16(d2)
						c++
					}
				}
				if sub == 0 {
					c0 = c
				} else {
					c1 = c
				}
			}
		}
	}

	clear(sc.st2[:])
	clear(sc.blks[:])
	runtime.KeepAlive(sc)
	arm64KeccakPool.Put(sc)
}

func mlkemPRFCBD2x4(out *[4][256]int16, sigma *[32]byte, nonces [4]byte) {
	if TierCode() == TierARM64 {
		n01 := [2]byte{nonces[0], nonces[1]}
		n23 := [2]byte{nonces[2], nonces[3]}
		mlkemPRFCBD2x2ARM64((*[2][256]int16)(out[0:2]), sigma, &n01)
		mlkemPRFCBD2x2ARM64((*[2][256]int16)(out[2:4]), sigma, &n23)
		return
	}
	mlkemPRFCBD2x4PureGo(out, sigma, nonces)
}

func keccakF1600(state *[25]uint64) {
	if TierCode() == TierARM64 {
		keccakF1600ARM64(state)
		return
	}
	keccakF1600PureGo(state)
}

func xorBytes(dst, a, b []byte) {
	n := len(dst)
	if len(a) < n {
		n = len(a)
	}
	if len(b) < n {
		n = len(b)
	}
	if n <= 0 {
		return
	}
	if TierCode() == TierARM64 {
		xorBytesARM64(&dst[0], &a[0], &b[0], n)
		return
	}
	xorBytesPureGo(dst, a, b)
}
