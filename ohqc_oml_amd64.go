//go:build amd64 && !purego

package ohqcoml

import (
	"encoding/binary"
	"runtime"
	"sync"
)

//go:noescape
func mlkemNTTAVX512(p *[256]int16)

//go:noescape
func mlkemNTTAVX2(p *[256]int16)

//go:noescape
func mlkemNTTPCLMUL(p *[256]int16)

//go:noescape
func mlkemInvNTTAVX512(p *[256]int16)

//go:noescape
func mlkemInvNTTAVX2(p *[256]int16)

//go:noescape
func mlkemInvNTTPCLMUL(p *[256]int16)

//go:noescape
func mlkemBaseMulAccAVX512(out, a, b *[256]int16, k int)

//go:noescape
func mlkemBaseMulAccAVX2(out, a, b *[256]int16, k int)

//go:noescape
func mlkemBaseMulAccPCLMUL(out, a, b *[256]int16, k int)

//go:noescape
func mlkemPolyNormalizeAVX512(p *[256]int16)

//go:noescape
func mlkemPolyNormalizeAVX2(p *[256]int16)

//go:noescape
func mlkemPolyNormalizePCLMUL(p *[256]int16)

//go:noescape
func mlkemCBD2AVX512(out *[256]int16, buf *[128]byte)

//go:noescape
func mlkemCBD2AVX2(out *[256]int16, buf *[128]byte)

//go:noescape
func mlkemCBD2PCLMUL(out *[256]int16, buf *[128]byte)

//go:noescape
func mlkemEncode12AVX512(out *[384]byte, p *[256]int16)

//go:noescape
func mlkemEncode12AVX2(out *[384]byte, p *[256]int16)

//go:noescape
func mlkemEncode12PCLMUL(out *[384]byte, p *[256]int16)

//go:noescape
func mlkemDecode12CheckAVX512(out *[256]int16, in *[384]byte) uint32

//go:noescape
func mlkemDecode12CheckAVX2(out *[256]int16, in *[384]byte) uint32

//go:noescape
func mlkemDecode12CheckPCLMUL(out *[256]int16, in *[384]byte) uint32

//go:noescape
func keccakF1600AVX512(state *[25]uint64)

//go:noescape
func keccakF1600AVX2(state *[25]uint64)

//go:noescape
func keccakF1600PCLMUL(state *[25]uint64)

//go:noescape
func keccakF1600x4AVX512(state *[25][4]uint64)

//go:noescape
func keccakF1600x4AVX2(state *[25][4]uint64)

//go:noescape
func keccakF1600x2PCLMUL(state *[25][2]uint64)

//go:noescape
func mlkemPRFCBD2x4AVX512(out *[4][256]int16, sigma *[32]byte, nonces *[4]byte)

//go:noescape
func mlkemPRFCBD2x4AVX2(out *[4][256]int16, sigma *[32]byte, nonces *[4]byte)

//go:noescape
func xorBytesAVX512(dst, a, b *byte, n int)

//go:noescape
func xorBytesAVX2(dst, a, b *byte, n int)

//go:noescape
func xorBytesPCLMUL(dst, a, b *byte, n int)

//go:noescape
func clobberScratchGPRs()

func wipeArchRegs() {
	clobberScratchGPRs()
}

type amd64KeccakScratch struct {
	st4  [25][4]uint64
	st2  [2][25][2]uint64
	cbd  [4][128]byte
	blks [4][shakeRate128]byte
}

var amd64KeccakPool = sync.Pool{
	New: func() any {
		return new(amd64KeccakScratch)
	},
}

func mlkemNTT(p *[256]int16) {
	switch TierCode() {
	case TierAVX512:
		mlkemNTTAVX512(p)
	case TierAVX2:
		mlkemNTTAVX2(p)
	case TierPCLMUL:
		mlkemNTTPCLMUL(p)
	default:
		mlkemNTTPureGo(p)
	}
}

// mlkemInvNTT transforms p from NTT domain to normal domain (requires canonical
// input coefficients in [0, 3328]).
func mlkemInvNTT(p *[256]int16) {
	switch TierCode() {
	case TierAVX512:
		mlkemInvNTTAVX512(p)
	case TierAVX2:
		mlkemInvNTTAVX2(p)
	case TierPCLMUL:
		mlkemInvNTTPCLMUL(p)
	default:
		mlkemInvNTTPureGo(p)
	}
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
	tier := TierCode()
	if tier == TierPureGo || k > 64 {
		mlkemBaseMulAccPureGo(out, a, b)
		return
	}
	switch tier {
	case TierAVX512:
		mlkemBaseMulAccAVX512(out, &a[0], &b[0], k)
	case TierAVX2:
		mlkemBaseMulAccAVX2(out, &a[0], &b[0], k)
	case TierPCLMUL:
		mlkemBaseMulAccPCLMUL(out, &a[0], &b[0], k)
	default:
		mlkemBaseMulAccPureGo(out, a, b)
	}
}

func mlkemPolyNormalize(p *[256]int16) {
	switch TierCode() {
	case TierAVX512:
		mlkemPolyNormalizeAVX512(p)
	case TierAVX2:
		mlkemPolyNormalizeAVX2(p)
	case TierPCLMUL:
		mlkemPolyNormalizePCLMUL(p)
	default:
		mlkemPolyNormalizePureGo(p)
	}
}

func mlkemCBD2(out *[256]int16, buf *[128]byte) {
	switch TierCode() {
	case TierAVX512:
		mlkemCBD2AVX512(out, buf)
	case TierAVX2:
		mlkemCBD2AVX2(out, buf)
	case TierPCLMUL:
		mlkemCBD2PCLMUL(out, buf)
	default:
		mlkemCBD2PureGo(out, buf)
	}
}

func mlkemEncode12(out *[384]byte, p *[256]int16) {
	switch TierCode() {
	case TierAVX512:
		mlkemEncode12AVX512(out, p)
	case TierAVX2:
		mlkemEncode12AVX2(out, p)
	case TierPCLMUL:
		mlkemEncode12PCLMUL(out, p)
	default:
		mlkemEncode12PureGo(out, p)
	}
}

func mlkemDecode12Check(out *[256]int16, in *[384]byte) uint32 {
	switch TierCode() {
	case TierAVX512:
		return mlkemDecode12CheckAVX512(out, in)
	case TierAVX2:
		return mlkemDecode12CheckAVX2(out, in)
	case TierPCLMUL:
		return mlkemDecode12CheckPCLMUL(out, in)
	default:
		return mlkemDecode12CheckPureGo(out, in)
	}
}

func mlkemSampleNTTx4(out *[4][256]int16, rho *[32]byte, coords [4][2]byte) {
	tier := TierCode()
	if tier < TierPCLMUL {
		mlkemSampleNTTx4PureGo(out, rho, coords)
		return
	}
	mlkemSampleNTTx4AMD64Body(out, rho, coords, tier)
	clobberScratchGPRs()
}

//go:noinline
func mlkemSampleNTTx4AMD64Body(out *[4][256]int16, rho *[32]byte, coords [4][2]byte, tier TierID) {
	sc := amd64KeccakPool.Get().(*amd64KeccakScratch)

	if tier >= TierAVX2 {
		clear(sc.st4[:])
		r0 := binary.LittleEndian.Uint64(rho[0:8])
		r1 := binary.LittleEndian.Uint64(rho[8:16])
		r2 := binary.LittleEndian.Uint64(rho[16:24])
		r3 := binary.LittleEndian.Uint64(rho[24:32])
		for lane := 0; lane < 4; lane++ {
			sc.st4[0][lane] = r0
			sc.st4[1][lane] = r1
			sc.st4[2][lane] = r2
			sc.st4[3][lane] = r3
			sc.st4[4][lane] = uint64(coords[lane][0]) | (uint64(coords[lane][1]) << 8) | (uint64(0x1F) << 16)
			sc.st4[20][lane] = uint64(0x80) << 56
		}
		var counts [4]int
		for counts[0] < 256 || counts[1] < 256 || counts[2] < 256 || counts[3] < 256 {
			if tier >= TierAVX512 {
				keccakF1600x4AVX512(&sc.st4)
			} else {
				keccakF1600x4AVX2(&sc.st4)
			}
			for lane := 0; lane < 4; lane++ {
				c := counts[lane]
				if c >= 256 {
					continue
				}
				for w := 0; w < shakeRate128/8; w++ {
					binary.LittleEndian.PutUint64(sc.blks[lane][w*8:w*8+8], sc.st4[w][lane])
				}
				for off := 0; off < shakeRate128 && c < 256; off += 3 {
					d1 := uint16(sc.blks[lane][off]) | (uint16(sc.blks[lane][off+1]&0x0F) << 8)
					d2 := (uint16(sc.blks[lane][off+1]) >> 4) | (uint16(sc.blks[lane][off+2]) << 4)
					if d1 < mlkemQ {
						out[lane][c] = int16(d1)
						c++
					}
					if c < 256 && d2 < mlkemQ {
						out[lane][c] = int16(d2)
						c++
					}
				}
				counts[lane] = c
			}
		}
		clear(sc.st4[:])
		clear(sc.blks[:])
	} else {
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
				keccakF1600x2PCLMUL(&sc.st2[pair])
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
		clear(sc.blks[:2])
	}

	runtime.KeepAlive(sc)
	amd64KeccakPool.Put(sc)
}

func mlkemPRFCBD2x4(out *[4][256]int16, sigma *[32]byte, nonces [4]byte) {
	switch TierCode() {
	case TierAVX512:
		mlkemPRFCBD2x4AVX512(out, sigma, &nonces)
	case TierAVX2:
		mlkemPRFCBD2x4AVX2(out, sigma, &nonces)
	case TierPCLMUL:
		mlkemPRFCBD2x4PCLMULBody(out, sigma, nonces)
		wipeKernelFrame256()
		clobberScratchGPRs()
	default:
		mlkemPRFCBD2x4PureGo(out, sigma, nonces)
	}
}

//go:noinline
func wipeKernelFrame256() {
	var frame [32]uint64
	clear(frame[:])
	runtime.KeepAlive(&frame)
}

//go:noinline
func mlkemPRFCBD2x4PCLMULBody(out *[4][256]int16, sigma *[32]byte, nonces [4]byte) {
	sc := amd64KeccakPool.Get().(*amd64KeccakScratch)
	clear(sc.st2[:])
	s0 := binary.LittleEndian.Uint64(sigma[0:8])
	s1 := binary.LittleEndian.Uint64(sigma[8:16])
	s2 := binary.LittleEndian.Uint64(sigma[16:24])
	s3 := binary.LittleEndian.Uint64(sigma[24:32])
	for pair := 0; pair < 2; pair++ {
		for sub := 0; sub < 2; sub++ {
			lane := 2*pair + sub
			sc.st2[pair][0][sub] = s0
			sc.st2[pair][1][sub] = s1
			sc.st2[pair][2][sub] = s2
			sc.st2[pair][3][sub] = s3
			sc.st2[pair][4][sub] = uint64(nonces[lane]) | (uint64(0x1F) << 8)
			sc.st2[pair][16][sub] = uint64(0x80) << 56
		}
	}
	for pair := 0; pair < 2; pair++ {
		keccakF1600x2PCLMUL(&sc.st2[pair])
		for sub := 0; sub < 2; sub++ {
			lane := 2*pair + sub
			for w := 0; w < 16; w++ {
				binary.LittleEndian.PutUint64(sc.cbd[lane][w*8:w*8+8], sc.st2[pair][w][sub])
			}
			mlkemCBD2PCLMUL(&out[lane], &sc.cbd[lane])
		}
	}

	clear(sc.st2[:])
	clear(sc.cbd[:])
	runtime.KeepAlive(sc)
	amd64KeccakPool.Put(sc)
}

func keccakF1600(state *[25]uint64) {
	switch TierCode() {
	case TierAVX512:
		keccakF1600AVX512(state)
	case TierAVX2:
		keccakF1600AVX2(state)
	case TierPCLMUL:
		keccakF1600PCLMUL(state)
	default:
		keccakF1600PureGo(state)
	}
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
	switch TierCode() {
	case TierAVX512:
		xorBytesAVX512(&dst[0], &a[0], &b[0], n)
	case TierAVX2:
		xorBytesAVX2(&dst[0], &a[0], &b[0], n)
	case TierPCLMUL:
		xorBytesPCLMUL(&dst[0], &a[0], &b[0], n)
	default:
		xorBytesPureGo(dst, a, b)
	}
}
