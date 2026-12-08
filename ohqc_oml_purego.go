package ohqcoml

import (
	"encoding/binary"
	"math/bits"
	"runtime"
	"sync/atomic"
	"unsafe"
)

var wipeStackSPObserver atomic.Pointer[func(uintptr)]

//go:noinline
func preGrowSoftwareStack(argPad [9][8]uint64) {
	var frame [4352]uint64
	frame[0] = 0
	frame[len(frame)-1] = 0
	argPad[0][0] = 0
	if fn := wipeStackSPObserver.Load(); fn != nil {
		(*fn)(uintptr(unsafe.Pointer(&argPad)))
	}
	runtime.KeepAlive(&frame)
	runtime.KeepAlive(&argPad)
}

//go:noinline
func wipeSoftwareStack(argPad [9][8]uint64) {
	var frame [1280]uint64
	clear(frame[:])
	clear(argPad[:])
	if fn := wipeStackSPObserver.Load(); fn != nil {
		(*fn)(uintptr(unsafe.Pointer(&argPad)))
	}
	runtime.KeepAlive(&frame)
	runtime.KeepAlive(&argPad)
	wipeArchRegs()
}

//go:noinline
func scrubGPRs(a0, a1, a2, a3, a4, a5, a6, a7, a8 uint64) (uint64, uint64, uint64, uint64) {
	b0 := a0 ^ a1 ^ a2
	b1 := a3 ^ a4 ^ a5
	b2 := a6 ^ a7 ^ a8
	b3 := b0 & b1 & b2
	runtime.KeepAlive(&b3)
	return b0, b1, b2, b3
}

func copyBytesScalar(dst, src []byte) int {
	n := len(dst)
	if len(src) < n {
		n = len(src)
	}
	for i := 0; i < n; i++ {
		dst[i] = src[i]
	}
	return n
}

// modQSigned reduces any signed integer x in [-109084672, +159350783] modulo
// 3329 into the canonical unsigned representative [0..3328] in constant time
// with zero integer division instructions (floor(2^40 / 3329) = 330282856).
func modQSigned(x int32) int16 {
	u := uint64(int64(x) + 3329*32768)
	q := (u * 330282856) >> 40
	r := int32(u - q*3329)
	d := r - 3329
	return int16(d + ((d >> 31) & 3329))
}

// mlkemCompressCT implements FIPS 203 Definition 4.7 Compress_d(x) in constant
// time without hardware integer division for x in Z_3329 and d in {1,4,5,10,11}.
func mlkemCompressCT(x int16, d uint) uint16 {
	ux := uint32(modQSigned(int32(x)))
	divd := (ux << d) + 1664
	quot := uint32((uint64(divd) * 330282856) >> 40)
	rem := divd - quot*3329
	quot += (3328 - rem) >> 31
	return uint16(quot & ((1 << d) - 1))
}

// mlkemDecompress implements FIPS 203 Definition 4.8 Decompress_d(y).
func mlkemDecompress(y uint16, d uint) int16 {
	return int16((uint32(y)*3329 + (1 << (d - 1))) >> d)
}

func keccakF1600PureGo(state *[25]uint64) {
	a00, a01, a02, a03, a04 := state[0], state[1], state[2], state[3], state[4]
	a05, a06, a07, a08, a09 := state[5], state[6], state[7], state[8], state[9]
	a10, a11, a12, a13, a14 := state[10], state[11], state[12], state[13], state[14]
	a15, a16, a17, a18, a19 := state[15], state[16], state[17], state[18], state[19]
	a20, a21, a22, a23, a24 := state[20], state[21], state[22], state[23], state[24]

	for r := 0; r < 24; r++ {
		c0 := a00 ^ a05 ^ a10 ^ a15 ^ a20
		c1 := a01 ^ a06 ^ a11 ^ a16 ^ a21
		c2 := a02 ^ a07 ^ a12 ^ a17 ^ a22
		c3 := a03 ^ a08 ^ a13 ^ a18 ^ a23
		c4 := a04 ^ a09 ^ a14 ^ a19 ^ a24

		d0 := c4 ^ bits.RotateLeft64(c1, 1)
		d1 := c0 ^ bits.RotateLeft64(c2, 1)
		d2 := c1 ^ bits.RotateLeft64(c3, 1)
		d3 := c2 ^ bits.RotateLeft64(c4, 1)
		d4 := c3 ^ bits.RotateLeft64(c0, 1)

		a00 ^= d0
		a05 ^= d0
		a10 ^= d0
		a15 ^= d0
		a20 ^= d0
		a01 ^= d1
		a06 ^= d1
		a11 ^= d1
		a16 ^= d1
		a21 ^= d1
		a02 ^= d2
		a07 ^= d2
		a12 ^= d2
		a17 ^= d2
		a22 ^= d2
		a03 ^= d3
		a08 ^= d3
		a13 ^= d3
		a18 ^= d3
		a23 ^= d3
		a04 ^= d4
		a09 ^= d4
		a14 ^= d4
		a19 ^= d4
		a24 ^= d4

		b00 := a00
		b10 := bits.RotateLeft64(a01, 1)
		b20 := bits.RotateLeft64(a02, 62)
		b05 := bits.RotateLeft64(a03, 28)
		b15 := bits.RotateLeft64(a04, 27)

		b16 := bits.RotateLeft64(a05, 36)
		b01 := bits.RotateLeft64(a06, 44)
		b11 := bits.RotateLeft64(a07, 6)
		b21 := bits.RotateLeft64(a08, 55)
		b06 := bits.RotateLeft64(a09, 20)

		b07 := bits.RotateLeft64(a10, 3)
		b17 := bits.RotateLeft64(a11, 10)
		b02 := bits.RotateLeft64(a12, 43)
		b12 := bits.RotateLeft64(a13, 25)
		b22 := bits.RotateLeft64(a14, 39)

		b23 := bits.RotateLeft64(a15, 41)
		b08 := bits.RotateLeft64(a16, 45)
		b18 := bits.RotateLeft64(a17, 15)
		b03 := bits.RotateLeft64(a18, 21)
		b13 := bits.RotateLeft64(a19, 8)

		b14 := bits.RotateLeft64(a20, 18)
		b24 := bits.RotateLeft64(a21, 2)
		b09 := bits.RotateLeft64(a22, 61)
		b19 := bits.RotateLeft64(a23, 56)
		b04 := bits.RotateLeft64(a24, 14)

		a00 = b00 ^ (^b01 & b02) ^ keccakRC[r]
		a01 = b01 ^ (^b02 & b03)
		a02 = b02 ^ (^b03 & b04)
		a03 = b03 ^ (^b04 & b00)
		a04 = b04 ^ (^b00 & b01)

		a05 = b05 ^ (^b06 & b07)
		a06 = b06 ^ (^b07 & b08)
		a07 = b07 ^ (^b08 & b09)
		a08 = b08 ^ (^b09 & b05)
		a09 = b09 ^ (^b05 & b06)

		a10 = b10 ^ (^b11 & b12)
		a11 = b11 ^ (^b12 & b13)
		a12 = b12 ^ (^b13 & b14)
		a13 = b13 ^ (^b14 & b10)
		a14 = b14 ^ (^b10 & b11)

		a15 = b15 ^ (^b16 & b17)
		a16 = b16 ^ (^b17 & b18)
		a17 = b17 ^ (^b18 & b19)
		a18 = b18 ^ (^b19 & b15)
		a19 = b19 ^ (^b15 & b16)

		a20 = b20 ^ (^b21 & b22)
		a21 = b21 ^ (^b22 & b23)
		a22 = b22 ^ (^b23 & b24)
		a23 = b23 ^ (^b24 & b20)
		a24 = b24 ^ (^b20 & b21)
	}

	state[0], state[1], state[2], state[3], state[4] = a00, a01, a02, a03, a04
	state[5], state[6], state[7], state[8], state[9] = a05, a06, a07, a08, a09
	state[10], state[11], state[12], state[13], state[14] = a10, a11, a12, a13, a14
	state[15], state[16], state[17], state[18], state[19] = a15, a16, a17, a18, a19
	state[20], state[21], state[22], state[23], state[24] = a20, a21, a22, a23, a24
}

// mlkemNTTPureGo executes FIPS 203 Algorithm 9 (7-layer forward NTT) in place
// over natural-order coefficients in Z_3329.
func mlkemNTTPureGo(p *[256]int16) {
	idx := 1
	for length := 128; length >= 2; length >>= 1 {
		for start := 0; start < 256; start += 2 * length {
			zeta := int32(mlkemZetas[idx])
			idx++
			for j := start; j < start+length; j++ {
				t := int32(modQSigned(zeta * int32(p[j+length])))
				u := int32(p[j])
				p[j+length] = modQSigned(u - t)
				p[j] = modQSigned(u + t)
			}
		}
	}
}

// mlkemInvNTTPureGo executes FIPS 203 Algorithm 10 (7-layer inverse NTT with
// final scale f = 3303 = 128^-1 mod 3329) in place over natural-order inputs.
func mlkemInvNTTPureGo(p *[256]int16) {
	idx := 127
	for length := 2; length <= 128; length <<= 1 {
		for start := 0; start < 256; start += 2 * length {
			zeta := int32(mlkemZetas[idx])
			idx--
			for j := start; j < start+length; j++ {
				t := int32(p[j])
				u := int32(p[j+length])
				p[j] = modQSigned(t + u)
				p[j+length] = modQSigned(zeta * (u - t))
			}
		}
	}
	for i := 0; i < 256; i++ {
		p[i] = modQSigned(int32(p[i]) * mlkemInv128Mod)
	}
}

// mlkemBaseMulAccPureGo computes the normal-domain inner product
// sum_{j=0}^{len(a)-1} MultiplyNTTs(a[j], b[j]) mod 3329 (FIPS 203 Alg 11/12).
func mlkemBaseMulAccPureGo(out *[256]int16, a, b [][256]int16) {
	k := len(a)
	if len(b) < k {
		k = len(b)
	}
	for i := 0; i < 128; i++ {
		var sum0, sum1 int64
		gamma := int64(mlkemGammas[i])
		i0 := 2 * i
		i1 := i0 + 1
		for j := 0; j < k; j++ {
			a0 := int64(a[j][i0])
			a1 := int64(a[j][i1])
			b0 := int64(b[j][i0])
			b1 := int64(b[j][i1])
			p11 := int64(modQSigned(int32(a1 * b1)))
			sum0 += a0*b0 + p11*gamma
			sum1 += a0*b1 + a1*b0
		}
		out[i0] = modQSigned(int32(sum0))
		out[i1] = modQSigned(int32(sum1))
	}
}

// mlkemPolyNormalizePureGo canonicalizes every signed int16 coefficient in p
// to exact [0..3328] in constant time.
func mlkemPolyNormalizePureGo(p *[256]int16) {
	for i := 0; i < 256; i++ {
		p[i] = modQSigned(int32(p[i]))
	}
}

// mlkemCBD2PureGo executes FIPS 203 Algorithm 8 SamplePolyCBD_2 over 128 bytes.
func mlkemCBD2PureGo(out *[256]int16, buf *[128]byte) {
	for m := 0; m < 128; m++ {
		b := uint32(buf[m])
		x0 := int16((b & 1) + ((b >> 1) & 1))
		y0 := int16(((b >> 2) & 1) + ((b >> 3) & 1))
		x1 := int16(((b >> 4) & 1) + ((b >> 5) & 1))
		y1 := int16(((b >> 6) & 1) + ((b >> 7) & 1))
		d0 := x0 - y0
		d1 := x1 - y1
		out[2*m] = d0 + ((d0 >> 15) & mlkemQ)
		out[2*m+1] = d1 + ((d1 >> 15) & mlkemQ)
	}
}

// mlkemEncode12PureGo executes FIPS 203 Algorithm 5 ByteEncode_12 on normalized
// coefficients in [0..3328].
func mlkemEncode12PureGo(out *[384]byte, p *[256]int16) {
	for i := 0; i < 128; i++ {
		c0 := uint16(p[2*i]) & 0x0FFF
		c1 := uint16(p[2*i+1]) & 0x0FFF
		out[3*i] = byte(c0)
		out[3*i+1] = byte((c0 >> 8) | (c1 << 4))
		out[3*i+2] = byte(c1 >> 4)
	}
}

// mlkemDecode12CheckPureGo executes FIPS 203 Algorithm 6 ByteDecode_12 paired
// with the mandatory FIPS 203 Section 7.2 constant-time < 3329 modulus check.
// Returns 1 if all 256 decoded 12-bit integers are < 3329, else 0.
func mlkemDecode12CheckPureGo(out *[256]int16, in *[384]byte) uint32 {
	var bad uint32
	for i := 0; i < 128; i++ {
		b0 := uint32(in[3*i])
		b1 := uint32(in[3*i+1])
		b2 := uint32(in[3*i+2])
		c0 := b0 | ((b1 & 0x0F) << 8)
		c1 := (b1 >> 4) | (b2 << 4)
		bad |= (3328 - c0) >> 31
		bad |= (3328 - c1) >> 31
		out[2*i] = int16(c0)
		out[2*i+1] = int16(c1)
	}
	return 1 ^ (bad & 1)
}

// mlkemSampleNTTx4PureGo expands 4 matrix polynomials via FIPS 203 Algorithm 7
// SampleNTT(SHAKE128(rho || coords[lane][0] || coords[lane][1])).
func mlkemSampleNTTx4PureGo(out *[4][256]int16, rho *[32]byte, coords [4][2]byte) {
	var st [25]uint64
	var blk [shakeRate128]byte
	r0 := binary.LittleEndian.Uint64(rho[0:8])
	r1 := binary.LittleEndian.Uint64(rho[8:16])
	r2 := binary.LittleEndian.Uint64(rho[16:24])
	r3 := binary.LittleEndian.Uint64(rho[24:32])

	for lane := 0; lane < 4; lane++ {
		clear(st[:])
		st[0] = r0
		st[1] = r1
		st[2] = r2
		st[3] = r3
		st[4] = uint64(coords[lane][0]) | (uint64(coords[lane][1]) << 8) | (uint64(0x1F) << 16)
		st[20] = uint64(0x80) << 56

		count := 0
		for count < 256 {
			keccakF1600PureGo(&st)
			for w := 0; w < shakeRate128/8; w++ {
				binary.LittleEndian.PutUint64(blk[w*8:w*8+8], st[w])
			}
			for off := 0; off < shakeRate128 && count < 256; off += 3 {
				d1 := uint16(blk[off]) | (uint16(blk[off+1]&0x0F) << 8)
				d2 := (uint16(blk[off+1]) >> 4) | (uint16(blk[off+2]) << 4)
				if d1 < mlkemQ {
					out[lane][count] = int16(d1)
					count++
				}
				if count < 256 && d2 < mlkemQ {
					out[lane][count] = int16(d2)
					count++
				}
			}
		}
	}

	clear(st[:])
	clear(blk[:])
	runtime.KeepAlive(&st)
	runtime.KeepAlive(&blk)
}

// mlkemPRFCBD2x4PureGo expands 4 centered-binomial noise polynomials via FIPS 203
// Algorithm 8 SamplePolyCBD_2(SHAKE256(sigma || nonces[lane])[0:128]).
func mlkemPRFCBD2x4PureGo(out *[4][256]int16, sigma *[32]byte, nonces [4]byte) {
	var st [25]uint64
	var cbdBuf [128]byte
	s0 := binary.LittleEndian.Uint64(sigma[0:8])
	s1 := binary.LittleEndian.Uint64(sigma[8:16])
	s2 := binary.LittleEndian.Uint64(sigma[16:24])
	s3 := binary.LittleEndian.Uint64(sigma[24:32])

	for lane := 0; lane < 4; lane++ {
		clear(st[:])
		st[0] = s0
		st[1] = s1
		st[2] = s2
		st[3] = s3
		st[4] = uint64(nonces[lane]) | (uint64(0x1F) << 8)
		st[16] = uint64(0x80) << 56
		keccakF1600PureGo(&st)
		for w := 0; w < 16; w++ {
			binary.LittleEndian.PutUint64(cbdBuf[w*8:w*8+8], st[w])
		}
		mlkemCBD2PureGo(&out[lane], &cbdBuf)
	}

	s0, s1, s2, s3 = 0, 0, 0, 0
	runtime.KeepAlive(&s0)
	runtime.KeepAlive(&s1)
	runtime.KeepAlive(&s2)
	runtime.KeepAlive(&s3)
	clear(st[:])
	clear(cbdBuf[:])
	runtime.KeepAlive(&st)
	runtime.KeepAlive(&cbdBuf)
}

// xorBytesPureGo computes dst[i] = a[i] ^ b[i] across min(len(dst), len(a), len(b)).
func xorBytesPureGo(dst, a, b []byte) {
	n := len(dst)
	if len(a) < n {
		n = len(a)
	}
	if len(b) < n {
		n = len(b)
	}
	i := 0
	for ; i+8 <= n; i += 8 {
		wa := binary.LittleEndian.Uint64(a[i : i+8])
		wb := binary.LittleEndian.Uint64(b[i : i+8])
		binary.LittleEndian.PutUint64(dst[i:i+8], wa^wb)
	}
	for ; i < n; i++ {
		dst[i] = a[i] ^ b[i]
	}
}

// Compress + ByteEncode helpers for d in {1, 4, 5, 10, 11} (FIPS 203 Alg 5).

func mlkemCompressEncode1(out *[32]byte, p *[256]int16) {
	for i := 0; i < 32; i++ {
		var acc byte
		base := 8 * i
		for j := uint(0); j < 8; j++ {
			acc |= byte(mlkemCompressCT(p[base+int(j)], 1)) << j
		}
		out[i] = acc
	}
}

func mlkemDecodeDecompress1(out *[256]int16, in *[32]byte) {
	for i := 0; i < 32; i++ {
		b := in[i]
		base := 8 * i
		for j := uint(0); j < 8; j++ {
			bit := int16((b >> j) & 1)
			out[base+int(j)] = (-bit) & 1665
		}
	}
}

func mlkemCompressEncode4(out *[128]byte, p *[256]int16) {
	for i := 0; i < 128; i++ {
		c0 := mlkemCompressCT(p[2*i], 4)
		c1 := mlkemCompressCT(p[2*i+1], 4)
		out[i] = byte(c0 | (c1 << 4))
	}
}

func mlkemDecodeDecompress4(out *[256]int16, in *[128]byte) {
	for i := 0; i < 128; i++ {
		b := uint16(in[i])
		out[2*i] = mlkemDecompress(b&0x0F, 4)
		out[2*i+1] = mlkemDecompress(b>>4, 4)
	}
}

func mlkemCompressEncode5(out *[160]byte, p *[256]int16) {
	for i := 0; i < 32; i++ {
		baseP := 8 * i
		baseB := 5 * i
		t0 := mlkemCompressCT(p[baseP+0], 5)
		t1 := mlkemCompressCT(p[baseP+1], 5)
		t2 := mlkemCompressCT(p[baseP+2], 5)
		t3 := mlkemCompressCT(p[baseP+3], 5)
		t4 := mlkemCompressCT(p[baseP+4], 5)
		t5 := mlkemCompressCT(p[baseP+5], 5)
		t6 := mlkemCompressCT(p[baseP+6], 5)
		t7 := mlkemCompressCT(p[baseP+7], 5)
		out[baseB+0] = byte(t0 | (t1 << 5))
		out[baseB+1] = byte((t1 >> 3) | (t2 << 2) | (t3 << 7))
		out[baseB+2] = byte((t3 >> 1) | (t4 << 4))
		out[baseB+3] = byte((t4 >> 4) | (t5 << 1) | (t6 << 6))
		out[baseB+4] = byte((t6 >> 2) | (t7 << 3))
	}
}

func mlkemDecodeDecompress5(out *[256]int16, in *[160]byte) {
	for i := 0; i < 32; i++ {
		baseP := 8 * i
		baseB := 5 * i
		b0 := uint32(in[baseB+0])
		b1 := uint32(in[baseB+1])
		b2 := uint32(in[baseB+2])
		b3 := uint32(in[baseB+3])
		b4 := uint32(in[baseB+4])
		out[baseP+0] = mlkemDecompress(uint16(b0&0x1F), 5)
		out[baseP+1] = mlkemDecompress(uint16(((b0>>5)|(b1<<3))&0x1F), 5)
		out[baseP+2] = mlkemDecompress(uint16((b1>>2)&0x1F), 5)
		out[baseP+3] = mlkemDecompress(uint16(((b1>>7)|(b2<<1))&0x1F), 5)
		out[baseP+4] = mlkemDecompress(uint16(((b2>>4)|(b3<<4))&0x1F), 5)
		out[baseP+5] = mlkemDecompress(uint16((b3>>1)&0x1F), 5)
		out[baseP+6] = mlkemDecompress(uint16(((b3>>6)|(b4<<2))&0x1F), 5)
		out[baseP+7] = mlkemDecompress(uint16((b4>>3)&0x1F), 5)
	}
}

func mlkemCompressEncode10(out *[320]byte, p *[256]int16) {
	for i := 0; i < 64; i++ {
		baseP := 4 * i
		baseB := 5 * i
		t0 := mlkemCompressCT(p[baseP+0], 10)
		t1 := mlkemCompressCT(p[baseP+1], 10)
		t2 := mlkemCompressCT(p[baseP+2], 10)
		t3 := mlkemCompressCT(p[baseP+3], 10)
		out[baseB+0] = byte(t0)
		out[baseB+1] = byte((t0 >> 8) | (t1 << 2))
		out[baseB+2] = byte((t1 >> 6) | (t2 << 4))
		out[baseB+3] = byte((t2 >> 4) | (t3 << 6))
		out[baseB+4] = byte(t3 >> 2)
	}
}

func mlkemDecodeDecompress10(out *[256]int16, in *[320]byte) {
	for i := 0; i < 64; i++ {
		baseP := 4 * i
		baseB := 5 * i
		b0 := uint32(in[baseB+0])
		b1 := uint32(in[baseB+1])
		b2 := uint32(in[baseB+2])
		b3 := uint32(in[baseB+3])
		b4 := uint32(in[baseB+4])
		out[baseP+0] = mlkemDecompress(uint16((b0|(b1<<8))&0x3FF), 10)
		out[baseP+1] = mlkemDecompress(uint16(((b1>>2)|(b2<<6))&0x3FF), 10)
		out[baseP+2] = mlkemDecompress(uint16(((b2>>4)|(b3<<4))&0x3FF), 10)
		out[baseP+3] = mlkemDecompress(uint16(((b3>>6)|(b4<<2))&0x3FF), 10)
	}
}

func mlkemCompressEncode11(out *[352]byte, p *[256]int16) {
	for i := 0; i < 32; i++ {
		baseP := 8 * i
		baseB := 11 * i
		t0 := mlkemCompressCT(p[baseP+0], 11)
		t1 := mlkemCompressCT(p[baseP+1], 11)
		t2 := mlkemCompressCT(p[baseP+2], 11)
		t3 := mlkemCompressCT(p[baseP+3], 11)
		t4 := mlkemCompressCT(p[baseP+4], 11)
		t5 := mlkemCompressCT(p[baseP+5], 11)
		t6 := mlkemCompressCT(p[baseP+6], 11)
		t7 := mlkemCompressCT(p[baseP+7], 11)
		out[baseB+0] = byte(t0)
		out[baseB+1] = byte((t0 >> 8) | (t1 << 3))
		out[baseB+2] = byte((t1 >> 5) | (t2 << 6))
		out[baseB+3] = byte(t2 >> 2)
		out[baseB+4] = byte((t2 >> 10) | (t3 << 1))
		out[baseB+5] = byte((t3 >> 7) | (t4 << 4))
		out[baseB+6] = byte((t4 >> 4) | (t5 << 7))
		out[baseB+7] = byte(t5 >> 1)
		out[baseB+8] = byte((t5 >> 9) | (t6 << 2))
		out[baseB+9] = byte((t6 >> 6) | (t7 << 5))
		out[baseB+10] = byte(t7 >> 3)
	}
}

func mlkemDecodeDecompress11(out *[256]int16, in *[352]byte) {
	for i := 0; i < 32; i++ {
		baseP := 8 * i
		baseB := 11 * i
		b0 := uint32(in[baseB+0])
		b1 := uint32(in[baseB+1])
		b2 := uint32(in[baseB+2])
		b3 := uint32(in[baseB+3])
		b4 := uint32(in[baseB+4])
		b5 := uint32(in[baseB+5])
		b6 := uint32(in[baseB+6])
		b7 := uint32(in[baseB+7])
		b8 := uint32(in[baseB+8])
		b9 := uint32(in[baseB+9])
		b10 := uint32(in[baseB+10])
		out[baseP+0] = mlkemDecompress(uint16((b0|(b1<<8))&0x7FF), 11)
		out[baseP+1] = mlkemDecompress(uint16(((b1>>3)|(b2<<5))&0x7FF), 11)
		out[baseP+2] = mlkemDecompress(uint16(((b2>>6)|(b3<<2)|(b4<<10))&0x7FF), 11)
		out[baseP+3] = mlkemDecompress(uint16(((b4>>1)|(b5<<7))&0x7FF), 11)
		out[baseP+4] = mlkemDecompress(uint16(((b5>>4)|(b6<<4))&0x7FF), 11)
		out[baseP+5] = mlkemDecompress(uint16(((b6>>7)|(b7<<1)|(b8<<9))&0x7FF), 11)
		out[baseP+6] = mlkemDecompress(uint16(((b8>>2)|(b9<<6))&0x7FF), 11)
		out[baseP+7] = mlkemDecompress(uint16(((b9>>5)|(b10<<3))&0x7FF), 11)
	}
}
