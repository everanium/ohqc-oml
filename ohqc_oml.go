package ohqcoml

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"

	"github.com/everanium/ohqc"
)

// Errors returned by OHQC-OML key parsing, encapsulation, and decapsulation.
var (
	ErrInvalidParamSet   = errors.New("ohqcoml: invalid parameter set")
	ErrInvalidPublicKey  = errors.New("ohqcoml: invalid or non-canonical public key")
	ErrInvalidSeedLength = errors.New("ohqcoml: invalid seed or coins length")
	ErrInvalidCiphertext = errors.New("ohqcoml: invalid ciphertext length")
	ErrClosed            = errors.New("ohqcoml: expanded secret key has been closed")
)

var (
	domPKBytes  = [14]byte{'O', 'H', 'Q', 'C', '-', 'O', 'M', 'L', '-', 'v', '1', '-', 'P', 'K'}
	domCT1Bytes = [15]byte{'O', 'H', 'Q', 'C', '-', 'O', 'M', 'L', '-', 'v', '1', '-', 'C', 'T', '1'}
	domCT2Bytes = [15]byte{'O', 'H', 'Q', 'C', '-', 'O', 'M', 'L', '-', 'v', '1', '-', 'C', 'T', '2'}
	csprngRead  = rand.Read
)

// ParamSet identifies an OHQC-OML security category parameter set.
type ParamSet uint8

const (
	OHQCOML1 ParamSet = 1
	OHQCOML3 ParamSet = 3
	OHQCOML5 ParamSet = 5
)

type omlSpec struct {
	id         ParamSet
	name       string
	ohqcPS     ohqc.ParamSet
	mlkemK     int
	pk1Bytes   int
	pk2Bytes   int
	pkBytes    int
	ct1Bytes   int
	ct2Bytes   int
	ctBytes    int
	coins1Len  int
	coinsBytes int
}

var (
	specOML1 = omlSpec{
		id:         OHQCOML1,
		name:       "OHQC-OML-1",
		ohqcPS:     ohqc.OHQC1,
		mlkemK:     3,
		pk1Bytes:   ohqc.OHQC1PublicKeySize,
		pk2Bytes:   MLKEM768PublicKeySize,
		pkBytes:    OHQCOML1PublicKeySize,
		ct1Bytes:   ohqc.OHQC1CiphertextSize,
		ct2Bytes:   MLKEM768CiphertextSize,
		ctBytes:    OHQCOML1CiphertextSize,
		coins1Len:  ohqc.OHQC1CoinsSize,
		coinsBytes: OHQCOML1CoinsSize,
	}
	specOML3 = omlSpec{
		id:         OHQCOML3,
		name:       "OHQC-OML-3",
		ohqcPS:     ohqc.OHQC3,
		mlkemK:     4,
		pk1Bytes:   ohqc.OHQC3PublicKeySize,
		pk2Bytes:   MLKEM1024PublicKeySize,
		pkBytes:    OHQCOML3PublicKeySize,
		ct1Bytes:   ohqc.OHQC3CiphertextSize,
		ct2Bytes:   MLKEM1024CiphertextSize,
		ctBytes:    OHQCOML3CiphertextSize,
		coins1Len:  ohqc.OHQC3CoinsSize,
		coinsBytes: OHQCOML3CoinsSize,
	}
	specOML5 = omlSpec{
		id:         OHQCOML5,
		name:       "OHQC-OML-5",
		ohqcPS:     ohqc.OHQC5,
		mlkemK:     4,
		pk1Bytes:   ohqc.OHQC5PublicKeySize,
		pk2Bytes:   MLKEM1024PublicKeySize,
		pkBytes:    OHQCOML5PublicKeySize,
		ct1Bytes:   ohqc.OHQC5CiphertextSize,
		ct2Bytes:   MLKEM1024CiphertextSize,
		ctBytes:    OHQCOML5CiphertextSize,
		coins1Len:  ohqc.OHQC5CoinsSize,
		coinsBytes: OHQCOML5CoinsSize,
	}
)

func getOMLSpec(ps ParamSet) (*omlSpec, error) {
	switch ps {
	case OHQCOML1:
		return &specOML1, nil
	case OHQCOML3:
		return &specOML3, nil
	case OHQCOML5:
		return &specOML5, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// Valid reports whether ps is a recognized OHQC-OML parameter set.
func (ps ParamSet) Valid() bool {
	_, err := getOMLSpec(ps)
	return err == nil
}

// String returns the canonical ASCII parameter tag ("OHQC-OML-1", "OHQC-OML-3", or "OHQC-OML-5").
func (ps ParamSet) String() string {
	s, err := getOMLSpec(ps)
	if err != nil {
		return fmt.Sprintf("ParamSet(%d)", uint8(ps))
	}
	return s.name
}

// PublicKeySize returns the encoded public key size in bytes for ps.
func (ps ParamSet) PublicKeySize() int {
	s, err := getOMLSpec(ps)
	if err != nil {
		return 0
	}
	return s.pkBytes
}

// CiphertextSize returns the encoded ciphertext size in bytes for ps.
func (ps ParamSet) CiphertextSize() int {
	s, err := getOMLSpec(ps)
	if err != nil {
		return 0
	}
	return s.ctBytes
}

// CoinsSize returns the derandomized encapsulation coins length in bytes for ps.
func (ps ParamSet) CoinsSize() int {
	s, err := getOMLSpec(ps)
	if err != nil {
		return 0
	}
	return s.coinsBytes
}

// SecretKeySeedSize returns the secret key seed size in bytes (96).
func (ps ParamSet) SecretKeySeedSize() int {
	if !ps.Valid() {
		return 0
	}
	return SecretKeySeedSize
}

// SharedSecretSize returns the shared secret size in bytes (32).
func (ps ParamSet) SharedSecretSize() int {
	if !ps.Valid() {
		return 0
	}
	return SharedSecretSize
}

// ============================================================================
// Zero-Allocation Value-Struct FIPS 202 Sponges (SHA3-256, SHA3-512, SHAKE256)
// ============================================================================

type keccakSponge struct {
	a      [25]uint64
	buf    [shakeRate128]byte
	n      int
	rate   int
	domPad byte
}

func (s *keccakSponge) init(rate int, domPad byte) {
	s.n = 0
	s.rate = rate
	s.domPad = domPad
}

func (s *keccakSponge) absorbBlock(block []byte) {
	words := s.rate / 8
	for i := 0; i < words; i++ {
		s.a[i] ^= binary.LittleEndian.Uint64(block[i*8 : i*8+8])
	}
	keccakF1600(&s.a)
}

func (s *keccakSponge) write(p []byte) {
	if s.n > 0 {
		k := copyBytesScalar(s.buf[s.n:s.rate], p)
		s.n += k
		p = p[k:]
		if s.n == s.rate {
			s.absorbBlock(s.buf[:s.rate])
			clear(s.buf[:s.rate])
			s.n = 0
		}
	}
	for len(p) >= s.rate {
		s.absorbBlock(p[:s.rate])
		p = p[s.rate:]
	}
	if len(p) > 0 {
		s.n += copyBytesScalar(s.buf[s.n:s.rate], p)
	}
}

func (s *keccakSponge) squeezeInto(dst []byte) {
	var pad [shakeRate128]byte
	copyBytesScalar(pad[:s.n], s.buf[:s.n])
	pad[s.n] ^= s.domPad
	pad[s.rate-1] ^= 0x80
	s.absorbBlock(pad[:s.rate])
	clear(pad[:s.rate])
	runtime.KeepAlive(&pad)

	off := 0
	for off < len(dst) {
		if off > 0 {
			keccakF1600(&s.a)
		}
		take := len(dst) - off
		if take > s.rate {
			take = s.rate
		}
		fullWords := take / 8
		for i := 0; i < fullWords; i++ {
			binary.LittleEndian.PutUint64(dst[off+i*8:off+i*8+8], s.a[i])
		}
		rem := take - fullWords*8
		if rem > 0 {
			w := s.a[fullWords]
			base := off + fullWords*8
			for b := 0; b < rem; b++ {
				dst[base+b] = byte(w >> (8 * b))
			}
		}
		off += take
	}
}

func (s *keccakSponge) wipe() {
	clear(s.a[:])
	clear(s.buf[:])
	s.n = 0
	runtime.KeepAlive(s)
}

func sha3Sum256Into(dst *[32]byte, data []byte) {
	var st keccakSponge
	st.init(sha3Rate256, 0x06)
	st.write(data)
	st.squeezeInto(dst[:])
	st.wipe()
}

func sha3Sum512SeedByteInto(dst *[64]byte, seed32 *[32]byte, kByte byte) {
	var st keccakSponge
	var b [1]byte
	b[0] = kByte
	st.init(sha3Rate512, 0x06)
	st.write(seed32[:])
	st.write(b[:])
	st.squeezeInto(dst[:])
	st.wipe()
}

func sha3Sum512PairInto(dst *[64]byte, a32, b32 *[32]byte) {
	var st keccakSponge
	st.init(sha3Rate512, 0x06)
	st.write(a32[:])
	st.write(b32[:])
	st.squeezeInto(dst[:])
	st.wipe()
}

func shake256Pair32Into(dst *[32]byte, a, b []byte) {
	var st keccakSponge
	st.init(shakeRate256, 0x1F)
	st.write(a)
	st.write(b)
	st.squeezeInto(dst[:])
	st.wipe()
}

func computePKDigestInto(dst *[32]byte, paramID byte, pk1, pk2 []byte) {
	var st keccakSponge
	var pid [1]byte
	pid[0] = paramID
	st.init(shakeRate256, 0x1F)
	st.write(domPKBytes[:])
	st.write(pid[:])
	st.write(pk1)
	st.write(pk2)
	st.squeezeInto(dst[:])
	st.wipe()
}

func computeCT1HashInto(dst *[32]byte, paramID byte, ct1 []byte) {
	var st keccakSponge
	var pid [1]byte
	pid[0] = paramID
	st.init(shakeRate256, 0x1F)
	st.write(domCT1Bytes[:])
	st.write(pid[:])
	st.write(ct1)
	st.squeezeInto(dst[:])
	st.wipe()
}

func computeCT2HashInto(dst *[32]byte, paramID byte, ct2Cloaked []byte) {
	var st keccakSponge
	var pid [1]byte
	pid[0] = paramID
	st.init(shakeRate256, 0x1F)
	st.write(domCT2Bytes[:])
	st.write(pid[:])
	st.write(ct2Cloaked)
	st.squeezeInto(dst[:])
	st.wipe()
}

// ============================================================================
// Pooled Zero-Allocation Scratch Arena (wiped prior to sync.Pool.Put)
// ============================================================================

// omlHotScratch groups all temporary buffers written on the pre-parsed
// PublicKey*.EncapsDerandInto and ExpandedSecretKey*.DecapsInto hot paths so
// releaseOMLScratch can scrub 100% of hot secret/ephemeral state in one
// contiguous clear without zeroing ~31.5 KiB of cold matrix/public-key fields.
type omlHotScratch struct {
	yHat     [4][256]int16
	e1       [4][256]int16
	u        [4][256]int16
	batch    [4][256]int16
	e2       [256]int16
	v        [256]int16
	mu       [256]int16
	w        [256]int16
	ct2Buf   [MLKEM1024CiphertextSize]byte
	ct2Prime [MLKEM1024CiphertextSize]byte
	mask2    [MLKEM1024CiphertextSize]byte
	krOut    [64]byte
	combSeed [64]byte
	combCtx  [97]byte
	cloakCtx [65]byte
	h1       [32]byte
	h2       [32]byte
	ss1      [32]byte
	ss2      [32]byte
	mPrime   [32]byte
	kBar     [32]byte
	kecSt    [25]uint64
	cbdBuf   [128]byte
}

type omlScratch struct {
	omlHotScratch
	usedFull bool
	aHat     [16][256]int16
	aHatT    [16][256]int16
	sHat     [4][256]int16
	eHat     [4][256]int16
	tHat     [4][256]int16
	ekBuf    [MLKEM1024PublicKeySize]byte
	pk1Raw   [ohqc.OHQC5PublicKeySize]byte
	gOut     [64]byte
	ekHash   [32]byte
	pkDigest [32]byte
	zTmp     [32]byte
	shakeBlk [shakeRate128]byte
}

var omlScratchPool = sync.Pool{
	New: func() any {
		return new(omlScratch)
	},
}

func acquireOMLScratch() *omlScratch {
	return omlScratchPool.Get().(*omlScratch)
}

func releaseOMLScratch(sc *omlScratch) {
	if sc.usedFull {
		*sc = omlScratch{}
	} else {
		sc.omlHotScratch = omlHotScratch{}
	}
	runtime.KeepAlive(sc)
	omlScratchPool.Put(sc)
}

// ============================================================================
// Internal FIPS 203 ML-KEM-768 (k=3) & ML-KEM-1024 (k=4) Core Routines
// ============================================================================

func mlkemSampleNTTSingle(out *[256]int16, rho *[32]byte, c0, c1 byte, sc *omlScratch) {
	clear(sc.kecSt[:])
	sc.kecSt[0] = binary.LittleEndian.Uint64(rho[0:8])
	sc.kecSt[1] = binary.LittleEndian.Uint64(rho[8:16])
	sc.kecSt[2] = binary.LittleEndian.Uint64(rho[16:24])
	sc.kecSt[3] = binary.LittleEndian.Uint64(rho[24:32])
	sc.kecSt[4] = uint64(c0) | (uint64(c1) << 8) | (uint64(0x1F) << 16)
	sc.kecSt[20] = uint64(0x80) << 56

	count := 0
	for count < 256 {
		keccakF1600(&sc.kecSt)
		for w := 0; w < shakeRate128/8; w++ {
			binary.LittleEndian.PutUint64(sc.shakeBlk[w*8:w*8+8], sc.kecSt[w])
		}
		for off := 0; off < shakeRate128 && count < 256; off += 3 {
			d1 := uint16(sc.shakeBlk[off]) | (uint16(sc.shakeBlk[off+1]&0x0F) << 8)
			d2 := (uint16(sc.shakeBlk[off+1]) >> 4) | (uint16(sc.shakeBlk[off+2]) << 4)
			if d1 < mlkemQ {
				out[count] = int16(d1)
				count++
			}
			if count < 256 && d2 < mlkemQ {
				out[count] = int16(d2)
				count++
			}
		}
	}
	clear(sc.kecSt[:])
	clear(sc.shakeBlk[:])
}

func mlkemPRFCBD2Single(out *[256]int16, sigma *[32]byte, nonce byte, sc *omlScratch) {
	clear(sc.kecSt[:])
	sc.kecSt[0] = binary.LittleEndian.Uint64(sigma[0:8])
	sc.kecSt[1] = binary.LittleEndian.Uint64(sigma[8:16])
	sc.kecSt[2] = binary.LittleEndian.Uint64(sigma[16:24])
	sc.kecSt[3] = binary.LittleEndian.Uint64(sigma[24:32])
	sc.kecSt[4] = uint64(nonce) | (uint64(0x1F) << 8)
	sc.kecSt[16] = uint64(0x80) << 56
	keccakF1600(&sc.kecSt)
	for w := 0; w < 16; w++ {
		binary.LittleEndian.PutUint64(sc.cbdBuf[w*8:w*8+8], sc.kecSt[w])
	}
	mlkemCBD2(out, &sc.cbdBuf)
	clear(sc.kecSt[:])
	clear(sc.cbdBuf[:])
}

func mlkemExpandAHat(aHat []/*k*k*/ [256]int16, aHatT []/*k*k*/ [256]int16, k int, rho *[32]byte, sc *omlScratch) {
	batch := &sc.batch
	if k == 3 {
		coords0 := [4][2]byte{{0, 0}, {1, 0}, {2, 0}, {0, 1}}
		mlkemSampleNTTx4(batch, rho, coords0)
		aHat[0] = batch[0]
		aHat[1] = batch[1]
		aHat[2] = batch[2]
		aHat[3] = batch[3]

		coords1 := [4][2]byte{{1, 1}, {2, 1}, {0, 2}, {1, 2}}
		mlkemSampleNTTx4(batch, rho, coords1)
		aHat[4] = batch[0]
		aHat[5] = batch[1]
		aHat[6] = batch[2]
		aHat[7] = batch[3]

		mlkemSampleNTTSingle(&aHat[8], rho, 2, 2, sc)
	} else {
		for i := 0; i < 4; i++ {
			ri := byte(i)
			coords := [4][2]byte{{0, ri}, {1, ri}, {2, ri}, {3, ri}}
			mlkemSampleNTTx4((*[4][256]int16)(aHat[4*i:4*(i+1)]), rho, coords)
		}
	}
	if len(aHatT) >= k*k {
		for i := 0; i < k; i++ {
			for j := 0; j < k; j++ {
				aHatT[i*k+j] = aHat[j*k+i]
			}
		}
	}
}

func mlkemExpandAHatTransposed(aHatT []/*k*k*/ [256]int16, k int, rho *[32]byte, sc *omlScratch) {
	// aHatT[i*k + j] = A_hat[j][i] = SampleNTT(XOF(rho, byte(i), byte(j)))
	batch := &sc.batch
	if k == 3 {
		coords0 := [4][2]byte{{0, 0}, {0, 1}, {0, 2}, {1, 0}}
		mlkemSampleNTTx4(batch, rho, coords0)
		aHatT[0] = batch[0]
		aHatT[1] = batch[1]
		aHatT[2] = batch[2]
		aHatT[3] = batch[3]

		coords1 := [4][2]byte{{1, 1}, {1, 2}, {2, 0}, {2, 1}}
		mlkemSampleNTTx4(batch, rho, coords1)
		aHatT[4] = batch[0]
		aHatT[5] = batch[1]
		aHatT[6] = batch[2]
		aHatT[7] = batch[3]

		mlkemSampleNTTSingle(&aHatT[8], rho, 2, 2, sc)
	} else {
		for i := 0; i < 4; i++ {
			ci := byte(i)
			coords := [4][2]byte{{ci, 0}, {ci, 1}, {ci, 2}, {ci, 3}}
			mlkemSampleNTTx4((*[4][256]int16)(aHatT[4*i:4*(i+1)]), rho, coords)
		}
	}
}

func mlkemKeyGenIntoScratch(sc *omlScratch, k int, d *[32]byte, wantTransposed bool) {
	sc.usedFull = true
	sha3Sum512SeedByteInto(&sc.gOut, d, byte(k))
	rho := (*[32]byte)(sc.gOut[0:32])
	sigma := (*[32]byte)(sc.gOut[32:64])

	var aHatTSlice [][256]int16
	if wantTransposed {
		aHatTSlice = sc.aHatT[:k*k]
	}
	mlkemExpandAHat(sc.aHat[:k*k], aHatTSlice, k, rho, sc)

	if k == 3 {
		mlkemPRFCBD2x4(&sc.batch, sigma, [4]byte{0, 1, 2, 3})
		sc.sHat[0] = sc.batch[0]
		sc.sHat[1] = sc.batch[1]
		sc.sHat[2] = sc.batch[2]
		sc.eHat[0] = sc.batch[3]

		mlkemPRFCBD2x4(&sc.batch, sigma, [4]byte{4, 5, 5, 5})
		sc.eHat[1] = sc.batch[0]
		sc.eHat[2] = sc.batch[1]
	} else {
		mlkemPRFCBD2x4(&sc.sHat, sigma, [4]byte{0, 1, 2, 3})
		mlkemPRFCBD2x4(&sc.eHat, sigma, [4]byte{4, 5, 6, 7})
	}

	for i := 0; i < k; i++ {
		mlkemNTT(&sc.sHat[i])
		mlkemNTT(&sc.eHat[i])
	}

	for i := 0; i < k; i++ {
		mlkemBaseMulAcc(&sc.tHat[i], sc.aHat[i*k:(i+1)*k], sc.sHat[:k])
		for c := 0; c < 256; c++ {
			sc.tHat[i][c] += sc.eHat[i][c]
		}
		mlkemPolyNormalize(&sc.tHat[i])
		mlkemEncode12((*[384]byte)(sc.ekBuf[384*i:384*(i+1)]), &sc.tHat[i])
	}
	copyBytesScalar(sc.ekBuf[384*k:384*k+32], rho[:])
	if wantTransposed {
		sha3Sum256Into(&sc.ekHash, sc.ekBuf[:384*k+32])
	}
}

func mlkemParseEK(tHatOut [][256]int16, aHatTOut [][256]int16, ekHashOut *[32]byte, ek []byte, k int, sc *omlScratch) error {
	sc.usedFull = true
	ekLen := 384*k + 32
	if len(ek) != ekLen {
		return ErrInvalidPublicKey
	}
	ok := uint32(1)
	for i := 0; i < k; i++ {
		ok &= mlkemDecode12Check(&tHatOut[i], (*[384]byte)(ek[384*i:384*(i+1)]))
	}
	if ok == 0 {
		return ErrInvalidPublicKey
	}
	rho := (*[32]byte)(ek[384*k : ekLen])
	mlkemExpandAHatTransposed(aHatTOut[:k*k], k, rho, sc)
	sha3Sum256Into(ekHashOut, ek)
	return nil
}

func mlkemEncryptParsed(ctOut []byte, tHat [][256]int16, aHatT [][256]int16, k int, m, rCoins *[32]byte, sc *omlScratch) {
	if k == 3 {
		mlkemPRFCBD2x4(&sc.batch, rCoins, [4]byte{0, 1, 2, 3})
		sc.yHat[0] = sc.batch[0]
		sc.yHat[1] = sc.batch[1]
		sc.yHat[2] = sc.batch[2]
		sc.e1[0] = sc.batch[3]

		mlkemPRFCBD2x4(&sc.batch, rCoins, [4]byte{4, 5, 6, 6})
		sc.e1[1] = sc.batch[0]
		sc.e1[2] = sc.batch[1]
		sc.e2 = sc.batch[2]
	} else {
		mlkemPRFCBD2x4(&sc.yHat, rCoins, [4]byte{0, 1, 2, 3})
		mlkemPRFCBD2x4(&sc.e1, rCoins, [4]byte{4, 5, 6, 7})
		mlkemPRFCBD2Single(&sc.e2, rCoins, 8, sc)
	}

	for i := 0; i < k; i++ {
		mlkemNTT(&sc.yHat[i])
	}

	for i := 0; i < k; i++ {
		mlkemBaseMulAcc(&sc.u[i], aHatT[i*k:(i+1)*k], sc.yHat[:k])
		mlkemInvNTT(&sc.u[i])
		for c := 0; c < 256; c++ {
			sc.u[i][c] += sc.e1[i][c]
		}
		mlkemPolyNormalize(&sc.u[i])
	}

	mlkemBaseMulAcc(&sc.v, tHat[:k], sc.yHat[:k])
	mlkemInvNTT(&sc.v)
	mlkemDecodeDecompress1(&sc.mu, m)
	for c := 0; c < 256; c++ {
		sc.v[c] += sc.e2[c] + sc.mu[c]
	}
	mlkemPolyNormalize(&sc.v)

	if k == 3 {
		for i := 0; i < 3; i++ {
			mlkemCompressEncode10((*[320]byte)(ctOut[320*i:320*(i+1)]), &sc.u[i])
		}
		mlkemCompressEncode4((*[128]byte)(ctOut[960:1088]), &sc.v)
	} else {
		for i := 0; i < 4; i++ {
			mlkemCompressEncode11((*[352]byte)(ctOut[352*i:352*(i+1)]), &sc.u[i])
		}
		mlkemCompressEncode5((*[160]byte)(ctOut[1408:1568]), &sc.v)
	}
}

func mlkemEncapsParsed(ctOut []byte, ssOut *[32]byte, tHat [][256]int16, aHatT [][256]int16, ekHash *[32]byte, k int, m *[32]byte, sc *omlScratch) {
	sha3Sum512PairInto(&sc.krOut, m, ekHash)
	copyBytesScalar(ssOut[:], sc.krOut[0:32])
	rCoins := (*[32]byte)(sc.krOut[32:64])
	mlkemEncryptParsed(ctOut, tHat, aHatT, k, m, rCoins, sc)
}

func mlkemDecapsParsed(ssOut *[32]byte, sHat, tHat [][256]int16, aHatT [][256]int16, ekHash, z *[32]byte, k int, ct []byte, sc *omlScratch) {
	var ctLen int
	if k == 3 {
		ctLen = MLKEM768CiphertextSize
		for i := 0; i < 3; i++ {
			mlkemDecodeDecompress10(&sc.u[i], (*[320]byte)(ct[320*i:320*(i+1)]))
		}
		mlkemDecodeDecompress4(&sc.v, (*[128]byte)(ct[960:1088]))
	} else {
		ctLen = MLKEM1024CiphertextSize
		for i := 0; i < 4; i++ {
			mlkemDecodeDecompress11(&sc.u[i], (*[352]byte)(ct[352*i:352*(i+1)]))
		}
		mlkemDecodeDecompress5(&sc.v, (*[160]byte)(ct[1408:1568]))
	}

	for i := 0; i < k; i++ {
		mlkemNTT(&sc.u[i])
	}

	mlkemBaseMulAcc(&sc.w, sHat[:k], sc.u[:k])
	mlkemInvNTT(&sc.w)
	for c := 0; c < 256; c++ {
		sc.w[c] = sc.v[c] - sc.w[c]
	}
	mlkemPolyNormalize(&sc.w)
	mlkemCompressEncode1(&sc.mPrime, &sc.w)

	sha3Sum512PairInto(&sc.krOut, &sc.mPrime, ekHash)
	shake256Pair32Into(&sc.kBar, z[:], ct[:ctLen])

	rPrime := (*[32]byte)(sc.krOut[32:64])
	mlkemEncryptParsed(sc.ct2Prime[:ctLen], tHat, aHatT, k, &sc.mPrime, rPrime, sc)

	eq := subtle.ConstantTimeCompare(ct[:ctLen], sc.ct2Prime[:ctLen])
	eqMask := -byte(eq)
	for i := 0; i < 32; i++ {
		ssOut[i] = (sc.krOut[i] & eqMask) | (sc.kBar[i] &^ eqMask)
	}
}

// ============================================================================
// Exported Standalone NIST FIPS 203 ML-KEM-768 & ML-KEM-1024 Helpers
// ============================================================================

//go:noinline
func mlkemKeyGenDerandBody(ekOut []byte, k int, seed *[MLKEMSeedSize]byte) {
	sc := acquireOMLScratch()
	sc.usedFull = true
	d := (*[32]byte)(seed[0:32])
	mlkemKeyGenIntoScratch(sc, k, d, false)
	copyBytesScalar(ekOut, sc.ekBuf[:384*k+32])
	releaseOMLScratch(sc)
}

//go:noinline
func mlkemEncapsDerandBody(ctOut []byte, ssOut *[MLKEMSharedSecretSize]byte, ek []byte, k int, m *[MLKEMMessageSize]byte) error {
	sc := acquireOMLScratch()
	sc.usedFull = true
	if err := mlkemParseEK(sc.tHat[:k], sc.aHatT[:k*k], &sc.ekHash, ek, k, sc); err != nil {
		releaseOMLScratch(sc)
		return err
	}
	mlkemEncapsParsed(ctOut, ssOut, sc.tHat[:k], sc.aHatT[:k*k], &sc.ekHash, k, m, sc)
	releaseOMLScratch(sc)
	return nil
}

//go:noinline
func mlkemDecapsSeedBody(ssOut *[MLKEMSharedSecretSize]byte, seed *[MLKEMSeedSize]byte, k int, ct []byte) error {
	ctLen := MLKEM768CiphertextSize
	if k == 4 {
		ctLen = MLKEM1024CiphertextSize
	}
	if len(ct) != ctLen {
		return ErrInvalidCiphertext
	}
	sc := acquireOMLScratch()
	sc.usedFull = true
	d := (*[32]byte)(seed[0:32])
	copyBytesScalar(sc.zTmp[:], seed[32:64])
	mlkemKeyGenIntoScratch(sc, k, d, true)
	mlkemDecapsParsed(ssOut, sc.sHat[:k], sc.tHat[:k], sc.aHatT[:k*k], &sc.ekHash, &sc.zTmp, k, ct, sc)
	releaseOMLScratch(sc)
	return nil
}

// MLKEM768KeyGenDerand deterministically generates an 1,184-byte NIST FIPS 203
// ML-KEM-768 encapsulation key from a 64-byte (d || z) seed.
func MLKEM768KeyGenDerand(seed *[MLKEMSeedSize]byte) (ek [MLKEM768PublicKeySize]byte) {
	preGrowSoftwareStack([9][8]uint64{})
	mlkemKeyGenDerandBody(ek[:], 3, seed)
	wipeSoftwareStack([9][8]uint64{})
	return ek
}

// MLKEM768EncapsDerand deterministically encapsulates a 32-byte shared secret
// under a validated 1,184-byte ML-KEM-768 encapsulation key and 32-byte m.
func MLKEM768EncapsDerand(ek []byte, m *[MLKEMMessageSize]byte) (ct [MLKEM768CiphertextSize]byte, ss [MLKEMSharedSecretSize]byte, err error) {
	preGrowSoftwareStack([9][8]uint64{})
	err = mlkemEncapsDerandBody(ct[:], &ss, ek, 3, m)
	wipeSoftwareStack([9][8]uint64{})
	return ct, ss, err
}

// MLKEM768DecapsSeed decapsulates a 1,088-byte ML-KEM-768 ciphertext from a
// 64-byte (d || z) seed in constant time with implicit rejection.
func MLKEM768DecapsSeed(seed *[MLKEMSeedSize]byte, ct []byte) (ss [MLKEMSharedSecretSize]byte, err error) {
	preGrowSoftwareStack([9][8]uint64{})
	err = mlkemDecapsSeedBody(&ss, seed, 3, ct)
	wipeSoftwareStack([9][8]uint64{})
	return ss, err
}

// MLKEM1024KeyGenDerand deterministically generates a 1,568-byte NIST FIPS 203
// ML-KEM-1024 encapsulation key from a 64-byte (d || z) seed.
func MLKEM1024KeyGenDerand(seed *[MLKEMSeedSize]byte) (ek [MLKEM1024PublicKeySize]byte) {
	preGrowSoftwareStack([9][8]uint64{})
	mlkemKeyGenDerandBody(ek[:], 4, seed)
	wipeSoftwareStack([9][8]uint64{})
	return ek
}

// MLKEM1024EncapsDerand deterministically encapsulates a 32-byte shared secret
// under a validated 1,568-byte ML-KEM-1024 encapsulation key and 32-byte m.
func MLKEM1024EncapsDerand(ek []byte, m *[MLKEMMessageSize]byte) (ct [MLKEM1024CiphertextSize]byte, ss [MLKEMSharedSecretSize]byte, err error) {
	preGrowSoftwareStack([9][8]uint64{})
	err = mlkemEncapsDerandBody(ct[:], &ss, ek, 4, m)
	wipeSoftwareStack([9][8]uint64{})
	return ct, ss, err
}

// MLKEM1024DecapsSeed decapsulates a 1,568-byte ML-KEM-1024 ciphertext from a
// 64-byte (d || z) seed in constant time with implicit rejection.
func MLKEM1024DecapsSeed(seed *[MLKEMSeedSize]byte, ct []byte) (ss [MLKEMSharedSecretSize]byte, err error) {
	preGrowSoftwareStack([9][8]uint64{})
	err = mlkemDecapsSeedBody(&ss, seed, 4, ct)
	wipeSoftwareStack([9][8]uint64{})
	return ss, err
}

// ============================================================================
// Internal OHQC Backbone Zero-Residue Helpers & Interlocking / Cloaking Core
// ============================================================================

//go:noinline
func ohqcKeyGen1Into(pk1Out []byte, seed1 *[32]byte) {
	pk, dk := ohqc.KeyGenDerand1(seed1)
	copyBytesScalar(pk1Out, pk[:])
	clear(dk[:])
	runtime.KeepAlive(&dk)
}

//go:noinline
func ohqcKeyGen3Into(pk1Out []byte, seed1 *[32]byte) {
	pk, dk := ohqc.KeyGenDerand3(seed1)
	copyBytesScalar(pk1Out, pk[:])
	clear(dk[:])
	runtime.KeepAlive(&dk)
}

//go:noinline
func ohqcKeyGen5Into(pk1Out []byte, seed1 *[32]byte) {
	pk, dk := ohqc.KeyGenDerand5(seed1)
	copyBytesScalar(pk1Out, pk[:])
	clear(dk[:])
	runtime.KeepAlive(&dk)
}

func omlCloakAndCombine(ct2CloakedOut []byte, ssOut *[32]byte, paramID byte, pkDigest *[32]byte, ct1 []byte, ct2Len int, sc *omlScratch) {
	computeCT1HashInto(&sc.h1, paramID, ct1)

	sc.cloakCtx[0] = paramID
	copyBytesScalar(sc.cloakCtx[1:33], pkDigest[:])
	copyBytesScalar(sc.cloakCtx[33:65], sc.h1[:])

	ohqc.OrigamiDerive(sc.mask2[:ct2Len], domCloak, sc.ss1[:], sc.cloakCtx[:])
	xorBytes(ct2CloakedOut[:ct2Len], sc.ct2Buf[:ct2Len], sc.mask2[:ct2Len])

	computeCT2HashInto(&sc.h2, paramID, ct2CloakedOut[:ct2Len])

	copyBytesScalar(sc.combSeed[0:32], sc.ss1[:])
	copyBytesScalar(sc.combSeed[32:64], sc.ss2[:])

	sc.combCtx[0] = paramID
	copyBytesScalar(sc.combCtx[1:33], pkDigest[:])
	copyBytesScalar(sc.combCtx[33:65], sc.h1[:])
	copyBytesScalar(sc.combCtx[65:97], sc.h2[:])

	ohqc.OrigamiDerive(ssOut[:], domCombine, sc.combSeed[:], sc.combCtx[:])
}

func omlUncloakAndDecapsMLKEM(ssOut *[32]byte, paramID byte, pkDigest *[32]byte, ct1, ct2Cloaked []byte, sHat, tHat [][256]int16, aHatT [][256]int16, ekHash, z *[32]byte, k int, sc *omlScratch) {
	ct2Len := len(ct2Cloaked)
	computeCT1HashInto(&sc.h1, paramID, ct1)
	computeCT2HashInto(&sc.h2, paramID, ct2Cloaked)

	sc.cloakCtx[0] = paramID
	copyBytesScalar(sc.cloakCtx[1:33], pkDigest[:])
	copyBytesScalar(sc.cloakCtx[33:65], sc.h1[:])

	ohqc.OrigamiDerive(sc.mask2[:ct2Len], domCloak, sc.ss1[:], sc.cloakCtx[:])
	xorBytes(sc.ct2Buf[:ct2Len], ct2Cloaked, sc.mask2[:ct2Len])

	mlkemDecapsParsed(&sc.ss2, sHat, tHat, aHatT, ekHash, z, k, sc.ct2Buf[:ct2Len], sc)

	copyBytesScalar(sc.combSeed[0:32], sc.ss1[:])
	copyBytesScalar(sc.combSeed[32:64], sc.ss2[:])

	sc.combCtx[0] = paramID
	copyBytesScalar(sc.combCtx[1:33], pkDigest[:])
	copyBytesScalar(sc.combCtx[33:65], sc.h1[:])
	copyBytesScalar(sc.combCtx[65:97], sc.h2[:])

	ohqc.OrigamiDerive(ssOut[:], domCombine, sc.combSeed[:], sc.combCtx[:])
}

// ============================================================================
// Strongly-Typed OHQC-OML-1 Key Types & Functions (NIST Category 1)
// ============================================================================

// PublicKey1 holds a parsed, dual-canonicality-verified OHQC-OML-1 public key
// with pre-expanded OHQC-1 polynomial h and ML-KEM-768 matrix A_hat^T.
type PublicKey1 struct {
	pk1      *ohqc.PublicKey1
	tHat     [3][256]int16
	aHat     [9][256]int16 // transposed A_hat^T[i*3 + j] = A_hat[j][i]
	ekHash   [32]byte
	pkDigest [32]byte
	raw      [OHQCOML1PublicKeySize]byte
}

// Bytes returns a copy of the serialized 3,425-byte OHQC-OML-1 public key.
func (pk *PublicKey1) Bytes() []byte {
	out := make([]byte, OHQCOML1PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

//go:noinline
func encaps1Body(pk *PublicKey1, ctOut *[OHQCOML1CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[OHQCOML1CoinsSize]byte) {
	sc := acquireOMLScratch()
	coins1 := (*[ohqc.OHQC1CoinsSize]byte)(coins[0:ohqc.OHQC1CoinsSize])
	coins2 := (*[MLKEMMessageSize]byte)(coins[ohqc.OHQC1CoinsSize:OHQCOML1CoinsSize])

	ct1Out := (*[ohqc.OHQC1CiphertextSize]byte)(ctOut[0:ohqc.OHQC1CiphertextSize])
	pk.pk1.EncapsDerandInto(ct1Out, &sc.ss1, coins1)
	mlkemEncapsParsed(sc.ct2Buf[:MLKEM768CiphertextSize], &sc.ss2, pk.tHat[:], pk.aHat[:], &pk.ekHash, 3, coins2, sc)
	omlCloakAndCombine(ctOut[ohqc.OHQC1CiphertextSize:], ssOut, byte(OHQCOML1), &pk.pkDigest, ct1Out[:], MLKEM768CiphertextSize, sc)
	releaseOMLScratch(sc)
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into
// ctOut and ssOut with zero heap allocations and zero return-slot copies.
func (pk *PublicKey1) EncapsDerandInto(ctOut *[OHQCOML1CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[OHQCOML1CoinsSize]byte) {
	preGrowSoftwareStack([9][8]uint64{})
	encaps1Body(pk, ctOut, ssOut, coins)
	wipeSoftwareStack([9][8]uint64{})
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey1) EncapsDerand(coins *[OHQCOML1CoinsSize]byte) (ct [OHQCOML1CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps samples fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey1) Encaps() (ct [OHQCOML1CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [OHQCOML1CoinsSize]byte
	defer Zeroize(coins[:])
	if _, err = csprngRead(coins[:]); err != nil {
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	return ct, ss, nil
}

// ParsePublicKey1 parses and validates a 3,425-byte OHQC-OML-1 public key,
// enforcing both the OHQC-1 trailing unused-bit check and the FIPS 203 Section 7.2
// constant-time < 3329 encapsulation-key modulus check.
func ParsePublicKey1(pkBytes []byte) (*PublicKey1, error) {
	if len(pkBytes) != OHQCOML1PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	pk1Slice := pkBytes[:ohqc.OHQC1PublicKeySize]
	pk2Slice := pkBytes[ohqc.OHQC1PublicKeySize:]

	ohqcPK, err := ohqc.ParsePublicKey1(pk1Slice)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	pk := &PublicKey1{pk1: ohqcPK}
	sc := acquireOMLScratch()
	sc.usedFull = true
	err = mlkemParseEK(pk.tHat[:], pk.aHat[:], &pk.ekHash, pk2Slice, 3, sc)
	releaseOMLScratch(sc)
	if err != nil {
		clear(pk.tHat[:])
		clear(pk.aHat[:])
		clear(pk.ekHash[:])
		runtime.KeepAlive(pk)
		return nil, ErrInvalidPublicKey
	}

	copy(pk.raw[:], pkBytes)
	computePKDigestInto(&pk.pkDigest, byte(OHQCOML1), pk1Slice, pk2Slice)
	return pk, nil
}

// ExpandedSecretKey1 holds a pre-expanded OHQC-OML-1 secret key in memory for
// goroutine-safe, zero-allocation repeated decapsulations. Call Close when finished.
type ExpandedSecretKey1 struct {
	mu     sync.RWMutex
	closed bool
	sk1    *ohqc.ExpandedSecretKey1
	pub    PublicKey1
	sHat   [3][256]int16
	z      [32]byte
}

// PublicKey returns a copy of the associated OHQC-OML-1 public key.
func (sk *ExpandedSecretKey1) PublicKey() *PublicKey1 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 3,425-byte OHQC-OML-1 public key.
func (sk *ExpandedSecretKey1) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, OHQCOML1PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

//go:noinline
func decapsExpanded1Body(sk *ExpandedSecretKey1, ssOut *[SharedSecretSize]byte, ct []byte) error {
	sc := acquireOMLScratch()
	ct1 := ct[:ohqc.OHQC1CiphertextSize]
	ct2Cloaked := ct[ohqc.OHQC1CiphertextSize:]
	if err := sk.sk1.DecapsInto(&sc.ss1, ct1); err != nil {
		releaseOMLScratch(sc)
		return ErrInvalidCiphertext
	}
	omlUncloakAndDecapsMLKEM(ssOut, byte(OHQCOML1), &sk.pub.pkDigest, ct1, ct2Cloaked, sk.sHat[:], sk.pub.tHat[:], sk.pub.aHat[:], &sk.pub.ekHash, &sk.z, 3, sc)
	releaseOMLScratch(sc)
	return nil
}

// DecapsInto decapsulates an OHQC-OML-1 ciphertext into ssOut in constant time
// with zero heap allocations and zero return-slot copies.
func (sk *ExpandedSecretKey1) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	if len(ct) != OHQCOML1CiphertextSize {
		return ErrInvalidCiphertext
	}
	preGrowSoftwareStack([9][8]uint64{})
	err := decapsExpanded1Body(sk, ssOut, ct)
	wipeSoftwareStack([9][8]uint64{})
	return err
}

// Decaps decapsulates an OHQC-OML-1 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey1) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and seed material in place.
func (sk *ExpandedSecretKey1) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	if sk.sk1 != nil {
		sk.sk1.Close()
	}
	clear(sk.sHat[:])
	clear(sk.z[:])
	runtime.KeepAlive(sk)
}

//go:noinline
func expandSecretKey1Body(sk *ExpandedSecretKey1, dkSeed *[SecretKeySeedSize]byte) {
	seed1 := (*[ohqc.SecretKeySeedSize]byte)(dkSeed[0:32])
	d := (*[32]byte)(dkSeed[32:64])

	sk.sk1 = ohqc.ExpandSecretKey1(seed1)
	sk.pub.pk1 = sk.sk1.PublicKey()
	pk1Bytes := sk.sk1.PublicKeyBytes()
	copyBytesScalar(sk.pub.raw[:ohqc.OHQC1PublicKeySize], pk1Bytes)

	sc := acquireOMLScratch()
	sc.usedFull = true
	mlkemKeyGenIntoScratch(sc, 3, d, true)
	copy(sk.sHat[:], sc.sHat[:3])
	copy(sk.pub.tHat[:], sc.tHat[:3])
	copy(sk.pub.aHat[:], sc.aHatT[:9])
	sk.pub.ekHash = sc.ekHash
	copyBytesScalar(sk.pub.raw[ohqc.OHQC1PublicKeySize:], sc.ekBuf[:MLKEM768PublicKeySize])
	releaseOMLScratch(sc)

	copyBytesScalar(sk.z[:], dkSeed[64:96])
	computePKDigestInto(&sk.pub.pkDigest, byte(OHQCOML1), sk.pub.raw[:ohqc.OHQC1PublicKeySize], sk.pub.raw[ohqc.OHQC1PublicKeySize:])
}

// ExpandSecretKey1 expands a 96-byte OHQC-OML-1 secret key seed into an ExpandedSecretKey1.
func ExpandSecretKey1(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey1 {
	sk := new(ExpandedSecretKey1)
	preGrowSoftwareStack([9][8]uint64{})
	expandSecretKey1Body(sk, dkSeed)
	wipeSoftwareStack([9][8]uint64{})
	return sk
}

//go:noinline
func keygenDerand1Body(pkOut *[OHQCOML1PublicKeySize]byte, dkSeedOut *[SecretKeySeedSize]byte, seed *[SecretKeySeedSize]byte) {
	copyBytesScalar(dkSeedOut[:], seed[:])
	ohqcKeyGen1Into(pkOut[:ohqc.OHQC1PublicKeySize], (*[32]byte)(seed[0:32]))

	sc := acquireOMLScratch()
	sc.usedFull = true
	mlkemKeyGenIntoScratch(sc, 3, (*[32]byte)(seed[32:64]), false)
	copyBytesScalar(pkOut[ohqc.OHQC1PublicKeySize:], sc.ekBuf[:MLKEM768PublicKeySize])
	releaseOMLScratch(sc)
}

// KeyGenDerandInto1 deterministically generates an OHQC-OML-1 keypair directly
// into caller-supplied pointers with zero heap allocations.
func KeyGenDerandInto1(pkOut *[OHQCOML1PublicKeySize]byte, dkSeedOut *[SecretKeySeedSize]byte, seed *[SecretKeySeedSize]byte) {
	preGrowSoftwareStack([9][8]uint64{})
	keygenDerand1Body(pkOut, dkSeedOut, seed)
	wipeSoftwareStack([9][8]uint64{})
}

// KeyGenDerand1 deterministically generates an OHQC-OML-1 keypair from a 96-byte seed.
func KeyGenDerand1(seed *[SecretKeySeedSize]byte) (pk [OHQCOML1PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	KeyGenDerandInto1(&pk, &dkSeed, seed)
	return pk, dkSeed
}

// KeyGen1 generates a fresh OHQC-OML-1 keypair using crypto/rand.
func KeyGen1() (pk [OHQCOML1PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = csprngRead(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	KeyGenDerandInto1(&pk, &dkSeed, &dkSeed)
	return pk, dkSeed, nil
}

//go:noinline
func decapsFromSeed1Body(ssOut *[SharedSecretSize]byte, dkSeed *[SecretKeySeedSize]byte, ct []byte) error {
	sc := acquireOMLScratch()
	sc.usedFull = true
	seed1 := (*[32]byte)(dkSeed[0:32])
	d := (*[32]byte)(dkSeed[32:64])
	copyBytesScalar(sc.zTmp[:], dkSeed[64:96])

	ct1 := ct[:ohqc.OHQC1CiphertextSize]
	ct2Cloaked := ct[ohqc.OHQC1CiphertextSize:]

	sk1 := ohqc.ExpandSecretKey1(seed1)
	copyBytesScalar(sc.pk1Raw[:ohqc.OHQC1PublicKeySize], sk1.PublicKeyBytes())
	err := sk1.DecapsInto(&sc.ss1, ct1)
	sk1.Close()
	if err != nil {
		releaseOMLScratch(sc)
		return ErrInvalidCiphertext
	}

	mlkemKeyGenIntoScratch(sc, 3, d, true)
	computePKDigestInto(&sc.pkDigest, byte(OHQCOML1), sc.pk1Raw[:ohqc.OHQC1PublicKeySize], sc.ekBuf[:MLKEM768PublicKeySize])
	omlUncloakAndDecapsMLKEM(ssOut, byte(OHQCOML1), &sc.pkDigest, ct1, ct2Cloaked, sc.sHat[:3], sc.tHat[:3], sc.aHatT[:9], &sc.ekHash, &sc.zTmp, 3, sc)
	releaseOMLScratch(sc)
	return nil
}

// DecapsFromSeedInto1 expands dkSeed once, decapsulates ct into ssOut, and
// immediately scrubs all secret material.
func DecapsFromSeedInto1(ssOut *[SharedSecretSize]byte, dkSeed *[SecretKeySeedSize]byte, ct []byte) error {
	if len(ct) != OHQCOML1CiphertextSize {
		return ErrInvalidCiphertext
	}
	preGrowSoftwareStack([9][8]uint64{})
	err := decapsFromSeed1Body(ssOut, dkSeed, ct)
	wipeSoftwareStack([9][8]uint64{})
	return err
}

// DecapsFromSeed1 expands dkSeed, decapsulates ct, and immediately scrubs all secret material.
func DecapsFromSeed1(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = DecapsFromSeedInto1(&ss, dkSeed, ct)
	return ss, err
}

// ============================================================================
// Strongly-Typed OHQC-OML-3 Key Types & Functions (NIST Category 3)
// ============================================================================

// PublicKey3 holds a parsed, dual-canonicality-verified OHQC-OML-3 public key
// with pre-expanded OHQC-3 polynomial h and ML-KEM-1024 matrix A_hat^T.
type PublicKey3 struct {
	pk1      *ohqc.PublicKey3
	tHat     [4][256]int16
	aHat     [16][256]int16 // transposed A_hat^T[i*4 + j] = A_hat[j][i]
	ekHash   [32]byte
	pkDigest [32]byte
	raw      [OHQCOML3PublicKeySize]byte
}

// Bytes returns a copy of the serialized 6,082-byte OHQC-OML-3 public key.
func (pk *PublicKey3) Bytes() []byte {
	out := make([]byte, OHQCOML3PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

//go:noinline
func encaps3Body(pk *PublicKey3, ctOut *[OHQCOML3CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[OHQCOML3CoinsSize]byte) {
	sc := acquireOMLScratch()
	coins1 := (*[ohqc.OHQC3CoinsSize]byte)(coins[0:ohqc.OHQC3CoinsSize])
	coins2 := (*[MLKEMMessageSize]byte)(coins[ohqc.OHQC3CoinsSize:OHQCOML3CoinsSize])

	ct1Out := (*[ohqc.OHQC3CiphertextSize]byte)(ctOut[0:ohqc.OHQC3CiphertextSize])
	pk.pk1.EncapsDerandInto(ct1Out, &sc.ss1, coins1)
	mlkemEncapsParsed(sc.ct2Buf[:MLKEM1024CiphertextSize], &sc.ss2, pk.tHat[:], pk.aHat[:], &pk.ekHash, 4, coins2, sc)
	omlCloakAndCombine(ctOut[ohqc.OHQC3CiphertextSize:], ssOut, byte(OHQCOML3), &pk.pkDigest, ct1Out[:], MLKEM1024CiphertextSize, sc)
	releaseOMLScratch(sc)
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into
// ctOut and ssOut with zero heap allocations and zero return-slot copies.
func (pk *PublicKey3) EncapsDerandInto(ctOut *[OHQCOML3CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[OHQCOML3CoinsSize]byte) {
	preGrowSoftwareStack([9][8]uint64{})
	encaps3Body(pk, ctOut, ssOut, coins)
	wipeSoftwareStack([9][8]uint64{})
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey3) EncapsDerand(coins *[OHQCOML3CoinsSize]byte) (ct [OHQCOML3CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps samples fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey3) Encaps() (ct [OHQCOML3CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [OHQCOML3CoinsSize]byte
	defer Zeroize(coins[:])
	if _, err = csprngRead(coins[:]); err != nil {
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	return ct, ss, nil
}

// ParsePublicKey3 parses and strictly validates a 6,082-byte OHQC-OML-3 public key.
func ParsePublicKey3(pkBytes []byte) (*PublicKey3, error) {
	if len(pkBytes) != OHQCOML3PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	pk1Slice := pkBytes[:ohqc.OHQC3PublicKeySize]
	pk2Slice := pkBytes[ohqc.OHQC3PublicKeySize:]

	ohqcPK, err := ohqc.ParsePublicKey3(pk1Slice)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	pk := &PublicKey3{pk1: ohqcPK}
	sc := acquireOMLScratch()
	sc.usedFull = true
	err = mlkemParseEK(pk.tHat[:], pk.aHat[:], &pk.ekHash, pk2Slice, 4, sc)
	releaseOMLScratch(sc)
	if err != nil {
		clear(pk.tHat[:])
		clear(pk.aHat[:])
		clear(pk.ekHash[:])
		runtime.KeepAlive(pk)
		return nil, ErrInvalidPublicKey
	}

	copy(pk.raw[:], pkBytes)
	computePKDigestInto(&pk.pkDigest, byte(OHQCOML3), pk1Slice, pk2Slice)
	return pk, nil
}

// ExpandedSecretKey3 holds a pre-expanded OHQC-OML-3 secret key in memory.
// Call Close when finished.
type ExpandedSecretKey3 struct {
	mu     sync.RWMutex
	closed bool
	sk1    *ohqc.ExpandedSecretKey3
	pub    PublicKey3
	sHat   [4][256]int16
	z      [32]byte
}

// PublicKey returns a copy of the associated OHQC-OML-3 public key.
func (sk *ExpandedSecretKey3) PublicKey() *PublicKey3 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 6,082-byte OHQC-OML-3 public key.
func (sk *ExpandedSecretKey3) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, OHQCOML3PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

//go:noinline
func decapsExpanded3Body(sk *ExpandedSecretKey3, ssOut *[SharedSecretSize]byte, ct []byte) error {
	sc := acquireOMLScratch()
	ct1 := ct[:ohqc.OHQC3CiphertextSize]
	ct2Cloaked := ct[ohqc.OHQC3CiphertextSize:]
	if err := sk.sk1.DecapsInto(&sc.ss1, ct1); err != nil {
		releaseOMLScratch(sc)
		return ErrInvalidCiphertext
	}
	omlUncloakAndDecapsMLKEM(ssOut, byte(OHQCOML3), &sk.pub.pkDigest, ct1, ct2Cloaked, sk.sHat[:], sk.pub.tHat[:], sk.pub.aHat[:], &sk.pub.ekHash, &sk.z, 4, sc)
	releaseOMLScratch(sc)
	return nil
}

// DecapsInto decapsulates an OHQC-OML-3 ciphertext into ssOut in constant time
// with zero heap allocations and zero return-slot copies.
func (sk *ExpandedSecretKey3) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	if len(ct) != OHQCOML3CiphertextSize {
		return ErrInvalidCiphertext
	}
	preGrowSoftwareStack([9][8]uint64{})
	err := decapsExpanded3Body(sk, ssOut, ct)
	wipeSoftwareStack([9][8]uint64{})
	return err
}

// Decaps decapsulates an OHQC-OML-3 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey3) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and seed material in place.
func (sk *ExpandedSecretKey3) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	if sk.sk1 != nil {
		sk.sk1.Close()
	}
	clear(sk.sHat[:])
	clear(sk.z[:])
	runtime.KeepAlive(sk)
}

//go:noinline
func expandSecretKey3Body(sk *ExpandedSecretKey3, dkSeed *[SecretKeySeedSize]byte) {
	seed1 := (*[ohqc.SecretKeySeedSize]byte)(dkSeed[0:32])
	d := (*[32]byte)(dkSeed[32:64])

	sk.sk1 = ohqc.ExpandSecretKey3(seed1)
	sk.pub.pk1 = sk.sk1.PublicKey()
	pk1Bytes := sk.sk1.PublicKeyBytes()
	copyBytesScalar(sk.pub.raw[:ohqc.OHQC3PublicKeySize], pk1Bytes)

	sc := acquireOMLScratch()
	sc.usedFull = true
	mlkemKeyGenIntoScratch(sc, 4, d, true)
	copy(sk.sHat[:], sc.sHat[:4])
	copy(sk.pub.tHat[:], sc.tHat[:4])
	copy(sk.pub.aHat[:], sc.aHatT[:16])
	sk.pub.ekHash = sc.ekHash
	copyBytesScalar(sk.pub.raw[ohqc.OHQC3PublicKeySize:], sc.ekBuf[:MLKEM1024PublicKeySize])
	releaseOMLScratch(sc)

	copyBytesScalar(sk.z[:], dkSeed[64:96])
	computePKDigestInto(&sk.pub.pkDigest, byte(OHQCOML3), sk.pub.raw[:ohqc.OHQC3PublicKeySize], sk.pub.raw[ohqc.OHQC3PublicKeySize:])
}

// ExpandSecretKey3 expands a 96-byte OHQC-OML-3 secret key seed into an ExpandedSecretKey3.
func ExpandSecretKey3(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey3 {
	sk := new(ExpandedSecretKey3)
	preGrowSoftwareStack([9][8]uint64{})
	expandSecretKey3Body(sk, dkSeed)
	wipeSoftwareStack([9][8]uint64{})
	return sk
}

//go:noinline
func keygenDerand3Body(pkOut *[OHQCOML3PublicKeySize]byte, dkSeedOut *[SecretKeySeedSize]byte, seed *[SecretKeySeedSize]byte) {
	copyBytesScalar(dkSeedOut[:], seed[:])
	ohqcKeyGen3Into(pkOut[:ohqc.OHQC3PublicKeySize], (*[32]byte)(seed[0:32]))

	sc := acquireOMLScratch()
	sc.usedFull = true
	mlkemKeyGenIntoScratch(sc, 4, (*[32]byte)(seed[32:64]), false)
	copyBytesScalar(pkOut[ohqc.OHQC3PublicKeySize:], sc.ekBuf[:MLKEM1024PublicKeySize])
	releaseOMLScratch(sc)
}

// KeyGenDerandInto3 deterministically generates an OHQC-OML-3 keypair directly
// into caller-supplied pointers with zero heap allocations.
func KeyGenDerandInto3(pkOut *[OHQCOML3PublicKeySize]byte, dkSeedOut *[SecretKeySeedSize]byte, seed *[SecretKeySeedSize]byte) {
	preGrowSoftwareStack([9][8]uint64{})
	keygenDerand3Body(pkOut, dkSeedOut, seed)
	wipeSoftwareStack([9][8]uint64{})
}

// KeyGenDerand3 deterministically generates an OHQC-OML-3 keypair from a 96-byte seed.
func KeyGenDerand3(seed *[SecretKeySeedSize]byte) (pk [OHQCOML3PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	KeyGenDerandInto3(&pk, &dkSeed, seed)
	return pk, dkSeed
}

// KeyGen3 generates a fresh OHQC-OML-3 keypair using crypto/rand.
func KeyGen3() (pk [OHQCOML3PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = csprngRead(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	KeyGenDerandInto3(&pk, &dkSeed, &dkSeed)
	return pk, dkSeed, nil
}

//go:noinline
func decapsFromSeed3Body(ssOut *[SharedSecretSize]byte, dkSeed *[SecretKeySeedSize]byte, ct []byte) error {
	sc := acquireOMLScratch()
	sc.usedFull = true
	seed1 := (*[32]byte)(dkSeed[0:32])
	d := (*[32]byte)(dkSeed[32:64])
	copyBytesScalar(sc.zTmp[:], dkSeed[64:96])

	ct1 := ct[:ohqc.OHQC3CiphertextSize]
	ct2Cloaked := ct[ohqc.OHQC3CiphertextSize:]

	sk1 := ohqc.ExpandSecretKey3(seed1)
	copyBytesScalar(sc.pk1Raw[:ohqc.OHQC3PublicKeySize], sk1.PublicKeyBytes())
	err := sk1.DecapsInto(&sc.ss1, ct1)
	sk1.Close()
	if err != nil {
		releaseOMLScratch(sc)
		return ErrInvalidCiphertext
	}

	mlkemKeyGenIntoScratch(sc, 4, d, true)
	computePKDigestInto(&sc.pkDigest, byte(OHQCOML3), sc.pk1Raw[:ohqc.OHQC3PublicKeySize], sc.ekBuf[:MLKEM1024PublicKeySize])
	omlUncloakAndDecapsMLKEM(ssOut, byte(OHQCOML3), &sc.pkDigest, ct1, ct2Cloaked, sc.sHat[:4], sc.tHat[:4], sc.aHatT[:16], &sc.ekHash, &sc.zTmp, 4, sc)
	releaseOMLScratch(sc)
	return nil
}

// DecapsFromSeedInto3 expands dkSeed once, decapsulates ct into ssOut, and
// immediately scrubs all secret material.
func DecapsFromSeedInto3(ssOut *[SharedSecretSize]byte, dkSeed *[SecretKeySeedSize]byte, ct []byte) error {
	if len(ct) != OHQCOML3CiphertextSize {
		return ErrInvalidCiphertext
	}
	preGrowSoftwareStack([9][8]uint64{})
	err := decapsFromSeed3Body(ssOut, dkSeed, ct)
	wipeSoftwareStack([9][8]uint64{})
	return err
}

// DecapsFromSeed3 expands dkSeed, decapsulates ct, and immediately scrubs all secret material.
func DecapsFromSeed3(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = DecapsFromSeedInto3(&ss, dkSeed, ct)
	return ss, err
}

// ============================================================================
// Strongly-Typed OHQC-OML-5 Key Types & Functions (NIST Category 5)
// ============================================================================

// PublicKey5 holds a parsed, dual-canonicality-verified OHQC-OML-5 public key
// with pre-expanded OHQC-5 polynomial h and ML-KEM-1024 matrix A_hat^T.
type PublicKey5 struct {
	pk1      *ohqc.PublicKey5
	tHat     [4][256]int16
	aHat     [16][256]int16 // transposed A_hat^T[i*4 + j] = A_hat[j][i]
	ekHash   [32]byte
	pkDigest [32]byte
	raw      [OHQCOML5PublicKeySize]byte
}

// Bytes returns a copy of the serialized 8,805-byte OHQC-OML-5 public key.
func (pk *PublicKey5) Bytes() []byte {
	out := make([]byte, OHQCOML5PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

//go:noinline
func encaps5Body(pk *PublicKey5, ctOut *[OHQCOML5CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[OHQCOML5CoinsSize]byte) {
	sc := acquireOMLScratch()
	coins1 := (*[ohqc.OHQC5CoinsSize]byte)(coins[0:ohqc.OHQC5CoinsSize])
	coins2 := (*[MLKEMMessageSize]byte)(coins[ohqc.OHQC5CoinsSize:OHQCOML5CoinsSize])

	ct1Out := (*[ohqc.OHQC5CiphertextSize]byte)(ctOut[0:ohqc.OHQC5CiphertextSize])
	pk.pk1.EncapsDerandInto(ct1Out, &sc.ss1, coins1)
	mlkemEncapsParsed(sc.ct2Buf[:MLKEM1024CiphertextSize], &sc.ss2, pk.tHat[:], pk.aHat[:], &pk.ekHash, 4, coins2, sc)
	omlCloakAndCombine(ctOut[ohqc.OHQC5CiphertextSize:], ssOut, byte(OHQCOML5), &pk.pkDigest, ct1Out[:], MLKEM1024CiphertextSize, sc)
	releaseOMLScratch(sc)
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into
// ctOut and ssOut with zero heap allocations and zero return-slot copies.
func (pk *PublicKey5) EncapsDerandInto(ctOut *[OHQCOML5CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[OHQCOML5CoinsSize]byte) {
	preGrowSoftwareStack([9][8]uint64{})
	encaps5Body(pk, ctOut, ssOut, coins)
	wipeSoftwareStack([9][8]uint64{})
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey5) EncapsDerand(coins *[OHQCOML5CoinsSize]byte) (ct [OHQCOML5CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps samples fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey5) Encaps() (ct [OHQCOML5CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [OHQCOML5CoinsSize]byte
	defer Zeroize(coins[:])
	if _, err = csprngRead(coins[:]); err != nil {
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	return ct, ss, nil
}

// ParsePublicKey5 parses and strictly validates an 8,805-byte OHQC-OML-5 public key.
func ParsePublicKey5(pkBytes []byte) (*PublicKey5, error) {
	if len(pkBytes) != OHQCOML5PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	pk1Slice := pkBytes[:ohqc.OHQC5PublicKeySize]
	pk2Slice := pkBytes[ohqc.OHQC5PublicKeySize:]

	ohqcPK, err := ohqc.ParsePublicKey5(pk1Slice)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	pk := &PublicKey5{pk1: ohqcPK}
	sc := acquireOMLScratch()
	sc.usedFull = true
	err = mlkemParseEK(pk.tHat[:], pk.aHat[:], &pk.ekHash, pk2Slice, 4, sc)
	releaseOMLScratch(sc)
	if err != nil {
		clear(pk.tHat[:])
		clear(pk.aHat[:])
		clear(pk.ekHash[:])
		runtime.KeepAlive(pk)
		return nil, ErrInvalidPublicKey
	}

	copy(pk.raw[:], pkBytes)
	computePKDigestInto(&pk.pkDigest, byte(OHQCOML5), pk1Slice, pk2Slice)
	return pk, nil
}

// ExpandedSecretKey5 holds a pre-expanded OHQC-OML-5 secret key in memory.
// Call Close when finished.
type ExpandedSecretKey5 struct {
	mu     sync.RWMutex
	closed bool
	sk1    *ohqc.ExpandedSecretKey5
	pub    PublicKey5
	sHat   [4][256]int16
	z      [32]byte
}

// PublicKey returns a copy of the associated OHQC-OML-5 public key.
func (sk *ExpandedSecretKey5) PublicKey() *PublicKey5 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 8,805-byte OHQC-OML-5 public key.
func (sk *ExpandedSecretKey5) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, OHQCOML5PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

//go:noinline
func decapsExpanded5Body(sk *ExpandedSecretKey5, ssOut *[SharedSecretSize]byte, ct []byte) error {
	sc := acquireOMLScratch()
	ct1 := ct[:ohqc.OHQC5CiphertextSize]
	ct2Cloaked := ct[ohqc.OHQC5CiphertextSize:]
	if err := sk.sk1.DecapsInto(&sc.ss1, ct1); err != nil {
		releaseOMLScratch(sc)
		return ErrInvalidCiphertext
	}
	omlUncloakAndDecapsMLKEM(ssOut, byte(OHQCOML5), &sk.pub.pkDigest, ct1, ct2Cloaked, sk.sHat[:], sk.pub.tHat[:], sk.pub.aHat[:], &sk.pub.ekHash, &sk.z, 4, sc)
	releaseOMLScratch(sc)
	return nil
}

// DecapsInto decapsulates an OHQC-OML-5 ciphertext into ssOut in constant time
// with zero heap allocations and zero return-slot copies.
func (sk *ExpandedSecretKey5) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	if len(ct) != OHQCOML5CiphertextSize {
		return ErrInvalidCiphertext
	}
	preGrowSoftwareStack([9][8]uint64{})
	err := decapsExpanded5Body(sk, ssOut, ct)
	wipeSoftwareStack([9][8]uint64{})
	return err
}

// Decaps decapsulates an OHQC-OML-5 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey5) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and seed material in place.
func (sk *ExpandedSecretKey5) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	if sk.sk1 != nil {
		sk.sk1.Close()
	}
	clear(sk.sHat[:])
	clear(sk.z[:])
	runtime.KeepAlive(sk)
}

//go:noinline
func expandSecretKey5Body(sk *ExpandedSecretKey5, dkSeed *[SecretKeySeedSize]byte) {
	seed1 := (*[ohqc.SecretKeySeedSize]byte)(dkSeed[0:32])
	d := (*[32]byte)(dkSeed[32:64])

	sk.sk1 = ohqc.ExpandSecretKey5(seed1)
	sk.pub.pk1 = sk.sk1.PublicKey()
	pk1Bytes := sk.sk1.PublicKeyBytes()
	copyBytesScalar(sk.pub.raw[:ohqc.OHQC5PublicKeySize], pk1Bytes)

	sc := acquireOMLScratch()
	sc.usedFull = true
	mlkemKeyGenIntoScratch(sc, 4, d, true)
	copy(sk.sHat[:], sc.sHat[:4])
	copy(sk.pub.tHat[:], sc.tHat[:4])
	copy(sk.pub.aHat[:], sc.aHatT[:16])
	sk.pub.ekHash = sc.ekHash
	copyBytesScalar(sk.pub.raw[ohqc.OHQC5PublicKeySize:], sc.ekBuf[:MLKEM1024PublicKeySize])
	releaseOMLScratch(sc)

	copyBytesScalar(sk.z[:], dkSeed[64:96])
	computePKDigestInto(&sk.pub.pkDigest, byte(OHQCOML5), sk.pub.raw[:ohqc.OHQC5PublicKeySize], sk.pub.raw[ohqc.OHQC5PublicKeySize:])
}

// ExpandSecretKey5 expands a 96-byte OHQC-OML-5 secret key seed into an ExpandedSecretKey5.
func ExpandSecretKey5(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey5 {
	sk := new(ExpandedSecretKey5)
	preGrowSoftwareStack([9][8]uint64{})
	expandSecretKey5Body(sk, dkSeed)
	wipeSoftwareStack([9][8]uint64{})
	return sk
}

//go:noinline
func keygenDerand5Body(pkOut *[OHQCOML5PublicKeySize]byte, dkSeedOut *[SecretKeySeedSize]byte, seed *[SecretKeySeedSize]byte) {
	copyBytesScalar(dkSeedOut[:], seed[:])
	ohqcKeyGen5Into(pkOut[:ohqc.OHQC5PublicKeySize], (*[32]byte)(seed[0:32]))

	sc := acquireOMLScratch()
	sc.usedFull = true
	mlkemKeyGenIntoScratch(sc, 4, (*[32]byte)(seed[32:64]), false)
	copyBytesScalar(pkOut[ohqc.OHQC5PublicKeySize:], sc.ekBuf[:MLKEM1024PublicKeySize])
	releaseOMLScratch(sc)
}

// KeyGenDerandInto5 deterministically generates an OHQC-OML-5 keypair directly
// into caller-supplied pointers with zero heap allocations.
func KeyGenDerandInto5(pkOut *[OHQCOML5PublicKeySize]byte, dkSeedOut *[SecretKeySeedSize]byte, seed *[SecretKeySeedSize]byte) {
	preGrowSoftwareStack([9][8]uint64{})
	keygenDerand5Body(pkOut, dkSeedOut, seed)
	wipeSoftwareStack([9][8]uint64{})
}

// KeyGenDerand5 deterministically generates an OHQC-OML-5 keypair from a 96-byte seed.
func KeyGenDerand5(seed *[SecretKeySeedSize]byte) (pk [OHQCOML5PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	KeyGenDerandInto5(&pk, &dkSeed, seed)
	return pk, dkSeed
}

// KeyGen5 generates a fresh OHQC-OML-5 keypair using crypto/rand.
func KeyGen5() (pk [OHQCOML5PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = csprngRead(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	KeyGenDerandInto5(&pk, &dkSeed, &dkSeed)
	return pk, dkSeed, nil
}

//go:noinline
func decapsFromSeed5Body(ssOut *[SharedSecretSize]byte, dkSeed *[SecretKeySeedSize]byte, ct []byte) error {
	sc := acquireOMLScratch()
	sc.usedFull = true
	seed1 := (*[32]byte)(dkSeed[0:32])
	d := (*[32]byte)(dkSeed[32:64])
	copyBytesScalar(sc.zTmp[:], dkSeed[64:96])

	ct1 := ct[:ohqc.OHQC5CiphertextSize]
	ct2Cloaked := ct[ohqc.OHQC5CiphertextSize:]

	sk1 := ohqc.ExpandSecretKey5(seed1)
	copyBytesScalar(sc.pk1Raw[:ohqc.OHQC5PublicKeySize], sk1.PublicKeyBytes())
	err := sk1.DecapsInto(&sc.ss1, ct1)
	sk1.Close()
	if err != nil {
		releaseOMLScratch(sc)
		return ErrInvalidCiphertext
	}

	mlkemKeyGenIntoScratch(sc, 4, d, true)
	computePKDigestInto(&sc.pkDigest, byte(OHQCOML5), sc.pk1Raw[:ohqc.OHQC5PublicKeySize], sc.ekBuf[:MLKEM1024PublicKeySize])
	omlUncloakAndDecapsMLKEM(ssOut, byte(OHQCOML5), &sc.pkDigest, ct1, ct2Cloaked, sc.sHat[:4], sc.tHat[:4], sc.aHatT[:16], &sc.ekHash, &sc.zTmp, 4, sc)
	releaseOMLScratch(sc)
	return nil
}

// DecapsFromSeedInto5 expands dkSeed once, decapsulates ct into ssOut, and
// immediately scrubs all secret material.
func DecapsFromSeedInto5(ssOut *[SharedSecretSize]byte, dkSeed *[SecretKeySeedSize]byte, ct []byte) error {
	if len(ct) != OHQCOML5CiphertextSize {
		return ErrInvalidCiphertext
	}
	preGrowSoftwareStack([9][8]uint64{})
	err := decapsFromSeed5Body(ssOut, dkSeed, ct)
	wipeSoftwareStack([9][8]uint64{})
	return err
}

// DecapsFromSeed5 expands dkSeed, decapsulates ct, and immediately scrubs all secret material.
func DecapsFromSeed5(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = DecapsFromSeedInto5(&ss, dkSeed, ct)
	return ss, err
}

// ============================================================================
// Polymorphic ParamSet KEM API
// ============================================================================

// PublicKey wraps a parsed OHQC-OML-1, OHQC-OML-3, or OHQC-OML-5 public key.
type PublicKey struct {
	ps  ParamSet
	pk1 *PublicKey1
	pk3 *PublicKey3
	pk5 *PublicKey5
}

// ParamSet returns the parameter set of pk.
func (pk *PublicKey) ParamSet() ParamSet { return pk.ps }

// Bytes returns a copy of the serialized public key bytes.
func (pk *PublicKey) Bytes() []byte {
	switch pk.ps {
	case OHQCOML1:
		return pk.pk1.Bytes()
	case OHQCOML3:
		return pk.pk3.Bytes()
	case OHQCOML5:
		return pk.pk5.Bytes()
	default:
		return nil
	}
}

// Encaps generates random coins and encapsulates a 32-byte shared secret.
func (pk *PublicKey) Encaps() (ct, ss []byte, err error) {
	switch pk.ps {
	case OHQCOML1:
		var coins [OHQCOML1CoinsSize]byte
		defer Zeroize(coins[:])
		if _, err = csprngRead(coins[:]); err != nil {
			return nil, nil, err
		}
		ct = make([]byte, OHQCOML1CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk1.EncapsDerandInto((*[OHQCOML1CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &coins)
		return ct, ss, nil
	case OHQCOML3:
		var coins [OHQCOML3CoinsSize]byte
		defer Zeroize(coins[:])
		if _, err = csprngRead(coins[:]); err != nil {
			return nil, nil, err
		}
		ct = make([]byte, OHQCOML3CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk3.EncapsDerandInto((*[OHQCOML3CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &coins)
		return ct, ss, nil
	case OHQCOML5:
		var coins [OHQCOML5CoinsSize]byte
		defer Zeroize(coins[:])
		if _, err = csprngRead(coins[:]); err != nil {
			return nil, nil, err
		}
		ct = make([]byte, OHQCOML5CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk5.EncapsDerandInto((*[OHQCOML5CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &coins)
		return ct, ss, nil
	default:
		return nil, nil, ErrInvalidParamSet
	}
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey) EncapsDerand(coins []byte) (ct, ss []byte, err error) {
	switch pk.ps {
	case OHQCOML1:
		if len(coins) != OHQCOML1CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		var cArr [OHQCOML1CoinsSize]byte
		defer Zeroize(cArr[:])
		copyBytesScalar(cArr[:], coins)
		ct = make([]byte, OHQCOML1CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk1.EncapsDerandInto((*[OHQCOML1CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &cArr)
		return ct, ss, nil
	case OHQCOML3:
		if len(coins) != OHQCOML3CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		var cArr [OHQCOML3CoinsSize]byte
		defer Zeroize(cArr[:])
		copyBytesScalar(cArr[:], coins)
		ct = make([]byte, OHQCOML3CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk3.EncapsDerandInto((*[OHQCOML3CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &cArr)
		return ct, ss, nil
	case OHQCOML5:
		if len(coins) != OHQCOML5CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		var cArr [OHQCOML5CoinsSize]byte
		defer Zeroize(cArr[:])
		copyBytesScalar(cArr[:], coins)
		ct = make([]byte, OHQCOML5CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk5.EncapsDerandInto((*[OHQCOML5CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &cArr)
		return ct, ss, nil
	default:
		return nil, nil, ErrInvalidParamSet
	}
}

// ParsePublicKey parses and strictly validates a serialized public key for ps.
func ParsePublicKey(ps ParamSet, pkBytes []byte) (*PublicKey, error) {
	switch ps {
	case OHQCOML1:
		p, err := ParsePublicKey1(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: OHQCOML1, pk1: p}, nil
	case OHQCOML3:
		p, err := ParsePublicKey3(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: OHQCOML3, pk3: p}, nil
	case OHQCOML5:
		p, err := ParsePublicKey5(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: OHQCOML5, pk5: p}, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// ExpandedSecretKey wraps an expanded OHQC-OML-1, OHQC-OML-3, or OHQC-OML-5 secret key.
type ExpandedSecretKey struct {
	ps  ParamSet
	sk1 *ExpandedSecretKey1
	sk3 *ExpandedSecretKey3
	sk5 *ExpandedSecretKey5
}

// ParamSet returns the parameter set of sk.
func (sk *ExpandedSecretKey) ParamSet() ParamSet { return sk.ps }

// PublicKey returns the associated polymorphic PublicKey.
func (sk *ExpandedSecretKey) PublicKey() *PublicKey {
	switch sk.ps {
	case OHQCOML1:
		return &PublicKey{ps: OHQCOML1, pk1: sk.sk1.PublicKey()}
	case OHQCOML3:
		return &PublicKey{ps: OHQCOML3, pk3: sk.sk3.PublicKey()}
	case OHQCOML5:
		return &PublicKey{ps: OHQCOML5, pk5: sk.sk5.PublicKey()}
	default:
		return nil
	}
}

// Decaps decapsulates ct in constant time and returns a 32-byte shared secret.
func (sk *ExpandedSecretKey) Decaps(ct []byte) (ss []byte, err error) {
	switch sk.ps {
	case OHQCOML1:
		ss = make([]byte, SharedSecretSize)
		if err = sk.sk1.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	case OHQCOML3:
		ss = make([]byte, SharedSecretSize)
		if err = sk.sk3.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	case OHQCOML5:
		ss = make([]byte, SharedSecretSize)
		if err = sk.sk5.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// Close scrubs all secret key material in place.
func (sk *ExpandedSecretKey) Close() {
	switch sk.ps {
	case OHQCOML1:
		if sk.sk1 != nil {
			sk.sk1.Close()
		}
	case OHQCOML3:
		if sk.sk3 != nil {
			sk.sk3.Close()
		}
	case OHQCOML5:
		if sk.sk5 != nil {
			sk.sk5.Close()
		}
	}
}

// ExpandSecretKey expands a 96-byte secret key seed for ps.
func ExpandSecretKey(ps ParamSet, dkSeed []byte) (*ExpandedSecretKey, error) {
	if !ps.Valid() {
		return nil, ErrInvalidParamSet
	}
	if len(dkSeed) != SecretKeySeedSize {
		return nil, ErrInvalidSeedLength
	}
	var seedArr [SecretKeySeedSize]byte
	copyBytesScalar(seedArr[:], dkSeed)
	defer Zeroize(seedArr[:])

	switch ps {
	case OHQCOML1:
		return &ExpandedSecretKey{ps: OHQCOML1, sk1: ExpandSecretKey1(&seedArr)}, nil
	case OHQCOML3:
		return &ExpandedSecretKey{ps: OHQCOML3, sk3: ExpandSecretKey3(&seedArr)}, nil
	case OHQCOML5:
		return &ExpandedSecretKey{ps: OHQCOML5, sk5: ExpandSecretKey5(&seedArr)}, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// KeyGen generates a fresh keypair for ps using crypto/rand.
func KeyGen(ps ParamSet) (pk, dkSeed []byte, err error) {
	spec, err := getOMLSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	dkSeed = make([]byte, SecretKeySeedSize)
	if _, err = csprngRead(dkSeed); err != nil {
		Zeroize(dkSeed)
		return nil, nil, err
	}
	pk = make([]byte, spec.pkBytes)
	seedPtr := (*[SecretKeySeedSize]byte)(dkSeed)
	switch ps {
	case OHQCOML1:
		KeyGenDerandInto1((*[OHQCOML1PublicKeySize]byte)(pk), seedPtr, seedPtr)
	case OHQCOML3:
		KeyGenDerandInto3((*[OHQCOML3PublicKeySize]byte)(pk), seedPtr, seedPtr)
	case OHQCOML5:
		KeyGenDerandInto5((*[OHQCOML5PublicKeySize]byte)(pk), seedPtr, seedPtr)
	}
	return pk, dkSeed, nil
}

// KeyGenDerand deterministically generates a keypair for ps from a 96-byte seed.
func KeyGenDerand(ps ParamSet, seed []byte) (pk, dkSeed []byte, err error) {
	spec, err := getOMLSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(seed) != SecretKeySeedSize {
		return nil, nil, ErrInvalidSeedLength
	}
	pk = make([]byte, spec.pkBytes)
	dkSeed = make([]byte, SecretKeySeedSize)
	copyBytesScalar(dkSeed, seed)
	outPtr := (*[SecretKeySeedSize]byte)(dkSeed)
	switch ps {
	case OHQCOML1:
		KeyGenDerandInto1((*[OHQCOML1PublicKeySize]byte)(pk), outPtr, outPtr)
	case OHQCOML3:
		KeyGenDerandInto3((*[OHQCOML3PublicKeySize]byte)(pk), outPtr, outPtr)
	case OHQCOML5:
		KeyGenDerandInto5((*[OHQCOML5PublicKeySize]byte)(pk), outPtr, outPtr)
	}
	return pk, dkSeed, nil
}

//go:noinline
func encapsRawDerandBody(spec *omlSpec, pk, coins []byte) (ct, ss []byte, err error) {
	pk1Slice := pk[:spec.pk1Bytes]
	pk2Slice := pk[spec.pk1Bytes:]
	coins1 := coins[:spec.coins1Len]
	coins2 := (*[MLKEMMessageSize]byte)(coins[spec.coins1Len:spec.coinsBytes])

	sc := acquireOMLScratch()
	sc.usedFull = true
	if err := mlkemParseEK(sc.tHat[:spec.mlkemK], sc.aHatT[:spec.mlkemK*spec.mlkemK], &sc.ekHash, pk2Slice, spec.mlkemK, sc); err != nil {
		releaseOMLScratch(sc)
		return nil, nil, ErrInvalidPublicKey
	}
	ct1, ss1, err := ohqc.EncapsDerand(spec.ohqcPS, pk1Slice, coins1)
	if err != nil {
		releaseOMLScratch(sc)
		return nil, nil, ErrInvalidPublicKey
	}
	copyBytesScalar(sc.ss1[:], ss1)
	ohqc.Zeroize(ss1)

	ct = make([]byte, spec.ctBytes)
	ss = make([]byte, SharedSecretSize)
	copyBytesScalar(ct[:spec.ct1Bytes], ct1)

	computePKDigestInto(&sc.pkDigest, byte(spec.id), pk1Slice, pk2Slice)
	mlkemEncapsParsed(sc.ct2Buf[:spec.ct2Bytes], &sc.ss2, sc.tHat[:spec.mlkemK], sc.aHatT[:spec.mlkemK*spec.mlkemK], &sc.ekHash, spec.mlkemK, coins2, sc)
	omlCloakAndCombine(ct[spec.ct1Bytes:spec.ctBytes], (*[SharedSecretSize]byte)(ss), byte(spec.id), &sc.pkDigest, ct[:spec.ct1Bytes], spec.ct2Bytes, sc)
	releaseOMLScratch(sc)
	return ct, ss, nil
}

// Encaps parses pk, generates fresh random coins, and encapsulates a 32-byte shared secret.
func Encaps(ps ParamSet, pk []byte) (ct, ss []byte, err error) {
	spec, err := getOMLSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != spec.pkBytes {
		return nil, nil, ErrInvalidPublicKey
	}
	var coinsBuf [OHQCOML5CoinsSize]byte
	defer Zeroize(coinsBuf[:])
	coins := coinsBuf[:spec.coinsBytes]
	if _, err = csprngRead(coins); err != nil {
		return nil, nil, err
	}
	preGrowSoftwareStack([9][8]uint64{})
	ct, ss, err = encapsRawDerandBody(spec, pk, coins)
	wipeSoftwareStack([9][8]uint64{})
	return ct, ss, err
}

// EncapsDerand parses pk and deterministically encapsulates a 32-byte shared secret under coins.
func EncapsDerand(ps ParamSet, pk, coins []byte) (ct, ss []byte, err error) {
	spec, err := getOMLSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != spec.pkBytes {
		return nil, nil, ErrInvalidPublicKey
	}
	if len(coins) != spec.coinsBytes {
		return nil, nil, ErrInvalidSeedLength
	}
	var coinsBuf [OHQCOML5CoinsSize]byte
	defer Zeroize(coinsBuf[:])
	copyBytesScalar(coinsBuf[:spec.coinsBytes], coins)
	preGrowSoftwareStack([9][8]uint64{})
	ct, ss, err = encapsRawDerandBody(spec, pk, coinsBuf[:spec.coinsBytes])
	wipeSoftwareStack([9][8]uint64{})
	return ct, ss, err
}

// DecapsFromSeed expands dkSeed, decapsulates ct, and scrubs all secret material.
func DecapsFromSeed(ps ParamSet, dkSeed, ct []byte) (ss []byte, err error) {
	spec, err := getOMLSpec(ps)
	if err != nil {
		return nil, err
	}
	if len(dkSeed) != SecretKeySeedSize {
		return nil, ErrInvalidSeedLength
	}
	if len(ct) != spec.ctBytes {
		return nil, ErrInvalidCiphertext
	}
	var seedArr [SecretKeySeedSize]byte
	copyBytesScalar(seedArr[:], dkSeed)
	defer Zeroize(seedArr[:])

	ss = make([]byte, SharedSecretSize)
	ssPtr := (*[SharedSecretSize]byte)(ss)
	switch ps {
	case OHQCOML1:
		err = DecapsFromSeedInto1(ssPtr, &seedArr, ct)
	case OHQCOML3:
		err = DecapsFromSeedInto3(ssPtr, &seedArr, ct)
	case OHQCOML5:
		err = DecapsFromSeedInto5(ssPtr, &seedArr, ct)
	}
	if err != nil {
		Zeroize(ss)
		return nil, err
	}
	return ss, nil
}

// SelfTest executes a deterministic Known-Answer Self-Test (CAST) on the active
// execution tier covering the underlying ohqc backbone, NIST FIPS 203 ML-KEM-768
// KAT #0, and OHQC-OML-1 KAT #0 KeyGen/Encaps/Decaps.
func SelfTest() error {
	if err := ohqc.SelfTest(); err != nil {
		return err
	}

	// 1. Standalone NIST FIPS 203 ML-KEM-768 KAT #0
	mlSeed := [64]byte{
		0x17, 0xeb, 0x74, 0x06, 0xb9, 0x1f, 0xe4, 0x04,
		0xfe, 0xac, 0x52, 0x7f, 0xb0, 0xf7, 0x77, 0x14,
		0x83, 0x71, 0xc1, 0x10, 0xaa, 0x99, 0x29, 0xc8,
		0xe2, 0x0b, 0x88, 0x58, 0x8c, 0x38, 0xa3, 0x72,
		0x53, 0xab, 0xca, 0xd3, 0x50, 0x96, 0xb8, 0x3a,
		0x1e, 0x3d, 0xbd, 0xd9, 0x15, 0x4b, 0x5d, 0x7e,
		0x02, 0x1a, 0x50, 0x73, 0xa8, 0xc5, 0x8f, 0xbd,
		0x3e, 0xea, 0xf5, 0xdc, 0x08, 0xf7, 0x2d, 0x38,
	}
	mlMsg := [32]byte{
		0x45, 0xed, 0xa3, 0x60, 0x19, 0x3d, 0xf0, 0x5b,
		0x04, 0x6d, 0x8e, 0x2d, 0x95, 0xe7, 0x3d, 0xa1,
		0x1e, 0xee, 0xc8, 0x0c, 0xa6, 0xf3, 0x30, 0x91,
		0x15, 0xac, 0xa0, 0x5f, 0x6c, 0x1f, 0x5a, 0x42,
	}
	wantMLSS := [32]byte{
		0x2a, 0xb5, 0xc8, 0x32, 0x21, 0xe5, 0xc3, 0x4a,
		0xf9, 0xf6, 0x31, 0x1e, 0xee, 0xe7, 0x7d, 0xab,
		0x3a, 0x5c, 0x00, 0x8e, 0xf4, 0xe8, 0x19, 0x92,
		0x1d, 0xb4, 0x20, 0x7c, 0xc5, 0x84, 0xb8, 0x8e,
	}
	var mlSSEnc, mlSSDec [MLKEMSharedSecretSize]byte
	defer func() {
		Zeroize(mlSeed[:])
		Zeroize(mlMsg[:])
		Zeroize(mlSSEnc[:])
		Zeroize(mlSSDec[:])
	}()

	mlEK := MLKEM768KeyGenDerand(&mlSeed)
	var mlCT [MLKEM768CiphertextSize]byte
	var err error
	mlCT, mlSSEnc, err = MLKEM768EncapsDerand(mlEK[:], &mlMsg)
	if err != nil || mlSSEnc != wantMLSS {
		return errors.New("ohqcoml: SelfTest ML-KEM-768 EncapsDerand KAT mismatch")
	}
	mlSSDec, err = MLKEM768DecapsSeed(&mlSeed, mlCT[:])
	if err != nil || mlSSDec != wantMLSS {
		return errors.New("ohqcoml: SelfTest ML-KEM-768 DecapsSeed KAT mismatch")
	}

	// 2. OHQC-OML-1 KAT #0
	omlSeed := [96]byte{
		0x6a, 0x3f, 0xe5, 0xf4, 0x54, 0x1d, 0xd3, 0x21,
		0x93, 0x69, 0x66, 0xe1, 0x9e, 0x15, 0x6a, 0xf4,
		0xda, 0xcd, 0xdd, 0x16, 0x3d, 0x2f, 0x52, 0xdb,
		0x6b, 0xde, 0x91, 0x85, 0x91, 0xa9, 0xbd, 0x1e,
		0xd8, 0xb6, 0xdc, 0xad, 0x03, 0x4d, 0x48, 0x09,
		0xff, 0xf5, 0x7b, 0xd7, 0x3f, 0x31, 0x6f, 0x77,
		0x4e, 0xb9, 0x17, 0x53, 0x23, 0x6e, 0x65, 0xbd,
		0x78, 0x22, 0xc0, 0xe8, 0x33, 0x6e, 0xc1, 0xbd,
		0x60, 0x99, 0x85, 0x2d, 0x36, 0x04, 0x9c, 0x48,
		0xcb, 0x5f, 0x57, 0x77, 0xde, 0xd5, 0x70, 0xff,
		0xdf, 0xc1, 0xa1, 0x73, 0x9d, 0xa6, 0xea, 0x0b,
		0xb8, 0xad, 0x30, 0xa3, 0x85, 0x4a, 0x7a, 0x6e,
	}
	omlCoins := [64]byte{
		0x75, 0x78, 0xd2, 0x2f, 0x44, 0x5a, 0x7c, 0x20,
		0x35, 0x18, 0xeb, 0x26, 0x2a, 0xcd, 0x0f, 0x7e,
		0xe9, 0xb1, 0x5d, 0x6f, 0x51, 0xaf, 0x33, 0x84,
		0xcd, 0xee, 0xaf, 0xe9, 0xc8, 0x63, 0x1a, 0xbf,
		0x82, 0x19, 0x26, 0xeb, 0x9d, 0xdc, 0x53, 0xdb,
		0x59, 0xf3, 0xf6, 0xab, 0xe4, 0xd4, 0xae, 0xd6,
		0x85, 0xf4, 0xc3, 0x39, 0xfa, 0x5b, 0x82, 0x2f,
		0xb4, 0xf9, 0x1c, 0x75, 0xe0, 0x37, 0x5c, 0x97,
	}
	wantOMLSS := [32]byte{
		0x71, 0x0e, 0x5c, 0x56, 0x72, 0x4d, 0x05, 0x0a,
		0x44, 0xc6, 0x89, 0x8a, 0xa1, 0x1c, 0x05, 0x00,
		0x81, 0x70, 0x97, 0x56, 0x54, 0x3a, 0x5b, 0x42,
		0xc5, 0x28, 0xd6, 0xfc, 0x0f, 0x55, 0xd0, 0x3b,
	}
	defer func() {
		Zeroize(omlSeed[:])
		Zeroize(omlCoins[:])
	}()

	sk := ExpandSecretKey1(&omlSeed)
	defer sk.Close()
	pk := sk.PublicKey()

	var ct [OHQCOML1CiphertextSize]byte
	var ssEnc, ssDec [SharedSecretSize]byte
	defer func() {
		Zeroize(ssEnc[:])
		Zeroize(ssDec[:])
	}()
	pk.EncapsDerandInto(&ct, &ssEnc, &omlCoins)
	if ssEnc != wantOMLSS {
		return errors.New("ohqcoml: SelfTest OHQC-OML-1 EncapsDerand KAT mismatch")
	}
	if err := sk.DecapsInto(&ssDec, ct[:]); err != nil || ssDec != wantOMLSS {
		return errors.New("ohqcoml: SelfTest OHQC-OML-1 Decaps KAT mismatch")
	}

	return nil
}
