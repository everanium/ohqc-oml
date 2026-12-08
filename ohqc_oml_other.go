//go:build (!amd64 && !arm64) || purego

package ohqcoml

func wipeArchRegs() {
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0)
}

func mlkemNTT(p *[256]int16) {
	mlkemNTTPureGo(p)
}

func mlkemInvNTT(p *[256]int16) {
	mlkemInvNTTPureGo(p)
}

func mlkemBaseMulAcc(out *[256]int16, a, b [][256]int16) {
	mlkemBaseMulAccPureGo(out, a, b)
}

func mlkemPolyNormalize(p *[256]int16) {
	mlkemPolyNormalizePureGo(p)
}

func mlkemCBD2(out *[256]int16, buf *[128]byte) {
	mlkemCBD2PureGo(out, buf)
}

func mlkemEncode12(out *[384]byte, p *[256]int16) {
	mlkemEncode12PureGo(out, p)
}

func mlkemDecode12Check(out *[256]int16, in *[384]byte) uint32 {
	return mlkemDecode12CheckPureGo(out, in)
}

func mlkemSampleNTTx4(out *[4][256]int16, rho *[32]byte, coords [4][2]byte) {
	mlkemSampleNTTx4PureGo(out, rho, coords)
}

func mlkemPRFCBD2x4(out *[4][256]int16, sigma *[32]byte, nonces [4]byte) {
	mlkemPRFCBD2x4PureGo(out, sigma, nonces)
}

func keccakF1600(state *[25]uint64) {
	keccakF1600PureGo(state)
}

func xorBytes(dst, a, b []byte) {
	xorBytesPureGo(dst, a, b)
}
