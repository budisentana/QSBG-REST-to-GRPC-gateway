package mldsa

// Uncached variants, for comparison with libraries (such as OpenSSL) that
// re-expand the matrix A and the NTT forms of the key on every operation.
// Sign and Verify above use keys whose expanded forms are computed once.

// SignUncached decodes the encoded private key, expands it and signs.
func SignUncached(skEnc, msg, ctx []byte) ([]byte, error) {
	rho, K, tr, s1, s2, t0 := skDecode(skEnc)
	sk := &PrivateKey{K: K, tr: tr}
	sk.A = expandA(rho)
	for i := 0; i < l; i++ {
		sk.s1h[i] = s1[i]
		ntt(&sk.s1h[i])
	}
	for i := 0; i < k; i++ {
		sk.s2h[i] = s2[i]
		ntt(&sk.s2h[i])
		sk.t0h[i] = t0[i]
		ntt(&sk.t0h[i])
	}
	return Sign(sk, msg, ctx)
}

// VerifyUncached parses and expands the encoded public key, then verifies.
func VerifyUncached(pkEnc, msg, sig, ctx []byte) bool {
	pk, err := NewPublicKey(pkEnc)
	if err != nil {
		return false
	}
	return Verify(pk, msg, sig, ctx)
}
