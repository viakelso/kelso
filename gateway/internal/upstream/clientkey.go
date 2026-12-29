package upstream

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/evidence"
)

// The private_key_jwt client key (RFC 7523, OpenID Connect Core 1.0 §9). kelso makes the key, of a type the
// provider takes, or the admin imports one the provider made (some providers only take keys they generate). The
// private key is sealed as PKCS #8 with the provider's row; its public JWK, with the kid and alg the assertions
// carry, is the provider's ClientJWK, which the admin registers at the provider.

// clientKeyAlgs are the algorithms kelso signs client assertions with, the one it makes a key for first.
var clientKeyAlgs = []string{evidence.JWSEdDSA, evidence.JWSES256, evidence.JWSPS256, evidence.JWSRS256}

// clientKeyRSABits is the size of an RSA client key kelso makes (RFC 7518 §3.3: at least 2048).
const clientKeyRSABits = 2048

// clientKeyAlg picks the algorithm of a client key kelso makes from the provider's
// token_endpoint_auth_signing_alg_values_supported: the first of clientKeyAlgs it lists. A provider that lists none
// gets RS256, which OpenID Connect Discovery 1.0 §3 says servers should support.
func clientKeyAlg(supported []string) (string, error) {
	if len(supported) == 0 {
		return evidence.JWSRS256, nil
	}
	for _, a := range clientKeyAlgs {
		if slices.Contains(supported, a) {
			return a, nil
		}
	}
	return "", kelso.New(problem.InvalidInput, "private_key_jwt: the provider signs client assertions with none of "+
		"EdDSA, ES256, PS256 and RS256 (token_endpoint_auth_signing_alg_values_supported)")
}

// newClientKey makes a client key for alg: its PKCS #8 encoding and its public JWK named kid.
func newClientKey(alg, kid string) (pkcs8 []byte, jwk json.RawMessage, err error) {
	var priv crypto.Signer
	switch alg {
	case evidence.JWSEdDSA:
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	case evidence.JWSES256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case evidence.JWSRS256, evidence.JWSPS256:
		priv, err = rsa.GenerateKey(rand.Reader, clientKeyRSABits)
	default:
		err = errors.New("unknown client key algorithm " + alg)
	}
	if err != nil {
		return nil, nil, err
	}
	return encodeClientKey(priv, alg, kid)
}

// importClientKey reads a PEM private key the admin imports (PKCS #8, PKCS #1 RSA or SEC 1 EC): RSA of at least
// evidence.MinRSABits, EC P-256 or Ed25519. Its algorithm follows its type (an RSA key signs RS256, or PS256 where the
// provider lists only that) and must be one the provider lists, when it lists any.
func importClientKey(pemText, kid string, supported []string) (pkcs8 []byte, jwk json.RawMessage, err error) {
	bad := kelso.New(problem.InvalidInput, "client_key must be a PEM private key: RSA (2048 bits or more), EC P-256 or Ed25519")
	blk, _ := pem.Decode([]byte(pemText))
	if blk == nil {
		return nil, nil, bad
	}
	var key any
	switch blk.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(blk.Bytes)
	default:
		return nil, nil, bad
	}
	if err != nil {
		return nil, nil, bad
	}
	var algs []string
	var priv crypto.Signer
	switch k := key.(type) {
	case ed25519.PrivateKey:
		priv, algs = k, []string{evidence.JWSEdDSA}
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, nil, bad
		}
		priv, algs = k, []string{evidence.JWSES256}
	case *rsa.PrivateKey:
		if k.N.BitLen() < evidence.MinRSABits {
			return nil, nil, bad
		}
		priv, algs = k, []string{evidence.JWSRS256, evidence.JWSPS256}
	default:
		return nil, nil, bad
	}
	alg := algs[0]
	if len(supported) > 0 {
		i := slices.IndexFunc(algs, func(a string) bool { return slices.Contains(supported, a) })
		if i < 0 {
			return nil, nil, kelso.New(problem.InvalidInput, "client_key: the provider doesn't list "+algs[0]+
				" for client assertions (token_endpoint_auth_signing_alg_values_supported)")
		}
		alg = algs[i]
	}
	return encodeClientKey(priv, alg, kid)
}

// encodeClientKey is priv's PKCS #8 encoding and its public JWK (alg, kid, use sig).
func encodeClientKey(priv crypto.Signer, alg, kid string) ([]byte, json.RawMessage, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	j := map[string]string{"use": "sig", "alg": alg, "kid": kid}
	switch pub := priv.Public().(type) {
	case ed25519.PublicKey:
		j["kty"], j["crv"], j["x"] = "OKP", "Ed25519", b64e(pub)
	case *ecdsa.PublicKey:
		b, err := pub.Bytes()
		if err != nil {
			return nil, nil, err
		}
		j["kty"], j["crv"], j["x"], j["y"] = "EC", "P-256", b64e(b[1:33]), b64e(b[33:])
	case *rsa.PublicKey:
		j["kty"], j["n"], j["e"] = "RSA", b64e(pub.N.Bytes()), b64e(big.NewInt(int64(pub.E)).Bytes())
	default:
		return nil, nil, errors.New("unknown client key type")
	}
	jwk, err := json.Marshal(j)
	if err != nil {
		return nil, nil, err
	}
	return der, jwk, nil
}

// clientJWKHeader is what a client assertion's header names of the key: its alg and kid.
func clientJWKHeader(jwk json.RawMessage) (alg, kid string, err error) {
	var h struct{ Alg, Kid string }
	if err := json.Unmarshal(jwk, &h); err != nil || !slices.Contains(clientKeyAlgs, h.Alg) {
		return "", "", errors.New("the client key's JWK names no algorithm kelso signs with")
	}
	return h.Alg, h.Kid, nil
}

// signClientAssertion signs a JWS signing input with the PKCS #8 key under alg.
func signClientAssertion(pkcs8 []byte, alg string, input []byte) ([]byte, error) {
	key, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256(input)
	switch k := key.(type) {
	case ed25519.PrivateKey:
		if alg == evidence.JWSEdDSA {
			return ed25519.Sign(k, input), nil
		}
	case *ecdsa.PrivateKey:
		if alg == evidence.JWSES256 {
			r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
			if err != nil {
				return nil, err
			}
			sig := make([]byte, 64)
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
			return sig, nil
		}
	case *rsa.PrivateKey:
		switch alg {
		case evidence.JWSRS256:
			return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
		case evidence.JWSPS256:
			return rsa.SignPSS(rand.Reader, k, crypto.SHA256, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
	}
	return nil, errors.New("the client key doesn't sign " + alg)
}
