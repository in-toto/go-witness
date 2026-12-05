// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cryptoutil

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/encrypted"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mldsaInteropKeyPEM is a seed-only ML-DSA-65 private key. Generated via:
//
//	openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only
const mldsaInteropKeyPEM = `-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIO+qxpds0ofi1u0FuSYefXo1LfVYJcBnNN8L
WMlVdNG4
-----END PRIVATE KEY-----`

const mldsaInteropMessage = "witness ml-dsa interop"

// mldsaInteropSig is a signature over mldsaInteropMessage made with
// mldsaInteropKeyPEM by python-securesystemslib 1.6.0 (cryptography 51.0.1)
// using scheme "ml-dsa-65/1", i.e. TAP 21 v1 with ML-DSA-65. It checks that
// witness builds the same TAP 21 pre-signing byte string as an independent
// implementation:
//
//	CryptoSigner(load_pem_private_key(key, None)).sign(msg)
const mldsaInteropSig = `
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
`

// mldsaEncryptedKeyPEM is mldsaInteropKeyPEM encrypted as PKCS#8 with
// passphrase "s3cret-pass". Generated via:
//
//	openssl pkcs8 -topk8 -v2 aes-256-cbc -passout pass:s3cret-pass \
//	  -provparam ml-dsa.output_formats=seed-only
const mldsaEncryptedKeyPEM = `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBCg/0j80cqkyKP8VRNf
jXzkAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQXLYH6W3mYVwKIgpF
ZzaF3ARAkL6UCJIrJu5OO/PA5c/DLq+COq8Fh2XpwCLM8BMXSps5WbRxPG6I3d6P
s4R+cBCGtvqFT8Jv6UDKkxxg1k16Cw==
-----END ENCRYPTED PRIVATE KEY-----`

func mldsaParams() []mldsa.Parameters {
	return []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}
}

func TestMLDSASignVerify(t *testing.T) {
	for _, params := range mldsaParams() {
		t.Run(params.String(), func(t *testing.T) {
			priv, err := mldsa.GenerateKey(params)
			require.NoError(t, err)

			signer, err := NewSigner(priv)
			require.NoError(t, err)
			require.IsType(t, &MLDSASigner{}, signer)

			verifier, err := NewVerifier(priv.PublicKey())
			require.NoError(t, err)
			require.IsType(t, &MLDSAVerifier{}, verifier)

			msg := []byte("this is some dummy data")
			sig, err := signer.Sign(bytes.NewReader(msg))
			require.NoError(t, err)
			assert.Len(t, sig, params.SignatureSize())

			require.NoError(t, verifier.Verify(bytes.NewReader(msg), sig))

			// The signer's own verifier and key ID match the public key's.
			sv, err := signer.Verifier()
			require.NoError(t, err)
			require.NoError(t, sv.Verify(bytes.NewReader(msg), sig))
			signerKeyID, err := signer.KeyID()
			require.NoError(t, err)
			verifierKeyID, err := verifier.KeyID()
			require.NoError(t, err)
			assert.Equal(t, verifierKeyID, signerKeyID)

			// Modified message.
			assert.ErrorAs(t, verifier.Verify(bytes.NewReader([]byte("this is other data")), sig), &ErrVerifyFailed{})

			// Modified signature.
			badSig := bytes.Clone(sig)
			badSig[0] ^= 0xff
			assert.ErrorAs(t, verifier.Verify(bytes.NewReader(msg), badSig), &ErrVerifyFailed{})

			// Different key.
			other, err := mldsa.GenerateKey(params)
			require.NoError(t, err)
			assert.ErrorAs(t, NewMLDSAVerifier(other.PublicKey()).Verify(bytes.NewReader(msg), sig), &ErrVerifyFailed{})
		})
	}
}

// TestMLDSAPayloadFormat checks that witness signs the TAP 21 v1 pre-signing
// byte string ("tuf" || 0x01 || SHA-512(msg)) rather than the raw message, so
// a plain FIPS 204 verification over the raw message fails.
func TestMLDSAPayloadFormat(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	msg := []byte("this is some dummy data")
	sig, err := NewMLDSASigner(priv).Sign(bytes.NewReader(msg))
	require.NoError(t, err)

	digest := sha512.Sum512(msg)
	payload := append([]byte("tuf\x01"), digest[:]...)
	require.NoError(t, mldsa.Verify(priv.PublicKey(), payload, sig, nil))
	require.Error(t, mldsa.Verify(priv.PublicKey(), msg, sig, nil))
}

func TestMLDSASecuresystemslibInterop(t *testing.T) {
	signer, err := NewSignerFromReader(strings.NewReader(mldsaInteropKeyPEM))
	require.NoError(t, err)
	require.IsType(t, &MLDSASigner{}, signer)

	verifier, err := signer.Verifier()
	require.NoError(t, err)

	sig, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(mldsaInteropSig), ""))
	require.NoError(t, err)
	require.Len(t, sig, mldsa.MLDSA65SignatureSize)

	require.NoError(t, verifier.Verify(strings.NewReader(mldsaInteropMessage), sig))
	assert.Error(t, verifier.Verify(strings.NewReader(mldsaInteropMessage+"!"), sig))
}

func TestMLDSAPEMRoundTrip(t *testing.T) {
	for _, params := range mldsaParams() {
		t.Run(params.String(), func(t *testing.T) {
			priv, err := mldsa.GenerateKey(params)
			require.NoError(t, err)

			der, err := x509.MarshalPKCS8PrivateKey(priv)
			require.NoError(t, err)
			privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

			signer, err := NewSignerFromReader(bytes.NewReader(privPEM))
			require.NoError(t, err)
			require.IsType(t, &MLDSASigner{}, signer)

			sv, err := signer.Verifier()
			require.NoError(t, err)
			pubPEM, err := sv.Bytes()
			require.NoError(t, err)

			verifier, err := NewVerifierFromReader(bytes.NewReader(pubPEM))
			require.NoError(t, err)
			require.IsType(t, &MLDSAVerifier{}, verifier)

			pub, err := UnmarshalPEMToPublicKey(pubPEM)
			require.NoError(t, err)
			assert.True(t, priv.PublicKey().Equal(pub))

			signerKeyID, err := signer.KeyID()
			require.NoError(t, err)
			verifierKeyID, err := verifier.KeyID()
			require.NoError(t, err)
			assert.Equal(t, signerKeyID, verifierKeyID)

			msg := []byte("round trip")
			sig, err := signer.Sign(bytes.NewReader(msg))
			require.NoError(t, err)
			require.NoError(t, verifier.Verify(bytes.NewReader(msg), sig))
		})
	}
}

// TestMLDSAExpandedKeyRejected checks that a PKCS#8 ML-DSA key holding both
// the seed and the expanded key (OpenSSL's default output) is rejected with
// an error explaining how to convert it, rather than a bare "unsupported pem".
func TestMLDSAExpandedKeyRejected(t *testing.T) {
	type both struct {
		Seed     []byte
		Expanded []byte
	}
	inner, err := asn1.Marshal(both{Seed: make([]byte, 32), Expanded: make([]byte, 4032)})
	require.NoError(t, err)

	type pkcs8 struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	der, err := asn1.Marshal(pkcs8{
		Algo:       pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}},
		PrivateKey: inner,
	})
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	_, err = TryParseKeyFromReader(bytes.NewReader(keyPEM))
	require.Error(t, err)
	assert.True(t, errors.As(err, &ErrUnsupportedPEM{}))
	assert.Contains(t, err.Error(), "seed-only")
}

func TestMLDSAEncryptedKeys(t *testing.T) {
	t.Run("pkcs8", func(t *testing.T) {
		parsed, err := TryParseKeyFromReaderWithPassword(strings.NewReader(mldsaEncryptedKeyPEM), []byte("s3cret-pass"))
		require.NoError(t, err)
		require.IsType(t, &mldsa.PrivateKey{}, parsed)

		_, err = TryParseKeyFromReaderWithPassword(strings.NewReader(mldsaEncryptedKeyPEM), []byte("wrong"))
		require.Error(t, err)
	})

	t.Run("sigstore", func(t *testing.T) {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		require.NoError(t, err)
		encBytes, err := encrypted.Encrypt(der, []byte("hello"))
		require.NoError(t, err)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED SIGSTORE PRIVATE KEY", Bytes: encBytes})

		parsed, err := TryParseKeyFromReaderWithPassword(bytes.NewReader(keyPEM), []byte("hello"))
		require.NoError(t, err)
		require.IsType(t, &mldsa.PrivateKey{}, parsed)
		assert.True(t, priv.Equal(parsed))
	})
}

func TestMLDSAX509(t *testing.T) {
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	now := time.Now()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ml-dsa root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.PublicKey(), rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ml-dsa leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, leafKey.PublicKey(), rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	require.Equal(t, x509.MLDSA87, leaf.SignatureAlgorithm)

	signer, err := NewSigner(leafKey, SignWithCertificate(leaf), SignWithRoots([]*x509.Certificate{root}))
	require.NoError(t, err)
	require.IsType(t, &X509Signer{}, signer)

	msg := []byte("signed by an ml-dsa certificate")
	sig, err := signer.Sign(bytes.NewReader(msg))
	require.NoError(t, err)

	verifier, err := NewX509Verifier(leaf, nil, []*x509.Certificate{root}, now)
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(bytes.NewReader(msg), sig))
	require.NoError(t, verifier.BelongsToRoot(root))
}

func TestSigningInput(t *testing.T) {
	message := []byte("foo")
	sha256Digest, err := Digest(bytes.NewReader(message), crypto.SHA256)
	require.NoError(t, err)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	tests := []struct {
		name          string
		pub           crypto.PublicKey
		wantMsg       []byte
		wantPrehashed bool
	}{
		{"ECDSA signs a digest", &ecdsaKey.PublicKey, sha256Digest, true},
		{"ML-DSA signs the TAP 21 pre-signing bytes", mldsaKey.PublicKey(), MLDSAPayload(message), false},
	}

	for _, tt := range tests {
		msg, prehashed, err := SigningInput(tt.pub, crypto.SHA256, bytes.NewReader(message), []crypto.Hash{crypto.SHA256})
		require.NoError(t, err, tt.name)
		assert.Equal(t, tt.wantMsg, msg, tt.name)
		assert.Equal(t, tt.wantPrehashed, prehashed, tt.name)
	}
}
