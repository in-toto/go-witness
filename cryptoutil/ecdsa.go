// Copyright 2021 The Witness Contributors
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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
)

type ErrVerifyFailed struct{}

func (e ErrVerifyFailed) Error() string {
	return "verification failed"
}

type ECDSASigner struct {
	priv *ecdsa.PrivateKey
	hash crypto.Hash
}

func NewECDSASigner(priv *ecdsa.PrivateKey, hash crypto.Hash) *ECDSASigner {
	return &ECDSASigner{priv, hash}
}

func (s *ECDSASigner) KeyID() (string, error) {
	return GeneratePublicKeyID(&s.priv.PublicKey, s.hash)
}

func (s *ECDSASigner) Sign(r io.Reader) ([]byte, error) {
	digest, err := Digest(r, s.hash)
	if err != nil {
		return nil, err
	}

	return ecdsa.SignASN1(rand.Reader, s.priv, digest)
}

func (s *ECDSASigner) Verifier() (Verifier, error) {
	return NewECDSAVerifier(&s.priv.PublicKey, s.hash), nil
}

type ECDSAVerifier struct {
	pub  *ecdsa.PublicKey
	hash crypto.Hash

	// curveHash, if set, is accepted in addition to hash.
	curveHash crypto.Hash
}

func NewECDSAVerifier(pub *ecdsa.PublicKey, hash crypto.Hash) *ECDSAVerifier {
	return &ECDSAVerifier{pub: pub, hash: hash}
}

// newDefaultECDSAVerifier returns the verifier used when the caller did not
// choose a hash. Our own signer defaults to SHA-256 with every curve, but AWS,
// GCP and Azure KMS sign with the hash that matches the curve, so accept both.
func newDefaultECDSAVerifier(pub *ecdsa.PublicKey) *ECDSAVerifier {
	v := NewECDSAVerifier(pub, crypto.SHA256)

	switch pub.Curve {
	case elliptic.P384():
		v.curveHash = crypto.SHA384
	case elliptic.P521():
		v.curveHash = crypto.SHA512
	}

	return v
}

func (v *ECDSAVerifier) KeyID() (string, error) {
	return GeneratePublicKeyID(v.pub, v.hash)
}

func (v *ECDSAVerifier) Verify(data io.Reader, sig []byte) error {
	msg, err := io.ReadAll(data)
	if err != nil {
		return err
	}

	for _, hash := range []crypto.Hash{v.hash, v.curveHash} {
		if hash == 0 {
			continue
		}

		digest, err := DigestBytes(msg, hash)
		if err != nil {
			return err
		}

		if ecdsa.VerifyASN1(v.pub, digest, sig) {
			return nil
		}
	}

	return ErrVerifyFailed{}
}

func (v *ECDSAVerifier) Bytes() ([]byte, error) {
	return PublicPemBytes(v.pub)
}
