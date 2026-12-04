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
	"crypto"
	"crypto/mldsa"
	"crypto/sha512"
	"io"
)

const mldsaPayloadVersion = 1

// ML-DSA in witness follows TUF TAP 21 v1:
//
//	https://github.com/theupdateframework/taps/blob/master/tap21.md
//
// in order to be compatible with broader supply-chain tooling that uses the
// securesystemslib's ml-dsa-{44,65,87}/1 schemes.
//
// This is the payload that gets signed:
//
//	"tuf" || 0x01 (payload version) || SHA-512(PAE)
func mldsaPayload(msg []byte) []byte {
	digest := sha512.Sum512(msg)
	payload := make([]byte, 0, 4+len(digest))
	payload = append(payload, 't', 'u', 'f', mldsaPayloadVersion)
	return append(payload, digest[:]...)
}

// ML-DSA (FIPS 204)
type MLDSASigner struct {
	priv *mldsa.PrivateKey
}

func NewMLDSASigner(priv *mldsa.PrivateKey) *MLDSASigner {
	return &MLDSASigner{priv}
}

func (s *MLDSASigner) KeyID() (string, error) {
	return GeneratePublicKeyID(s.priv.PublicKey(), crypto.SHA256)
}

func (s *MLDSASigner) Sign(r io.Reader) ([]byte, error) {
	msg, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	// Keep context empty
	return s.priv.Sign(nil, mldsaPayload(msg), nil)
}

func (s *MLDSASigner) Verifier() (Verifier, error) {
	return NewMLDSAVerifier(s.priv.PublicKey()), nil
}

// MLDSAVerifier verifies ML-DSA (FIPS 204) signatures made over the TAP 21 v1
// pre-signing byte string described above.
type MLDSAVerifier struct {
	pub *mldsa.PublicKey
}

func NewMLDSAVerifier(pub *mldsa.PublicKey) *MLDSAVerifier {
	return &MLDSAVerifier{pub}
}

func (v *MLDSAVerifier) KeyID() (string, error) {
	return GeneratePublicKeyID(v.pub, crypto.SHA256)
}

func (v *MLDSAVerifier) Verify(r io.Reader, sig []byte) error {
	msg, err := io.ReadAll(r)
	if err != nil {
		return err
	}

	// Rebuild the TAP 21 pre-signing byte string.
	if err := mldsa.Verify(v.pub, mldsaPayload(msg), sig, nil); err != nil {
		return ErrVerifyFailed{}
	}

	return nil
}

func (v *MLDSAVerifier) Bytes() ([]byte, error) {
	return PublicPemBytes(v.pub)
}
