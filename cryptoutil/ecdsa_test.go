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
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestECDSAVerifierHash(t *testing.T) {
	msg := []byte("test message")

	tests := []struct {
		name       string
		curve      elliptic.Curve
		signHash   crypto.Hash
		verifyOpts []VerifierOption
		wantErr    bool
	}{
		{name: "P-256 with SHA-256", curve: elliptic.P256(), signHash: crypto.SHA256},
		{name: "P-256 with SHA-384", curve: elliptic.P256(), signHash: crypto.SHA384, wantErr: true},
		{name: "P-384 with SHA-256", curve: elliptic.P384(), signHash: crypto.SHA256},
		{name: "P-384 with SHA-384", curve: elliptic.P384(), signHash: crypto.SHA384},
		{name: "P-384 with SHA-512", curve: elliptic.P384(), signHash: crypto.SHA512, wantErr: true},
		{name: "P-521 with SHA-256", curve: elliptic.P521(), signHash: crypto.SHA256},
		{name: "P-521 with SHA-512", curve: elliptic.P521(), signHash: crypto.SHA512},
		{
			name:       "explicit hash is the only one accepted",
			curve:      elliptic.P384(),
			signHash:   crypto.SHA384,
			verifyOpts: []VerifierOption{VerifyWithHash(crypto.SHA256)},
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			priv, err := ecdsa.GenerateKey(tt.curve, rand.Reader)
			require.NoError(t, err)

			sig, err := NewECDSASigner(priv, tt.signHash).Sign(bytes.NewReader(msg))
			require.NoError(t, err)

			pemBytes, err := PublicPemBytes(&priv.PublicKey)
			require.NoError(t, err)

			verifier, err := NewVerifierFromReader(bytes.NewReader(pemBytes), tt.verifyOpts...)
			require.NoError(t, err)

			// policies refer to keys by this ID, so it must not change
			keyID, err := verifier.KeyID()
			require.NoError(t, err)
			wantKeyID, err := GeneratePublicKeyID(&priv.PublicKey, crypto.SHA256)
			require.NoError(t, err)
			require.Equal(t, wantKeyID, keyID)

			err = verifier.Verify(bytes.NewReader(msg), sig)
			if tt.wantErr {
				require.ErrorIs(t, err, ErrVerifyFailed{})
			} else {
				require.NoError(t, err)
			}

			require.ErrorIs(t, verifier.Verify(bytes.NewReader([]byte("other message")), sig), ErrVerifyFailed{})
		})
	}
}
