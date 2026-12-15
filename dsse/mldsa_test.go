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

package dsse

import (
	"bytes"
	"crypto/mldsa"
	"testing"

	"github.com/in-toto/go-witness/cryptoutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createMLDSATestKey(t *testing.T) (cryptoutil.Signer, cryptoutil.Verifier) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	return cryptoutil.NewMLDSASigner(priv), cryptoutil.NewMLDSAVerifier(priv.PublicKey())
}

func TestMLDSASignVerify(t *testing.T) {
	signer, verifier := createMLDSATestKey(t)
	env, err := Sign("dummydata", bytes.NewReader([]byte("this is some dummy data")), SignWithSigners(signer))
	require.NoError(t, err)
	require.Len(t, env.Signatures, 1)

	keyID, err := signer.KeyID()
	require.NoError(t, err)
	assert.Equal(t, keyID, env.Signatures[0].KeyID)

	approved, err := env.Verify(VerifyWithVerifiers(verifier))
	require.NoError(t, err)
	assert.ElementsMatch(t, approved, []CheckedVerifier{{Verifier: verifier}})

	_, otherVerifier := createMLDSATestKey(t)
	_, err = env.Verify(VerifyWithVerifiers(otherVerifier))
	require.Error(t, err)

	// Tampering with the payload must invalidate the signature.
	env.Payload = []byte("this is other data")
	_, err = env.Verify(VerifyWithVerifiers(verifier))
	require.Error(t, err)
}

// TestMLDSAMixedSigners checks that an envelope signed by both a classical
// and an ML-DSA key can satisfy a threshold of two.
func TestMLDSAMixedSigners(t *testing.T) {
	rsaSigner, rsaVerifier, err := createTestKey()
	require.NoError(t, err)
	mldsaSigner, mldsaVerifier := createMLDSATestKey(t)

	env, err := Sign("dummydata", bytes.NewReader([]byte("this is some dummy data")), SignWithSigners(rsaSigner, mldsaSigner))
	require.NoError(t, err)

	_, err = env.Verify(VerifyWithVerifiers(rsaVerifier, mldsaVerifier), VerifyWithThreshold(2))
	require.NoError(t, err)
}
