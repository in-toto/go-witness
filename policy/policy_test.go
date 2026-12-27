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

package policy

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"testing"
	"time"

	"github.com/in-toto/go-witness/attestation"
	"github.com/in-toto/go-witness/attestation/commandrun"
	"github.com/in-toto/go-witness/cryptoutil"
	"github.com/in-toto/go-witness/intoto"
	"github.com/in-toto/go-witness/signer"
	"github.com/in-toto/go-witness/source"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	// imported for TestPubKeyVerifiers -- so aws will be recognized as a supported provider
	_ "github.com/in-toto/go-witness/signer/kms/aws"
)

func init() {
	attestation.RegisterAttestation("dummy-prods", "dummy-prods", attestation.PostProductRunType, func() attestation.Attestor {
		return &DummyProducer{}
	})
	attestation.RegisterAttestation("dummy-mats", "dummy-mats", attestation.PreMaterialRunType, func() attestation.Attestor {
		return &DummyMaterialer{}
	})
}

func createTestKey() (cryptoutil.Signer, cryptoutil.Verifier, []byte, error) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, err
	}

	signer := cryptoutil.NewRSASigner(privKey, crypto.SHA256)
	verifier := cryptoutil.NewRSAVerifier(&privKey.PublicKey, crypto.SHA256)
	keyBytes, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: keyBytes})
	if err != nil {
		return nil, nil, nil, err
	}

	return signer, verifier, pemBytes, nil
}

func TestVerify(t *testing.T) {
	_, verifier, pubKeyPem, err := createTestKey()
	require.NoError(t, err)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)
	_, verifier2, pubKeyPem2, err := createTestKey()
	require.NoError(t, err)
	keyID2, err := verifier2.KeyID()
	require.NoError(t, err)
	commandPolicy := []byte(`package test
deny[msg] {
	input.cmd != ["go", "build", "./"]
	msg := "unexpected cmd"
}`)
	exitPolicy := []byte(`package commandrun.exitcode
deny[msg] {
	input.exitcode != 0
	msg := "exitcode not 0"
}`)

	policy := Policy{
		Expires: metav1.NewTime(time.Now().Add(1 * time.Hour)),
		PublicKeys: map[string]PublicKey{
			keyID: {
				KeyID: keyID,
				Key:   pubKeyPem,
			},
			keyID2: {
				KeyID: keyID2,
				Key:   pubKeyPem2,
			},
		},
		Steps: map[string]Step{
			"step1": {
				Name: "step1",
				Functionaries: []Functionary{
					{
						Type:        "PublicKey",
						PublicKeyID: keyID,
					},
				},
				Attestations: []Attestation{
					{
						Type: commandrun.Type,
						RegoPolicies: []RegoPolicy{
							{
								Module: commandPolicy,
								Name:   "expected command",
							},
							{
								Name:   "exited successfully",
								Module: exitPolicy,
							},
						},
					},
				},
			},
		},
	}

	commandRun := commandrun.New()
	commandRun.Cmd = []string{"go", "build", "./"}
	commandRun.ExitCode = 0

	step1Collection := attestation.NewCollection("step1", []attestation.CompletedAttestor{
		{
			Attestor:  commandRun,
			StartTime: time.Now().Add(-1 * time.Minute),
			EndTime:   time.Now(),
			Error:     nil,
		},
	})

	step1CollectionJson, err := json.Marshal(&step1Collection)
	require.NoError(t, err)
	intotoStatement, err := intoto.NewStatement(attestation.CollectionType, step1CollectionJson, map[string]cryptoutil.DigestSet{"dummy": {cryptoutil.DigestValue{Hash: crypto.SHA256}: "dummy"}})
	require.NoError(t, err)

	pass, _, err := policy.Verify(
		context.Background(),
		WithSubjectDigests([]string{"dummy"}),
		WithVerifiedSource(
			newDummyVerifiedSourcer([]source.CollectionVerificationResult{
				{
					Verifiers: []cryptoutil.Verifier{verifier},
					CollectionEnvelope: source.CollectionEnvelope{
						Statement:  intotoStatement,
						Collection: step1Collection,
						Reference:  "1",
					},
				},
			}),
		),
	)
	assert.NoError(t, err)
	assert.Equal(t, true, pass)

	pass, results, err := policy.Verify(
		context.Background(),
		WithSubjectDigests([]string{"dummy"}),
		WithVerifiedSource(
			newDummyVerifiedSourcer([]source.CollectionVerificationResult{
				{
					Verifiers: []cryptoutil.Verifier{},
					CollectionEnvelope: source.CollectionEnvelope{
						Statement:  intotoStatement,
						Collection: step1Collection,
						Reference:  "1",
					},
				},
			}),
		),
	)
	assert.NoError(t, err)
	assert.Equal(t, false, pass)

	for _, result := range results {
		if result.Analyze() == false {
			return
		}
	}

	assert.Fail(t, "expected a failure")
}

func TestArtifacts(t *testing.T) {
	_, verifier, pubKeyPem, err := createTestKey()
	require.NoError(t, err)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)

	policy := Policy{
		Expires: metav1.NewTime(time.Now().Add(1 * time.Hour)),
		PublicKeys: map[string]PublicKey{
			keyID: {
				KeyID: keyID,
				Key:   pubKeyPem,
			},
		},
		Steps: map[string]Step{
			"step1": {
				Name: "step1",
				Functionaries: []Functionary{
					{
						Type:        "PublicKey",
						PublicKeyID: keyID,
					},
				},
				Attestations: []Attestation{
					{
						Type: "dummy-prods",
					},
				},
			},
			"step2": {
				Name:          "step2",
				ArtifactsFrom: []string{"step1"},
				Functionaries: []Functionary{
					{
						Type:        "PublicKey",
						PublicKeyID: keyID,
					},
				},
				Attestations: []Attestation{
					{
						Type: "dummy-mats",
					},
				},
			},
		},
	}

	dummySha := "a1073968266a4ed65472a80ebcfd31f1955cfdf8f23d439b1df84d78ce05f7a9"
	path := "testfile"
	mats := map[string]cryptoutil.DigestSet{path: {cryptoutil.DigestValue{Hash: crypto.SHA256}: dummySha}}
	prods := map[string]attestation.Product{path: {Digest: cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: dummySha}, MimeType: "application/text"}}

	step1Collection := attestation.NewCollection("step1", []attestation.CompletedAttestor{
		{
			Attestor:  DummyProducer{prods},
			StartTime: time.Now().Add(-1 * time.Minute),
			EndTime:   time.Now(),
			Error:     nil,
		},
	})

	step2Collection := attestation.NewCollection("step2", []attestation.CompletedAttestor{
		{
			Attestor:  DummyMaterialer{mats},
			StartTime: time.Now().Add(-1 * time.Minute),
			EndTime:   time.Now(),
			Error:     nil,
		},
	})

	step1CollectionJson, err := json.Marshal(step1Collection)
	require.NoError(t, err)
	step2CollectionJson, err := json.Marshal(step2Collection)
	require.NoError(t, err)
	intotoStatement1, err := intoto.NewStatement(attestation.CollectionType, step1CollectionJson, map[string]cryptoutil.DigestSet{})
	require.NoError(t, err)
	intotoStatement2, err := intoto.NewStatement(attestation.CollectionType, step2CollectionJson, map[string]cryptoutil.DigestSet{})
	require.NoError(t, err)
	pass, _, err := policy.Verify(
		context.Background(),
		WithSubjectDigests([]string{dummySha}),
		WithVerifiedSource(newDummyVerifiedSourcer([]source.CollectionVerificationResult{
			{
				Verifiers: []cryptoutil.Verifier{verifier},
				CollectionEnvelope: source.CollectionEnvelope{
					Statement:  intotoStatement1,
					Collection: step1Collection,
					Reference:  "1",
				},
			},
			{
				Verifiers: []cryptoutil.Verifier{verifier},
				CollectionEnvelope: source.CollectionEnvelope{
					Statement:  intotoStatement2,
					Collection: step2Collection,
					Reference:  "2",
				},
			},
		})),
	)
	assert.NoError(t, err)
	assert.Equal(t, true, pass)

	mats[path][cryptoutil.DigestValue{Hash: crypto.SHA256}] = "badhash"

	step2Collection = attestation.NewCollection("step2", []attestation.CompletedAttestor{
		{
			Attestor:  DummyMaterialer{mats},
			StartTime: time.Now().Add(-1 * time.Minute),
			EndTime:   time.Now(),
			Error:     nil,
		},
	})

	step2CollectionJson, err = json.Marshal(step2Collection)
	require.NoError(t, err)
	intotoStatement2, err = intoto.NewStatement(attestation.CollectionType, step2CollectionJson, map[string]cryptoutil.DigestSet{})
	require.NoError(t, err)
	pass, results, err := policy.Verify(
		context.Background(),
		WithSubjectDigests([]string{dummySha}),
		WithVerifiedSource(newDummyVerifiedSourcer([]source.CollectionVerificationResult{
			{
				Verifiers: []cryptoutil.Verifier{verifier},
				CollectionEnvelope: source.CollectionEnvelope{
					Statement:  intotoStatement1,
					Collection: step1Collection,
					Reference:  "1",
				},
			},
			{
				Verifiers: []cryptoutil.Verifier{verifier},
				CollectionEnvelope: source.CollectionEnvelope{
					Statement:  intotoStatement2,
					Collection: step2Collection,
					Reference:  "2",
				},
			},
		})),
	)

	assert.Equal(t, pass, false)
	assert.NoError(t, err)

	for _, result := range results {
		if result.Analyze() == false {
			assert.Contains(t, result.Error(), "failed to verify artifacts for step step2")
			assert.Contains(t, result.Error(), "failed to verify artifacts: [mismatched digests for testfile]")
			return
		}
	}

	assert.Fail(t, "expected a failure")
}

type DummyMaterialer struct {
	M map[string]cryptoutil.DigestSet
}

func (DummyMaterialer) Name() string {
	return "dummy-mats"
}

func (DummyMaterialer) Type() string {
	return "dummy-mats"
}

func (DummyMaterialer) RunType() attestation.RunType {
	return attestation.PreMaterialRunType
}

func (DummyMaterialer) Schema() *jsonschema.Schema {
	return jsonschema.Reflect(DummyMaterialer{})
}

func (DummyMaterialer) Attest(*attestation.AttestationContext) error {
	return nil
}

func (m DummyMaterialer) Materials() map[string]cryptoutil.DigestSet {
	return m.M
}

type DummyProducer struct {
	P map[string]attestation.Product
}

func (DummyProducer) Name() string {
	return "dummy-prods"
}

func (DummyProducer) Type() string {
	return "dummy-prods"
}

func (DummyProducer) RunType() attestation.RunType {
	return attestation.PostProductRunType
}

func (DummyProducer) Schema() *jsonschema.Schema {
	return jsonschema.Reflect(DummyProducer{})
}

func (DummyProducer) Attest(*attestation.AttestationContext) error {
	return nil
}

func (m DummyProducer) Products() map[string]attestation.Product {
	return m.P
}

type dummyVerifiedSourcer struct {
	verifiedCollections []source.CollectionVerificationResult
}

func newDummyVerifiedSourcer(verifiedCollections []source.CollectionVerificationResult) *dummyVerifiedSourcer {
	return &dummyVerifiedSourcer{verifiedCollections}
}

func (s *dummyVerifiedSourcer) Search(ctx context.Context, collectionName string, subjectDigests, attestations []string) ([]source.CollectionVerificationResult, error) {
	return s.verifiedCollections, nil
}

func TestPubKeyVerifiers(t *testing.T) {
	const numTestKeys = 5
	type testVerifier struct {
		keyID    string
		verifier cryptoutil.Verifier
		keyBytes []byte
	}

	testVerifiers := make([]testVerifier, 0, numTestKeys)
	for i := 0; i < numTestKeys; i++ {
		_, verifier, keyBytes, err := createTestKey()
		require.NoError(t, err)
		keyID, err := verifier.KeyID()
		require.NoError(t, err)
		testVerifiers = append(testVerifiers, testVerifier{
			keyID,
			verifier,
			keyBytes,
		})
	}

	mismatchedKeyIDVerifiers := make([]testVerifier, numTestKeys)
	copy(mismatchedKeyIDVerifiers, testVerifiers)
	mismatchedKeyIDVerifiers[numTestKeys-2].keyID = mismatchedKeyIDVerifiers[numTestKeys-2].keyID + "uhoh"

	testCases := []struct {
		name          string
		testVerifiers []testVerifier
		expectedErr   error
		expectedLen   int
	}{
		{
			name:          "all pubkeys",
			testVerifiers: testVerifiers,
			expectedErr:   nil,
			expectedLen:   len(testVerifiers),
		},
		{
			name:          "key id mismatch",
			testVerifiers: mismatchedKeyIDVerifiers,
			expectedErr:   ErrKeyIDMismatch{},
			expectedLen:   len(mismatchedKeyIDVerifiers),
		},
		{
			name: "pubkeys with kms",
			testVerifiers: append(testVerifiers, testVerifier{
				keyID: "awskms:///1234abcd-12ab-34cd-56ef-1234567890ab",
			}),
			expectedErr: nil,
			expectedLen: len(testVerifiers) + 1,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			p := Policy{PublicKeys: map[string]PublicKey{}}
			for _, v := range testCase.testVerifiers {
				p.PublicKeys[v.keyID] = PublicKey{
					KeyID: v.keyID,
					Key:   v.keyBytes,
				}
			}

			verifiers, err := p.PublicKeyVerifiers(map[string][]func(signer.SignerProvider) (signer.SignerProvider, error){})
			if testCase.expectedErr == nil {
				assert.NoError(t, err)
				assert.Len(t, verifiers, testCase.expectedLen)
			} else {
				assert.Error(t, err)
				assert.IsType(t, testCase.expectedErr, err)
			}
		})
	}
}

func TestCheckFunctionaries(t *testing.T) {
	signers := []cryptoutil.Signer{}
	verifiers := []cryptoutil.Verifier{}
	for i := 0; i < 7; i++ {
		signer, verifier, _, err := createTestKey()
		if err != nil {
			log.Fatal(err)
		}

		signers = append(signers, signer)
		verifiers = append(verifiers, verifier)
	}

	keyIDs := make([]string, 0, len(signers))
	for _, s := range signers {
		keyID, err := s.KeyID()
		if err != nil {
			log.Fatal(err)
		}

		keyIDs = append(keyIDs, keyID)
	}

	testCases := []struct {
		name         string
		step         Step
		statements   []source.CollectionVerificationResult
		trustBundles map[string]TrustBundle
		// expectedResults is a list of results with each entry containing only the fields that we wish to check (errors, warnings, valid functionaries)
		// this is so we can compare the results without needing to copy the unnecessary fields in the testcase definitions below
		expectedResults []source.CollectionVerificationResult
	}{
		{
			name: "simple 1 functionary pass",
			step: Step{
				Name: "step1",
				Functionaries: []Functionary{
					{Type: "PublicKey", PublicKeyID: keyIDs[0]},
				},
				Attestations: []Attestation{
					{Type: "dummy-prods"},
					{Type: "dummy-mats"},
				},
			},
			statements: []source.CollectionVerificationResult{
				{
					Verifiers: []cryptoutil.Verifier{verifiers[0]},
					CollectionEnvelope: source.CollectionEnvelope{
						Statement: intoto.Statement{PredicateType: attestation.CollectionType},
					},
				},
			},
			expectedResults: []source.CollectionVerificationResult{
				{
					ValidFunctionaries: []cryptoutil.Verifier{
						verifiers[0],
					},
				},
			},
		},
		{
			name: "invalid functionary",
			step: Step{
				Name: "step1",
				Functionaries: []Functionary{
					{Type: "PublicKey", PublicKeyID: keyIDs[0]},
				},
				Attestations: []Attestation{
					{Type: "dummy-prods"},
					{Type: "dummy-mats"},
				},
			},
			statements: []source.CollectionVerificationResult{
				{
					Verifiers: []cryptoutil.Verifier{verifiers[1]},
					CollectionEnvelope: source.CollectionEnvelope{
						Statement: intoto.Statement{PredicateType: attestation.CollectionType},
					},
				},
			},
			expectedResults: []source.CollectionVerificationResult{
				{
					Warnings: []string{fmt.Sprintf("failed to validate functionary of KeyID %s in step step1: verifier with ID %s is not a public key verifier or a x509 verifier", keyIDs[0], keyIDs[1])},
				},
			},
		},
	}

	for _, testCase := range testCases {
		fmt.Println("running test case: ", testCase.name)
		result := testCase.step.checkFunctionaries(testCase.statements, testCase.trustBundles)
		resultCheckFields := []source.CollectionVerificationResult{}
		for _, r := range result.Passed {
			o := source.CollectionVerificationResult{
				Errors:             r.Errors,
				Warnings:           r.Warnings,
				ValidFunctionaries: r.ValidFunctionaries,
			}
			resultCheckFields = append(resultCheckFields, o)
		}

		for _, r := range result.Rejected {
			o := source.CollectionVerificationResult{
				Errors:             r.Collection.Errors,
				Warnings:           r.Collection.Warnings,
				ValidFunctionaries: r.Collection.ValidFunctionaries,
			}
			resultCheckFields = append(resultCheckFields, o)
		}

		assert.Equal(t, testCase.expectedResults, resultCheckFields)
	}
}

// A single distinct collection that matches on every search-depth iteration must be counted once,
// not once per iteration.
func TestVerifyDeduplicatesCollectionsAcrossDepth(t *testing.T) {
	_, verifier, pubKeyPem, err := createTestKey()
	require.NoError(t, err)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)

	pol := Policy{
		Expires:    metav1.NewTime(time.Now().Add(time.Hour)),
		PublicKeys: map[string]PublicKey{keyID: {KeyID: keyID, Key: pubKeyPem}},
		Steps: map[string]Step{
			"step1": {Name: "step1",
				Functionaries: []Functionary{{Type: "PublicKey", PublicKeyID: keyID}},
				Attestations:  []Attestation{{Type: commandrun.Type}}},
		},
	}

	cr := commandrun.New()
	cr.Cmd = []string{"go", "build"}
	coll := attestation.NewCollection("step1", []attestation.CompletedAttestor{{Attestor: cr, StartTime: time.Now(), EndTime: time.Now()}})
	cjson, err := json.Marshal(&coll)
	require.NoError(t, err)
	stmt, err := intoto.NewStatement(attestation.CollectionType, cjson, map[string]cryptoutil.DigestSet{"x": {cryptoutil.DigestValue{Hash: crypto.SHA256}: "x"}})
	require.NoError(t, err)

	one := source.CollectionVerificationResult{
		Verifiers:          []cryptoutil.Verifier{verifier},
		CollectionEnvelope: source.CollectionEnvelope{Statement: stmt, Collection: coll, Reference: "1"},
	}

	_, results, err := pol.Verify(context.Background(),
		WithSubjectDigests([]string{"x"}),
		WithSearchDepth(3),
		WithVerifiedSource(newDummyVerifiedSourcer([]source.CollectionVerificationResult{one})),
	)
	require.NoError(t, err)

	require.Equal(t, 1, len(results["step1"].Passed),
		"the same collection was merged once per depth iteration instead of being de-duplicated")
}

// A policy that defines no steps imposes no requirements and must not pass verification.
func TestVerifyFailsPolicyWithNoSteps(t *testing.T) {
	pol := Policy{
		Expires: metav1.NewTime(time.Now().Add(1 * time.Hour)),
		Steps:   map[string]Step{},
	}

	pass, _, err := pol.Verify(
		context.Background(),
		WithSubjectDigests([]string{"any-subject"}),
		WithVerifiedSource(newDummyVerifiedSourcer(nil)),
	)
	require.NoError(t, err)
	require.False(t, pass, "a policy that defines no steps proves nothing and must not pass verification")
}

// An artifactsFrom edge whose downstream materials share no path with the upstream artifacts must be
// rejected rather than passing vacuously.
func TestCompareArtifactsRejectsZeroOverlap(t *testing.T) {
	sha256 := cryptoutil.DigestValue{Hash: crypto.SHA256}

	upstreamArtifacts := map[string]cryptoutil.DigestSet{
		"bin/app": {sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	}
	// Downstream materials share no path with the upstream artifacts: nothing flowed.
	downstreamMaterials := map[string]cryptoutil.DigestSet{
		"src/unrelated.go": {sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	}

	// A genuine overlap with a mismatching digest is rejected.
	mismatch := map[string]cryptoutil.DigestSet{
		"bin/app": {sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
	}
	require.Error(t, compareArtifacts(mismatch, upstreamArtifacts),
		"a present artifact with a wrong digest must be rejected")

	require.Error(t, compareArtifacts(downstreamMaterials, upstreamArtifacts),
		"an artifactsFrom edge with no genuine artifact flow must not pass vacuously")
}

type recordedSearch struct {
	stepName string
	digests  []string
}

type subjectFilteringVerifiedSourcer struct {
	verifiedCollections []source.CollectionVerificationResult
	seenSearches        []recordedSearch
}

func (s *subjectFilteringVerifiedSourcer) Search(_ context.Context, collectionName string, subjectDigests, _ []string) ([]source.CollectionVerificationResult, error) {
	copied := append([]string(nil), subjectDigests...)
	s.seenSearches = append(s.seenSearches, recordedSearch{stepName: collectionName, digests: copied})
	wanted := make(map[string]struct{}, len(subjectDigests))
	for _, d := range subjectDigests {
		wanted[d] = struct{}{}
	}
	var matches []source.CollectionVerificationResult
	for _, coll := range s.verifiedCollections {
		if coll.Collection.Name != collectionName {
			continue
		}
		matched := false
		for _, subj := range coll.Statement.Subject {
			for _, digest := range subj.Digest {
				if _, ok := wanted[digest]; ok {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if matched {
			matches = append(matches, coll)
		}
	}
	return matches, nil
}

func TestVerifyArtifactsFromWithoutBackRefs(t *testing.T) {
	_, verifier, pubKeyBytes, err := createTestKey()
	require.NoError(t, err)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)

	p := Policy{
		Expires: metav1.Time{Time: time.Now().Add(1 * time.Hour)},
		PublicKeys: map[string]PublicKey{
			keyID: {
				KeyID: keyID,
				Key:   pubKeyBytes,
			},
		},
		Steps: map[string]Step{
			"step1": {
				Name: "step1",
				Functionaries: []Functionary{
					{
						Type:        "PublicKey",
						PublicKeyID: keyID,
					},
				},
				Attestations: []Attestation{
					{Type: "dummy-prods"},
				},
			},
			"step2": {
				Name:          "step2",
				ArtifactsFrom: []string{"step1"},
				Functionaries: []Functionary{
					{
						Type:        "PublicKey",
						PublicKeyID: keyID,
					},
				},
				Attestations: []Attestation{
					{Type: "dummy-mats"},
					{Type: "dummy-prods"},
				},
			},
		},
	}

	step1Sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	step2Sha := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	sha256Key := cryptoutil.DigestValue{Hash: crypto.SHA256}

	step1Prods := map[string]attestation.Product{
		"intermediate.txt": {Digest: cryptoutil.DigestSet{sha256Key: step1Sha}, MimeType: "text/plain"},
	}
	step2Mats := map[string]cryptoutil.DigestSet{
		"intermediate.txt": {sha256Key: step1Sha},
	}
	step2Prods := map[string]attestation.Product{
		"final.bin": {Digest: cryptoutil.DigestSet{sha256Key: step2Sha}, MimeType: "application/octet-stream"},
	}

	step1Collection := attestation.NewCollection("step1", []attestation.CompletedAttestor{
		{
			Attestor:  DummyProducer{step1Prods},
			StartTime: time.Now().Add(-2 * time.Minute),
			EndTime:   time.Now().Add(-1 * time.Minute),
		},
	})
	step2Collection := attestation.NewCollection("step2", []attestation.CompletedAttestor{
		{
			Attestor:  DummyMaterialer{step2Mats},
			StartTime: time.Now().Add(-1 * time.Minute),
			EndTime:   time.Now(),
		},
		{
			Attestor:  DummyProducer{step2Prods},
			StartTime: time.Now().Add(-1 * time.Minute),
			EndTime:   time.Now(),
		},
	})

	step1JSON, err := json.Marshal(step1Collection)
	require.NoError(t, err)
	step2JSON, err := json.Marshal(step2Collection)
	require.NoError(t, err)

	stmt1, err := intoto.NewStatement(attestation.CollectionType, step1JSON, map[string]cryptoutil.DigestSet{
		"intermediate.txt": {sha256Key: step1Sha},
	})
	require.NoError(t, err)
	stmt2, err := intoto.NewStatement(attestation.CollectionType, step2JSON, map[string]cryptoutil.DigestSet{
		"final.bin": {sha256Key: step2Sha},
	})
	require.NoError(t, err)

	// Verify starting only from the final artifact digest when neither step produces BackRefs.
	pass, results, err := p.Verify(
		context.Background(),
		WithSubjectDigests([]string{step2Sha}),
		WithVerifiedSource(&subjectFilteringVerifiedSourcer{
			verifiedCollections: []source.CollectionVerificationResult{
				{
					Verifiers: []cryptoutil.Verifier{verifier},
					CollectionEnvelope: source.CollectionEnvelope{
						Statement:  stmt1,
						Collection: step1Collection,
						Reference:  "step1-ref",
					},
				},
				{
					Verifiers: []cryptoutil.Verifier{verifier},
					CollectionEnvelope: source.CollectionEnvelope{
						Statement:  stmt2,
						Collection: step2Collection,
						Reference:  "step2-ref",
					},
				},
			},
		}),
	)
	require.NoError(t, err)
	require.True(t, pass, "expected artifactsFrom chain without backrefs to pass, got results: %+v", results)
	require.Len(t, results["step1"].Passed, 1)
	require.Len(t, results["step2"].Passed, 1)
}

func TestVerifyArtifactsFromThreeStepChainAndDeduplication(t *testing.T) {
	_, verifier, pubKeyBytes, err := createTestKey()
	require.NoError(t, err)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)

	makeStep := func(name string, artifactsFrom []string, attTypes ...string) Step {
		atts := make([]Attestation, 0, len(attTypes))
		for _, typ := range attTypes {
			atts = append(atts, Attestation{Type: typ})
		}
		return Step{
			Name:          name,
			ArtifactsFrom: artifactsFrom,
			Functionaries: []Functionary{{Type: "PublicKey", PublicKeyID: keyID}},
			Attestations:  atts,
		}
	}

	p := Policy{
		Expires:    metav1.Time{Time: time.Now().Add(1 * time.Hour)},
		PublicKeys: map[string]PublicKey{keyID: {KeyID: keyID, Key: pubKeyBytes}},
		Steps: map[string]Step{
			"step1": makeStep("step1", nil, "dummy-mats", "dummy-prods"),
			"step2": makeStep("step2", []string{"step1"}, "dummy-mats", "dummy-prods"),
			"step3": makeStep("step3", []string{"step2"}, "dummy-mats", "dummy-prods"),
		},
	}

	sha256Key := cryptoutil.DigestValue{Hash: crypto.SHA256}
	rawInputSha := "0000000000000000000000000000000000000000000000000000000000000000"
	step1Sha := "1111111111111111111111111111111111111111111111111111111111111111"
	step2Sha := "2222222222222222222222222222222222222222222222222222222222222222"
	step3Sha := "3333333333333333333333333333333333333333333333333333333333333333"

	makeResult := func(stepName, matPath, matSha, prodPath, prodSha string) source.CollectionVerificationResult {
		coll := attestation.NewCollection(stepName, []attestation.CompletedAttestor{
			{
				Attestor:  DummyMaterialer{map[string]cryptoutil.DigestSet{matPath: {sha256Key: matSha}}},
				StartTime: time.Now().Add(-1 * time.Minute),
				EndTime:   time.Now(),
			},
			{
				Attestor:  DummyProducer{map[string]attestation.Product{prodPath: {Digest: cryptoutil.DigestSet{sha256Key: prodSha}, MimeType: "text/plain"}}},
				StartTime: time.Now().Add(-1 * time.Minute),
				EndTime:   time.Now(),
			},
		})
		raw, err := json.Marshal(coll)
		require.NoError(t, err)
		stmt, err := intoto.NewStatement(attestation.CollectionType, raw, map[string]cryptoutil.DigestSet{
			prodPath: {sha256Key: prodSha},
		})
		require.NoError(t, err)
		return source.CollectionVerificationResult{
			Verifiers: []cryptoutil.Verifier{verifier},
			CollectionEnvelope: source.CollectionEnvelope{
				Statement:  stmt,
				Collection: coll,
				Reference:  stepName + "-ref",
			},
		}
	}

	sourcer := &subjectFilteringVerifiedSourcer{
		verifiedCollections: []source.CollectionVerificationResult{
			makeResult("step1", "raw.txt", rawInputSha, "art1.txt", step1Sha),
			makeResult("step2", "art1.txt", step1Sha, "art2.txt", step2Sha),
			makeResult("step3", "art2.txt", step2Sha, "art3.txt", step3Sha),
		},
	}

	callerDigests := make([]string, 1, 4)
	callerDigests[0] = step3Sha

	pass, results, err := p.Verify(
		context.Background(),
		WithSubjectDigests(callerDigests),
		WithVerifiedSource(sourcer),
	)
	require.NoError(t, err)
	require.True(t, pass, "expected 3-step artifactsFrom chain without backrefs to pass, got: %+v", results)
	require.Len(t, results["step1"].Passed, 1)
	require.Len(t, results["step2"].Passed, 1)
	require.Len(t, results["step3"].Passed, 1)

	// Caller's slice must remain untouched.
	require.Equal(t, []string{step3Sha}, callerDigests)

	// No search call should contain duplicate or empty subject digests, step1's raw input material,
	// or step3's materials leaked into unrelated steps (step1 should not receive step2Sha).
	for _, search := range sourcer.seenSearches {
		seen := make(map[string]struct{}, len(search.digests))
		for _, d := range search.digests {
			require.NotEmpty(t, d, "empty subject digest passed to Search")
			require.NotContains(t, seen, d, "duplicate subject digest passed to Search")
			seen[d] = struct{}{}
			require.NotEqual(t, rawInputSha, d, "step without ArtifactsFrom should not expand subjectDigests with its materials")
			if search.stepName == "step1" {
				require.NotEqual(t, step2Sha, d, "step3 materials should only target step2, not step1")
			}
		}
	}
}

func TestVerifyArtifactsFromWithoutBackRefsRejectsMismatch(t *testing.T) {
	_, verifier, pubKeyBytes, err := createTestKey()
	require.NoError(t, err)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)

	p := Policy{
		Expires:    metav1.Time{Time: time.Now().Add(1 * time.Hour)},
		PublicKeys: map[string]PublicKey{keyID: {KeyID: keyID, Key: pubKeyBytes}},
		Steps: map[string]Step{
			"step1": {
				Name:          "step1",
				Functionaries: []Functionary{{Type: "PublicKey", PublicKeyID: keyID}},
				Attestations:  []Attestation{{Type: "dummy-prods"}},
			},
			"step2": {
				Name:          "step2",
				ArtifactsFrom: []string{"step1"},
				Functionaries: []Functionary{{Type: "PublicKey", PublicKeyID: keyID}},
				Attestations:  []Attestation{{Type: "dummy-mats"}, {Type: "dummy-prods"}},
			},
		},
	}

	sha256Key := cryptoutil.DigestValue{Hash: crypto.SHA256}
	step1Sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tamperedSha := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	step2Sha := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	step1Coll := attestation.NewCollection("step1", []attestation.CompletedAttestor{
		{
			Attestor:  DummyProducer{map[string]attestation.Product{"intermediate.txt": {Digest: cryptoutil.DigestSet{sha256Key: step1Sha}, MimeType: "text/plain"}}},
			StartTime: time.Now().Add(-2 * time.Minute),
			EndTime:   time.Now().Add(-1 * time.Minute),
		},
	})
	step2Coll := attestation.NewCollection("step2", []attestation.CompletedAttestor{
		{
			Attestor:  DummyMaterialer{map[string]cryptoutil.DigestSet{"intermediate.txt": {sha256Key: tamperedSha}}},
			StartTime: time.Now().Add(-1 * time.Minute),
			EndTime:   time.Now(),
		},
		{
			Attestor:  DummyProducer{map[string]attestation.Product{"final.bin": {Digest: cryptoutil.DigestSet{sha256Key: step2Sha}, MimeType: "application/octet-stream"}}},
			StartTime: time.Now().Add(-1 * time.Minute),
			EndTime:   time.Now(),
		},
	})

	step1JSON, err := json.Marshal(step1Coll)
	require.NoError(t, err)
	step2JSON, err := json.Marshal(step2Coll)
	require.NoError(t, err)
	stmt1, err := intoto.NewStatement(attestation.CollectionType, step1JSON, map[string]cryptoutil.DigestSet{"intermediate.txt": {sha256Key: step1Sha}})
	require.NoError(t, err)
	stmt2, err := intoto.NewStatement(attestation.CollectionType, step2JSON, map[string]cryptoutil.DigestSet{"final.bin": {sha256Key: step2Sha}})
	require.NoError(t, err)

	pass, _, err := p.Verify(
		context.Background(),
		WithSubjectDigests([]string{step2Sha}),
		WithVerifiedSource(&subjectFilteringVerifiedSourcer{
			verifiedCollections: []source.CollectionVerificationResult{
				{
					Verifiers: []cryptoutil.Verifier{verifier},
					CollectionEnvelope: source.CollectionEnvelope{
						Statement:  stmt1,
						Collection: step1Coll,
						Reference:  "step1-ref",
					},
				},
				{
					Verifiers: []cryptoutil.Verifier{verifier},
					CollectionEnvelope: source.CollectionEnvelope{
						Statement:  stmt2,
						Collection: step2Coll,
						Reference:  "step2-ref",
					},
				},
			},
		}),
	)
	require.NoError(t, err)
	require.False(t, pass, "mismatched material digest must still fail verification")
}

func TestVerifyRejectsAllEmptySubjectDigestsAndDeduplicatesInitial(t *testing.T) {
	_, verifier, pubKeyBytes, err := createTestKey()
	require.NoError(t, err)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)

	p := Policy{
		Expires:    metav1.Time{Time: time.Now().Add(1 * time.Hour)},
		PublicKeys: map[string]PublicKey{keyID: {KeyID: keyID, Key: pubKeyBytes}},
		Steps: map[string]Step{
			"step1": {
				Name:          "step1",
				Functionaries: []Functionary{{Type: "PublicKey", PublicKeyID: keyID}},
				Attestations:  []Attestation{{Type: "dummy-prods"}},
			},
		},
	}

	pass, _, err := p.Verify(
		context.Background(),
		WithSubjectDigests([]string{"", ""}),
		WithVerifiedSource(&subjectFilteringVerifiedSourcer{}),
	)
	require.Error(t, err)
	require.False(t, pass)

	sha256Key := cryptoutil.DigestValue{Hash: crypto.SHA256}
	step1Sha := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	coll := attestation.NewCollection("step1", []attestation.CompletedAttestor{
		{
			Attestor:  DummyProducer{map[string]attestation.Product{"out.bin": {Digest: cryptoutil.DigestSet{sha256Key: step1Sha}, MimeType: "application/octet-stream"}}},
			StartTime: time.Now().Add(-1 * time.Minute),
			EndTime:   time.Now(),
		},
	})
	raw, err := json.Marshal(coll)
	require.NoError(t, err)
	stmt, err := intoto.NewStatement(attestation.CollectionType, raw, map[string]cryptoutil.DigestSet{"out.bin": {sha256Key: step1Sha}})
	require.NoError(t, err)

	sourcer := &subjectFilteringVerifiedSourcer{
		verifiedCollections: []source.CollectionVerificationResult{
			{
				Verifiers: []cryptoutil.Verifier{verifier},
				CollectionEnvelope: source.CollectionEnvelope{
					Statement:  stmt,
					Collection: coll,
					Reference:  "step1-ref",
				},
			},
		},
	}

	pass, _, err = p.Verify(
		context.Background(),
		WithSubjectDigests([]string{"", step1Sha, step1Sha, ""}),
		WithVerifiedSource(sourcer),
	)
	require.NoError(t, err)
	require.True(t, pass)
	require.NotEmpty(t, sourcer.seenSearches)
	for _, search := range sourcer.seenSearches {
		require.Equal(t, []string{step1Sha}, search.digests)
	}
}

func TestVerifyArtifactsFromMultipleParentsWithoutBackRefs(t *testing.T) {
	_, verifier, pubKeyBytes, err := createTestKey()
	require.NoError(t, err)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)

	p := Policy{
		Expires:    metav1.Time{Time: time.Now().Add(1 * time.Hour)},
		PublicKeys: map[string]PublicKey{keyID: {KeyID: keyID, Key: pubKeyBytes}},
		Steps: map[string]Step{
			"build-a": {
				Name:          "build-a",
				Functionaries: []Functionary{{Type: "PublicKey", PublicKeyID: keyID}},
				Attestations:  []Attestation{{Type: "dummy-prods"}},
			},
			"build-b": {
				Name:          "build-b",
				Functionaries: []Functionary{{Type: "PublicKey", PublicKeyID: keyID}},
				Attestations:  []Attestation{{Type: "dummy-prods"}},
			},
			"package": {
				Name:          "package",
				ArtifactsFrom: []string{"build-a", "build-b"},
				Functionaries: []Functionary{{Type: "PublicKey", PublicKeyID: keyID}},
				Attestations:  []Attestation{{Type: "dummy-mats"}, {Type: "dummy-prods"}},
			},
		},
	}

	sha256Key := cryptoutil.DigestValue{Hash: crypto.SHA256}
	shaA := "111111111111111111111111111111111111111111111111111111111111111a"
	shaB := "222222222222222222222222222222222222222222222222222222222222222b"
	shaPkg := "333333333333333333333333333333333333333333333333333333333333333c"

	makeProdResult := func(stepName, path, sha string) source.CollectionVerificationResult {
		coll := attestation.NewCollection(stepName, []attestation.CompletedAttestor{
			{
				Attestor:  DummyProducer{map[string]attestation.Product{path: {Digest: cryptoutil.DigestSet{sha256Key: sha}, MimeType: "application/octet-stream"}}},
				StartTime: time.Now().Add(-2 * time.Minute),
				EndTime:   time.Now().Add(-1 * time.Minute),
			},
		})
		raw, err := json.Marshal(coll)
		require.NoError(t, err)
		stmt, err := intoto.NewStatement(attestation.CollectionType, raw, map[string]cryptoutil.DigestSet{path: {sha256Key: sha}})
		require.NoError(t, err)
		return source.CollectionVerificationResult{
			Verifiers:          []cryptoutil.Verifier{verifier},
			CollectionEnvelope: source.CollectionEnvelope{Statement: stmt, Collection: coll, Reference: stepName + "-ref"},
		}
	}

	pkgColl := attestation.NewCollection("package", []attestation.CompletedAttestor{
		{
			Attestor: DummyMaterialer{map[string]cryptoutil.DigestSet{
				"a.bin": {sha256Key: shaA},
				"b.bin": {sha256Key: shaB},
			}},
			StartTime: time.Now().Add(-1 * time.Minute),
			EndTime:   time.Now(),
		},
		{
			Attestor:  DummyProducer{map[string]attestation.Product{"bundle.tar": {Digest: cryptoutil.DigestSet{sha256Key: shaPkg}, MimeType: "application/x-tar"}}},
			StartTime: time.Now().Add(-1 * time.Minute),
			EndTime:   time.Now(),
		},
	})
	pkgRaw, err := json.Marshal(pkgColl)
	require.NoError(t, err)
	pkgStmt, err := intoto.NewStatement(attestation.CollectionType, pkgRaw, map[string]cryptoutil.DigestSet{"bundle.tar": {sha256Key: shaPkg}})
	require.NoError(t, err)

	pass, results, err := p.Verify(
		context.Background(),
		WithSubjectDigests([]string{shaPkg}),
		WithVerifiedSource(&subjectFilteringVerifiedSourcer{
			verifiedCollections: []source.CollectionVerificationResult{
				makeProdResult("build-a", "a.bin", shaA),
				makeProdResult("build-b", "b.bin", shaB),
				{
					Verifiers:          []cryptoutil.Verifier{verifier},
					CollectionEnvelope: source.CollectionEnvelope{Statement: pkgStmt, Collection: pkgColl, Reference: "package-ref"},
				},
			},
		}),
	)
	require.NoError(t, err)
	require.True(t, pass, "expected fan-in artifactsFrom policy without backrefs to pass, got: %+v", results)
	require.Len(t, results["build-a"].Passed, 1)
	require.Len(t, results["build-b"].Passed, 1)
	require.Len(t, results["package"].Passed, 1)
}
