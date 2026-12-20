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

package archivista

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/in-toto/go-witness/dsse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newServer starts a fake Archivista that checks the request path, method and the custom header,
// then replies with status and body. Checks inside the handler use assert, not require, because
// they run on the server's goroutine.
func newServer(t *testing.T, method, path string, status int, body string, onBody func([]byte)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, method, r.Method)
		assert.Equal(t, path, r.URL.Path)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		assert.Equal(t, "Bearer token", r.Header.Get("Authorization"))
		if onBody != nil {
			b, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			onBody(b)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestClient(url string) *Client {
	return New(url, WithHeaders(http.Header{"Authorization": []string{"Bearer token"}}))
}

func TestStore(t *testing.T) {
	env := dsse.Envelope{Payload: []byte(`{"a":1}`), PayloadType: "application/vnd.in-toto+json"}
	srv := newServer(t, http.MethodPost, "/upload", http.StatusOK, `{"gitoid":"abc123"}`, func(b []byte) {
		got := dsse.Envelope{}
		assert.NoError(t, json.Unmarshal(b, &got))
		assert.Equal(t, env, got)
	})

	gitoid, err := newTestClient(srv.URL).Store(context.Background(), env)
	require.NoError(t, err)
	require.Equal(t, "abc123", gitoid)
}

func TestDownload(t *testing.T) {
	want := dsse.Envelope{Payload: []byte(`{"a":1}`), PayloadType: "application/vnd.in-toto+json"}
	b, err := json.Marshal(want)
	require.NoError(t, err)
	srv := newServer(t, http.MethodGet, "/download/abc123", http.StatusOK, string(b), nil)

	got, err := newTestClient(srv.URL).Download(context.Background(), "abc123")
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestSearchGitoids(t *testing.T) {
	vars := SearchGitoidVariables{SubjectDigests: []string{"d1"}, CollectionName: "build", Attestations: []string{"a"}, ExcludeGitoids: []string{}}
	srv := newServer(t, http.MethodPost, "/query", http.StatusOK,
		`{"data":{"dsses":{"edges":[{"node":{"gitoidSha256":"g1"}},{"node":{"gitoidSha256":"g2"}}]}}}`,
		func(b []byte) {
			req := struct {
				Query     string                `json:"query"`
				Variables SearchGitoidVariables `json:"variables"`
			}{}
			assert.NoError(t, json.Unmarshal(b, &req))
			assert.Contains(t, req.Query, "dsses(")
			assert.Equal(t, vars, req.Variables)
		})

	gitoids, err := newTestClient(srv.URL).SearchGitoids(context.Background(), vars)
	require.NoError(t, err)
	require.Equal(t, []string{"g1", "g2"}, gitoids)
}

func TestSearchGitoidsGraphQLError(t *testing.T) {
	srv := newServer(t, http.MethodPost, "/query", http.StatusOK, `{"errors":[{"message":"bad query"}]}`, nil)

	_, err := newTestClient(srv.URL).SearchGitoids(context.Background(), SearchGitoidVariables{})
	require.ErrorContains(t, err, "bad query")
}

func TestNon200ReturnsBody(t *testing.T) {
	srv := newServer(t, http.MethodGet, "/download/missing", http.StatusNotFound, "not found", nil)

	_, err := newTestClient(srv.URL).Download(context.Background(), "missing")
	require.EqualError(t, err, "not found")
}

// A base URL with a path prefix (e.g. behind a reverse proxy) must keep that prefix.
func TestBaseURLWithPathPrefix(t *testing.T) {
	srv := newServer(t, http.MethodPost, "/archivista/upload", http.StatusOK, `{"gitoid":"abc"}`, nil)

	_, err := newTestClient(srv.URL+"/archivista/").Store(context.Background(), dsse.Envelope{})
	require.NoError(t, err)
}
