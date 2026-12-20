// Copyright 2022 The Witness Contributors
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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
)

var (
	ErrClientNotConfigured = errors.New("archivista client is not configured")
	ErrURLNotConfigured    = errors.New("archivista URL is not configured")
)

type Client struct {
	url     string
	headers http.Header
}

type Option func(*Client)

func WithHeaders(h http.Header) Option {
	return func(c *Client) {
		if h != nil {
			c.headers = h
		}
	}
}

func New(url string, opts ...Option) *Client {
	c := &Client{
		url: url,
	}

	for _, opt := range opts {
		if opt == nil {
			continue
		}

		opt(c)
	}

	return c
}

// do sends a JSON request to path on the Archivista server and decodes the
// JSON response into out. A non-200 response is returned as an error carrying
// the response body.
func (c *Client) do(ctx context.Context, method string, path string, body any, out any) error {
	reqURL, err := url.JoinPath(c.url, path)
	if err != nil {
		return err
	}

	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}

		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, reqURL, reqBody)
	if err != nil {
		return err
	}

	if c.headers != nil {
		req.Header = c.headers.Clone()
	}

	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}

	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	if resp.StatusCode != http.StatusOK {
		return errors.New(string(respBody))
	}

	return json.Unmarshal(respBody, out)
}

func (c *Client) validate() error {
	if c == nil {
		return ErrClientNotConfigured
	}

	if c.url == "" {
		return ErrURLNotConfigured
	}

	return nil
}
