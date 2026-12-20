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
	"context"
	"net/http"

	"github.com/in-toto/go-witness/dsse"
)

func (c *Client) Download(ctx context.Context, gitoid string) (dsse.Envelope, error) {
	if err := c.validate(); err != nil {
		return dsse.Envelope{}, err
	}

	env := dsse.Envelope{}
	err := c.do(ctx, http.MethodGet, "download/"+gitoid, nil, &env)
	return env, err
}
