/*
Copyright 2026 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package vault

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestVaultToken(t *testing.T) {
	tests := map[string]struct {
		body      string
		nilSecret bool
		wantToken string
		wantLease time.Duration
		wantShare bool
		wantErr   string
	}{
		"auth lease is the token ttl": {
			body:      `{"auth":{"client_token":"hvs.token","lease_duration":3600}}`,
			wantToken: "hvs.token",
			wantLease: time.Hour,
			wantShare: true,
		},
		"a zero auth lease is not cached later": {
			body:      `{"auth":{"client_token":"hvs.token","lease_duration":0}}`,
			wantToken: "hvs.token",
			wantShare: true,
		},
		"a negative auth lease is ignored": {
			body:      `{"auth":{"client_token":"hvs.token","lease_duration":-1}}`,
			wantToken: "hvs.token",
			wantShare: true,
		},
		"num_uses zero is unlimited": {
			body:      `{"auth":{"client_token":"hvs.token","lease_duration":3600,"num_uses":0}}`,
			wantToken: "hvs.token",
			wantLease: time.Hour,
			wantShare: true,
		},
		"a use-limited token is not given a cacheable lease": {
			body:      `{"auth":{"client_token":"hvs.token","lease_duration":3600,"num_uses":1}}`,
			wantToken: "hvs.token",
		},
		"top-level lease_duration is not the token ttl": {
			body:      `{"lease_duration":60,"data":{"id":"legacy-token"}}`,
			wantToken: "legacy-token",
			wantShare: true,
		},
		"no token": {
			body:      `{"auth":{}}`,
			wantShare: true,
		},
		"nil secret": {
			nilSecret: true,
			wantShare: true,
		},
		"token in the wrong format": {
			body:    `{"data":{"id":1}}`,
			wantErr: "token found but in the wrong format",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var login *vaultLogin
			if !test.nilSecret {
				login = &vaultLogin{}
				require.NoError(t, json.Unmarshal([]byte(test.body), login))
			}

			token, lease, share, err := vaultToken(login)
			if test.wantErr != "" {
				require.ErrorContains(t, err, test.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.wantToken, token)
			require.Equal(t, test.wantLease, lease)
			require.Equal(t, test.wantShare, share)
		})
	}
}
