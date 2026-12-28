// Copyright 2026 Synadia Communications, Inc
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package callout

import (
	"errors"
	"testing"

	"github.com/aricart/nst.go"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

func TestValidateUser(t *testing.T) {
	const badPerm = "cannot start or end with a `.`"
	for _, alg := range []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44} {
		t.Run(alg.String(), func(t *testing.T) {
			akp, err := nkeys.CreateAccount(alg)
			require.NoError(t, err)
			apk, err := akp.PublicKey()
			require.NoError(t, err)
			ukp, err := nkeys.CreateUser(nkeys.AlgEd25519)
			require.NoError(t, err)
			upk, err := ukp.PublicKey()
			require.NoError(t, err)

			encode := func(bad bool) string {
				uc := jwt.NewUserClaims(upk)
				if bad {
					uc.Pub.Allow.Add(".bad.")
				}
				token, err := uc.Encode(akp)
				require.NoError(t, err)
				return token
			}
			resolver := func(id string) (string, bool) {
				aid, err := akp.ID()
				if err != nil || id != aid {
					return "", false
				}
				return apk, true
			}
			svc := func(opts ...Option) *AuthorizationService {
				o, err := processOptions(append(opts, Authorizer(func(*jwt.AuthorizationRequest) (string, error) { return "", nil }), Logger(nst.NewNilLogger()))...)
				require.NoError(t, err)
				return &AuthorizationService{opts: o}
			}

			// a resolver verifies any algorithm
			c := svc(IssuerKeyResolver(resolver))
			require.NoError(t, c.validateUser(encode(false)))
			err = c.validateUser(encode(true))
			require.ErrorContains(t, err, badPerm)
			require.False(t, errors.Is(err, ErrUnverifiedUser))

			// so does the response signer key
			c = svc(ResponseSignerKey(akp))
			err = c.validateUser(encode(true))
			require.ErrorContains(t, err, badPerm)
			require.False(t, errors.Is(err, ErrUnverifiedUser))

			// without a key, ed25519 verifies itself while post-quantum claims
			// are validated but reported as not verified
			c = svc()
			require.NoError(t, c.validateUser(encode(false)))
			err = c.validateUser(encode(true))
			require.ErrorContains(t, err, badPerm)
			require.Equal(t, alg.IsPostQuantum(), errors.Is(err, ErrUnverifiedUser))

			// a post-quantum issuer's resolved key must be its own; ed25519
			// verifies with the key in its issuer id and ignores the resolver
			other, err := nkeys.CreateAccount(alg)
			require.NoError(t, err)
			opk, err := other.PublicKey()
			require.NoError(t, err)
			c = svc(IssuerKeyResolver(func(string) (string, bool) { return opk, true }))
			if alg.IsPostQuantum() {
				require.Error(t, c.validateUser(encode(false)))
			} else {
				require.NoError(t, c.validateUser(encode(false)))
			}
		})
	}
}
