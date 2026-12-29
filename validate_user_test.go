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
	"testing"

	"github.com/aricart/nst.go"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

// claims are validated for any algorithm, without verifying the signature
func TestValidateUser(t *testing.T) {
	const badPerm = "cannot start or end with a `.`"
	for _, alg := range []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44} {
		t.Run(alg.String(), func(t *testing.T) {
			akp, err := nkeys.CreateAccount(alg)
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
			o, err := processOptions(Authorizer(func(*jwt.AuthorizationRequest) (string, error) { return "", nil }), Logger(nst.NewNilLogger()))
			require.NoError(t, err)
			c := &AuthorizationService{opts: o}

			require.NoError(t, c.validateUser(encode(false)))
			require.ErrorContains(t, c.validateUser(encode(true)), badPerm)

			// not a user jwt
			apk, err := akp.PublicKey()
			require.NoError(t, err)
			ac := jwt.NewAccountClaims(apk)
			token, err := ac.Encode(akp)
			require.NoError(t, err)
			require.ErrorContains(t, c.validateUser(token), "not user claim")

			// not a jwt
			require.Error(t, c.validateUser("not a jwt"))
		})
	}
}
