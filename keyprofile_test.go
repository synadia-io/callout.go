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
	"github.com/stretchr/testify/suite"
	authb "github.com/synadia-io/jwt-auth-builder.go"
)

// keyProfile selects the key algorithms an environment builds its entities
// with: alg for signing keys, xalg for encryption keys
type keyProfile struct {
	name string
	alg  nkeys.Alg
	xalg nkeys.Alg
}

var (
	classicProfile = keyProfile{name: "classic", alg: nkeys.AlgEd25519, xalg: nkeys.AlgX25519}
	pqProfile      = keyProfile{name: "pq", alg: nkeys.AlgMLDSA44, xalg: nkeys.AlgXWingMLDSA44}
	keyProfiles    = []keyProfile{classicProfile, pqProfile}
)

// runProfiles runs the callout suite on the environment newEnv builds, once
// for each key profile
func runProfiles[E CalloutEnv](t *testing.T, newEnv func(testing.TB, *nst.TestDir, keyProfile) E) {
	for _, p := range keyProfiles {
		t.Run(p.name, func(t *testing.T) {
			cs := NewCalloutSuite(t)
			cs.env = newEnv(t, cs.dir, p)
			suite.Run(t, cs)
		})
	}
}

// accountKeyResolver resolves the full public keys of an account's signing
// keys, which its jwt lists in full, so that callout can verify post-quantum
// user jwts they issue
func accountKeyResolver(t testing.TB, a authb.Account) jwt.KeyResolver {
	t.Helper()
	ut, err := jwt.ParseUnverified(a.JWT())
	require.NoError(t, err)
	ac, ok := ut.UnverifiedClaims().(*jwt.AccountClaims)
	require.True(t, ok)
	return ac.ResolveKey
}
