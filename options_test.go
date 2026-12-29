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

	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

// the response signer issuer is stored as the account's ID, whether it is
// given as the ID, the public key or the seed
func TestResponseSignerIssuerKeys(t *testing.T) {
	for _, p := range keyProfiles {
		t.Run(p.name, func(t *testing.T) {
			akp, err := nkeys.CreateAccount(p.alg)
			require.NoError(t, err)
			id, err := akp.ID()
			require.NoError(t, err)
			pub, err := akp.PublicKey()
			require.NoError(t, err)
			seed, err := akp.Seed()
			require.NoError(t, err)

			for name, key := range map[string]string{"id": id, "public": pub, "seed": string(seed)} {
				var o Options
				require.NoError(t, ResponseSignerIssuer(key)(&o), name)
				require.Equal(t, id, o.ResponseSignerIssuer, name)
			}

			ukp, err := nkeys.CreateUser(p.alg)
			require.NoError(t, err)
			uid, err := ukp.ID()
			require.NoError(t, err)
			okp, err := nkeys.CreateOperator(p.alg)
			require.NoError(t, err)
			oid, err := okp.ID()
			require.NoError(t, err)
			for name, key := range map[string]string{"user": uid, "operator": oid, "garbage": "A" + id[2:], "empty": ""} {
				var o Options
				err := ResponseSignerIssuer(key)(&o)
				require.ErrorIs(t, err, ErrBadCalloutOption, name)
				require.Empty(t, o.ResponseSignerIssuer, name)
			}
		})
	}
}

// the response signer key must be an account key that can sign
func TestResponseSignerKeyKeys(t *testing.T) {
	for _, p := range keyProfiles {
		t.Run(p.name, func(t *testing.T) {
			akp, err := nkeys.CreateAccount(p.alg)
			require.NoError(t, err)
			var o Options
			require.NoError(t, ResponseSignerKey(akp)(&o))
			require.Equal(t, akp, o.ResponseSignerKey)

			apub, err := akp.PublicKey()
			require.NoError(t, err)
			pubOnly, err := nkeys.FromPublicKey(apub)
			require.NoError(t, err)
			ukp, err := nkeys.CreateUser(p.alg)
			require.NoError(t, err)
			for name, kp := range map[string]nkeys.KeyPair{"public only": pubOnly, "user": ukp} {
				var o Options
				require.ErrorIs(t, ResponseSignerKey(kp)(&o), ErrBadCalloutOption, name)
				require.Nil(t, o.ResponseSignerKey, name)
			}
		})
	}
}

// the encryption key must be a curve key that can decrypt
func TestEncryptionKeyKeys(t *testing.T) {
	for _, p := range keyProfiles {
		t.Run(p.name, func(t *testing.T) {
			xkp, err := nkeys.CreateCurveKeys(p.xalg)
			require.NoError(t, err)
			var o Options
			require.NoError(t, EncryptionKey(xkp)(&o))
			require.Equal(t, xkp, o.EncryptionKey)

			xpub, err := xkp.PublicKey()
			require.NoError(t, err)
			pubOnly, err := nkeys.FromPublicKey(xpub)
			require.NoError(t, err)
			akp, err := nkeys.CreateAccount(p.alg)
			require.NoError(t, err)
			for name, kp := range map[string]nkeys.KeyPair{"public only": pubOnly, "account": akp} {
				var o Options
				require.ErrorIs(t, EncryptionKey(kp)(&o), ErrBadCalloutOption, name)
				require.Nil(t, o.EncryptionKey, name)
			}
		})
	}
}
