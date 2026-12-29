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
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/aricart/nst.go"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
	authb "github.com/synadia-io/jwt-auth-builder.go"
	"github.com/synadia-io/jwt-auth-builder.go/providers/nsc"
)

// a callout service issues users with both an Ed25519 and an ML-DSA signing
// key of one account, and signs its responses with a signing key of the other
// algorithm than its account's, through ResponseSignerKey and
// ResponseSignerIssuer. it runs for a post-quantum account, and for a classic
// one upgraded with post-quantum signing keys, which keeps its Ed25519 id. the
// operator is post-quantum, as a classical one can't sign an account listing
// post-quantum signing keys.
func TestMixedSigningKeys(t *testing.T) {
	for _, ap := range keyProfiles {
		t.Run(ap.name, func(t *testing.T) {
			testMixedSigningKeys(t, ap)
		})
	}
}

func testMixedSigningKeys(t *testing.T, ap keyProfile) {
	dir := nst.NewTestDir(t, os.TempDir(), "callout_mixed")
	defer dir.Cleanup()

	// keep the generated keys, so the service can sign with one
	keys := map[string]*authb.Key{}
	auth, err := authb.NewAuthWithOptions(
		nsc.NewNscProvider(
			fmt.Sprintf("%s/nsc/stores", dir),
			fmt.Sprintf("%s/nsc/keys", dir),
		),
		&authb.Options{
			Algorithm: &pqProfile.alg,
			KeysWithAlgFn: func(p nkeys.PrefixByte, alg nkeys.Alg) (*authb.Key, error) {
				k, err := authb.KeyForWithAlg(p, alg)
				if err == nil {
					keys[k.ID] = k
				}
				return k, err
			},
		},
	)
	require.NoError(t, err)
	o, err := auth.Operators().Add("O")
	require.NoError(t, err)
	sys, err := o.Accounts().Add("SYS")
	require.NoError(t, err)
	require.NoError(t, o.SetSystemAccount(sys))

	// the account users are placed in, with a signing key of each algorithm
	a, err := o.Accounts().Add("A", authb.AccountOptions{Algorithm: &ap.alg})
	require.NoError(t, err)
	require.Equal(t, ap.alg, nkeys.Algorithm(a.Subject()))
	signingKeys := map[string]string{}
	for _, p := range keyProfiles {
		signingKeys[p.name], err = a.ScopedSigningKeys().Add(authb.SigningKeyOptions{Algorithm: &p.alg})
		require.NoError(t, err)
		require.Equal(t, p.alg, nkeys.Algorithm(signingKeys[p.name]))
	}

	// the callout account, signing responses with a key of the other algorithm
	c, err := o.Accounts().Add("C", authb.AccountOptions{Algorithm: &ap.alg})
	require.NoError(t, err)
	responseAlg := pqProfile.alg
	if ap.alg.IsPostQuantum() {
		responseAlg = classicProfile.alg
	}
	cSigningKey, err := c.ScopedSigningKeys().Add(authb.SigningKeyOptions{Algorithm: &responseAlg})
	require.NoError(t, err)
	responseKey, ok := keys[cSigningKey]
	require.True(t, ok)
	require.Equal(t, responseAlg, responseKey.Pair.Algorithm())
	service, err := c.Users().Add("auth_user", "")
	require.NoError(t, err)
	require.NoError(t, c.SetExternalAuthorizationUser([]interface{}{service}, []interface{}{a}, ""))
	sentinel, err := c.Users().Add("sentinel", "")
	require.NoError(t, err)
	require.NoError(t, sentinel.PubPermissions().SetDeny(">"))
	require.NoError(t, sentinel.SubPermissions().SetDeny(">"))

	creds := func(u authb.User) string {
		d, err := u.Creds(time.Hour)
		require.NoError(t, err)
		return dir.WriteFile(u.Name()+".creds", d)
	}

	resolver := nst.ResolverFromAuth(t, o)
	ns := nst.NewNatsServer(dir, &nst.Options{
		ConfigFile: dir.WriteFile("server.conf", resolver.Marshal(t)),
		Port:       -1,
	})
	defer ns.Shutdown()

	// the user names the profile of the signing key its jwt is issued with
	var mu sync.Mutex
	var invalid []error
	logger := nst.NewCaptureLogger()
	authorizer := func(req *jwt.AuthorizationRequest) (string, error) {
		key, ok := signingKeys[req.ConnectOptions.Username]
		if !ok {
			return "", fmt.Errorf("unexpected user %q", req.ConnectOptions.Username)
		}
		uc := jwt.NewUserClaims(req.UserNkey)
		uc.Audience = a.Subject()
		uc.Pub.Allow.Add(nst.UserInfoSubj)
		uc.Sub.Allow.Add("_INBOX.>")
		uc.Expires = time.Now().Unix() + 90
		u, err := a.Users().ImportEphemeral(uc, key)
		if err != nil {
			return "", err
		}
		return u.JWT(), nil
	}

	serviceConn := ns.RequireConnect(nats.UserCredentials(creds(service)))
	defer serviceConn.Close()
	svc, err := NewAuthorizationService(serviceConn,
		Authorizer(authorizer),
		ResponseSignerKey(responseKey.Pair),
		ResponseSignerIssuer(c.Subject()),
		IssuerKeyResolver(accountKeyResolver(t, a)),
		InvalidUser(func(_ string, err error) {
			mu.Lock()
			invalid = append(invalid, err)
			mu.Unlock()
		}),
		Logger(logger),
	)
	require.NoError(t, err)
	defer func() { _ = svc.Stop() }()

	sentinelCreds := creds(sentinel)
	for _, p := range keyProfiles {
		nc, err := ns.MaybeConnect(nats.UserCredentials(sentinelCreds), nats.UserInfo(p.name, ""))
		require.NoError(t, err, p.name)
		require.Equal(t, a.Subject(), nst.ClientInfo(t, nc).Data.Account, p.name)
		nc.Close()
	}

	// both users' jwts were valid, and verified: an unverified one is only
	// logged
	mu.Lock()
	defer mu.Unlock()
	require.Empty(t, invalid)
	require.NotContains(t, logger.Messages(), ErrUnverifiedUser.Error())
}
