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
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/aricart/nst.go"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
	authb "github.com/synadia-io/jwt-auth-builder.go"
)

// requireProfilesEnv makes a profile the nats-server can't run fail the test
// instead of skipping it; CI sets it, as its server must run every profile
const requireProfilesEnv = "CALLOUT_REQUIRE_PROFILES"

// keyProfile selects the key algorithm an environment builds its entities with
type keyProfile struct {
	name string
	alg  nkeys.Alg
}

var (
	pqProfile   = keyProfile{name: "pq", alg: nkeys.AlgMLDSA44}
	keyProfiles = []keyProfile{{name: "classic", alg: nkeys.AlgEd25519}, pqProfile}
)

// accountKeyResolver resolves the full public keys of an account's signing
// keys, which its jwt lists in full, so that callout can verify post-quantum
// user jwts they issue
func accountKeyResolver(t *testing.T, a authb.Account) jwt.KeyResolver {
	t.Helper()
	ut, err := jwt.ParseUnverified(a.JWT())
	require.NoError(t, err)
	ac, ok := ut.UnverifiedClaims().(*jwt.AccountClaims)
	require.True(t, ok)
	return ac.ResolveKey
}

func TestMain(m *testing.M) {
	code := m.Run()
	// go test only shows skips with -v; a skipped profile is always reported
	if len(skippedProfiles) > 0 {
		fmt.Printf("skipped key profiles (set %s=1 to fail instead):\n", requireProfilesEnv)
		for _, s := range skippedProfiles {
			fmt.Printf("  %s\n", s)
		}
	}
	os.Exit(code)
}

var (
	skippedMu       sync.Mutex
	skippedProfiles []string
)

// skipProfile skips a test the nats-server can't run with profile p, and
// records it for the summary; with CALLOUT_REQUIRE_PROFILES set it fails it
func skipProfile(t *testing.T, p keyProfile, reason string) {
	t.Helper()
	msg := fmt.Sprintf("%s: %s: %s", t.Name(), p.name, reason)
	if os.Getenv(requireProfilesEnv) != "" {
		t.Fatal(msg)
	}
	skippedMu.Lock()
	skippedProfiles = append(skippedProfiles, msg)
	skippedMu.Unlock()
	t.Skip(msg)
}

var (
	pqProbeOnce sync.Once
	// pqUnsupported is why the nats-server rejected post-quantum keys
	pqUnsupported string
	// pqBroken is set when the server accepts post-quantum keys but a
	// post-quantum user can't connect
	pqBroken error
)

// probePostQuantum runs the smallest post-quantum setup: a server whose only
// user is an ML-DSA nkey, and that user connecting. A server that rejects the
// configuration has no post-quantum support; one that accepts it but refuses
// the user is broken.
func probePostQuantum(t *testing.T) {
	dir := nst.NewTestDir(t, os.TempDir(), "callout_pq_probe")
	defer dir.Cleanup()

	ukp, err := nkeys.CreateUser(nkeys.AlgMLDSA44)
	require.NoError(t, err)
	pub, err := ukp.PublicKey()
	require.NoError(t, err)
	seed, err := ukp.Seed()
	require.NoError(t, err)

	var conf nst.Conf
	conf.Authorization.Users.Add(nst.User{NKEY: pub})
	fp := dir.WriteFile("server.conf", conf.Marshal(t))

	// -t only tests the configuration, so a rejection is reported rather
	// than failing to start the server
	if out, err := exec.Command("nats-server", "-t", "-c", fp).CombinedOutput(); err != nil {
		pqUnsupported = strings.TrimSpace(string(out))
		if pqUnsupported == "" {
			pqUnsupported = err.Error()
		}
		return
	}

	ns := nst.NewNatsServer(dir, &nst.Options{ConfigFile: fp, Port: -1})
	defer ns.Shutdown()
	opt, err := nats.NkeyOptionFromSeed(dir.WriteFile("user.nk", seed))
	require.NoError(t, err)
	nc, err := ns.MaybeConnect(opt)
	if err != nil {
		pqBroken = fmt.Errorf("post-quantum user can't connect: %w", err)
		return
	}
	nc.Close()
}

// requireProfile skips (or with CALLOUT_REQUIRE_PROFILES fails) a test whose
// profile the nats-server can't run; it fails it when the server should run it
// but is broken
func requireProfile(t *testing.T, p keyProfile) {
	t.Helper()
	if !p.alg.IsPostQuantum() {
		return
	}
	pqProbeOnce.Do(func() { probePostQuantum(t) })
	if pqBroken != nil {
		t.Fatal(pqBroken)
	}
	if pqUnsupported != "" {
		skipProfile(t, p, "nats-server rejected post-quantum keys: "+pqUnsupported)
	}
}
