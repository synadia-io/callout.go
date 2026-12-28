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
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/micro"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

// xkeyRequest is a micro.Request carrying only data and headers
type xkeyRequest struct {
	micro.Request
	data    []byte
	headers micro.Headers
}

func (r *xkeyRequest) Data() []byte           { return r.data }
func (r *xkeyRequest) Headers() micro.Headers { return r.headers }

// the request must be encrypted with the xkey the server signed in it
func TestDecodeServerXKey(t *testing.T) {
	for _, tc := range []struct{ server, xkey nkeys.Alg }{
		{nkeys.AlgEd25519, nkeys.AlgX25519},
		{nkeys.AlgMLDSA44, nkeys.AlgXWingMLDSA44},
	} {
		t.Run(tc.server.String()+" "+tc.xkey.String(), func(t *testing.T) {
			skp, err := nkeys.CreateServer(tc.server)
			require.NoError(t, err)
			spub, err := skp.PublicKey()
			require.NoError(t, err)
			sid, err := skp.ID()
			require.NoError(t, err)
			ukp, err := nkeys.CreateUser(nkeys.AlgEd25519)
			require.NoError(t, err)
			upub, err := ukp.PublicKey()
			require.NoError(t, err)

			serverX, err := nkeys.CreateCurveKeys(tc.xkey)
			require.NoError(t, err)
			serverXPub, err := serverX.PublicKey()
			require.NoError(t, err)
			otherX, err := nkeys.CreateCurveKeys(tc.xkey)
			require.NoError(t, err)
			otherXPub, err := otherX.PublicKey()
			require.NoError(t, err)
			calloutX, err := nkeys.CreateCurveKeys(tc.xkey)
			require.NoError(t, err)
			calloutXPub, err := calloutX.PublicKey()
			require.NoError(t, err)

			arc := jwt.NewAuthorizationRequestClaims(upub)
			arc.Audience = ExpectedAudience
			arc.UserNkey = upub
			arc.Server.ID = sid
			arc.Server.XKey = serverXPub
			if tc.server.IsPostQuantum() {
				arc.Server.PublicKey = spub
			}
			token, err := arc.Encode(skp)
			require.NoError(t, err)

			o, err := processOptions(
				Authorizer(func(*jwt.AuthorizationRequest) (string, error) { return "", nil }),
				EncryptionKey(calloutX),
				Logger(nst.NewNilLogger()),
			)
			require.NoError(t, err)
			c := &AuthorizationService{opts: o}

			// sealed by sender and sent with its key in the header
			request := func(sender nkeys.KeyPair, header string) micro.Request {
				data, err := sender.Seal([]byte(token), calloutXPub)
				require.NoError(t, err)
				return &xkeyRequest{data: data, headers: micro.Headers(nats.Header{NatsServerXKeyHeader: []string{header}})}
			}

			_, req, err := c.decode(request(serverX, serverXPub))
			require.NoError(t, err)
			require.Equal(t, sid, req.Server.ID)

			// encrypted by another key than the one the server signed
			_, _, err = c.decode(request(otherX, otherXPub))
			require.ErrorContains(t, err, "server xkey header doesn't match the signed request")
			require.True(t, errors.Is(err, ErrAbortRequest))
		})
	}
}
