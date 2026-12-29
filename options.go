// Copyright 2025 Synadia Communications, Inc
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

	"github.com/nats-io/jwt/v2"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nkeys"
)

// Name sets the name of the service. This value must not contain spaces or dots of
// it may be rejected by the micro.Service backing the AuthorizationService.
func Name(n string) Option {
	return func(o *Options) error {
		o.Name = n
		return nil
	}
}

// Authorizer sets a custom authorization function (AuthorizerFn) for signing
// and handling user JWTs in the service configuration.
func Authorizer(fn AuthorizerFn) Option {
	return func(o *Options) error {
		o.Authorizer = fn
		return nil
	}
}

// ErrCallback sets a callback function to handle errors returned by the
// AuthorizerFn, useful for logging or testing.
func ErrCallback(fn ErrCallbackFn) Option {
	return func(o *Options) error {
		o.ErrCallback = fn
		return nil
	}
}

// Logger sets the custom logger for the AuthorizationService.
func Logger(l natsserver.Logger) Option {
	return func(o *Options) error {
		o.Logger = l
		return nil
	}
}

// AsyncWorkers sets the number of asynchronous workers that will be used the AuthorizationService.
func AsyncWorkers(n int) Option {
	return func(o *Options) error {
		o.AsyncWorkers = n
		return nil
	}
}

// ResponseSignerKey sets the response signer key to be used for signing
// authorization responses in the authorization service. The key pair must be an
// account private key, otherwise an error is returned.
func ResponseSignerKey(kp nkeys.KeyPair) Option {
	return func(o *Options) error {
		// the key must be able to sign
		seed, err := kp.Seed()
		clear(seed)
		if err != nil {
			return errors.Join(err, ErrBadCalloutOption)
		}
		if err := nkeys.CompatibleKeyPair(kp, nkeys.PrefixByteAccount); err != nil {
			return errors.Join(
				errors.New("response signer key must be an account private key"),
				err,
				ErrBadCalloutOption,
			)
		}
		o.ResponseSignerKey = kp
		return nil
	}
}

// ResponseSigner sets a custom ResponseSignerFn to handle the signing of
// AuthorizationResponseClaims in the service options.
func ResponseSigner(fn ResponseSignerFn) Option {
	return func(o *Options) error {
		o.ResponseSigner = fn
		return nil
	}
}

// ServiceEndpoints configures the number of service endpoints for the
// AuthorizationService.
func ServiceEndpoints(n int) Option {
	return func(o *Options) error {
		o.ServiceEndpoints = n
		return nil
	}
}

// ResponseSignerIssuer configures the account the response signer key signs
// for, when that key is one of the account's signing keys. The account is given
// as its ID, public key or seed, and stored as its ID. Returns an error if the
// key is invalid or not an account key.
func ResponseSignerIssuer(key string) Option {
	return func(o *Options) error {
		id, err := accountID(key)
		if err != nil {
			return errors.Join(err, ErrBadCalloutOption)
		}
		o.ResponseSignerIssuer = id
		return nil
	}
}

var errAccountKeyRequired = errors.New("account id, public key or seed required")

// accountID returns the ID of the account given by its ID, public key or seed:
// an Ed25519 account's ID is its public key, a post-quantum account's a hash
func accountID(key string) (string, error) {
	info, err := nkeys.Inspect(key)
	if err != nil {
		return "", err
	}
	id := key
	switch info.Kind {
	case nkeys.KindPublic:
		id, err = nkeys.IDFromPublicKey(key)
	case nkeys.KindSeed:
		var kp nkeys.KeyPair
		if kp, err = nkeys.FromSeed([]byte(key)); err == nil {
			id, err = kp.ID()
			kp.Wipe()
		}
	}
	if err != nil {
		return "", err
	}
	if !nkeys.IsValidAccountID(id) {
		return "", errAccountKeyRequired
	}
	return id, nil
}

// IssuerKeyResolver sets a resolver for the full public key of the issuer of
// user JWTs returned by the Authorizer. The InvalidUser check needs it to
// verify post-quantum (ML-DSA) JWTs, which carry only their issuer's ID;
// Ed25519 JWTs, and JWTs signed by the ResponseSignerKey, verify without it.
func IssuerKeyResolver(r jwt.KeyResolver) Option {
	return func(o *Options) error {
		o.IssuerKeyResolver = r
		return nil
	}
}

// InvalidUser configures a callback function invoked when a user JWT validation
// fails, passing the JWT and error details.
func InvalidUser(cb InvalidUserCallbackFn) Option {
	return func(o *Options) error {
		o.InvalidUser = cb
		return nil
	}
}

// EncryptionKey sets the encryption key for the service, requiring it to be a
// curve seed.  Returns an error for invalid keys.
func EncryptionKey(kp nkeys.KeyPair) Option {
	return func(o *Options) error {
		// the key must be able to decrypt
		seed, err := kp.Seed()
		clear(seed)
		if err != nil {
			return errors.Join(err, ErrBadCalloutOption)
		}
		if err := nkeys.CompatibleKeyPair(kp, nkeys.PrefixByteCurve); err != nil {
			return errors.Join(errors.New("curve seed required"), err, ErrBadCalloutOption)
		}
		o.EncryptionKey = kp
		return nil
	}
}
