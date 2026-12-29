# Callout.go

[![Coverage Status](https://coveralls.io/repos/github/synadia-io/callout.go/badge.svg?branch=main)](https://coveralls.io/github/synadia-io/callout.go?branch=main)
[![License Apache 2](https://img.shields.io/badge/License-Apache2-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![lint](https://github.com/synadia-io/callout.go/actions/workflows/lint.yaml/badge.svg?branch=main)](https://github.com/synadia-io/callout.go/actions/workflows/lint.yaml)

This library implements a small framework for writing AuthCallout services for
NATS.

An AuthCallout is a service that generates an authorization for a user based on
an external criteria. There are five aspects to a callout:

1. Receiving an authorization request
1. Decoding and validating an authorization request
1. Generating a user JWT based on the authorization request information
1. Packaging an authorization response
1. Sending the authorization response to the server

With the exception of step #3, all the other operations are completely
boilerplate. While not complicated, it requires a careful understanding of the
callout process and the features it provides to make the callout process secure.

The callout library simply requires a custom function implementation for step #3
(generating an user JWT), and handles all the other minutia automatically.

The library is implemented using the NATS services framework which enables you
to easily horizontally scale the service to meet your cluster's demand.

# High-level Overview

A callout simply issues a user JWT from a request from the server. So at it's
most basic it is really just a request that receives an encoded
[jwt.AuthorizationRequestClaims](https://pkg.go.dev/github.com/nats-io/jwt/v2#AuthorizationRequestClaims)
which contains a
[jwt.AuthorizationRequest](https://pkg.go.dev/github.com/nats-io/jwt/v2#AuthorizationRequest).

The server may have transmitted the request encrypted if the callout
configuration specifies an encryption public key.

After possibly decrypting the request and decoding the
`jwt.AuthorizationRequestClaims`, some checks are performed on the request. if
its valid, and use the data provided in the `jwt.AuthorizationRequest`. The
request provides all the connection options specified by the client as well as
TLS information, and as additional information from the server. Of importance is
the `UserNKey`, which specifies the ID that must be assigned to the user if the
authorization succeeds. Typically, clients encode additional information into
the information in the `token` field.

Limits and permissions are then translated into a
[jwt.UserClaims](https://pkg.go.dev/github.com/nats-io/jwt/v2#UserClaims) which
describes the limits and permissions for the user within NATS.

Next, the callout service generates a
[jwt.AuthorizationResponseClaims](https://pkg.go.dev/github.com/nats-io/jwt/v2#AuthorizationResponseClaims)
which embeds a
[jwt.AuthorizationResponse](https://pkg.go.dev/github.com/nats-io/jwt/v2#AuthorizationResponse)
which either includes the generated JWT token (a string) or an error message. If
an error message is set, this message will be printed by the NATS server, but
NOT transmitted to the user. Reasoning for rejecting a user shouldn't be
forwarded. Note that typically if the user is rejected, the best practice is to
_drop_ the request after logging a message. This will timeout the authorization
request and reject the user. The timeout introduces a delay that to slow down
users that are rejected.

Finally, if the callout is using encryption, it must encrypt the encoded
`jwt.AuthorizationResponseClaim` using the server's public key, and sending the
response back to the server. The server in turn, validates the response and if
all looks good, uses the generated user JWT as the permissions to assign to the
user connecting it to NATS.

## Simplest Callout

This example uses the following server configuration:

```conf
authorization:{
    users:[
        { user: auth, password: pwd }
    ]
    auth_callout:{
        # users mapped here, bypass the callout, any other users
        # will result in a request to the callout.
        auth_users:[auth]
        # in this type of configuration, the issuer for jwt.UserClaims
        # as well as the jwt.AuthorizationResponseClaim must be signed
        # with the private Account key matching the public key listed
        # as the issuer. this is an ML-DSA (post-quantum) public key,
        # abbreviated here: the full key is about 2100 characters. an
        # Ed25519 key works the same way. see examples/basic for a
        # generated configuration
        issuer: APQ2AEG6NNFG...
    }
}
```

To create a callout, you would connect to the NATS server using the `auth` user
and create a subscription to `$SYS.REQ.USER.AUTH`, and process the request as
above. You can examine the source in this project to see the nuances.

### The Callout Implementation

If you are using the callout library, the process is greatly simplified:

```go
// parse the private key (the seed of the issuer above, abbreviated)
akp, _ := nkeys.FromSeed([]byte("SAPQ2AHKTP7B..."))

// a function that creates the users
authorizer := func(req *jwt.AuthorizationRequest) (string, error) {
	// peek at the req for information - for brevity
	// in the example, we simply allow them in
	
	// use the server specified user nkey
    uc := jwt.NewUserClaims(req.UserNkey)
	// put the user in the global account
    uc.Audience = "$G"
	// add whatever permissions you need
    uc.Sub.Allow.Add("_INBOX.>")
	// perhaps add an expiration to the JWT
    uc.Expires = time.Now().Unix() + 90
    return uc.Encode(akp)
}

// create a connection using the callout user
nc, _ := nats.Connect("nats://127.0.0.1", nats.UserInfo("auth", "pwd"))

// configure the authorization service with the connection, the function that 
// generates users, and the key to use to issue the jwt.AuthorizationResponseClaims
svc, err := NewAuthorizationService(nc, Authorizer(authorizer), ResponseSignerKey(akp))
// done!
```

#### Adding Encryption

AuthorizationRequests can be encrypted. Encrypting ensures that requests are
readable only to the owner of the specified encryption key, and that responses
are only readable to the server that sent the request.

Here's the same server configuration, but this time enabling encryption:

```conf
authorization:{
    users:[
        { user: auth, password: pwd }
    ]
    auth_callout:{
        auth_users:[auth]
        issuer: APQ2AEG6NNFG...
        # Specifying the public curve key, the server will send authorization
        # requests encrypted so that the public key specified can read them.
        # Likewise the server will expect the response to be encrypted on the
        # public key it specifies in the request. this is an X-Wing
        # (post-quantum) public key, abbreviated here: the full key is about
        # 4000 characters. an X25519 key works the same way
        xkey: XPQWAF4YAFK6...
    }
}
```

On the callout side, the only additional requirement is to specify the option
`EncryptionKey`:

```go
// the seed of the xkey above, abbreviated
xkey, _ := nkeys.FromSeed([]byte("SXPQWABUC7P4..."))
svc, err := NewAuthorizationService(nc,
    Authorizer(authorizer), ResponseSignerKey(akp), EncryptionKey(xkey))
```

The library will ensure that both the server and service are using encryption,
and that the keys assets from the request are encrypted by the sending server,
and will encrypt the AuthorizationResponse.

A complete, runnable version of this configuration and service is in
[examples/basic](examples/basic/README.md).

### Post-Quantum Keys

nats-server 2.15.4 and later accept post-quantum keys: ML-DSA (`ML-DSA-44`,
`ML-DSA-65`, `ML-DSA-87`) for signing, and X-Wing for encryption. The samples
above use them; Ed25519 and X25519 keys work the same way. The options to know
about:

- `ResponseSignerIssuer` names the account that a signing key signs for. A
  post-quantum account's ID is not its public key: pass the ID (the account's
  `sub`).

Accounts and signing keys can mix algorithms, for example an Ed25519 account
with ML-DSA signing keys under a post-quantum operator, so existing callout
services keep working while an account moves to post-quantum keys.

### Checking User JWTs

With the `InvalidUser` option set, the library checks the claims of each user
JWT your authorizer returns, and calls your function with the JWT and the
errors when they are invalid. The user is still sent to the server, which
rejects it. The signature is not checked: the server verifies it. To check
that a user is signed with the key you expect, do it in your authorizer, where
the key is:

```go
authorizer := func(req *jwt.AuthorizationRequest) (string, error) {
    uc := jwt.NewUserClaims(req.UserNkey)
    // ...
    if id, _ := kp.ID(); id != expectedID {
        return "", errors.New("unexpected signing key")
    }
    return uc.Encode(kp)
}
svc, err := NewAuthorizationService(nc, Authorizer(authorizer),
    ResponseSignerKey(akp),
    InvalidUser(func(jwt string, err error) {
        log.Printf("invalid user jwt: %v", err)
    }))
```

### Delegated Authentication

Delegated Authentication increases the complixity a bit more. When using

A more complicated example using
[delegated authentication can be found here](examples/delegated/README.md).

The examples use post-quantum keys by default. For nats-server, nsc and nkeys
versions without post-quantum support, see the
[v0.2.4 examples](https://github.com/synadia-io/callout.go/tree/v0.2.4/examples).

### WebSocket

When using websockets, the `websocket` configuration on the server can specify

- `jwt_cookie` (only if using delegated auth), `user_cookie`, `pass_cookie`,
  `token_cookie`, these options specify the name of a cookie that is mapped to
  the connect option of the same name. Note that because of CORS, the cookies
  will have to be `Secure` and `SameSite` (`HttpOnly` is good too) (at least for
  browsers). This enables websockets on a browser to the connection options
  injected on HTTP server.

### FAQ

#### Delegating callout across leaf node connections

It is possible in principle for a leaf node to let an agent in the hub reply to an authentication request. Note that this is potentially unsafe, and therefore the `$SYS.REQ.USER.AUTH` subject is blocked by default on leaf node connections.

Specifically, if the account on the hub has auth callout enabled, it will block `$SYS.REQ.USER.AUTH` from leaf nodes.

This block cannot be disabled, but it can be circumvented by:
- Connecting the auth callout accounts on the leaves to a dedicated non-auth-callout-enabled account on the hub.
- Using import/export on the leaf node to export (and optionally rename) `$SYS.REQ.USER.AUTH` before routing to the hub.

## More Examples TBD (look at the source Luke)
