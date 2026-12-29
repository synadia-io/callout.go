## Basic Callout

### What do we do here
* This example runs NATS with an `authorization` block in the server configuration (no operator)
* `generate.sh` creates the account key and the encryption key with `nsc`, and writes the server configuration
* The `auth` user connects the callout service in `basic.go`, any other user is authorized by it
* The server encrypts the requests for the service's encryption key, and the service signs its responses with the account key
* Authorized users are placed in the global account
* The authentication logic itself is trivial for this example:
    * When user name and password are identical the connection is allowed
    * All other connections are rejected

### Execute example
Here's a [script that builds an environment](generate.sh), and a [Go program](basic.go) that
uses the library and the results of the script to run a service.

The script creates post-quantum keys: an ML-DSA account key, and an X-Wing encryption key. This
requires nats-server 2.15.4 or later, nsc 2.16.0 or later, and a `nats` CLI with post-quantum
support. For classic Ed25519 and X25519 keys, run `ALG=ed25519 ./generate.sh`. `OUTDIR` changes
where the files go.

```bash
# the script will put things in /tmp/CB
./generate.sh
nats-server -c /tmp/CB/server.conf

# in another terminal run the callout service:
go run basic.go --issuer /tmp/CB/A.nk --xkey /tmp/CB/X.nk

# in another terminal try - callout will allow connections if user name and password match
nats -s localhost:4222 --user=ACME --password=ACME pub hello hi
13:03:13 Published 2 bytes to "hello"

# All other will be rejected
nats -s localhost:4222 --user=ACME --password=Hi pub hello hi
nats: error: read tcp 127.0.0.1:51120->127.0.0.1:4222: i/o timeout
```
