#!/usr/bin/env bash
set -x

# put the generated files where we can find them
OUTDIR=${OUTDIR:-/tmp/CB}
export XDG_CONFIG_HOME=$OUTDIR/config
export XDG_DATA_HOME=$OUTDIR/data
# key algorithm: mldsa44 for post-quantum keys (nats-server 2.15.4+), or ed25519
ALG=${ALG:-mldsa44}
# the encryption key follows: X-Wing for post-quantum keys, X25519 for ed25519
XALG=xwing
if [ "$ALG" = "ed25519" ]; then XALG=x25519; fi
mkdir -p $OUTDIR

# the account key: it issues the users, and signs the callout responses.
# nsc prints the seed, then the public key
nsc generate nkey --account --alg $ALG > $OUTDIR/account.txt
sed -n 1p $OUTDIR/account.txt > $OUTDIR/A.nk
ISSUER=$(sed -n 2p $OUTDIR/account.txt)

# the encryption key: the server encrypts requests for it
nsc generate nkey --curve --alg $XALG > $OUTDIR/xkey.txt
sed -n 1p $OUTDIR/xkey.txt > $OUTDIR/X.nk
XKEY=$(sed -n 2p $OUTDIR/xkey.txt)
rm $OUTDIR/account.txt $OUTDIR/xkey.txt

# the server configuration: the auth user connects the callout service,
# any other user is authorized by the callout
cat > $OUTDIR/server.conf <<CONF
authorization: {
  users: [
    { user: auth, password: pwd }
  ]
  auth_callout: {
    auth_users: [ auth ]
    issuer: $ISSUER
    xkey: $XKEY
  }
}
CONF
