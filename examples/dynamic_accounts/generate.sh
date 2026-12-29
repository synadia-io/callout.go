#!/usr/bin/env bash
set -x

# put the nsc artifacts where we can find them
OUTDIR=${OUTDIR:-/tmp/DA}
export XDG_CONFIG_HOME=$OUTDIR/config
export XDG_DATA_HOME=$OUTDIR/data
# key algorithm: mldsa44 for post-quantum keys (nats-server 2.15.4+), or ed25519
ALG=${ALG:-mldsa44}


# add an operator
nsc add operator O --alg $ALG
#nsc edit operator --account-jwt-server-url nats://localhost:4222
nsc export keys --operator --dir $OUTDIR
OPERATOR=$(nsc describe operator --json | jq .sub -r)
mv "$OUTDIR/$OPERATOR.nk" $OUTDIR/operator.nk

# add and register the system account
nsc add account SYS --alg $ALG
nsc edit operator --system-account SYS
nsc add user --account SYS --name sys --alg $ALG
nsc generate creds --account SYS --name sys -o $OUTDIR/sys.creds

# add the callout account
nsc add account C --alg $ALG
# capture the ID (subject) for the callout account
CALLOUT=$(nsc describe account C --json | jq .sub -r)
# Get the seed (private nkey) for the callout account.
# This will be used to sign the response from the callout service
nsc export keys --accounts --filter $CALLOUT --dir $OUTDIR
mv "$OUTDIR/$CALLOUT.nk" $OUTDIR/C.nk
# add the service user, this user is for the callout service to connect to NATS
nsc add user service --alg $ALG
SERVICE=$(nsc describe user service --json | jq .sub -r)
# add the sentinel users (no permissions) this is a callout user that will be given
# to all clients to authorize via the callout
nsc add user --account C --name sentinel --alg $ALG --deny-pubsub \>
# the callout account needs to specify the ID of the service user, and the accounts
# that it can generate authorizations for
nsc edit authcallout --account C --auth-user $SERVICE --allowed-account "*"

# make a server configuration file
nsc generate config --mem-resolver --config-file $OUTDIR/server.conf
# We use memory resolver to generate C account as preload but we need a nats-resolver to be able to 
# dynamically install accounts
sed -i.bak 's/: MEMORY/ {\'$'\n''    type: full\'$'\n''    dir: '\''\.\/jwt'\''\'$'\n''}/g' $OUTDIR/server.conf
rm -f $OUTDIR/server.conf.bak
# extract the creds for the service and callout so we can use them
nsc generate creds --account C --name service -o $OUTDIR/service.creds
nsc generate creds --account C --name sentinel -o $OUTDIR/sentinel.creds

mkdir -p $OUTDIR/jwt
nsc describe account C --raw > "$OUTDIR/jwt/$CALLOUT.jwt"


