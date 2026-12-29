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

# add and register the system account
nsc add account SYS --alg $ALG
nsc edit operator --system-account SYS

# add the account we are going to place users in via the callout
nsc add account A --alg $ALG
# capture the ID (subject) for the account
ACCOUNT=$(nsc describe account A --json | jq .sub -r)

# add the callout account
nsc add account C --alg $ALG
# capture the ID (subject) for the callout account
CALLOUT=$(nsc describe account C --json | jq .sub -r)
# add the service user, this user is for the callout service to connect to NATS
nsc add user service --alg $ALG
SERVICE=$(nsc describe user service --json | jq .sub -r)
# add the sentinel users (no permissions) this is a callout user that will be given
# to all clients to authorize via the callout
nsc add user sentinel --alg $ALG --deny-pubsub \>
# We configure a default sentinel. For this purpose the JWT must be marked as a bearer token
nsc edit user sentinel --bearer
# the callout account needs to specify the ID of the service user, and the accounts
# that it can generate authorizations for
nsc edit authcallout --account C --auth-user $SERVICE --allowed-account $ACCOUNT

# make a server configuration file
nsc generate config --mem-resolver --config-file $OUTDIR/server.conf
# extract the creds for the service and callout so we can use them
nsc generate creds --account C --name service -o $OUTDIR/service.creds
nsc generate creds --account C --name sentinel -o $OUTDIR/sentinel_bearer.creds

# Add the default sentinel to the service.conf
sed -i.bak '1i\
"default_sentinel": "BEARER_JWT",' $OUTDIR/server.conf
export BEARER_JWT=$(sed -n '2p' $OUTDIR/sentinel_bearer.creds)
sed -i.bak "s/BEARER_JWT/$BEARER_JWT/g" $OUTDIR/server.conf
rm -f $OUTDIR/server.conf.bak

# Get the seed (private nkey) for the callout account.
# This will be used to sign the response from the callout service
nsc export keys --accounts --filter $CALLOUT --dir $OUTDIR
mv "$OUTDIR/$CALLOUT.nk" $OUTDIR/C.nk
# Get the seed (private nkey) for the placement account.
# This will be used to sign the user JWT for this placement account
nsc export keys --accounts --filter $ACCOUNT --dir $OUTDIR
mv "$OUTDIR/$ACCOUNT.nk" $OUTDIR/A.nk



