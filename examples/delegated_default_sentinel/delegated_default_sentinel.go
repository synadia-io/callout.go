package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"github.com/synadia-io/callout.go"
)

// loadKey reads a seed (Ed25519 or ML-DSA) of the given kind
func loadKey(fp string, kind nkeys.PrefixByte) (nkeys.KeyPair, error) {
	if fp == "" {
		return nil, errors.New("key file required")
	}
	seed, err := os.ReadFile(fp)
	if err != nil {
		return nil, fmt.Errorf("error reading key file: %w", err)
	}
	kp, err := nkeys.FromSeed(seed)
	clear(seed)
	if err != nil {
		return nil, fmt.Errorf("error parsing key: %w", err)
	}
	if err := nkeys.CompatibleKeyPair(kp, kind); err != nil {
		return nil, fmt.Errorf("key must be an %s private key", kind)
	}
	return kp, nil
}

func getConnectionOptions(fp string) ([]nats.Option, error) {
	if fp == "" {
		return nil, errors.New("creds file required")
	}
	return []nats.Option{nats.UserCredentials(fp)}, nil
}

func main() {
	// load the creds, and keys
	var credsFp, calloutKeyFp, issuerKeyFp string
	flag.StringVar(&credsFp, "creds", "", "creds file for the service")
	flag.StringVar(&calloutKeyFp, "callout-issuer", "", "key for signing callout responses")
	flag.StringVar(&issuerKeyFp, "issuer", "", "key for signing users")
	flag.Parse()

	cKP, err := loadKey(calloutKeyFp, nkeys.PrefixByteAccount)
	if err != nil {
		panic(fmt.Errorf("error loading callout issuer: %w", err))
	}
	aKP, err := loadKey(issuerKeyFp, nkeys.PrefixByteAccount)
	if err != nil {
		panic(fmt.Errorf("error loading issuer: %w", err))
	}

	// the authorizer function
	authorizer := func(req *jwt.AuthorizationRequest) (string, error) {
		//Create a new user with defaults. We do not set any limits or permissions for the user in this example.
		uc := jwt.NewUserClaims(req.UserNkey)
		if req.ConnectOptions.Username == "" || req.ConnectOptions.Password == "" {
			// ignore this user
			return "", nil
		}
		if req.ConnectOptions.Username != req.ConnectOptions.Password {
			// ignore this user
			return "", nil
		}
		fmt.Println("namer: ", uc.Name, "")
		//Encode the user claim as JWT, set the account and sign with the account signing key.
		return uc.Encode(aKP)
	}

	// connect the service with the creds
	opts, err := getConnectionOptions(credsFp)
	if err != nil {
		panic(fmt.Errorf("error loading creds: %w", err))
	}
	nc, err := nats.Connect("nats://localhost:4222", opts...)
	if err != nil {
		panic(fmt.Errorf("error connecting: %w", err))
	}
	defer nc.Close()

	// start the service
	_, err = callout.NewAuthorizationService(nc, callout.Authorizer(authorizer), callout.ResponseSignerKey(cKP))
	if err != nil {
		panic(fmt.Errorf("error starting the authorization service: %w", err))
	}

	// don't exit until sigterm
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit
}
