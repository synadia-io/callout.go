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

// loadKey reads a seed (Ed25519, ML-DSA, X25519 or X-Wing) of the given kind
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

func main() {
	var issuerKeyFp, xkeyFp string
	flag.StringVar(&issuerKeyFp, "issuer", "", "account key for signing users and callout responses")
	flag.StringVar(&xkeyFp, "xkey", "", "curve key for decrypting callout requests")
	flag.Parse()

	akp, err := loadKey(issuerKeyFp, nkeys.PrefixByteAccount)
	if err != nil {
		panic(fmt.Errorf("error loading issuer: %w", err))
	}
	xkp, err := loadKey(xkeyFp, nkeys.PrefixByteCurve)
	if err != nil {
		panic(fmt.Errorf("error loading xkey: %w", err))
	}

	// the authorizer lets in users whose user name and password match
	authorizer := func(req *jwt.AuthorizationRequest) (string, error) {
		if req.ConnectOptions.Username == "" || req.ConnectOptions.Username != req.ConnectOptions.Password {
			// drop the request, the user is rejected when it times out
			return "", nil
		}
		// use the user id the server assigned
		uc := jwt.NewUserClaims(req.UserNkey)
		// place the user in the global account
		uc.Audience = "$G"
		return uc.Encode(akp)
	}

	// connect the service as the auth user, which bypasses the callout
	nc, err := nats.Connect("nats://localhost:4222", nats.UserInfo("auth", "pwd"))
	if err != nil {
		panic(fmt.Errorf("error connecting: %w", err))
	}
	defer nc.Close()

	// the account key signs the responses, and the xkey decrypts the requests
	_, err = callout.NewAuthorizationService(nc,
		callout.Authorizer(authorizer),
		callout.ResponseSignerKey(akp),
		callout.EncryptionKey(xkp),
	)
	if err != nil {
		panic(fmt.Errorf("error starting the authorization service: %w", err))
	}

	// don't exit until sigterm
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit
}
