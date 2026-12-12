// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package staking reads staking key material from Hanzo KMS (HIP-0027).
//
// Authentication is a Hanzo IAM client_credentials login (HIP-0026): the
// machine identity's id and secret come from a mounted credentials file, the
// bearer token is cached and refreshed by the shared KMS client
// (github.com/hanzoai/kms/sdk/go/kmsclient), and the secret is read from
// GET /v1/kms/secrets/{path}/{name}. The JSON contracts of IAM and KMS are
// defined by those services, so this file stays on json/v2 by design; the
// result is copied into typed Go values before any internal codec.
package staking

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	// json/v2 is intentional: the KMS and IAM HTTP contracts are JSON.
	"github.com/go-json-experiment/json"
	"github.com/hanzoai/kms/sdk/go/kmsclient"

	kms "github.com/hanzoai/kms/sdk/go"
)

const kmsTimeout = 30 * time.Second

// KMSConfig for staking key retrieval.
type KMSConfig struct {
	Endpoint        string // KMS base URL, http(s) (e.g. https://kms.hanzo.ai)
	IAMEndpoint     string // IAM issuer base URL (e.g. https://hanzo.id)
	CredentialsFile string // JSON file {"client_id","client_secret","org"}
	SecretPath      string // /<path>/<name> of the staking secret (e.g. /staking/node-0)
	Env             string // KMS environment slug the secret is stored under (e.g. mainnet); empty is "default"
}

// KMSStakingKeys holds the staking key material from KMS.
type KMSStakingKeys struct {
	TLSKey    string `json:"tls_key"`    // PEM-encoded TLS private key
	TLSCert   string `json:"tls_cert"`   // PEM-encoded TLS certificate
	SignerKey string `json:"signer_key"` // BLS signer key (hex-encoded)

	// Strict-PQ identity, present once the staker has one. PEM text of the
	// same blocks a node reads from mldsa.key and mldsa.pub.
	MLDSASecretKey string `json:"mldsa_secret_key"`
	MLDSAPublicKey string `json:"mldsa_public_key"`
	// PQBindings is the JSON array of grandfathering bindings for the whole
	// genesis staker set. Public: it holds no key, only signatures.
	PQBindings string `json:"pq_bindings"`
}

// KMS reads one staking secret. It is safe for concurrent use and keeps the
// IAM token between reads, refreshing it before it expires.
type KMS struct {
	client *kmsclient.Client
	path   string
	name   string
}

type kmsCredentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Org          string `json:"org"`
}

// NewKMS validates cfg and reads the credentials file. It performs no network I/O.
func NewKMS(cfg KMSConfig) (*KMS, error) {
	if !isHTTP(cfg.Endpoint) {
		return nil, fmt.Errorf("KMS endpoint %q must be an http(s) URL", cfg.Endpoint)
	}
	if !isHTTP(cfg.IAMEndpoint) {
		return nil, fmt.Errorf("IAM endpoint %q must be an http(s) URL", cfg.IAMEndpoint)
	}
	if cfg.CredentialsFile == "" {
		return nil, errors.New("KMS credentials file must not be empty")
	}
	trimmed := strings.Trim(cfg.SecretPath, "/")
	i := strings.LastIndex(trimmed, "/")
	if trimmed == "" {
		return nil, errors.New("KMS secret path must not be empty")
	}
	path, name := "", trimmed
	if i >= 0 {
		path, name = trimmed[:i], trimmed[i+1:]
	}

	raw, err := os.ReadFile(cfg.CredentialsFile)
	if err != nil {
		return nil, fmt.Errorf("reading KMS credentials file: %w", err)
	}
	var cred kmsCredentials
	if err := json.Unmarshal(raw, &cred); err != nil {
		return nil, fmt.Errorf("parsing KMS credentials file: %w", err)
	}
	if cred.ClientID == "" || cred.ClientSecret == "" || cred.Org == "" {
		return nil, errors.New("KMS credentials file needs client_id, client_secret and org")
	}

	client, err := kmsclient.New(kmsclient.Config{
		Endpoint:     cfg.Endpoint,
		IAMEndpoint:  cfg.IAMEndpoint,
		ClientID:     cred.ClientID,
		ClientSecret: cred.ClientSecret,
		Org:          cred.Org,
		Env:          cfg.Env,
	})
	if err != nil {
		return nil, fmt.Errorf("creating KMS client: %w", err)
	}
	return &KMS{client: client, path: path, name: name}, nil
}

func isHTTP(u string) bool {
	return strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")
}

// Fetch reads and parses the staking secret. It fails closed: any non-JSON
// response, denied or missing secret, or empty key field is an error.
func (k *KMS) Fetch() (*KMSStakingKeys, error) {
	ctx, cancel := context.WithTimeout(context.Background(), kmsTimeout)
	defer cancel()

	value, err := k.client.Get(ctx, k.path, k.name)
	switch {
	case errors.Is(err, kms.ErrSecretNotFound):
		return nil, fmt.Errorf("KMS secret /%s/%s not found: %w", k.path, k.name, err)
	case err != nil:
		return nil, fmt.Errorf("reading KMS secret /%s/%s: %w", k.path, k.name, err)
	case value == "":
		return nil, fmt.Errorf("KMS secret /%s/%s is empty or the response was not a KMS secret", k.path, k.name)
	}

	var keys KMSStakingKeys
	if err := json.Unmarshal([]byte(value), &keys); err != nil {
		return nil, fmt.Errorf("parsing staking keys from KMS: %w", err)
	}
	if keys.TLSKey == "" || keys.TLSCert == "" || keys.SignerKey == "" {
		return nil, errors.New("KMS staking secret needs tls_key, tls_cert and signer_key")
	}
	return &keys, nil
}
