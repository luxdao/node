// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package staking

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-json-experiment/json"
)

var wantKeys = KMSStakingKeys{
	TLSKey:    "-----BEGIN PRIVATE KEY-----\nfake-key\n-----END PRIVATE KEY-----",
	TLSCert:   "-----BEGIN CERTIFICATE-----\nfake-cert\n-----END CERTIFICATE-----",
	SignerKey: "deadbeef",
}

const (
	testToken      = "iam-token"
	testSecretPath = "/staking/test/node-0"
)

// fakes serves a fake IAM token endpoint and a fake KMS.
type fakes struct {
	iam, kms  *httptest.Server
	logins    atomic.Int32
	expiresIn int
	// kmsHandler answers GET /v1/kms/secrets/...; nil serves wantKeys.
	kmsHandler http.HandlerFunc
}

func newFakes(t *testing.T) *fakes {
	t.Helper()
	f := &fakes{expiresIn: 3600}
	f.iam = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.URL.Path != "/v1/iam/oauth/token" || r.Method != http.MethodPost ||
			r.Form.Get("grant_type") != "client_credentials" ||
			r.Form.Get("client_id") != "node-id" || r.Form.Get("client_secret") != "node-secret" {
			http.Error(w, "bad login", http.StatusUnauthorized)
			return
		}
		f.logins.Add(1)
		_ = json.MarshalWrite(w, map[string]any{"access_token": testToken, "expires_in": f.expiresIn})
	}))
	f.kms = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if f.kmsHandler != nil {
			f.kmsHandler(w, r)
			return
		}
		if r.URL.Path != "/v1/kms/secrets/staking/test/node-0" || r.URL.Query().Get("env") != "testnet" {
			t.Errorf("unexpected KMS request %q", r.URL.String())
		}
		value, _ := json.Marshal(wantKeys)
		_ = json.MarshalWrite(w, map[string]any{"secret": map[string]any{"value": string(value)}})
	}))
	t.Cleanup(func() { f.iam.Close(); f.kms.Close() })
	return f
}

func (f *fakes) config(t *testing.T) KMSConfig {
	t.Helper()
	creds := filepath.Join(t.TempDir(), "creds.json")
	body := `{"client_id":"node-id","client_secret":"node-secret","org":"lux"}`
	if err := os.WriteFile(creds, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return KMSConfig{Endpoint: f.kms.URL, IAMEndpoint: f.iam.URL, CredentialsFile: creds, SecretPath: testSecretPath, Env: "testnet"}
}

func secretBody(value string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{"secret": map[string]any{"value": value}})
	}
}

func TestFetch(t *testing.T) {
	partial, _ := json.Marshal(KMSStakingKeys{TLSKey: "k", TLSCert: "c"})
	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string // empty means success
	}{
		{name: "success"},
		{name: "forbidden", handler: func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"message":"forbidden"}`, http.StatusForbidden)
		}, wantErr: "403"},
		{name: "html body with 200", handler: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!doctype html><html><body>KMS</body></html>"))
		}, wantErr: "decode"},
		{name: "missing secret", handler: func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
		}, wantErr: "not found"},
		{name: "malformed json", handler: func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"secret":`))
		}, wantErr: "decode"},
		{name: "empty value", handler: secretBody(""), wantErr: "empty"},
		{name: "value not json", handler: secretBody("not json"), wantErr: "parsing staking keys"},
		{name: "missing signer key", handler: secretBody(string(partial)), wantErr: "signer_key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakes(t)
			f.kmsHandler = tt.handler
			k, err := NewKMS(f.config(t))
			if err != nil {
				t.Fatal(err)
			}
			keys, err := k.Fetch()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				if keys != nil {
					t.Fatal("keys returned with error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if *keys != wantKeys {
				t.Fatalf("keys = %+v, want %+v", *keys, wantKeys)
			}
		})
	}
}

func TestTokenCacheAndRefresh(t *testing.T) {
	tests := []struct {
		name      string
		expiresIn int
		wantLogin int32
	}{
		{"cached while valid", 3600, 1},
		{"refreshed once expired", 1, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakes(t)
			f.expiresIn = tt.expiresIn
			k, err := NewKMS(f.config(t))
			if err != nil {
				t.Fatal(err)
			}
			for range 3 {
				if _, err := k.Fetch(); err != nil {
					t.Fatal(err)
				}
			}
			if got := f.logins.Load(); got != tt.wantLogin {
				t.Fatalf("logins = %d, want %d", got, tt.wantLogin)
			}
		})
	}
}

func TestFetchIAMLoginRefused(t *testing.T) {
	f := newFakes(t)
	cfg := f.config(t)
	if err := os.WriteFile(cfg.CredentialsFile, []byte(`{"client_id":"node-id","client_secret":"wrong","org":"lux"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := NewKMS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Fetch(); err == nil || !strings.Contains(err.Error(), "auth") {
		t.Fatalf("err = %v, want auth failure", err)
	}
}

func TestNewKMSValidation(t *testing.T) {
	f := newFakes(t)
	good := f.config(t)
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "c.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tests := []struct {
		name   string
		mutate func(*KMSConfig)
	}{
		{"empty endpoint", func(c *KMSConfig) { c.Endpoint = "" }},
		{"non-http endpoint", func(c *KMSConfig) { c.Endpoint = "zap://kms:9999" }},
		{"empty iam endpoint", func(c *KMSConfig) { c.IAMEndpoint = "" }},
		{"empty credentials file", func(c *KMSConfig) { c.CredentialsFile = "" }},
		{"missing credentials file", func(c *KMSConfig) { c.CredentialsFile = filepath.Join(t.TempDir(), "none") }},
		{"malformed credentials", func(c *KMSConfig) { c.CredentialsFile = write("{") }},
		{"incomplete credentials", func(c *KMSConfig) { c.CredentialsFile = write(`{"client_id":"a"}`) }},
		{"empty secret path", func(c *KMSConfig) { c.SecretPath = "" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := good
			tt.mutate(&cfg)
			if _, err := NewKMS(cfg); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}
