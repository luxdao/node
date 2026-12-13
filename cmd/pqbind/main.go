// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// pqbind provisions the strict-PQ identity of a genesis staker whose NodeID is
// a certificate hash. Each command reads the staker's KMS secret (the JSON
// holding tls_key and tls_cert) on stdin and writes to stdout; no secret is
// ever written to a terminal by this tool, and nothing is written to disk.
//
//	pqbind keygen              < secret.json > secret+mldsa.json   adds mldsa_secret_key, mldsa_public_key
//	pqbind sign -network N -sunset H < secret.json > binding.json  binds the staker's ML-DSA key; public output
//	pqbind roster -network N b1.json b2.json ...                   verifies bindings and prints the NodeIDs they bind
//
// keygen's output is the secret and must go straight to the KMS. sign's and
// roster's output holds no key.
package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/go-json-experiment/json"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/node/staking/binding"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "pqbind:", err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: pqbind keygen | sign | roster")
	}
	switch args[0] {
	case "keygen":
		return keygen(in, out)
	case "sign":
		return sign(args[1:], in, out)
	case "roster":
		return roster(args[1:], out)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// secret is the staker's KMS secret. Fields this tool does not know are kept,
// so that writing the secret back loses nothing.
type secret map[string]any

func readSecret(in io.Reader) (secret, error) {
	raw, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	var s secret
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, errors.New("stdin is not a JSON KMS secret")
	}
	return s, nil
}

func (s secret) text(k string) string {
	v, _ := s[k].(string)
	return v
}

func keygen(in io.Reader, out io.Writer) error {
	s, err := readSecret(in)
	if err != nil {
		return err
	}
	if s.text("tls_cert") == "" {
		return errors.New("secret has no tls_cert: refusing to add a post-quantum key to something that is not a staking secret")
	}
	if s.text("mldsa_secret_key") != "" || s.text("mldsa_public_key") != "" {
		return errors.New("secret already holds an ML-DSA key: refusing to replace a validator's identity")
	}
	key, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	if err != nil {
		return err
	}
	s["mldsa_secret_key"] = string(pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-65 PRIVATE KEY", Bytes: key.Bytes()}))
	s["mldsa_public_key"] = string(pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-65 PUBLIC KEY", Bytes: key.PublicKey.Bytes()}))
	return json.MarshalWrite(out, s)
}

func sign(args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	network := fs.Uint("network", 0, "network ID the binding is for")
	sunset := fs.Uint64("sunset", 0, "P-chain height at which the binding stops")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *network == 0 || *sunset == 0 {
		return errors.New("-network and -sunset are required")
	}
	s, err := readSecret(in)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair([]byte(s.text("tls_cert")), []byte(s.text("tls_key")))
	if err != nil {
		return fmt.Errorf("staking certificate and key: %w", err)
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("staking key cannot sign")
	}
	block, _ := pem.Decode([]byte(s.text("mldsa_public_key")))
	if block == nil || block.Type != "ML-DSA-65 PUBLIC KEY" {
		return errors.New("secret has no mldsa_public_key; run keygen first")
	}
	b, err := binding.Sign(uint32(*network), signer, pair.Certificate[0], block.Bytes, *sunset)
	if err != nil {
		return err
	}
	return json.MarshalWrite(out, b)
}

func roster(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("roster", flag.ContinueOnError)
	network := fs.Uint("network", 0, "network ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *network == 0 || fs.NArg() == 0 {
		return errors.New("usage: pqbind roster -network N binding.json ...")
	}
	var bs []binding.Binding
	for _, path := range fs.Args() {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// A file holds one binding or an array of them.
		var many []binding.Binding
		if err := json.Unmarshal(raw, &many); err != nil {
			var one binding.Binding
			if err := json.Unmarshal(raw, &one); err != nil {
				return fmt.Errorf("%s: not a binding", path)
			}
			many = []binding.Binding{one}
		}
		bs = append(bs, many...)
	}
	roster, err := binding.NewRoster(uint32(*network), bs)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := json.MarshalWrite(&buf, bs); err != nil {
		return err
	}
	for _, b := range bs {
		fmt.Fprintf(os.Stderr, "%s sunset=%d\n", b.NodeID, b.Sunset)
	}
	d := roster.Digest()
	fmt.Fprintf(os.Stderr, "roster-digest=%x\n", d[:])
	_, err = out.Write(buf.Bytes())
	return err
}
