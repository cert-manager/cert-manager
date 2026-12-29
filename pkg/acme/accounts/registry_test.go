/*
Copyright 2020 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package accounts

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/cert-manager/cert-manager/pkg/acme/client"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
)

func TestRegistry_AddClient(t *testing.T) {
	r := NewDefaultRegistry(func(options NewClientOptions) client.Interface {
		return newClientFromHTTPClient(http.DefaultClient, "cert-manager-test", options)
	})
	pk, err := pki.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}

	// Register a new client
	r.AddClient("abc", NewClientOptions{
		PrivateKey: pk,
	})

	c, err := r.GetClient("abc")
	if err != nil {
		t.Errorf("unexpected error getting client: %v", err)
	}
	if c == nil {
		t.Error("nil client returned")
	}
}

func TestRegistry_RemoveClient(t *testing.T) {
	r := NewDefaultRegistry(func(options NewClientOptions) client.Interface {
		return newClientFromHTTPClient(http.DefaultClient, "cert-manager-test", options)
	})
	pk, err := pki.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}

	// Register a new client
	r.AddClient("abc", NewClientOptions{
		PrivateKey: pk,
	})

	c, err := r.GetClient("abc")
	if err != nil {
		t.Errorf("unexpected error getting client: %v", err)
	}
	if c == nil {
		t.Error("nil client returned")
	}

	r.RemoveClient("abc")
	c, err = r.GetClient("abc")
	if err != ErrNotFound {
		t.Errorf("expected ErrNotFound but got: %v", err)
	}
	if c != nil {
		t.Error("expected nil client to be returned")
	}
}

func TestRegistry_RemoveClient_EmptyRegistry(t *testing.T) {
	r := NewDefaultRegistry(nil)
	r.RemoveClient("abc")
	c, err := r.GetClient("abc")
	if err != ErrNotFound {
		t.Errorf("expected ErrNotFound but got: %v", err)
	}
	if c != nil {
		t.Error("expected nil client to be returned")
	}
}

func TestRegistry_ListClients(t *testing.T) {
	r := NewDefaultRegistry(func(options NewClientOptions) client.Interface {
		return newClientFromHTTPClient(http.DefaultClient, "cert-manager-test", options)
	})
	pk, err := pki.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}

	// Register a new client
	r.AddClient("abc", NewClientOptions{
		PrivateKey: pk,
	})
	l := r.ListClients()
	if len(l) != 1 {
		t.Errorf("expected ListClients to have 1 item but it has %d", len(l))
	}

	// Register a second client
	r.AddClient("abc2", NewClientOptions{
		PrivateKey: pk,
	})
	l = r.ListClients()
	if len(l) != 2 {
		t.Errorf("expected ListClients to have 2 items but it has %d", len(l))
	}

	// Register a third client with the same options as the second, meaning
	// it should be de-duplicated
	r.AddClient("abc2", NewClientOptions{
		PrivateKey: pk,
	})
	l = r.ListClients()
	if len(l) != 2 {
		t.Errorf("expected ListClients to have 2 items but it has %d", len(l))
	}

	// Update the second client with a new server URL
	r.AddClient("abc2", NewClientOptions{
		Server:     "abc.com",
		PrivateKey: pk,
	})
	l = r.ListClients()
	if len(l) != 2 {
		t.Errorf("expected ListClients to have 2 items but it has %d", len(l))
	}
}

func TestRegistry_AddClient_UpdatesExistingWhenPrivateKeyChanges(t *testing.T) {
	r := NewDefaultRegistry(func(options NewClientOptions) client.Interface {
		return newClientFromHTTPClient(http.DefaultClient, "cert-manager-test", options)
	})
	pk, err := pki.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	pk2, err := pki.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}

	// Register a new client
	r.AddClient("abc", NewClientOptions{
		PrivateKey: pk,
	})
	l := r.ListClients()
	if len(l) != 1 {
		t.Errorf("expected ListClients to have 1 item but it has %d", len(l))
	}

	// Update the client with a new private key
	r.AddClient("abc", NewClientOptions{
		PrivateKey: pk2,
	})
	l = r.ListClients()
	if len(l) != 1 {
		t.Errorf("expected ListClients to have 1 item but it has %d", len(l))
	}
}

func TestRegistry_AddClient_UpdatesClientPKChecksum(t *testing.T) {
	r := NewDefaultRegistry(func(options NewClientOptions) client.Interface {
		return newClientFromHTTPClient(http.DefaultClient, "cert-manager-test", options)
	})
	pk, err := pki.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	pk2, err := pki.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}

	pkBytes, err := MarshalPrivateKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	pkChecksum := sha256.Sum256(pkBytes)
	pkChecksumString := base64.StdEncoding.EncodeToString(pkChecksum[:])

	// Register a new client
	r.AddClient("abc", NewClientOptions{
		PrivateKey: pk,
	})
	l := r.ListClients()
	if len(l) != 1 {
		t.Errorf("expected ListClients to have 1 item but it has %d", len(l))
	}

	isCached := r.IsKeyCheckSumCached(pkChecksumString, pk)
	if isCached == false {
		t.Fatal("checksum failed for same key")
	}

	isCached = r.IsKeyCheckSumCached(pkChecksumString, pk2)
	if isCached == true {
		t.Fatal("checksum reported same for different keys")
	}
}

func TestRegistry_AddClient_WithECDSAKey(t *testing.T) {
	r := NewDefaultRegistry(func(options NewClientOptions) client.Interface {
		return newClientFromHTTPClient(http.DefaultClient, "cert-manager-test", options)
	})

	// Generate an ECDSA key
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Register a new client with ECDSA key
	r.AddClient("abc", NewClientOptions{
		PrivateKey: ecdsaKey,
	})

	c, err := r.GetClient("abc")
	if err != nil {
		t.Errorf("unexpected error getting client: %v", err)
	}
	if c == nil {
		t.Error("nil client returned")
	}
}

func TestRegistry_AddClient_UpdatesExistingWhenECDSAKeyChanges(t *testing.T) {
	r := NewDefaultRegistry(func(options NewClientOptions) client.Interface {
		return newClientFromHTTPClient(http.DefaultClient, "cert-manager-test", options)
	})

	// Generate two different ECDSA keys
	ecdsaKey1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Register a new client with first ECDSA key
	r.AddClient("abc", NewClientOptions{
		PrivateKey: ecdsaKey1,
	})
	l := r.ListClients()
	if len(l) != 1 {
		t.Errorf("expected ListClients to have 1 item but it has %d", len(l))
	}

	// Update the client with a different ECDSA key
	r.AddClient("abc", NewClientOptions{
		PrivateKey: ecdsaKey2,
	})
	l = r.ListClients()
	if len(l) != 1 {
		t.Errorf("expected ListClients to have 1 item but it has %d", len(l))
	}
}

func TestRegistry_AddClient_UpdatesClientPKChecksum_ECDSA(t *testing.T) {
	r := NewDefaultRegistry(func(options NewClientOptions) client.Interface {
		return newClientFromHTTPClient(http.DefaultClient, "cert-manager-test", options)
	})

	// Generate two different ECDSA keys
	ecdsaKey1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Calculate checksum for first key
	pkBytes, err := x509.MarshalPKCS8PrivateKey(ecdsaKey1)
	if err != nil {
		t.Fatal(err)
	}
	pkChecksum := sha256.Sum256(pkBytes)
	pkChecksumString := base64.StdEncoding.EncodeToString(pkChecksum[:])

	// Register a new client with first ECDSA key
	r.AddClient("abc", NewClientOptions{
		PrivateKey: ecdsaKey1,
	})
	l := r.ListClients()
	if len(l) != 1 {
		t.Errorf("expected ListClients to have 1 item but it has %d", len(l))
	}

	// Verify checksum matches for same key
	isCached := r.IsKeyCheckSumCached(pkChecksumString, ecdsaKey1)
	if isCached == false {
		t.Fatal("checksum failed for same ECDSA key")
	}

	// Verify checksum doesn't match for different key
	isCached = r.IsKeyCheckSumCached(pkChecksumString, ecdsaKey2)
	if isCached == true {
		t.Fatal("checksum reported same for different ECDSA keys")
	}
}

func TestMarshalPrivateKey(t *testing.T) {
	rsaKey, err := pki.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	got, err := MarshalPrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	if want := x509.MarshalPKCS1PrivateKey(rsaKey); !bytes.Equal(got, want) {
		t.Error("RSA keys must be encoded as PKCS#1 to keep existing checksums stable")
	}

	got, err = MarshalPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	want, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("ECDSA keys must be encoded as PKCS#8")
	}
}
