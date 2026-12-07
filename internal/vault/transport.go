/*
Copyright The cert-manager Authors.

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

package vault

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
)

// sharedVaultTransports reuses one *http.Transport for every Vault client that
// dials the same server with the same TLS material. The transport owns the
// connection pool, so later sign and login calls can reuse TLS sessions.
//
// A transport is published only after its TLS config has been set. Callers
// must not mutate it afterwards. Client-certificate login clones the transport
// before appending the login certificate.
//
// unix:// addresses are not pooled. Vault's client writes DialContext on the
// transport to pin the socket, which races if that transport is shared.
var sharedVaultTransports = &vaultTransportPool{
	transports: make(map[vaultTransportKey]*http.Transport),
}

// vaultTransportKey identifies a pooled transport. The server address is part
// of the key even though an https address is not stored on the transport:
// unix sockets must not share, and two Vault servers should not share a pool.
// caBundle and clientCert are hashes of the PEM and the parsed certificate,
// so the map does not retain a second copy of a private key.
type vaultTransportKey struct {
	server     string
	serverName string
	caBundle   string
	clientCert string
}

type vaultTransportPool struct {
	mu         sync.Mutex
	transports map[vaultTransportKey]*http.Transport
}

// getOrStore returns the transport already stored for key, or stores candidate
// and returns it. candidate must already carry its final TLS config.
func (p *vaultTransportPool) getOrStore(key vaultTransportKey, candidate *http.Transport) *http.Transport {
	p.mu.Lock()
	defer p.mu.Unlock()

	if existing, ok := p.transports[key]; ok {
		return existing
	}
	p.transports[key] = candidate
	return candidate
}

// reuseVaultTransport reports whether clients for server can share a transport.
func reuseVaultTransport(server string) bool {
	return !strings.HasPrefix(server, "unix://")
}

// vaultTransportKeyFor builds the pool key. ok is false when the client
// certificate cannot be hashed; the caller then keeps a private transport.
func vaultTransportKeyFor(server, serverName string, caBundle []byte, clientCertificate *tls.Certificate) (vaultTransportKey, bool) {
	key := vaultTransportKey{
		server:     server,
		serverName: serverName,
	}
	if len(caBundle) > 0 {
		sum := sha256.Sum256(caBundle)
		key.caBundle = hex.EncodeToString(sum[:])
	}
	if clientCertificate != nil {
		sum, err := hashTLSCertificate(clientCertificate)
		if err != nil {
			return vaultTransportKey{}, false
		}
		key.clientCert = sum
	}
	return key, true
}

func hashTLSCertificate(cert *tls.Certificate) (string, error) {
	h := sha256.New()
	for _, asn1 := range cert.Certificate {
		h.Write(asn1)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return "", err
	}
	h.Write(pkcs8)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// applyVaultTLS sets the issuer TLS fields on a transport that has not been
// published. Fields the issuer leaves empty keep the values vault.DefaultConfig
// applied from the environment.
func applyVaultTLS(transport *http.Transport, rootCAs *x509.CertPool, clientCertificate *tls.Certificate, serverName string) {
	if rootCAs != nil {
		transport.TLSClientConfig.RootCAs = rootCAs
	}
	if clientCertificate != nil {
		transport.TLSClientConfig.Certificates = []tls.Certificate{*clientCertificate}
	}
	if len(serverName) != 0 {
		transport.TLSClientConfig.ServerName = serverName
	}
}
