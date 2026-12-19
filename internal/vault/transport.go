/*
Copyright 2026 The cert-manager Authors.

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
	"time"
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
//
// An entry idle for vaultTransportIdleTTL is dropped on the next lookup.
var sharedVaultTransports = &vaultTransportPool{
	transports: make(map[vaultTransportKey]*vaultTransportEntry),
}

// vaultTransportIdleTTL is how long a pooled transport stays after a client
// last took it. The next lookup drops an entry idle for this long and closes
// its idle connections. That releases a client private key left by a
// certificate rotation or a deleted issuer.
const vaultTransportIdleTTL = 15 * time.Minute

// vaultTransportKey identifies a pooled transport. The server address is part
// of the key even though an https address is not stored on the transport:
// unix sockets must not share, and two Vault servers should not share a pool.
// caBundle and clientCert are hashes of the PEM and the parsed certificate.
// The pooled transport holds the TLS config, including a client private key
// when one is configured, until the entry has been idle for
// vaultTransportIdleTTL.
type vaultTransportKey struct {
	server     string
	serverName string
	caBundle   string
	clientCert string
}

type vaultTransportEntry struct {
	transport *http.Transport
	lastUsed  time.Time
}

type vaultTransportPool struct {
	mu         sync.Mutex
	transports map[vaultTransportKey]*vaultTransportEntry
	// now is the clock. Tests set it. A nil now uses time.Now.
	now func() time.Time
}

// getOrStore returns the transport already stored for key, or stores candidate
// and returns it. candidate must already carry its final TLS config.
// Taking a transport counts as use, including one that was about to expire.
// Other entries idle for vaultTransportIdleTTL are dropped, and their idle
// connections are closed after the pool lock is released.
func (p *vaultTransportPool) getOrStore(key vaultTransportKey, candidate *http.Transport) *http.Transport {
	transport, idle := p.reuseOrStore(key, candidate)
	for _, old := range idle {
		old.CloseIdleConnections()
	}
	return transport
}

// reuseOrStore records a use of key and returns the pooled transport plus
// any other transports that have been idle for vaultTransportIdleTTL.
func (p *vaultTransportPool) reuseOrStore(key vaultTransportKey, candidate *http.Transport) (*http.Transport, []*http.Transport) {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.currentTime()
	idle := p.dropIdle(now, key)
	if entry, ok := p.transports[key]; ok {
		entry.lastUsed = now
		return entry.transport, idle
	}
	p.transports[key] = &vaultTransportEntry{
		transport: candidate,
		lastUsed:  now,
	}
	return candidate, idle
}

// dropIdle removes entries other than keep that have been idle for
// vaultTransportIdleTTL. The caller holds p.mu.
func (p *vaultTransportPool) dropIdle(now time.Time, keep vaultTransportKey) []*http.Transport {
	var idle []*http.Transport
	for key, entry := range p.transports {
		if key == keep || now.Sub(entry.lastUsed) < vaultTransportIdleTTL {
			continue
		}
		idle = append(idle, entry.transport)
		delete(p.transports, key)
	}
	return idle
}

func (p *vaultTransportPool) currentTime() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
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
