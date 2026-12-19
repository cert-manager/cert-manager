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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	clientcorev1 "k8s.io/client-go/listers/core/v1"

	cmapiv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/cert-manager/cert-manager/test/unit/gen"
	"github.com/cert-manager/cert-manager/test/unit/listers"
)

func TestVaultTransportReusedForSameMaterial(t *testing.T) {
	spec := vaultTransportSpec{
		server:     "https://vault-reuse.example.com",
		serverName: "vault.internal",
		caPEM:      testLeafCertificate,
	}

	first := spec.config(t)
	second := spec.config(t)

	require.Same(t, first.HttpClient.Transport, second.HttpClient.Transport)
	transport := first.HttpClient.Transport.(*http.Transport)
	require.Equal(t, 10*time.Second, transport.TLSHandshakeTimeout)
	require.Equal(t, "vault.internal", transport.TLSClientConfig.ServerName)

	wantCA := x509.NewCertPool()
	require.True(t, wantCA.AppendCertsFromPEM([]byte(testLeafCertificate)))
	require.True(t, transport.TLSClientConfig.RootCAs.Equal(wantCA))
}

func TestVaultTransportNotReusedWhenMaterialDiffers(t *testing.T) {
	base := vaultTransportSpec{
		server:     "https://vault-distinct.example.com",
		serverName: "vault.internal",
		caPEM:      testLeafCertificate,
	}
	otherCert, otherKey := mustSelfSignedPEM(t, "other.example.com")

	tests := map[string]vaultTransportSpec{
		"different address": {
			server:     "https://vault-other.example.com",
			serverName: base.serverName,
			caPEM:      base.caPEM,
		},
		"different CA": {
			server:     base.server,
			serverName: base.serverName,
			caPEM:      testClientCertificate,
		},
		"different server name": {
			server:     base.server,
			serverName: "other.internal",
			caPEM:      base.caPEM,
		},
		"different client certificate": {
			server:     base.server,
			serverName: base.serverName,
			caPEM:      base.caPEM,
			clientPEM:  otherCert,
			clientKey:  otherKey,
		},
	}

	baseWithCert := base
	baseWithCert.clientPEM = testClientCertificate
	baseWithCert.clientKey = testClientCertificatePrivateKey
	baseTransport := baseWithCert.config(t).HttpClient.Transport

	for name, spec := range tests {
		t.Run(name, func(t *testing.T) {
			if spec.clientPEM == "" {
				spec.clientPEM = testClientCertificate
				spec.clientKey = testClientCertificatePrivateKey
			}
			require.NotSame(t, baseTransport, spec.config(t).HttpClient.Transport)
		})
	}
}

func TestVaultTransportReusedForClientCertificate(t *testing.T) {
	spec := vaultTransportSpec{
		server:    "https://vault-mtls.example.com",
		clientPEM: testClientCertificate,
		clientKey: testClientCertificatePrivateKey,
	}

	require.Same(t, spec.config(t).HttpClient.Transport, spec.config(t).HttpClient.Transport)
}

func TestVaultTransportReusedWhenCABundleComesFromSecret(t *testing.T) {
	server := "https://vault-ca-source.example.com"
	inline := vaultTransportSpec{server: server, caPEM: testLeafCertificate}.config(t)

	fromSecret := vaultConfig(t, gen.Issuer("vault-issuer", gen.SetIssuerVault(cmapiv1.VaultIssuer{
		Server: server,
		CABundleSecretRef: &cmmeta.SecretKeySelector{
			Name: "bundle",
		},
	})), secretDataLister(map[string]map[string][]byte{
		"bundle": {cmmeta.TLSCAKey: []byte(testLeafCertificate)},
	}))

	require.Same(t, inline.HttpClient.Transport, fromSecret.HttpClient.Transport)
}

func TestVaultTransportUnixSocketIsNotPooled(t *testing.T) {
	spec := vaultTransportSpec{server: "unix:///var/run/vault.sock"}

	require.NotSame(t, spec.config(t).HttpClient.Transport, spec.config(t).HttpClient.Transport)
}

func TestVaultTransportClientCertificateLoginDoesNotMutateSharedTransport(t *testing.T) {
	authCert, authKey := mustSelfSignedPEM(t, "auth.example.com")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unreachable", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	v := &Vault{
		namespace: "test-namespace",
		secretsLister: secretDataLister(map[string]map[string][]byte{
			"issuer-client": {
				corev1.TLSCertKey:       []byte(testClientCertificate),
				corev1.TLSPrivateKeyKey: []byte(testClientCertificatePrivateKey),
			},
			"auth-client": {
				corev1.TLSCertKey:       []byte(authCert),
				corev1.TLSPrivateKeyKey: []byte(authKey),
			},
		}),
		issuer: gen.Issuer("vault-issuer", gen.SetIssuerVault(cmapiv1.VaultIssuer{
			Server: server.URL,
			ClientCertSecretRef: &cmmeta.SecretKeySelector{
				Name: "issuer-client",
			},
			ClientKeySecretRef: &cmmeta.SecretKeySelector{
				Name: "issuer-client",
			},
		})),
	}

	cfg, err := v.newConfig()
	require.NoError(t, err)
	cfg.MaxRetries = 0
	cfg.Timeout = time.Second

	shared := cfg.HttpClient.Transport.(*http.Transport)
	require.Len(t, shared.TLSClientConfig.Certificates, 1)
	leafBefore := append([]byte(nil), shared.TLSClientConfig.Certificates[0].Certificate[0]...)
	// Spare capacity makes an aliased append visible. tls.Config.Clone shares
	// the slice header, so a write into the extra slot changes this transport.
	padded := make([]tls.Certificate, 1, 2)
	padded[0] = shared.TLSClientConfig.Certificates[0]
	shared.TLSClientConfig.Certificates = padded
	tlsConfig := shared.TLSClientConfig

	client, err := vaultapi.NewClient(cfg)
	require.NoError(t, err)

	_, _, err = v.requestTokenWithClientCertificate(&vaultClientWrapper{Client: client}, &cmapiv1.VaultClientCertificateAuth{
		SecretName: "auth-client",
		Name:       "role",
	})
	require.ErrorContains(t, err, "error calling Vault server")

	require.Same(t, tlsConfig, shared.TLSClientConfig)
	require.Len(t, shared.TLSClientConfig.Certificates, 1)
	require.Equal(t, leafBefore, shared.TLSClientConfig.Certificates[0].Certificate[0])
	require.Empty(t, shared.TLSClientConfig.Certificates[:2][1].Certificate)

	again, err := v.newConfig()
	require.NoError(t, err)
	require.Same(t, shared, again.HttpClient.Transport)
}

// TestVaultTransportClientCertificateLoginKeepsItsHTTP2Conn checks that the
// login certificate is presented on the token request and that a later
// request on the shared client is not. Transport.Clone on Go 1.27 leaves
// TLSNextProto nil, so the login connection is not inserted into the pool
// the issuer client keeps using.
func TestVaultTransportClientCertificateLoginKeepsItsHTTP2Conn(t *testing.T) {
	authCert, authKey := mustSelfSignedPEM(t, "auth.example.com")

	type seenRequest struct {
		proto string
		cn    string
	}
	var mu sync.Mutex
	var seen []seenRequest
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn := ""
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			cn = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		mu.Lock()
		seen = append(seen, seenRequest{proto: r.Proto, cn: cn})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"auth":{"client_token":"token-1","lease_duration":60}}`); err != nil {
			return
		}
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	v := &Vault{
		namespace: "test-namespace",
		secretsLister: secretDataLister(map[string]map[string][]byte{
			"auth-client": {
				corev1.TLSCertKey:       []byte(authCert),
				corev1.TLSPrivateKeyKey: []byte(authKey),
			},
		}),
		issuer: gen.Issuer("vault-issuer", gen.SetIssuerVault(cmapiv1.VaultIssuer{
			Server:   srv.URL,
			CABundle: caPEM,
		})),
	}

	cfg, err := v.newConfig()
	require.NoError(t, err)
	cfg.MaxRetries = 0
	client, err := vaultapi.NewClient(cfg)
	require.NoError(t, err)

	_, _, err = v.requestTokenWithClientCertificate(&vaultClientWrapper{Client: client}, &cmapiv1.VaultClientCertificateAuth{
		SecretName: "auth-client",
		Name:       "role",
	})
	require.NoError(t, err)

	resp, err := client.Logical().ReadRaw("sys/health")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []seenRequest{
		{proto: "HTTP/2.0", cn: "auth.example.com"},
		{proto: "HTTP/2.0", cn: ""},
	}, seen)
}

func TestVaultTransportPoolExpiresAfterIdle(t *testing.T) {
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	keyA := vaultTransportKey{server: "https://a.example.com"}
	keyB := vaultTransportKey{server: "https://b.example.com"}

	t.Run("kept until the idle time has passed", func(t *testing.T) {
		now := start
		p := newTestTransportPool(func() time.Time { return now })
		a := &http.Transport{}
		require.Same(t, a, p.getOrStore(keyA, a))

		now = now.Add(vaultTransportIdleTTL - time.Nanosecond)
		p.getOrStore(keyB, &http.Transport{})
		require.Same(t, a, p.transports[keyA].transport)
		require.Same(t, a, p.getOrStore(keyA, &http.Transport{}))
		require.Len(t, p.transports, 2)
	})

	t.Run("dropped once idle for the ttl", func(t *testing.T) {
		now := start
		p := newTestTransportPool(func() time.Time { return now })
		a := &http.Transport{}
		require.Same(t, a, p.getOrStore(keyA, a))

		now = now.Add(vaultTransportIdleTTL)
		b := &http.Transport{}
		require.Same(t, b, p.getOrStore(keyB, b))
		require.Len(t, p.transports, 1)

		replacement := &http.Transport{}
		require.Same(t, replacement, p.getOrStore(keyA, replacement))
	})

	t.Run("taking a transport counts as use", func(t *testing.T) {
		now := start
		p := newTestTransportPool(func() time.Time { return now })
		a := &http.Transport{}
		require.Same(t, a, p.getOrStore(keyA, a))

		now = now.Add(vaultTransportIdleTTL)
		require.Same(t, a, p.getOrStore(keyA, &http.Transport{}))
		require.Len(t, p.transports, 1)
	})

	t.Run("a use restarts the idle time", func(t *testing.T) {
		now := start
		p := newTestTransportPool(func() time.Time { return now })
		a := &http.Transport{}
		require.Same(t, a, p.getOrStore(keyA, a))

		now = now.Add(14 * time.Minute)
		require.Same(t, a, p.getOrStore(keyA, &http.Transport{}))

		now = now.Add(vaultTransportIdleTTL - time.Nanosecond)
		p.getOrStore(keyB, &http.Transport{})
		require.Same(t, a, p.transports[keyA].transport)

		now = now.Add(time.Nanosecond)
		p.getOrStore(keyB, &http.Transport{})
		_, ok := p.transports[keyA]
		require.False(t, ok)
	})
}

func TestVaultTransportPoolClosesIdleConnections(t *testing.T) {
	var mu sync.Mutex
	var addrs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		addrs = append(addrs, r.RemoteAddr)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	p := newTestTransportPool(func() time.Time { return now })
	key := vaultTransportKey{server: srv.URL}
	transport := &http.Transport{}
	require.Same(t, transport, p.getOrStore(key, transport))

	get := func() string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		require.NoError(t, err)
		resp, err := transport.RoundTrip(req)
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		mu.Lock()
		defer mu.Unlock()
		return addrs[len(addrs)-1]
	}

	first := get()
	require.Equal(t, first, get())

	now = now.Add(vaultTransportIdleTTL)
	p.getOrStore(vaultTransportKey{server: "https://other.example.com"}, &http.Transport{})
	require.NotEqual(t, first, get())
}

func newTestTransportPool(now func() time.Time) *vaultTransportPool {
	return &vaultTransportPool{
		transports: make(map[vaultTransportKey]*vaultTransportEntry),
		now:        now,
	}
}

func TestVaultTransportConcurrentReuse(t *testing.T) {
	spec := vaultTransportSpec{
		server:     "https://vault-concurrent.example.com",
		serverName: "vault.internal",
		caPEM:      testLeafCertificate,
		clientPEM:  testClientCertificate,
		clientKey:  testClientCertificatePrivateKey,
	}

	const n = 32
	transports := make([]http.RoundTripper, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := range n {
		go func() {
			defer wg.Done()
			cfg, err := spec.vault(t).newConfig()
			errs[i] = err
			if err == nil {
				transports[i] = cfg.HttpClient.Transport
			}
		}()
	}
	wg.Wait()

	for i := range n {
		require.NoError(t, errs[i])
		require.Same(t, transports[0], transports[i])
	}
}

type vaultTransportSpec struct {
	server     string
	serverName string
	caPEM      string
	clientPEM  string
	clientKey  string
}

func (s vaultTransportSpec) config(t *testing.T) *vaultapi.Config {
	t.Helper()
	cfg, err := s.vault(t).newConfig()
	require.NoError(t, err)
	return cfg
}

func (s vaultTransportSpec) vault(t *testing.T) *Vault {
	t.Helper()

	issuer := cmapiv1.VaultIssuer{
		Server:     s.server,
		ServerName: s.serverName,
	}
	var secrets map[string]map[string][]byte
	if s.caPEM != "" {
		issuer.CABundle = []byte(s.caPEM)
	}
	if s.clientPEM != "" {
		issuer.ClientCertSecretRef = &cmmeta.SecretKeySelector{Name: "client"}
		issuer.ClientKeySecretRef = &cmmeta.SecretKeySelector{Name: "client"}
		secrets = map[string]map[string][]byte{
			"client": {
				corev1.TLSCertKey:       []byte(s.clientPEM),
				corev1.TLSPrivateKeyKey: []byte(s.clientKey),
			},
		}
	}

	return &Vault{
		namespace:     "test-namespace",
		secretsLister: secretDataLister(secrets),
		issuer:        gen.Issuer("vault-issuer", gen.SetIssuerVault(issuer)),
	}
}

func vaultConfig(t *testing.T, issuer *cmapiv1.Issuer, lister *listers.FakeSecretLister) *vaultapi.Config {
	t.Helper()
	v := &Vault{
		namespace:     "test-namespace",
		secretsLister: lister,
		issuer:        issuer,
	}
	cfg, err := v.newConfig()
	require.NoError(t, err)
	return cfg
}

func secretDataLister(secrets map[string]map[string][]byte) *listers.FakeSecretLister {
	return listers.FakeSecretListerFrom(listers.NewFakeSecretLister(), func(f *listers.FakeSecretLister) {
		f.SecretsFn = func(string) clientcorev1.SecretNamespaceLister {
			return listers.FakeSecretNamespaceListerFrom(listers.NewFakeSecretNamespaceLister(), func(fn *listers.FakeSecretNamespaceLister) {
				fn.GetFn = func(name string) (*corev1.Secret, error) {
					data, ok := secrets[name]
					if !ok {
						return nil, fmt.Errorf("secret %q not found", name)
					}
					return &corev1.Secret{Data: data}, nil
				}
			})
		}
	})
}

func mustSelfSignedPEM(t *testing.T, commonName string) (certPEM, keyPEM string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}
