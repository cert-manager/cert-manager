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

package vault

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	vault "github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/sdk/helper/certutil"
	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	internalinformers "github.com/cert-manager/cert-manager/internal/informers"
	v1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	logf "github.com/cert-manager/cert-manager/pkg/logs"
	cmerrors "github.com/cert-manager/cert-manager/pkg/util/errors"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
)

var _ Interface = &Vault{}

// ClientBuilder is a function type that returns a new Interface.
// Can be used in tests to create a mock signer of Vault certificate requests.
type ClientBuilder func(ctx context.Context, namespace string, _ func(ns string) CreateToken, _ internalinformers.SecretLister, _ v1.GenericIssuer, canUseAmbientCredentials bool) (Interface, error)

// Interface implements various high level functionality related to connecting
// with a Vault server, verifying its status and signing certificate request for
// Vault's certificate.
type Interface interface {
	Sign(csrPEM []byte, duration time.Duration) (certPEM []byte, caPEM []byte, err error)
	IsVaultInitializedAndUnsealed() error
}

// Client implements functionality to talk to a Vault server.
type Client interface {
	NewRequest(method, requestPath string) *vault.Request
	RawRequest(r *vault.Request) (*vault.Response, error)
	SetToken(v string)
	CloneConfig() *vault.Config
	Write(path string, data map[string]any) (*vault.Secret, error)
}

// vaultClientWrapper wraps *vault.Client to satisfy the Client interface.
type vaultClientWrapper struct {
	*vault.Client
}

func (w *vaultClientWrapper) Write(path string, data map[string]any) (*vault.Secret, error) {
	return w.Client.Logical().Write(path, data)
}

// awsLoginPath returns the login path of the AWS auth method mounted at
// mountPath, in the form that Write expects. Write prepends "/v1/" itself, so
// the "/v1" prefix of a mount path such as the default "/v1/auth/aws" must be
// dropped, otherwise the login request goes to "/v1/v1/auth/aws/login".
//
// A mount path without the "/v1" prefix, such as "auth/aws", is accepted too. As
// a result a mount whose own name starts with "v1/" has to be written with the
// prefix, for example "/v1/v1/aws", because "v1/aws" is read as "/v1/aws".
func awsLoginPath(mountPath string) string {
	loginPath := path.Join(mountPath, "login")
	return strings.TrimPrefix(strings.TrimPrefix(loginPath, "/"), "v1/")
}

// For mocking purposes.
type CreateToken func(ctx context.Context, saName string, req *authv1.TokenRequest, opts metav1.CreateOptions) (*authv1.TokenRequest, error)

// Vault implements Interface and holds a Vault issuer, secrets lister and a
// Vault client.
type Vault struct {
	createToken              CreateToken // Uses the same namespace as below.
	secretsLister            internalinformers.SecretLister
	issuer                   v1.GenericIssuer
	namespace                string
	canUseAmbientCredentials bool

	// ctx is the context passed to New. Sign has no context parameter, so a
	// rejected cached token logs in again with this one.
	ctx context.Context

	// tokenFromCache is true when the token setToken installed was read from
	// the cache. A 403 during sign is retried only then. A token just returned
	// by a login was not cached, so another login cannot help. The flag is
	// atomic because tests log in through one Vault from many goroutines.
	tokenFromCache atomic.Bool

	// tokenInUse is the token setToken installed on the client. A 403 removes
	// the cache entry only when it still holds this token. The pointer is
	// atomic because tests log in through one Vault from many goroutines.
	tokenInUse atomic.Pointer[string]

	// The pattern below, of namespaced and non-namespaced Vault clients, is copied from Hashicorp Nomad:
	// https://github.com/hashicorp/nomad/blob/6e4410a9b13ce167bc7ef53da97c621b5c9dcd12/nomad/vault.go#L180-L190

	// client is the Vault API client used for Namespace-relative integrations
	// with the Vault API (anything except `/v1/sys`).
	// The namespace feature is only available in Vault Enterprise.
	// The namespace HTTP header (X-Vault-Namespace) is ignored by the open source version of Vault.
	// See https://www.vaultproject.io/docs/enterprise/namespaces
	client Client

	// clientSys is the Vault API client used for non-Namespace-relative integrations
	// with the Vault API (anything involving `/v1/sys`). This client is never configured
	// with a Vault namespace, because these endpoints may return errors if a namespace
	// header is provided
	// See https://developer.hashicorp.com/vault/docs/enterprise/namespaces#root-only-api-paths
	clientSys Client
}

// New returns a new Vault instance with the given namespace, issuer and
// secrets lister.
// Returned errors may be network failures and should be considered for
// retrying.
func New(ctx context.Context, namespace string, createTokenFn func(ns string) CreateToken, secretsLister internalinformers.SecretLister, issuer v1.GenericIssuer, canUseAmbientCredentials bool) (Interface, error) {
	v, err := newVault(ctx, namespace, createTokenFn, secretsLister, issuer, canUseAmbientCredentials)
	if err != nil {
		return nil, sanitizeError(err)
	}

	return v, nil
}

func newVault(ctx context.Context, namespace string, createTokenFn func(ns string) CreateToken, secretsLister internalinformers.SecretLister, issuer v1.GenericIssuer, canUseAmbientCredentials bool) (*Vault, error) {
	v := &Vault{
		createToken:              createTokenFn(namespace),
		secretsLister:            secretsLister,
		namespace:                namespace,
		issuer:                   issuer,
		canUseAmbientCredentials: canUseAmbientCredentials,
		ctx:                      ctx,
	}

	cfg, err := v.newConfig()
	if err != nil {
		return nil, err
	}

	client, err := vault.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("error initializing Vault client: %s", err.Error())
	}

	// Set the Vault namespace.
	// An empty namespace string will cause the client to not send the namespace related HTTP headers to Vault.
	clientNS := &vaultClientWrapper{client.WithNamespace(issuer.GetSpec().Vault.Namespace)}

	// Use the (maybe) namespaced client to authenticate.
	// If a Vault namespace is configured, then the authentication endpoints are
	// expected to be in that namespace.
	if err := v.setToken(ctx, clientNS); err != nil {
		return nil, err
	}

	// A client for use with namespaced API paths
	v.client = clientNS

	// Create duplicate Vault client without a namespace, for interacting with root-only API paths.
	// For backwards compatibility, this client will use the token from the namespaced client,
	// although this is probably unnecessary / bad practice, since we only
	// interact with the sys/health endpoint which is an unauthenticated endpoint:
	// https://github.com/hashicorp/vault/issues/209#issuecomment-102485565.
	v.clientSys = &vaultClientWrapper{clientNS.WithNamespace("")}

	return v, nil
}

// requestContext is the context New was called with. New always sets ctx.
// Sign tests build a Vault literal and leave it nil, and the 403 retry
// reads this.
func (v *Vault) requestContext() context.Context {
	if v.ctx == nil {
		return context.Background()
	}
	return v.ctx
}

// Sign will connect to a Vault instance to sign a certificate signing request.
func (v *Vault) Sign(csrPEM []byte, duration time.Duration) (cert []byte, ca []byte, err error) {
	cert, ca, err = v.sign(csrPEM, duration)

	return cert, ca, sanitizeError(err)
}

func (v *Vault) sign(csrPEM []byte, duration time.Duration) (cert []byte, ca []byte, err error) {
	csr, err := pki.DecodeX509CertificateRequestBytes(csrPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode CSR for signing: %s", err)
	}

	parameters := map[string]string{
		"common_name": csr.Subject.CommonName,
		"alt_names":   strings.Join(csr.DNSNames, ","),
		"ip_sans":     strings.Join(pki.IPAddressesToString(csr.IPAddresses), ","),
		"uri_sans":    strings.Join(pki.URLsToString(csr.URIs), ","),
		"ttl":         duration.String(),
		"csr":         string(csrPEM),

		"exclude_cn_from_sans": "true",
	}

	// A cached token can be revoked before its lease is up. Vault reports
	// that, and a policy denial, as a 403. When this sign used a cached
	// token, drop the entry if it still holds the token this client
	// presented, log in once, and post the sign once more. A replacement
	// another signer stored is kept and used for that retry. A token just
	// returned by a login is left alone. A login error is returned as a
	// token refresh error so the caller retries it the way it retries a
	// failure from New. A second 403 stays a sign error.
	resp, err := v.rawSign(parameters)
	if v.refreshTokenAfterAuthFailure(err) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err := v.setToken(v.requestContext(), v.client); err != nil {
			return nil, nil, &tokenRefreshError{err: err}
		}
		resp, err = v.rawSign(parameters)
	}
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return nil, nil, err
	}

	vaultResult := certutil.Secret{}
	err = resp.DecodeJSON(&vaultResult)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode response returned by vault: %s", err)
	}

	certPEM, caPEM, leafCert, err := extractCertificatesFromVaultCertificateSecret(&vaultResult)
	if err != nil {
		return nil, nil, err
	}

	// When the path points at the "issue" endpoint, Vault returns its own key
	// pair. The issuing controller rejects that too, but this names the cause.
	// See https://github.com/cert-manager/cert-manager/issues/8234
	matches, err := pki.PublicKeyMatchesCSR(leafCert.PublicKey, csr)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to compare public keys: %s", err)
	}

	if !matches {
		return nil, nil, fmt.Errorf(
			"the public key in the certificate returned by Vault does not match the public key in the CSR; " +
				"this usually means the Vault path is configured to use the 'issue' endpoint " +
				"instead of the 'sign' endpoint (e.g., use 'pki/sign/role-name' instead of " +
				"'pki/issue/role-name')")
	}

	return certPEM, caPEM, nil
}

// rawSign posts one sign request. The request is built each time because
// SetJSONBody writes the body in place. A response error is wrapped so
// sanitizeError can still see it. The caller closes resp when it is non-nil.
func (v *Vault) rawSign(parameters map[string]string) (*vault.Response, error) {
	url := path.Join("/v1", v.issuer.GetSpec().Vault.Path)
	request := v.client.NewRequest("POST", url)
	if err := request.SetJSONBody(parameters); err != nil {
		return nil, fmt.Errorf("failed to build vault request: %s", err)
	}

	resp, err := v.client.RawRequest(request)
	if err != nil {
		return resp, fmt.Errorf("failed to sign certificate by vault: %w", err)
	}
	return resp, nil
}

// setClientToken installs token on the Vault client and remembers it. A later
// 403 removes the cache entry only when the entry still holds this token.
func (v *Vault) setClientToken(client Client, token string) {
	v.tokenInUse.Store(&token)
	client.SetToken(token)
}

// presentedToken is the token the last setToken installed. An unset value is
// empty, and compare-and-delete then leaves whatever the cache holds.
func (v *Vault) presentedToken() string {
	token := v.tokenInUse.Load()
	if token == nil {
		return ""
	}
	return *token
}

func (v *Vault) setToken(ctx context.Context, client Client) error {
	v.tokenFromCache.Store(false)

	// IMPORTANT: Because of backwards compatibility with older versions that
	// incorrectly allowed multiple authentication methods to be specified at
	// the time of validation, we must still allow multiple authentication methods
	// to be specified.
	// In terms of implementation, we will use the first authentication method.
	// The order of precedence is: tokenSecretRef, appRole, clientCertificate, kubernetes, aws

	tokenRef := v.issuer.GetSpec().Vault.Auth.TokenSecretRef
	if tokenRef != nil {
		token, err := v.tokenRef(tokenRef.Name, v.namespace, tokenRef.Key)
		if err != nil {
			return err
		}
		v.setClientToken(client, token)

		return nil
	}

	appRole := v.issuer.GetSpec().Vault.Auth.AppRole
	if appRole != nil {
		token, err := v.tokenWithAppRole(client, appRole)
		if err != nil {
			return err
		}
		v.setClientToken(client, token)

		return nil
	}

	clientCert := v.issuer.GetSpec().Vault.Auth.ClientCertificate
	if clientCert != nil {
		token, err := v.tokenWithClientCertificate(client, clientCert)
		if err != nil {
			return err
		}
		v.setClientToken(client, token)

		return nil
	}

	kubernetesAuth := v.issuer.GetSpec().Vault.Auth.Kubernetes
	if kubernetesAuth != nil {
		token, err := v.tokenWithKubernetesAuth(ctx, client, kubernetesAuth)
		if err != nil {
			return fmt.Errorf("while requesting a Vault token using the Kubernetes auth: %w", err)
		}
		v.setClientToken(client, token)
		return nil
	}

	awsAuth := v.issuer.GetSpec().Vault.Auth.AWS
	if awsAuth != nil {
		token, err := v.tokenWithAWSAuth(ctx, client, awsAuth)
		if err != nil {
			return fmt.Errorf("while requesting a Vault token using the AWS auth: %w", err)
		}
		v.setClientToken(client, token)
		return nil
	}

	return cmerrors.NewInvalidData("error initializing Vault client: unable to load credentials. One of: tokenSecretRef, appRoleSecretRef, clientCertificate, Kubernetes, or AWS auth must be set")
}

func (v *Vault) newConfig() (*vault.Config, error) {
	cfg := vault.DefaultConfig()
	cfg.Address = v.issuer.GetSpec().Vault.Server

	caBundle, err := v.caBundle()
	if err != nil {
		return nil, fmt.Errorf("failed to load vault CA bundle: %w", err)
	}

	var rootCAs *x509.CertPool
	if len(caBundle) != 0 {
		rootCAs = x509.NewCertPool()
		ok := rootCAs.AppendCertsFromPEM(caBundle)
		if !ok {
			return nil, fmt.Errorf("no Vault CA bundles loaded, check bundle contents")
		}
	}

	clientCertificate, err := v.clientCertificate()
	if err != nil {
		return nil, fmt.Errorf("failed to load vault client certificate: %w", err)
	}

	serverName := v.issuer.GetSpec().Vault.ServerName
	transport := cfg.HttpClient.Transport.(*http.Transport)
	applyVaultTLS(transport, rootCAs, clientCertificate, serverName)

	if !reuseVaultTransport(cfg.Address) {
		return cfg, nil
	}
	key, ok := vaultTransportKeyFor(cfg.Address, serverName, caBundle, clientCertificate)
	if !ok {
		return cfg, nil
	}
	cfg.HttpClient.Transport = sharedVaultTransports.getOrStore(key, transport)

	return cfg, nil
}

// caBundle returns the CA bundle for the Vault server. Can be used in Vault
// client configs to trust the connection to the Vault server. If no custom CA
// bundle is configured, an empty byte slice is returned.
// Assumes the in-line and Secret CA bundles are not both defined.
// If the `key` of the Secret CA bundle is not defined, its value defaults to
// `ca.crt`.
func (v *Vault) caBundle() ([]byte, error) {
	if len(v.issuer.GetSpec().Vault.CABundle) > 0 {
		return v.issuer.GetSpec().Vault.CABundle, nil
	}

	ref := v.issuer.GetSpec().Vault.CABundleSecretRef
	if ref == nil {
		return nil, nil
	}

	secret, err := v.secretsLister.Secrets(v.namespace).Get(ref.Name)
	if err != nil {
		return nil, fmt.Errorf("could not access secret '%s/%s': %s", v.namespace, ref.Name, err)
	}

	var key string
	if ref.Key != "" {
		key = ref.Key
	} else {
		key = cmmeta.TLSCAKey
	}

	certBytes, ok := secret.Data[key]
	if !ok {
		return nil, fmt.Errorf("no data for %q in secret '%s/%s'", key, v.namespace, ref.Name)
	}

	return certBytes, nil
}

// clientCertificate returns the Client Certificate for the Vault server.
// Can be used in Vault client configs when the server requires mTLS.
func (v *Vault) clientCertificate() (*tls.Certificate, error) {
	refCert := v.issuer.GetSpec().Vault.ClientCertSecretRef
	refPrivateKey := v.issuer.GetSpec().Vault.ClientKeySecretRef
	if refCert == nil || refPrivateKey == nil {
		return nil, nil
	}

	secretCert, err := v.secretsLister.Secrets(v.namespace).Get(refCert.Name)
	if err != nil {
		return nil, fmt.Errorf("could not access Secret '%s/%s': %s", v.namespace, refCert.Name, err)
	}
	secretPrivateKey, err := v.secretsLister.Secrets(v.namespace).Get(refPrivateKey.Name)
	if err != nil {
		return nil, fmt.Errorf("could not access Secret '%s/%s': %s", v.namespace, refPrivateKey.Name, err)
	}

	var keyCert string
	if refCert.Key != "" {
		keyCert = refCert.Key
	} else {
		keyCert = corev1.TLSCertKey
	}

	var keyPrivate string
	if refPrivateKey.Key != "" {
		keyPrivate = refPrivateKey.Key
	} else {
		keyPrivate = corev1.TLSPrivateKeyKey
	}

	certBytes, ok := secretCert.Data[keyCert]
	if !ok {
		return nil, fmt.Errorf("no data for %q in Secret '%s/%s'", keyCert, v.namespace, refCert.Name)
	}
	privateKeyBytes, ok := secretPrivateKey.Data[keyPrivate]
	if !ok {
		return nil, fmt.Errorf("no data for %q in Secret '%s/%s'", keyPrivate, v.namespace, refPrivateKey.Name)
	}

	cert, err := tls.X509KeyPair(certBytes, privateKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("could not parse the TLS certificate from Secrets '%s/%s'(cert) and '%s/%s'(key): %s", v.namespace, refCert.Name, v.namespace, refPrivateKey.Name, err)
	}
	return &cert, nil
}

func (v *Vault) tokenRef(name, namespace, key string) (string, error) {
	secret, err := v.secretsLister.Secrets(namespace).Get(name)
	if err != nil {
		return "", err
	}

	if key == "" {
		key = v1.DefaultVaultTokenAuthSecretKey
	}

	keyBytes, ok := secret.Data[key]
	if !ok {
		return "", fmt.Errorf("no data for %q in secret '%s/%s'", key, name, namespace)
	}

	token := string(keyBytes)
	token = strings.TrimSpace(token)

	return token, nil
}

func (v *Vault) appRoleRef(appRole *v1.VaultAppRole) (roleId, secretId string, err error) {
	roleId = strings.TrimSpace(appRole.RoleId)

	secret, err := v.secretsLister.Secrets(v.namespace).Get(appRole.SecretRef.Name)
	if err != nil {
		return "", "", err
	}

	key := appRole.SecretRef.Key

	keyBytes, ok := secret.Data[key]
	if !ok {
		return "", "", fmt.Errorf("no data for %q in secret '%s/%s'", key, v.namespace, appRole.SecretRef.Name)
	}

	secretId = string(keyBytes)
	secretId = strings.TrimSpace(secretId)

	return roleId, secretId, nil
}

// vaultLogin is a Vault login response. api.SecretAuth has no num_uses field,
// so the JSON is decoded here instead of into api.Secret.
type vaultLogin struct {
	Auth *vaultLoginAuth `json:"auth"`
	Data map[string]any  `json:"data"`
}

type vaultLoginAuth struct {
	ClientToken   string `json:"client_token"`
	LeaseDuration int    `json:"lease_duration"`
	// NumUses is how many requests Vault will still accept with this token.
	// Zero means the token has no use limit.
	NumUses int `json:"num_uses"`
}

// vaultToken reads the client token and its TTL from a Vault login response.
// The TTL is auth.lease_duration, in seconds. The top-level lease_duration is
// the TTL of a dynamic secret, not of the token, so it is not used. A missing
// auth block or a non-positive TTL returns a zero lease. share is false when
// auth.num_uses is above zero: Vault revokes that token after that many
// requests, so another caller must log in for its own. The lease stays zero.
// readLogin turns share false into a sentinel a normal zero lease never uses.
func vaultToken(login *vaultLogin) (string, time.Duration, bool, error) {
	// Nil is an empty login. TestVaultToken passes nil. readLogin rejects
	// a nil response and passes &login.
	if login == nil {
		return "", 0, true, nil
	}

	token, err := login.token()
	if err != nil {
		return "", 0, false, err
	}
	if login.Auth != nil && login.Auth.NumUses > 0 {
		return token, 0, false, nil
	}
	if login.Auth == nil || login.Auth.LeaseDuration <= 0 {
		return token, 0, true, nil
	}
	return token, time.Duration(login.Auth.LeaseDuration) * time.Second, true, nil
}

func (l *vaultLogin) token() (string, error) {
	if l.Auth != nil && l.Auth.ClientToken != "" {
		return l.Auth.ClientToken, nil
	}
	if l.Data == nil || l.Data["id"] == nil {
		return "", nil
	}
	id, ok := l.Data["id"].(string)
	if !ok {
		return "", fmt.Errorf("token found but in the wrong format")
	}
	return id, nil
}

// readLogin decodes a Vault login response and returns the client token and
// the lease that may be cached. A nil response is an empty secret.
func readLogin(resp *vault.Response) (string, time.Duration, error) {
	if resp == nil {
		return "", 0, fmt.Errorf("vault returned empty secret")
	}
	var login vaultLogin
	if err := resp.DecodeJSON(&login); err != nil {
		return "", 0, fmt.Errorf("unable to decode JSON payload: %s", err.Error())
	}
	token, lease, share, err := vaultToken(&login)
	if err != nil {
		return "", 0, fmt.Errorf("unable to read token: %s", err.Error())
	}
	// A zero lease is an unlimited token that is safe to hand to every
	// singleflight waiter. A use-limited token must not be, and the sentinel
	// is how the cache tells those two results apart.
	if !share {
		lease = unshareableTokenLease
	}
	return token, lease, nil
}

func (v *Vault) requestTokenWithAppRoleRef(client Client, appRole *v1.VaultAppRole) (string, time.Duration, error) {
	roleId, secretId, err := v.appRoleRef(appRole)
	if err != nil {
		return "", 0, err
	}

	parameters := map[string]string{
		"role_id":   roleId,
		"secret_id": secretId,
	}

	authPath := appRole.Path
	if authPath == "" {
		authPath = "approle"
	}

	url := path.Join("/v1", "auth", authPath, "login")

	request := client.NewRequest("POST", url)

	err = request.SetJSONBody(parameters)
	if err != nil {
		return "", 0, fmt.Errorf("error encoding Vault parameters: %s", err.Error())
	}

	resp, err := client.RawRequest(request)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return "", 0, fmt.Errorf("error logging in to Vault server: %w", err)
	}

	token, lease, err := readLogin(resp)
	if err != nil {
		return "", 0, err
	}

	if token == "" {
		return "", 0, errors.New("no token returned")
	}

	return token, lease, nil
}

func (v *Vault) requestTokenWithClientCertificate(client Client, clientCertificateAuth *v1.VaultClientCertificateAuth) (string, time.Duration, error) {
	// If secretName is set, load client certificate from Secret, otherwise assume that a
	// fitting client certificate is loaded in the client already.
	if len(clientCertificateAuth.SecretName) != 0 {
		secret, err := v.secretsLister.Secrets(v.namespace).Get(clientCertificateAuth.SecretName)
		if err != nil {
			return "", 0, err
		}

		cert, ok := secret.Data["tls.crt"]
		if !ok {
			return "", 0, fmt.Errorf("no data for tls.crt in secret '%s/%s'", v.namespace, clientCertificateAuth.SecretName)
		}
		key, ok := secret.Data["tls.key"]
		if !ok {
			return "", 0, fmt.Errorf("no data for tls.key in secret '%s/%s'", v.namespace, clientCertificateAuth.SecretName)
		}

		clientCertificate, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return "", 0, fmt.Errorf("error reading client certificate: %s", err.Error())
		}

		// The login certificate is only for this token request. CloneConfig copies
		// the http.Client and leaves the shared transport in place.
		cfg := client.CloneConfig()
		cfg.HttpClient.Transport = clientCertLoginTransport(cfg.HttpClient.Transport.(*http.Transport), clientCertificate)
		rawClient, err := vault.NewClient(cfg)
		if err != nil {
			return "", 0, fmt.Errorf("error initializing intermediary Vault client: %s", err.Error())
		}
		client = &vaultClientWrapper{rawClient}
	}

	parameters := map[string]string{
		"name": clientCertificateAuth.Name,
	}

	mountPath := clientCertificateAuth.Path
	if mountPath == "" {
		mountPath = v1.DefaultVaultClientCertificateAuthMountPath
	}

	url := path.Join(mountPath, "login")
	request := client.NewRequest("POST", url)
	err := request.SetJSONBody(parameters)
	if err != nil {
		return "", 0, fmt.Errorf("error encoding Vault parameters: %s", err.Error())
	}

	resp, err := client.RawRequest(request)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return "", 0, fmt.Errorf("error calling Vault server: %w", err)
	}

	token, lease, err := readLogin(resp)
	if err != nil {
		return "", 0, err
	}

	return token, lease, nil
}

// clientCertLoginTransport is a one-login transport that presents
// clientCertificate. tls.Config.Clone shares the Certificates backing
// array, so appending the login certificate writes into the pooled
// transport when that slice has spare capacity. The slice is copied first.
func clientCertLoginTransport(base *http.Transport, clientCertificate tls.Certificate) *http.Transport {
	cloned := base.Clone()
	if cloned.TLSClientConfig == nil {
		cloned.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	certs := append([]tls.Certificate{}, cloned.TLSClientConfig.Certificates...)
	certs = append(certs, clientCertificate)
	cloned.TLSClientConfig.Certificates = certs
	return cloned
}

func (v *Vault) requestTokenWithKubernetesAuth(ctx context.Context, client Client, kubernetesAuth *v1.VaultKubernetesAuth) (string, time.Duration, error) {
	var jwt string
	switch {
	case kubernetesAuth.SecretRef.Name != "":
		secret, err := v.secretsLister.Secrets(v.namespace).Get(kubernetesAuth.SecretRef.Name)
		if err != nil {
			return "", 0, err
		}

		key := kubernetesAuth.SecretRef.Key
		if key == "" {
			key = v1.DefaultVaultTokenAuthSecretKey
		}

		keyBytes, ok := secret.Data[key]
		if !ok {
			return "", 0, fmt.Errorf("no data for %q in secret '%s/%s'", key, v.namespace, kubernetesAuth.SecretRef.Name)
		}

		jwt = string(keyBytes)

	case kubernetesAuth.ServiceAccountRef != nil:
		defaultAudience := "vault://"
		if v.issuer.GetNamespace() != "" {
			defaultAudience += v.issuer.GetNamespace() + "/"
		}
		defaultAudience += v.issuer.GetName()

		audiences := append([]string(nil), kubernetesAuth.ServiceAccountRef.TokenAudiences...)
		audiences = append(audiences, defaultAudience, v.issuer.GetSpec().Vault.Server)

		tokenrequest, err := v.createToken(ctx, kubernetesAuth.ServiceAccountRef.Name, &authv1.TokenRequest{
			Spec: authv1.TokenRequestSpec{
				// The service account token will have two audiences generated by cert-manager:
				//
				// - The value of .spec.vault.server of the issuer.
				// - An issuer-specific format with the "vault" scheme.
				//   - vault://<namespace>/<issuer-name>   (for an Issuer)
				//   - vault://<issuer-name>               (for a ClusterIssuer)
				//
				// Audiences specified on the issuer are included along with the defaults audiences.
				//
				// Providing additional audiences is not considered a non-mitigatable security risk
				// as the token includes the namespace and service account in fields that cannot be set
				// by the issuer. When configuring Vault bind roles via the subject and "kubernetes.io"
				// claims instead of the audience claims.
				Audiences: audiences,

				// Since the JWT is only used to authenticate with Vault and is
				// immediately discarded, let's use the minimal duration
				// possible. 10 minutes is the minimum allowed by the Kubernetes
				// API.
				ExpirationSeconds: new(int64(600)),
			},
		}, metav1.CreateOptions{})
		if err != nil {
			return "", 0, fmt.Errorf("while requesting a token for the service account %s/%s: %s", v.issuer.GetNamespace(), kubernetesAuth.ServiceAccountRef.Name, err.Error())
		}

		jwt = tokenrequest.Status.Token
	default:
		return "", 0, fmt.Errorf("programmer mistake: both serviceAccountRef and tokenRef.name are empty")
	}

	parameters := map[string]string{
		"role": kubernetesAuth.Role,
		"jwt":  jwt,
	}

	mountPath := kubernetesAuth.Path
	if mountPath == "" {
		mountPath = v1.DefaultVaultKubernetesAuthMountPath
	}

	url := path.Join(mountPath, "login")
	request := client.NewRequest("POST", url)
	err := request.SetJSONBody(parameters)
	if err != nil {
		return "", 0, fmt.Errorf("error encoding Vault parameters: %s", err.Error())
	}

	resp, err := client.RawRequest(request)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return "", 0, fmt.Errorf("error calling Vault server: %w", err)
	}

	token, lease, err := readLogin(resp)
	if err != nil {
		return "", 0, err
	}

	return token, lease, nil
}

func (v *Vault) requestTokenWithAWSAuth(ctx context.Context, client Client, awsAuth *v1.VaultAWSAuth) (string, time.Duration, error) {
	mountPath := awsAuth.MountPath
	if mountPath == "" {
		mountPath = "/v1/auth/aws"
	}

	// Determine region, mirroring the logic used in the Route53 DNS solver.
	// When using ambient credentials and a region is found from environment
	// variables, the environment region takes precedence.
	useAmbientCredentials := awsAuth.ServiceAccountRef == nil

	// An Issuer/ClusterIssuer must never borrow the controller's ambient AWS identity
	// unless the operator has explicitly opted in via the appropriate ambient-credentials flag.
	if useAmbientCredentials && !v.canUseAmbientCredentials {
		return "", 0, fmt.Errorf("cannot authenticate to Vault using ambient AWS credentials: set auth.aws.serviceAccountRef, or enable ambient credentials via --issuer-ambient-credentials / --cluster-issuer-ambient-credentials")
	}

	var envRegionFound bool
	{
		envConfig, err := awsconfig.NewEnvConfig()
		if err == nil && envConfig.Region != "" {
			envRegionFound = true
		}
	}

	log := logf.FromContext(ctx)

	region := awsAuth.Region
	if region != "" && envRegionFound && useAmbientCredentials {
		// When using ambient credentials and the environment has a region,
		// ignore the user-provided region (consistent with Route53 behavior).
		log.Info(
			"Ignoring Issuer region",
			"reason", "Issuer is configured to use ambient credentials and AWS_REGION or AWS_DEFAULT_REGION environment variables were found",
			"suggestion", "The Issuer region field is optional when using ambient credentials and can be removed from your Issuer or ClusterIssuer",
			"issuer-region", region,
		)
		region = ""
	}
	if region == "" && !envRegionFound {
		// Default to us-east-1 as STS is a global service
		region = "us-east-1"
	}

	var creds aws.Credentials
	var resolvedRegion string

	// Get AWS credentials either via IRSA or ambient credentials
	if awsAuth.ServiceAccountRef != nil {
		var err error
		creds, resolvedRegion, err = v.getAWSCredentialsFromIRSA(ctx, awsAuth, region)
		if err != nil {
			return "", 0, err
		}
	} else {
		var err error
		creds, resolvedRegion, err = getAWSCredentialsFromAmbient(ctx, region)
		if err != nil {
			return "", 0, err
		}
	}

	// Use resolved region if original was empty
	if region == "" {
		region = resolvedRegion
	}

	if region == "" {
		region = "us-east-1"
	}

	// Generate the login data by signing a GetCallerIdentity request
	// (equivalent to hashicorp/go-secure-stdlib/awsutil.GenerateLoginData
	// but using AWS SDK v2 instead of v1)
	loginData, err := generateAWSLoginData(ctx, creds, awsAuth.VaultHeaderValue, region)
	if err != nil {
		return "", 0, fmt.Errorf("error generating AWS login data: %w", err)
	}
	loginData["role"] = awsAuth.Role

	// Logical Write parses the body into api.Secret and drops auth.num_uses.
	// RawRequest keeps the body so a use-limited token is not cached. PUT
	// matches Write.
	request := client.NewRequest("PUT", path.Join("/v1", awsLoginPath(mountPath)))
	if err := request.SetJSONBody(loginData); err != nil {
		return "", 0, fmt.Errorf("error encoding Vault parameters: %s", err.Error())
	}
	resp, err := client.RawRequest(request)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return "", 0, fmt.Errorf("error calling Vault server: %w", err)
	}

	token, lease, err := readLogin(resp)
	if err != nil {
		return "", 0, err
	}

	return token, lease, nil
}

// getAWSCredentialsFromIRSA exchanges a Kubernetes ServiceAccount token for AWS credentials
// using AssumeRoleWithWebIdentity. Returns the credentials and the resolved region from config.
func (v *Vault) getAWSCredentialsFromIRSA(ctx context.Context, awsAuth *v1.VaultAWSAuth, region string) (aws.Credentials, string, error) {
	audiences := []string{"sts.amazonaws.com"}
	if len(awsAuth.ServiceAccountRef.TokenAudiences) > 0 {
		audiences = append(audiences, awsAuth.ServiceAccountRef.TokenAudiences...)
	}

	tokenrequest, err := v.createToken(ctx, awsAuth.ServiceAccountRef.Name, &authv1.TokenRequest{
		Spec: authv1.TokenRequestSpec{
			Audiences:         audiences,
			ExpirationSeconds: new(int64(600)),
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return aws.Credentials{}, "", fmt.Errorf("while requesting a token for the service account %s/%s: %s", v.issuer.GetNamespace(), awsAuth.ServiceAccountRef.Name, err.Error())
	}

	// Exchange the K8s token for AWS credentials via AssumeRoleWithWebIdentity
	var cfgOpts []func(*awsconfig.LoadOptions) error
	if region != "" {
		cfgOpts = append(cfgOpts, awsconfig.WithRegion(region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, cfgOpts...)
	if err != nil {
		return aws.Credentials{}, "", fmt.Errorf("error loading AWS config: %w", err)
	}

	stsClient := sts.NewFromConfig(cfg)
	assumeResult, err := stsClient.AssumeRoleWithWebIdentity(ctx, &sts.AssumeRoleWithWebIdentityInput{
		RoleArn:          &awsAuth.IAMRoleARN,
		RoleSessionName:  new("cert-manager"),
		WebIdentityToken: &tokenrequest.Status.Token,
	})
	if err != nil {
		return aws.Credentials{}, "", fmt.Errorf("error assuming role with web identity: %w", err)
	}

	creds := aws.Credentials{
		AccessKeyID:     *assumeResult.Credentials.AccessKeyId,
		SecretAccessKey: *assumeResult.Credentials.SecretAccessKey,
		SessionToken:    *assumeResult.Credentials.SessionToken,
	}

	return creds, cfg.Region, nil
}

// getAWSCredentialsFromAmbient retrieves AWS credentials from the environment
// (EC2 instance profile, ECS task role, EKS Pod Identity, etc.). Returns the credentials and the resolved region from config.
func getAWSCredentialsFromAmbient(ctx context.Context, region string) (aws.Credentials, string, error) {
	var cfgOpts []func(*awsconfig.LoadOptions) error
	if region != "" {
		cfgOpts = append(cfgOpts, awsconfig.WithRegion(region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, cfgOpts...)
	if err != nil {
		return aws.Credentials{}, "", fmt.Errorf("error loading AWS config: %w", err)
	}

	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return aws.Credentials{}, "", fmt.Errorf("error retrieving AWS credentials: %w", err)
	}

	return creds, cfg.Region, nil
}

// generateAWSLoginData creates a signed AWS GetCallerIdentity request and returns
// the login data map expected by Vault's AWS auth backend.
// This is equivalent to hashicorp/go-secure-stdlib/awsutil.GenerateLoginData
// but uses AWS SDK v2 instead of v1.
func generateAWSLoginData(ctx context.Context, creds aws.Credentials, headerValue, region string) (map[string]any, error) {
	stsEndpoint := fmt.Sprintf("https://sts.%s.amazonaws.com/", region)
	reqBody := "Action=GetCallerIdentity&Version=2011-06-15"

	stsReq, err := http.NewRequestWithContext(ctx, http.MethodPost, stsEndpoint, strings.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("error creating STS request: %w", err)
	}
	stsReq.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")

	if headerValue != "" {
		stsReq.Header["X-Vault-AWS-IAM-Server-ID"] = []string{headerValue}
	}

	hash := sha256.Sum256([]byte(reqBody))
	payloadHash := hex.EncodeToString(hash[:])

	signer := v4.NewSigner()
	if err := signer.SignHTTP(ctx, creds, stsReq, payloadHash, "sts", region, time.Now()); err != nil {
		return nil, fmt.Errorf("error signing AWS request: %w", err)
	}

	headersJSON, err := json.Marshal(stsReq.Header)
	if err != nil {
		return nil, fmt.Errorf("error encoding headers: %w", err)
	}

	loginData := map[string]any{
		"iam_http_request_method": stsReq.Method,
		"iam_request_url":         base64.StdEncoding.EncodeToString([]byte(stsReq.URL.String())),
		"iam_request_headers":     base64.StdEncoding.EncodeToString(headersJSON),
		"iam_request_body":        base64.StdEncoding.EncodeToString([]byte(reqBody)),
	}

	return loginData, nil
}

// extractCertificatesFromVaultCertificateSecret returns the certificate chain
// and the CA of the Vault response, with the leaf that it already parsed.
// Callers therefore do not parse the same bytes twice.
func extractCertificatesFromVaultCertificateSecret(secret *certutil.Secret) ([]byte, []byte, *x509.Certificate, error) {
	parsedBundle, err := certutil.ParsePKIMap(secret.Data)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to decode response returned by vault: %s", err)
	}

	vbundle, err := parsedBundle.ToCertBundle()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unable to convert certificate bundle to PEM bundle: %s", err.Error())
	}

	bundle, err := pki.ParseSingleCertificateChainPEM([]byte(
		strings.Join(append(
			vbundle.CAChain,
			vbundle.IssuingCA,
			vbundle.Certificate,
		), "\n")))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to parse certificate chain from vault: %w", err)
	}

	// A response with a CA and no certificate parses without an error and
	// leaves Certificate nil. Reject it here, so no caller dereferences nil.
	if parsedBundle.Certificate == nil {
		return nil, nil, nil, fmt.Errorf("no certificate in the response returned by vault")
	}

	return bundle.ChainPEM, bundle.CAPEM, parsedBundle.Certificate, nil
}

func (v *Vault) IsVaultInitializedAndUnsealed() error {
	return sanitizeError(v.isVaultInitializedAndUnsealed())
}

func (v *Vault) isVaultInitializedAndUnsealed() error {
	healthURL := path.Join("/v1", "sys", "health")
	healthRequest := v.clientSys.NewRequest("GET", healthURL)
	healthResp, err := v.clientSys.RawRequest(healthRequest)

	if healthResp != nil {
		defer healthResp.Body.Close()
	}

	// 200 = if initialized, unsealed, and active
	// 429 = if unsealed and standby
	// 472 = if disaster recovery mode replication secondary and active
	// 473 = if performance standby
	// 501 = if not initialized
	// 503 = if sealed
	//nolint: usestdlibvars // We use the numeric error codes here that we got from the Vault docs.
	if err != nil {
		switch {
		case healthResp == nil:
			return err
		case healthResp.StatusCode == 429, healthResp.StatusCode == 472, healthResp.StatusCode == 473:
			return nil
		case healthResp.StatusCode == 501:
			return fmt.Errorf("Vault is not initialized")
		case healthResp.StatusCode == 503:
			return fmt.Errorf("Vault is sealed")
		default:
			return fmt.Errorf("error calling Vault %s: %w", healthURL, err)
		}
	}

	return nil
}
