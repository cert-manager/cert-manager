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
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	vault "github.com/hashicorp/vault/api"
	"golang.org/x/sync/singleflight"
	"k8s.io/apimachinery/pkg/util/cache"
	"k8s.io/utils/clock"

	v1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
)

// vaultTokenCacheSlack is how long before the Vault auth lease the cached
// token is dropped. A lease that is shorter than or equal to the slack is
// cached for the whole lease. A missing or non-positive lease is not cached.
const vaultTokenCacheSlack = time.Minute

// unshareableTokenLease is the lease readLogin returns for a token that
// must not be presented by another caller. vaultToken turns a non-positive
// auth lease into zero, which an unlimited token may still share, so this
// sentinel is the only negative lease the cache sees. tokenCacheTTL treats
// both as do-not-store.
const unshareableTokenLease time.Duration = -1

// tokenCache stores Vault client tokens.
// The goal is avoiding 1:1 relationship between token acquisition and signing
// operations
type tokenCache struct {
	store *cache.Expiring
	group singleflight.Group

	// mu keeps Set and compare-and-delete on the same entry together. Hold it
	// only around that store update, and take it before Expiring's own lock.
	mu sync.Mutex
}

// activeTokenCache is nil unless EnableTokenCache has been called. The
// controller turns it on only when the VaultTokenCache feature gate is set.
// internal/vault does not import the feature package.
var activeTokenCache atomic.Pointer[tokenCache]

// EnableTokenCache turns on the process-wide Vault token cache.
// A nil clock uses the real clock. Calling it again replaces the cache.
func EnableTokenCache(c clock.Clock) {
	if c == nil {
		c = clock.RealClock{}
	}
	activeTokenCache.Store(&tokenCache{
		store: cache.NewExpiringWithClock(c),
	})
}

// DisableTokenCache turns the process-wide Vault token cache off.
// Later logins authenticate on every call.
func DisableTokenCache() {
	activeTokenCache.Store(nil)
}

// TokenCacheEnabled reports whether the process-wide Vault token cache is on.
func TokenCacheEnabled() bool {
	return activeTokenCache.Load() != nil
}

// tokenCacheTTL returns how long a token may be reused. A non-positive lease
// is not stored. A lease of at most vaultTokenCacheSlack is stored in full,
// so a short-lived token is still reused until Vault says it expires.
func tokenCacheTTL(lease time.Duration) (time.Duration, bool) {
	if lease <= 0 {
		return 0, false
	}
	if lease <= vaultTokenCacheSlack {
		return lease, true
	}
	return lease - vaultTokenCacheSlack, true
}

// cachedTokenResult is the value shared by singleflight. hit is true when the
// token was already in the cache, including when another caller stored it
// before this login started. lease is unshareableTokenLease when the token
// must not be presented by another caller.
type cachedTokenResult struct {
	token string
	lease time.Duration
	hit   bool
}

// cachedToken returns a Vault client token, reusing a stored one when the
// cache is on. key is built only then. login runs on a miss, and when the
// cache is off. The returned token is not stored when login fails, the token
// is empty, or the lease is non-positive. A hit is recorded on v so a later
// 403 retries only a token that came from the cache. When a use-limited
// token was handed to more than one caller, the caller whose login ran keeps
// that token. Each other caller logs in again outside the group and keeps
// only the token from that login.
func (v *Vault) cachedToken(key func() (string, error), login func() (string, time.Duration, error)) (string, error) {
	c := activeTokenCache.Load()
	if c == nil {
		token, _, err := login()
		return token, err
	}
	cacheKey, err := key()
	if err != nil {
		return "", err
	}
	if token, ok := c.get(cacheKey); ok {
		v.tokenFromCache.Store(true)
		return token, nil
	}

	// singleflight reports shared for the caller whose closure ran, once
	// anyone else joined. leader is set only on that caller's stack, so
	// that caller can keep the token it just minted.
	leader := false
	got, err, shared := c.group.Do(cacheKey, func() (any, error) {
		leader = true
		if token, ok := c.get(cacheKey); ok {
			return cachedTokenResult{token: token, hit: true}, nil
		}
		token, lease, err := login()
		if err != nil || token == "" {
			return cachedTokenResult{token: token}, err
		}
		ttl, store := tokenCacheTTL(lease)
		if store {
			c.set(cacheKey, token, ttl)
		}
		return cachedTokenResult{token: token, lease: lease}, nil
	})
	if err != nil {
		return "", err
	}
	result := got.(cachedTokenResult)
	if shared && !leader && result.lease == unshareableTokenLease && result.token != "" {
		// This caller waited on someone else's login. Calling login again
		// here is its own login, and it must stay outside the group or the
		// waiters would share the new token too.
		token, lease, err := login()
		v.tokenFromCache.Store(false)
		if err != nil || token == "" {
			return token, err
		}
		if ttl, store := tokenCacheTTL(lease); store {
			c.set(cacheKey, token, ttl)
		}
		return token, nil
	}
	v.tokenFromCache.Store(result.hit)
	return result.token, nil
}

func (v *Vault) tokenWithAppRole(client Client, appRole *v1.VaultAppRole) (string, error) {
	return v.cachedToken(func() (string, error) {
		return v.appRoleTokenCacheKey(appRole)
	}, func() (string, time.Duration, error) {
		return v.requestTokenWithAppRoleRef(client, appRole)
	})
}

func (v *Vault) tokenWithClientCertificate(client Client, auth *v1.VaultClientCertificateAuth) (string, error) {
	return v.cachedToken(func() (string, error) {
		return v.clientCertTokenCacheKey(auth)
	}, func() (string, time.Duration, error) {
		return v.requestTokenWithClientCertificate(client, auth)
	})
}

func (v *Vault) tokenWithKubernetesAuth(ctx context.Context, client Client, auth *v1.VaultKubernetesAuth) (string, error) {
	return v.cachedToken(func() (string, error) {
		return v.kubernetesTokenCacheKey(auth)
	}, func() (string, time.Duration, error) {
		return v.requestTokenWithKubernetesAuth(ctx, client, auth)
	})
}

func (v *Vault) tokenWithAWSAuth(ctx context.Context, client Client, auth *v1.VaultAWSAuth) (string, error) {
	return v.cachedToken(func() (string, error) {
		return awsTokenCacheKey(v, auth), nil
	}, func() (string, time.Duration, error) {
		return v.requestTokenWithAWSAuth(ctx, client, auth)
	})
}

// tokenRefreshError is a login failure while replacing a cached token Vault
// rejected. Callers retry it the way they retry a failure from New. A sign
// error is final.
type tokenRefreshError struct {
	err error
}

func (e *tokenRefreshError) Error() string { return e.err.Error() }

func (e *tokenRefreshError) Unwrap() error { return e.err }

// NewTokenRefreshError marks err as a login failure during a cached-token
// retry. A nil err returns nil.
func NewTokenRefreshError(err error) error {
	if err == nil {
		return nil
	}
	return &tokenRefreshError{err: err}
}

// TokenRefreshCause returns the login error when err is a token refresh
// failure. The cause is what a caller classifies, so an InvalidData or
// NotFound error keeps the type the existing checks expect.
func TokenRefreshCause(err error) (error, bool) {
	refresh, ok := errors.AsType[*tokenRefreshError](err)
	if !ok {
		return nil, false
	}
	return refresh.err, true
}

// refreshTokenAfterAuthFailure reports whether err is a Vault 403 for a token
// that was read from the cache. The caller logs in once and signs once more.
// The entry is removed only when it still holds the token this client
// presented, so a replacement another signer stored stays for this retry. A
// token just returned by a login is left alone: the 403 is the answer for
// this sign. Vault uses 403 both when a token is rejected and when the policy
// denies the request, so a genuine denial of a cached token pays for one
// fresh login and then returns the second error. A closed cache, and a token
// read from tokenSecretRef, leaves err with the caller.
func (v *Vault) refreshTokenAfterAuthFailure(err error) bool {
	if !v.tokenFromCache.Load() || !vaultAuthRejected(err) {
		return false
	}
	c := activeTokenCache.Load()
	if c == nil {
		return false
	}
	key, ok := v.activeTokenCacheKey()
	if !ok {
		return false
	}
	c.deleteIf(key, v.presentedToken())
	return true
}

// set stores token unless the key already holds a different one. The caller
// still uses the token it just minted. A login that lost the race leaves the
// winner's token cached.
func (c *tokenCache) set(key, token string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if current, ok := c.get(key); ok && current != token {
		return
	}
	c.store.Set(key, token, ttl)
}

// deleteIf removes key when the entry still holds token.
func (c *tokenCache) deleteIf(key, token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	current, ok := c.get(key)
	if ok && current == token {
		c.store.Delete(key)
	}
}

func vaultAuthRejected(err error) bool {
	respErr, ok := errors.AsType[*vault.ResponseError](err)
	return ok && respErr.StatusCode == http.StatusForbidden
}

// activeTokenCacheKey is the cache key setToken would use. The order matches
// setToken. tokenSecretRef is a Secret read and has no cache entry.
func (v *Vault) activeTokenCacheKey() (string, bool) {
	auth := v.issuer.GetSpec().Vault.Auth
	if auth.TokenSecretRef != nil {
		return "", false
	}
	if auth.AppRole != nil {
		key, err := v.appRoleTokenCacheKey(auth.AppRole)
		if err != nil {
			return "", false
		}
		return key, true
	}
	if auth.ClientCertificate != nil {
		key, err := v.clientCertTokenCacheKey(auth.ClientCertificate)
		if err != nil {
			return "", false
		}
		return key, true
	}
	if auth.Kubernetes != nil {
		key, err := v.kubernetesTokenCacheKey(auth.Kubernetes)
		if err != nil {
			return "", false
		}
		return key, true
	}
	if auth.AWS != nil {
		return awsTokenCacheKey(v, auth.AWS), true
	}
	return "", false
}

func (c *tokenCache) get(key string) (string, bool) {
	val, ok := c.store.Get(key)
	if !ok {
		return "", false
	}
	// The map is process-wide and stores interface{}. cachedToken writes a
	// string. Any other value is a miss.
	token, ok := val.(string)
	if !ok {
		return "", false
	}
	return token, true
}

// cacheKey joins parts with a NUL delimiter. Fields are fixed-position, and
// audience lists are sorted and placed at the end, so two auth configs only
// share an entry when every field matches. Secret bytes are not copied into
// the key. The resourceVersion of a Secret the login reads is included, so
// rotating or deleting that Secret takes effect on the next sign.
func cacheKey(parts ...string) string {
	var b strings.Builder
	for i, part := range parts {
		if i > 0 {
			b.WriteByte(0)
		}
		b.WriteString(part)
	}
	return b.String()
}

func issuerCacheParts(v *Vault, method string, fields ...string) []string {
	parts := []string{
		issuerKind(v.issuer),
		string(v.issuer.GetUID()),
		v.issuer.GetNamespace(),
		v.issuer.GetName(),
		v.issuer.GetSpec().Vault.Server,
		v.issuer.GetSpec().Vault.Namespace,
		method,
	}
	return append(parts, fields...)
}

func issuerKind(issuer v1.GenericIssuer) string {
	switch issuer.(type) {
	case *v1.Issuer:
		return "Issuer"
	case *v1.ClusterIssuer:
		return "ClusterIssuer"
	default:
		return fmt.Sprintf("%T", issuer)
	}
}

func sortedCopy(values []string) []string {
	copied := append([]string(nil), values...)
	slices.Sort(copied)
	return copied
}

// secretResourceVersion reads the Secret from the lister. A missing Secret
// returns that error so the caller does not reuse a cached token.
func (v *Vault) secretResourceVersion(name string) (string, error) {
	secret, err := v.secretsLister.Secrets(v.namespace).Get(name)
	if err != nil {
		return "", err
	}
	return secret.GetResourceVersion(), nil
}

func (v *Vault) appendSecretVersion(parts []string, ref *cmmeta.SecretKeySelector) ([]string, error) {
	if ref == nil || ref.Name == "" {
		return append(parts, "", "", ""), nil
	}
	version, err := v.secretResourceVersion(ref.Name)
	if err != nil {
		return nil, err
	}
	return append(parts, ref.Name, ref.Key, version), nil
}

func (v *Vault) appRoleTokenCacheKey(appRole *v1.VaultAppRole) (string, error) {
	version, err := v.secretResourceVersion(appRole.SecretRef.Name)
	if err != nil {
		return "", err
	}
	authPath := appRole.Path
	if authPath == "" {
		authPath = "approle"
	}
	return cacheKey(issuerCacheParts(v,
		"approle",
		authPath,
		appRole.RoleId,
		appRole.SecretRef.Name,
		appRole.SecretRef.Key,
		version,
	)...), nil
}

func (v *Vault) clientCertTokenCacheKey(auth *v1.VaultClientCertificateAuth) (string, error) {
	mountPath := auth.Path
	if mountPath == "" {
		mountPath = v1.DefaultVaultClientCertificateAuthMountPath
	}
	parts := issuerCacheParts(v,
		"clientCertificate",
		mountPath,
		auth.Name,
		auth.SecretName,
	)
	// secretName is the login certificate. When it is empty, the login uses
	// the client certificate already loaded from the issuer TLS secrets.
	if auth.SecretName != "" {
		version, err := v.secretResourceVersion(auth.SecretName)
		if err != nil {
			return "", err
		}
		parts = append(parts, version)
		return cacheKey(parts...), nil
	}
	var err error
	parts, err = v.appendSecretVersion(parts, v.issuer.GetSpec().Vault.ClientCertSecretRef)
	if err != nil {
		return "", err
	}
	parts, err = v.appendSecretVersion(parts, v.issuer.GetSpec().Vault.ClientKeySecretRef)
	if err != nil {
		return "", err
	}
	return cacheKey(parts...), nil
}

func (v *Vault) kubernetesTokenCacheKey(auth *v1.VaultKubernetesAuth) (string, error) {
	mountPath := auth.Path
	if mountPath == "" {
		mountPath = v1.DefaultVaultKubernetesAuthMountPath
	}
	// SecretRef wins over ServiceAccountRef, matching requestTokenWithKubernetesAuth.
	if auth.SecretRef.Name != "" {
		version, err := v.secretResourceVersion(auth.SecretRef.Name)
		if err != nil {
			return "", err
		}
		key := auth.SecretRef.Key
		if key == "" {
			key = v1.DefaultVaultTokenAuthSecretKey
		}
		return cacheKey(issuerCacheParts(v,
			"kubernetes",
			mountPath,
			auth.Role,
			"secret",
			auth.SecretRef.Name,
			key,
			version,
		)...), nil
	}

	saName := ""
	var audiences []string
	if auth.ServiceAccountRef != nil {
		saName = auth.ServiceAccountRef.Name
		audiences = sortedCopy(auth.ServiceAccountRef.TokenAudiences)
	}
	parts := issuerCacheParts(v, "kubernetes", mountPath, auth.Role, "serviceAccount", saName)
	parts = append(parts, audiences...)
	return cacheKey(parts...), nil
}

func awsTokenCacheKey(v *Vault, auth *v1.VaultAWSAuth) string {
	mountPath := auth.MountPath
	if mountPath == "" {
		mountPath = "/v1/auth/aws"
	}
	saName := ""
	var audiences []string
	if auth.ServiceAccountRef != nil {
		saName = auth.ServiceAccountRef.Name
		audiences = sortedCopy(auth.ServiceAccountRef.TokenAudiences)
	}
	parts := issuerCacheParts(v,
		"aws",
		mountPath,
		auth.Role,
		auth.Region,
		auth.VaultHeaderValue,
		auth.IAMRoleARN,
		saName,
	)
	parts = append(parts, audiences...)
	return cacheKey(parts...)
}
