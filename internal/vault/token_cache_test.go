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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/require"
	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clientcorev1 "k8s.io/client-go/listers/core/v1"
	"k8s.io/utils/clock"
	fakeclock "k8s.io/utils/clock/testing"

	vaultfake "github.com/cert-manager/cert-manager/internal/vault/fake"
	cmapiv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	cmerrors "github.com/cert-manager/cert-manager/pkg/util/errors"
	"github.com/cert-manager/cert-manager/test/unit/gen"
	"github.com/cert-manager/cert-manager/test/unit/listers"
)

func useTokenCache(t *testing.T, c clock.Clock) {
	t.Helper()
	EnableTokenCache(c)
	t.Cleanup(DisableTokenCache)
}

func newTestClock() *fakeclock.FakeClock {
	return fakeclock.NewFakeClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
}

func newAppRoleIssuer(name, uid, authPath, pkiPath string) *cmapiv1.Issuer {
	iss := gen.Issuer(name, gen.SetIssuerVault(cmapiv1.VaultIssuer{
		Server:    "https://vault.example.com:8200",
		Path:      pkiPath,
		Namespace: "vault-ns",
		Auth: cmapiv1.VaultAuth{
			AppRole: &cmapiv1.VaultAppRole{
				Path:   authPath,
				RoleId: "role-1",
				SecretRef: cmmeta.SecretKeySelector{
					LocalObjectReference: cmmeta.LocalObjectReference{Name: "approle"},
					Key:                  "secret-id",
				},
			},
		},
	}))
	iss.Namespace = "ns"
	iss.UID = types.UID(uid)
	return iss
}

func appRoleVault(iss cmapiv1.GenericIssuer, secret *corev1.Secret) *Vault {
	if secret == nil {
		secret = &corev1.Secret{Data: map[string][]byte{"secret-id": []byte("s3cr3t")}}
	}
	return &Vault{
		namespace: "test-namespace",
		issuer:    iss,
		secretsLister: listers.FakeSecretListerFrom(
			listers.NewFakeSecretLister(),
			listers.SetFakeSecretNamespaceListerGet(secret, nil),
		),
	}
}

// loginClient counts Vault logins. next chooses the token, lease, and error
// for each login. GotToken records the token setToken handed back. Each call
// gets its own client, because FakeClient rewrites one shared request.
func loginClient(logins *atomic.Int64, numUses int, next func() (token string, leaseSeconds int, err error)) *vaultfake.FakeClient {
	client := vaultfake.NewFakeClient()
	client.RawRequestFn = func(*vaultapi.Request) (*vaultapi.Response, error) {
		logins.Add(1)
		token, lease, err := next()
		if err != nil {
			return nil, err
		}
		body := fmt.Sprintf(`{"auth":{"client_token":%q,"lease_duration":%d,"num_uses":%d}}`, token, lease, numUses)
		return &vaultapi.Response{Response: &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
		}}, nil
	}
	return client
}

// signIn logs v in through a fresh client and returns the token it stored.
func signIn(t *testing.T, v *Vault, logins *atomic.Int64, next func() (token string, leaseSeconds int, err error)) string {
	t.Helper()
	client := loginClient(logins, 0, next)
	require.NoError(t, v.setToken(t.Context(), client))
	return client.GotToken
}

func numberedTokens(leaseSeconds int) func() (string, int, error) {
	var n atomic.Int64
	return func() (string, int, error) {
		return fmt.Sprintf("token-%d", n.Add(1)), leaseSeconds, nil
	}
}

func TestTokenCacheDisabledLogsInEveryTime(t *testing.T) {
	DisableTokenCache()
	t.Cleanup(DisableTokenCache)

	v := appRoleVault(newAppRoleIssuer("issuer", "uid", "", "pki/sign/role"), nil)
	var logins atomic.Int64
	next := numberedTokens(3600)

	var tokens []string
	for range 3 {
		tokens = append(tokens, signIn(t, v, &logins, next))
	}

	require.Equal(t, int64(3), logins.Load())
	require.Equal(t, []string{"token-1", "token-2", "token-3"}, tokens)
}

func TestTokenCacheBurstUsesOneLogin(t *testing.T) {
	useTokenCache(t, newTestClock())
	issuer := newAppRoleIssuer("issuer", "uid", "", "pki/sign/role")

	var logins atomic.Int64

	const n = 32
	tokens := make([]string, n)
	errs := make([]error, n)
	synctest.Test(t, func(t *testing.T) {
		// The channel has to be created in the bubble. A receive on a
		// channel created outside it does not count as durably blocked,
		// and synctest.Wait would never return.
		release := make(chan struct{})
		next := numberedTokens(3600)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				// One Vault per goroutine. tokenFromCache and tokenInUse
				// belong to a single sign.
				v := appRoleVault(issuer, nil)
				client := loginClient(&logins, 0, func() (string, int, error) {
					<-release
					return next()
				})
				errs[i] = v.setToken(t.Context(), client)
				tokens[i] = client.GotToken
			})
		}
		// The leader is blocked inside the login. The other callers are
		// blocked on that same login. Wait until every goroutine is there
		// before letting the login finish, so a missed singleflight shows
		// up as more than one login.
		synctest.Wait()
		close(release)
		wg.Wait()
	})

	require.Equal(t, int64(1), logins.Load())
	for i := range n {
		require.NoError(t, errs[i])
		require.Equal(t, "token-1", tokens[i])
	}
}

func TestTokenCacheExpiresOneMinuteBeforeLease(t *testing.T) {
	if vaultTokenCacheSlack != time.Minute {
		t.Fatalf("slack = %s, want 1m", vaultTokenCacheSlack)
	}
	clk := newTestClock()
	useTokenCache(t, clk)
	v := appRoleVault(newAppRoleIssuer("issuer", "uid", "", "pki/sign/role"), nil)

	var logins atomic.Int64
	next := numberedTokens(int((2 * time.Hour).Seconds()))

	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	clk.Step(2*time.Hour - time.Minute - time.Nanosecond)
	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	require.Equal(t, int64(1), logins.Load())

	clk.Step(time.Nanosecond)
	require.Equal(t, "token-2", signIn(t, v, &logins, next))
	require.Equal(t, int64(2), logins.Load())
}

func TestTokenCacheKeepsShortLeaseForItsWholeLife(t *testing.T) {
	clk := newTestClock()
	useTokenCache(t, clk)
	v := appRoleVault(newAppRoleIssuer("issuer", "uid", "", "pki/sign/role"), nil)

	var logins atomic.Int64
	next := numberedTokens(30)

	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	clk.Step(30*time.Second - time.Nanosecond)
	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	require.Equal(t, int64(1), logins.Load())

	clk.Step(time.Nanosecond)
	require.Equal(t, "token-2", signIn(t, v, &logins, next))
	require.Equal(t, int64(2), logins.Load())
}

func TestTokenCacheKeepsLeaseEqualToSlack(t *testing.T) {
	clk := newTestClock()
	useTokenCache(t, clk)
	v := appRoleVault(newAppRoleIssuer("issuer", "uid", "", "pki/sign/role"), nil)

	var logins atomic.Int64
	next := numberedTokens(int(time.Minute.Seconds()))

	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	clk.Step(time.Minute - time.Nanosecond)
	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	require.Equal(t, int64(1), logins.Load())

	clk.Step(time.Nanosecond)
	require.Equal(t, "token-2", signIn(t, v, &logins, next))
	require.Equal(t, int64(2), logins.Load())
}

func TestTokenCacheDoesNotShareAcrossIssuers(t *testing.T) {
	useTokenCache(t, newTestClock())
	var logins atomic.Int64
	next := numberedTokens(3600)

	first := appRoleVault(newAppRoleIssuer("issuer-a", "uid-a", "", "pki/sign/role"), nil)
	second := appRoleVault(newAppRoleIssuer("issuer-b", "uid-b", "", "pki/sign/role"), nil)

	require.Equal(t, "token-1", signIn(t, first, &logins, next))
	require.Equal(t, "token-2", signIn(t, second, &logins, next))
	require.Equal(t, "token-1", signIn(t, first, &logins, next))
	require.Equal(t, int64(2), logins.Load())
}

func TestTokenCacheDoesNotReuseLoginError(t *testing.T) {
	useTokenCache(t, newTestClock())
	v := appRoleVault(newAppRoleIssuer("issuer", "uid", "", "pki/sign/role"), nil)

	var logins atomic.Int64
	var attempt atomic.Int64
	next := func() (string, int, error) {
		if attempt.Add(1) == 1 {
			return "", 0, errors.New("vault unavailable")
		}
		return "token-ok", 3600, nil
	}

	client := loginClient(&logins, 0, next)
	require.EqualError(t, v.setToken(t.Context(), client), "error logging in to Vault server: vault unavailable")

	require.Equal(t, "token-ok", signIn(t, v, &logins, next))
	require.Equal(t, "token-ok", signIn(t, v, &logins, next))
	require.Equal(t, int64(2), logins.Load())
}

func TestTokenCacheSkipsZeroLeaseAndEmptyToken(t *testing.T) {
	useTokenCache(t, newTestClock())

	t.Run("zero lease", func(t *testing.T) {
		v := appRoleVault(newAppRoleIssuer("issuer", "uid", "", "pki/sign/role"), nil)
		var logins atomic.Int64
		next := numberedTokens(0)
		for i := 1; i <= 2; i++ {
			require.Equal(t, fmt.Sprintf("token-%d", i), signIn(t, v, &logins, next))
		}
		require.Equal(t, int64(2), logins.Load())
	})

	t.Run("empty token", func(t *testing.T) {
		iss := gen.Issuer("issuer", gen.SetIssuerVault(cmapiv1.VaultIssuer{
			Server: "https://vault.example.com:8200",
			Auth: cmapiv1.VaultAuth{
				ClientCertificate: &cmapiv1.VaultClientCertificateAuth{},
			},
		}))
		v := &Vault{namespace: "ns", issuer: iss}
		var logins atomic.Int64
		next := func() (string, int, error) {
			return "", 3600, nil
		}
		for range 2 {
			require.Empty(t, signIn(t, v, &logins, next))
		}
		require.Equal(t, int64(2), logins.Load())
	})
}

func TestTokenCacheIgnoresTokenSecretRef(t *testing.T) {
	useTokenCache(t, newTestClock())
	secret := &corev1.Secret{Data: map[string][]byte{"token": []byte("token-a")}}
	iss := gen.Issuer("issuer", gen.SetIssuerVault(cmapiv1.VaultIssuer{
		Server: "https://vault.example.com:8200",
		Auth: cmapiv1.VaultAuth{
			TokenSecretRef: &cmmeta.SecretKeySelector{
				Name: "vault-token",
				Key:  "token",
			},
		},
	}))
	v := appRoleVault(iss, secret)
	var logins atomic.Int64
	next := func() (string, int, error) {
		t.Fatal("tokenSecretRef authenticated to Vault")
		return "", 0, nil
	}

	require.Equal(t, "token-a", signIn(t, v, &logins, next))
	secret.Data["token"] = []byte("token-b")
	require.Equal(t, "token-b", signIn(t, v, &logins, next))
	require.Zero(t, logins.Load())
}

func TestTokenCacheUseLimitedTokenIsNotSharedAcrossWaiters(t *testing.T) {
	useTokenCache(t, newTestClock())
	issuer := newAppRoleIssuer("issuer", "uid", "", "pki/sign/role")

	var logins atomic.Int64
	const n = 8
	tokens := make([]string, n)
	errs := make([]error, n)
	synctest.Test(t, func(t *testing.T) {
		// The channel has to be created in the bubble. A receive on a
		// channel created outside it does not count as durably blocked,
		// and synctest.Wait would never return.
		release := make(chan struct{})
		next := numberedTokens(3600)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				// One Vault and one client per goroutine. FakeClient rewrites
				// one shared request, and tokenFromCache belongs to one sign.
				v := appRoleVault(issuer, nil)
				client := loginClient(&logins, 1, func() (string, int, error) {
					<-release
					return next()
				})
				errs[i] = v.setToken(t.Context(), client)
				tokens[i] = client.GotToken
			})
		}
		// The leader is blocked inside the shared login. The other callers
		// are blocked on that same login. After it returns, the leader
		// keeps that token and each waiter logs in again. A receive on
		// the closed channel returns at once.
		synctest.Wait()
		close(release)
		wg.Wait()
	})

	require.Equal(t, int64(n), logins.Load())
	seen := make(map[string]struct{}, n)
	for i := range n {
		require.NoError(t, errs[i])
		require.NotEmpty(t, tokens[i])
		_, dup := seen[tokens[i]]
		require.False(t, dup, "token %s was handed to more than one caller", tokens[i])
		seen[tokens[i]] = struct{}{}
	}
}

func TestTokenCacheDoesNotStoreUseLimitedToken(t *testing.T) {
	useTokenCache(t, newTestClock())
	v := appRoleVault(newAppRoleIssuer("issuer", "uid", "", "pki/sign/role"), nil)

	var logins atomic.Int64
	next := numberedTokens(3600)
	for _, want := range []string{"token-1", "token-2"} {
		client := loginClient(&logins, 1, next)
		require.NoError(t, v.setToken(t.Context(), client))
		require.Equal(t, want, client.GotToken)
	}
	require.Equal(t, int64(2), logins.Load())
}

func TestTokenCacheRelogsWhenCredentialSecretChanges(t *testing.T) {
	useTokenCache(t, newTestClock())
	secret := &corev1.Secret{
		ResourceVersion: "1",
		Data:            map[string][]byte{"secret-id": []byte("original")},
	}
	v := appRoleVault(newAppRoleIssuer("issuer", "uid", "", "pki/sign/role"), secret)

	var logins atomic.Int64
	next := numberedTokens(3600)

	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	// The apiserver bumps resourceVersion when the Secret data changes.
	secret.ResourceVersion = "2"
	secret.Data["secret-id"] = []byte("rotated")
	require.Equal(t, "token-2", signIn(t, v, &logins, next))
	require.Equal(t, int64(2), logins.Load())
}

func TestTokenCacheDoesNotUseTokenWhenCredentialSecretIsGone(t *testing.T) {
	useTokenCache(t, newTestClock())
	secret := &corev1.Secret{
		ResourceVersion: "1",
		Data:            map[string][]byte{"secret-id": []byte("original")},
	}
	var getErr error
	v := &Vault{
		namespace: "test-namespace",
		issuer:    newAppRoleIssuer("issuer", "uid", "", "pki/sign/role"),
		secretsLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(), func(f *listers.FakeSecretLister) {
			f.SecretsFn = func(string) clientcorev1.SecretNamespaceLister {
				return &listers.FakeSecretNamespaceLister{
					GetFn: func(string) (*corev1.Secret, error) {
						if getErr != nil {
							return nil, getErr
						}
						return secret, nil
					},
				}
			}
		}),
	}

	var logins atomic.Int64
	client := loginClient(&logins, 0, numberedTokens(3600))
	require.NoError(t, v.setToken(t.Context(), client))
	require.Equal(t, "token-1", client.GotToken)

	getErr = apierrors.NewNotFound(corev1.Resource("secrets"), "approle")
	err := v.setToken(t.Context(), loginClient(&logins, 0, numberedTokens(3600)))
	require.True(t, apierrors.IsNotFound(err))
	require.Equal(t, int64(1), logins.Load())
}

func TestTokenCacheKeyIgnoresPKIPathAndDefaultMount(t *testing.T) {
	useTokenCache(t, newTestClock())
	iss := newAppRoleIssuer("issuer", "uid", "", "pki/sign/a")
	v := appRoleVault(iss, nil)

	var logins atomic.Int64
	next := numberedTokens(3600)

	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	iss.Spec.Vault.Path = "pki/sign/b"
	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	iss.Spec.Vault.Auth.AppRole.Path = "approle"
	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	require.Equal(t, int64(1), logins.Load())

	iss.Spec.Vault.Auth.AppRole.Path = "custom"
	require.Equal(t, "token-2", signIn(t, v, &logins, next))
	require.Equal(t, int64(2), logins.Load())
}

func TestTokenCacheKubernetesAuthReusesVaultToken(t *testing.T) {
	clk := newTestClock()
	useTokenCache(t, clk)
	iss := gen.Issuer("vault-issuer", gen.SetIssuerVault(cmapiv1.VaultIssuer{
		Server: "https://vault.example.com:8200",
		Auth: cmapiv1.VaultAuth{
			Kubernetes: &cmapiv1.VaultKubernetesAuth{
				Role: "kube-role",
				ServiceAccountRef: &cmapiv1.ServiceAccountRef{
					Name: "signer",
				},
			},
		},
	}))
	iss.UID = "uid"

	var created atomic.Int64
	v := &Vault{
		namespace: "ns",
		issuer:    iss,
		createToken: func(context.Context, string, *authv1.TokenRequest, metav1.CreateOptions) (*authv1.TokenRequest, error) {
			created.Add(1)
			return &authv1.TokenRequest{Status: authv1.TokenRequestStatus{Token: "jwt"}}, nil
		},
	}

	var logins atomic.Int64
	next := numberedTokens(3600)

	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	require.Equal(t, "token-1", signIn(t, v, &logins, next))
	require.Equal(t, int64(1), created.Load())
	require.Equal(t, int64(1), logins.Load())

	clk.Step(3600*time.Second - time.Minute)
	require.Equal(t, "token-2", signIn(t, v, &logins, next))
	require.Equal(t, int64(2), created.Load())
	require.Equal(t, int64(2), logins.Load())
}

func TestTokenCacheKey(t *testing.T) {
	secret := &corev1.Secret{ResourceVersion: "1"}
	base := newAppRoleIssuer("issuer", "uid", "", "pki/sign/a")
	baseVault := appRoleVault(base, secret)
	baseKey, err := baseVault.appRoleTokenCacheKey(base.Spec.Vault.Auth.AppRole)
	require.NoError(t, err)

	t.Run("empty approle path matches the default", func(t *testing.T) {
		other := newAppRoleIssuer("issuer", "uid", "approle", "pki/sign/b")
		got, err := appRoleVault(other, secret).appRoleTokenCacheKey(other.Spec.Vault.Auth.AppRole)
		require.NoError(t, err)
		require.Equal(t, baseKey, got)
	})

	t.Run("identity and auth fields change the key", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*cmapiv1.Issuer)
		}{
			{name: "name", mutate: func(iss *cmapiv1.Issuer) { iss.Name = "other" }},
			{name: "namespace", mutate: func(iss *cmapiv1.Issuer) { iss.Namespace = "other" }},
			{name: "uid", mutate: func(iss *cmapiv1.Issuer) { iss.UID = "other" }},
			{name: "server", mutate: func(iss *cmapiv1.Issuer) { iss.Spec.Vault.Server = "https://other.example.com" }},
			{name: "vault namespace", mutate: func(iss *cmapiv1.Issuer) { iss.Spec.Vault.Namespace = "other" }},
			{name: "role id", mutate: func(iss *cmapiv1.Issuer) { iss.Spec.Vault.Auth.AppRole.RoleId = "other" }},
			{name: "secret name", mutate: func(iss *cmapiv1.Issuer) {
				iss.Spec.Vault.Auth.AppRole.SecretRef.Name = "other"
			}},
			{name: "secret key", mutate: func(iss *cmapiv1.Issuer) {
				iss.Spec.Vault.Auth.AppRole.SecretRef.Key = "other"
			}},
			{name: "auth path", mutate: func(iss *cmapiv1.Issuer) { iss.Spec.Vault.Auth.AppRole.Path = "other" }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				iss := base.DeepCopy()
				tc.mutate(iss)
				got, err := appRoleVault(iss, secret).appRoleTokenCacheKey(iss.Spec.Vault.Auth.AppRole)
				require.NoError(t, err)
				require.NotEqual(t, baseKey, got)
			})
		}
	})

	t.Run("secret resource version changes the key", func(t *testing.T) {
		rotated := secret.DeepCopy()
		rotated.ResourceVersion = "2"
		got, err := appRoleVault(base, rotated).appRoleTokenCacheKey(base.Spec.Vault.Auth.AppRole)
		require.NoError(t, err)
		require.NotEqual(t, baseKey, got)
	})

	t.Run("issuer and clusterissuer do not share", func(t *testing.T) {
		cluster := gen.ClusterIssuer("issuer", gen.SetIssuerVault(*base.Spec.Vault.DeepCopy()))
		cluster.UID = base.UID
		got, err := appRoleVault(cluster, secret).appRoleTokenCacheKey(cluster.Spec.Vault.Auth.AppRole)
		require.NoError(t, err)
		require.NotEqual(t, baseKey, got)
	})

	t.Run("client certificate defaults and fields", func(t *testing.T) {
		iss := gen.Issuer("issuer", gen.SetIssuerVault(cmapiv1.VaultIssuer{Server: "https://vault.example.com"}))
		iss.Namespace = "ns"
		iss.UID = "uid"
		v := appRoleVault(iss, secret)
		empty, err := v.clientCertTokenCacheKey(&cmapiv1.VaultClientCertificateAuth{})
		require.NoError(t, err)
		explicit, err := v.clientCertTokenCacheKey(&cmapiv1.VaultClientCertificateAuth{
			Path: cmapiv1.DefaultVaultClientCertificateAuthMountPath,
		})
		require.NoError(t, err)
		require.Equal(t, empty, explicit)
		renamed, err := v.clientCertTokenCacheKey(&cmapiv1.VaultClientCertificateAuth{SecretName: "tls"})
		require.NoError(t, err)
		require.NotEqual(t, empty, renamed)

		rotated := secret.DeepCopy()
		rotated.ResourceVersion = "2"
		renamedAgain, err := appRoleVault(iss, rotated).clientCertTokenCacheKey(&cmapiv1.VaultClientCertificateAuth{SecretName: "tls"})
		require.NoError(t, err)
		require.NotEqual(t, renamed, renamedAgain)

		// With no secretName, the login certificate is the issuer TLS material.
		iss.Spec.Vault.ClientCertSecretRef = &cmmeta.SecretKeySelector{
			Name: "mtls",
		}
		iss.Spec.Vault.ClientKeySecretRef = &cmmeta.SecretKeySelector{
			Name: "mtls",
		}
		fromTLS, err := v.clientCertTokenCacheKey(&cmapiv1.VaultClientCertificateAuth{})
		require.NoError(t, err)
		require.NotEqual(t, empty, fromTLS)
		fromTLSRotated, err := appRoleVault(iss, rotated).clientCertTokenCacheKey(&cmapiv1.VaultClientCertificateAuth{})
		require.NoError(t, err)
		require.NotEqual(t, fromTLS, fromTLSRotated)
	})

	t.Run("kubernetes defaults audiences and secret key", func(t *testing.T) {
		iss := gen.Issuer("issuer", gen.SetIssuerVault(cmapiv1.VaultIssuer{Server: "https://vault.example.com"}))
		iss.Namespace = "ns"
		iss.UID = "uid"
		v := appRoleVault(iss, secret)

		emptyMount, err := v.kubernetesTokenCacheKey(&cmapiv1.VaultKubernetesAuth{Role: "r"})
		require.NoError(t, err)
		explicitMount, err := v.kubernetesTokenCacheKey(&cmapiv1.VaultKubernetesAuth{
			Role: "r",
			Path: cmapiv1.DefaultVaultKubernetesAuthMountPath,
		})
		require.NoError(t, err)
		require.Equal(t, emptyMount, explicitMount)

		secretDefault, err := v.kubernetesTokenCacheKey(&cmapiv1.VaultKubernetesAuth{
			Role:      "r",
			SecretRef: cmmeta.SecretKeySelector{LocalObjectReference: cmmeta.LocalObjectReference{Name: "sa"}},
		})
		require.NoError(t, err)
		secretExplicit, err := v.kubernetesTokenCacheKey(&cmapiv1.VaultKubernetesAuth{
			Role: "r",
			SecretRef: cmmeta.SecretKeySelector{
				LocalObjectReference: cmmeta.LocalObjectReference{Name: "sa"},
				Key:                  cmapiv1.DefaultVaultTokenAuthSecretKey,
			},
		})
		require.NoError(t, err)
		require.Equal(t, secretDefault, secretExplicit)

		rotated := secret.DeepCopy()
		rotated.ResourceVersion = "2"
		secretRotated, err := appRoleVault(iss, rotated).kubernetesTokenCacheKey(&cmapiv1.VaultKubernetesAuth{
			Role:      "r",
			SecretRef: cmmeta.SecretKeySelector{LocalObjectReference: cmmeta.LocalObjectReference{Name: "sa"}},
		})
		require.NoError(t, err)
		require.NotEqual(t, secretDefault, secretRotated)

		audiences := func(values ...string) string {
			t.Helper()
			key, err := v.kubernetesTokenCacheKey(&cmapiv1.VaultKubernetesAuth{
				Role: "r",
				ServiceAccountRef: &cmapiv1.ServiceAccountRef{
					Name:           "signer",
					TokenAudiences: values,
				},
			})
			require.NoError(t, err)
			return key
		}
		require.Equal(t, audiences("b", "a"), audiences("a", "b"))
		require.NotEqual(t, audiences("a"), audiences("b"))
		require.NotEqual(t, secretDefault, audiences())
	})

	t.Run("aws defaults and auth material", func(t *testing.T) {
		iss := gen.Issuer("issuer", gen.SetIssuerVault(cmapiv1.VaultIssuer{Server: "https://vault.example.com"}))
		iss.Namespace = "ns"
		iss.UID = "uid"
		v := &Vault{issuer: iss}

		baseAuth := cmapiv1.VaultAWSAuth{
			Role:             "vault-role",
			Region:           "eu-west-1",
			VaultHeaderValue: "vault.example.com",
			IAMRoleARN:       "arn:aws:iam::123:role/signer",
			ServiceAccountRef: &cmapiv1.ServiceAccountRef{
				Name:           "signer",
				TokenAudiences: []string{"b", "a"},
			},
		}
		emptyMount := awsTokenCacheKey(v, &baseAuth)
		explicit := baseAuth
		explicit.MountPath = "/v1/auth/aws"
		require.Equal(t, emptyMount, awsTokenCacheKey(v, &explicit))

		reordered := baseAuth
		reordered.ServiceAccountRef = &cmapiv1.ServiceAccountRef{
			Name:           "signer",
			TokenAudiences: []string{"a", "b"},
		}
		require.Equal(t, emptyMount, awsTokenCacheKey(v, &reordered))

		for _, mutate := range []func(*cmapiv1.VaultAWSAuth){
			func(a *cmapiv1.VaultAWSAuth) { a.Role = "other" },
			func(a *cmapiv1.VaultAWSAuth) { a.Region = "us-east-1" },
			func(a *cmapiv1.VaultAWSAuth) { a.VaultHeaderValue = "other" },
			func(a *cmapiv1.VaultAWSAuth) { a.IAMRoleARN = "arn:aws:iam::123:role/other" },
			func(a *cmapiv1.VaultAWSAuth) { a.ServiceAccountRef.Name = "other" },
			func(a *cmapiv1.VaultAWSAuth) { a.MountPath = "/v1/auth/aws-other" },
		} {
			changed := baseAuth
			changed.ServiceAccountRef = &cmapiv1.ServiceAccountRef{
				Name:           baseAuth.ServiceAccountRef.Name,
				TokenAudiences: append([]string(nil), baseAuth.ServiceAccountRef.TokenAudiences...),
			}
			mutate(&changed)
			require.NotEqual(t, emptyMount, awsTokenCacheKey(v, &changed))
		}
	})
}

// signScript is a Vault client that can tell a login from a sign by the
// request path. signTokens records the token presented to each sign.
type signScript struct {
	login func() (token string, leaseSeconds int, err error)
	sign  func(token string) (*vaultapi.Response, error)

	logins     int
	sets       int
	token      string
	signTokens []string
}

func (c *signScript) NewRequest(method, requestPath string) *vaultapi.Request {
	return &vaultapi.Request{Method: method, URL: &url.URL{Path: requestPath}}
}

func (c *signScript) RawRequest(r *vaultapi.Request) (*vaultapi.Response, error) {
	switch r.URL.Path {
	case "/v1/auth/approle/login":
		c.logins++
		token, lease, err := c.login()
		if err != nil {
			return nil, err
		}
		body := fmt.Sprintf(`{"auth":{"client_token":%q,"lease_duration":%d}}`, token, lease)
		return &vaultapi.Response{Response: &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
		}}, nil
	case "/v1/pki/sign/role":
		c.signTokens = append(c.signTokens, c.token)
		return c.sign(c.token)
	default:
		return nil, fmt.Errorf("unexpected vault path %s", r.URL.Path)
	}
}

func (c *signScript) SetToken(v string) {
	c.sets++
	c.token = v
}

func (c *signScript) Token() string { return c.token }

func (c *signScript) CloneConfig() *vaultapi.Config { return vaultapi.DefaultConfig() }

// primeTokenCache logs in once and reads that token back. Sign then holds a
// cached token, as a later reconcile does after New.
func primeTokenCache(t *testing.T, v *Vault, client *signScript) {
	t.Helper()
	require.NoError(t, v.setToken(t.Context(), client))
	require.NoError(t, v.setToken(t.Context(), client))
	require.Equal(t, 1, client.logins)
}

func newSigningVault(uid string) (*Vault, *signScript) {
	client := &signScript{login: numberedTokens(3600)}
	v := appRoleVault(newAppRoleIssuer("issuer", uid, "", "pki/sign/role"), nil)
	v.client = client
	return v, client
}

type closeCounter struct {
	io.Reader
	n int
}

func (c *closeCounter) Close() error {
	c.n++
	return nil
}

func countedBody() (*closeCounter, *vaultapi.Response, error) {
	counter := &closeCounter{Reader: strings.NewReader(`{"errors":["permission denied"]}`)}
	resp := &vaultapi.Response{Response: &http.Response{
		StatusCode: http.StatusForbidden,
		Body:       counter,
		Header:     make(http.Header),
	}}
	return counter, resp, &vaultapi.ResponseError{
		StatusCode: http.StatusForbidden,
		Errors:     []string{"permission denied"},
	}
}

func TestTokenCacheSignForbiddenRetriesOnce(t *testing.T) {
	useTokenCache(t, newTestClock())
	key := generateRSAPrivateKey(t)
	csrPEM := generateCSR(t, key)
	chain := newTestChain(t, key)
	bundle, err := bundlePEM(chain.leafPEM, chain.intermediatePEM)
	require.NoError(t, err)

	v, client := newSigningVault("uid-retry")
	primeTokenCache(t, v, client)

	first, firstResp, firstErr := countedBody()
	second := &closeCounter{Reader: bytes.NewReader(bundle)}
	calls := 0
	client.sign = func(string) (*vaultapi.Response, error) {
		calls++
		if calls == 1 {
			return firstResp, firstErr
		}
		return &vaultapi.Response{Response: &http.Response{
			StatusCode: http.StatusOK,
			Body:       second,
			Header:     make(http.Header),
		}}, nil
	}

	cert, ca, err := v.Sign(csrPEM, time.Minute)
	require.NoError(t, err)
	require.Equal(t, chain.leafPEM+chain.intermediatePEM, string(cert))
	require.Equal(t, chain.intermediatePEM, string(ca))
	require.Equal(t, []string{"token-1", "token-2"}, client.signTokens)
	require.Equal(t, 2, client.logins)
	require.Equal(t, 1, first.n)
	require.Equal(t, 1, second.n)

	// The retry stored token-2. A later login reuses it.
	require.NoError(t, v.setToken(t.Context(), client))
	require.Equal(t, "token-2", client.Token())
	require.Equal(t, 2, client.logins)
}

func TestTokenCacheSignForbiddenKeepsReplacementToken(t *testing.T) {
	useTokenCache(t, newTestClock())
	key := generateRSAPrivateKey(t)
	csrPEM := generateCSR(t, key)
	chain := newTestChain(t, key)
	bundle, err := bundlePEM(chain.leafPEM, chain.intermediatePEM)
	require.NoError(t, err)

	// Both issuers share a cache key and both hold the revoked token.
	first, firstClient := newSigningVault("uid-replace")
	primeTokenCache(t, first, firstClient)
	second, secondClient := newSigningVault("uid-replace")
	require.NoError(t, second.setToken(t.Context(), secondClient))
	require.Equal(t, "token-1", secondClient.Token())
	require.Equal(t, 0, secondClient.logins)

	signWith := func(token string) (*vaultapi.Response, error) {
		if token == "token-1" {
			_, resp, err := countedBody()
			return resp, err
		}
		return &vaultapi.Response{Response: &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(bundle)),
			Header:     make(http.Header),
		}}, nil
	}
	firstClient.sign = signWith
	secondClient.sign = signWith

	// The first 403 replaces token-1. The second 403 must leave that
	// replacement cached and sign with it.
	_, _, err = first.Sign(csrPEM, time.Minute)
	require.NoError(t, err)
	require.Equal(t, []string{"token-1", "token-2"}, firstClient.signTokens)
	require.Equal(t, 2, firstClient.logins)

	_, _, err = second.Sign(csrPEM, time.Minute)
	require.NoError(t, err)
	require.Equal(t, []string{"token-1", "token-2"}, secondClient.signTokens)
	require.Equal(t, 0, secondClient.logins)

	require.NoError(t, second.setToken(t.Context(), secondClient))
	require.Equal(t, "token-2", secondClient.Token())
	require.Equal(t, 0, secondClient.logins)
	require.Equal(t, 2, firstClient.logins)
}

func TestTokenCacheLoginDoesNotOverwriteADifferentToken(t *testing.T) {
	useTokenCache(t, newTestClock())
	v := appRoleVault(newAppRoleIssuer("issuer", "uid", "", "pki/sign/role"), nil)
	key, err := v.appRoleTokenCacheKey(v.issuer.GetSpec().Vault.Auth.AppRole)
	require.NoError(t, err)

	var logins atomic.Int64
	next := func() (string, int, error) {
		// A replacement lands while this login is in flight. The minted
		// token is used for this call and the stored token stays.
		activeTokenCache.Load().set(key, "token-kept", time.Hour)
		return "token-minted", 3600, nil
	}
	require.Equal(t, "token-minted", signIn(t, v, &logins, next))
	require.Equal(t, int64(1), logins.Load())

	require.Equal(t, "token-kept", signIn(t, v, &logins, next))
	require.Equal(t, int64(1), logins.Load())
}

func TestTokenCacheSignForbiddenTwiceReturnsTheSecondError(t *testing.T) {
	useTokenCache(t, newTestClock())
	csrPEM := generateCSR(t, generateRSAPrivateKey(t))
	v, client := newSigningVault("uid-twice")
	primeTokenCache(t, v, client)

	var bodies []*closeCounter
	client.sign = func(string) (*vaultapi.Response, error) {
		counter, resp, err := countedBody()
		bodies = append(bodies, counter)
		return resp, err
	}

	_, _, err := v.Sign(csrPEM, time.Minute)
	require.ErrorContains(t, err, "failed to sign certificate by vault")
	require.ErrorContains(t, err, "permission denied")
	var respErr *vaultapi.ResponseError
	require.ErrorAs(t, err, &respErr)
	require.Equal(t, http.StatusForbidden, respErr.StatusCode)
	require.Equal(t, []string{"token-1", "token-2"}, client.signTokens)
	require.Equal(t, 2, client.logins)
	require.Len(t, bodies, 2)
	require.Equal(t, 1, bodies[0].n)
	require.Equal(t, 1, bodies[1].n)

	// The second 403 ends the attempt. The token minted by the retry stays
	// cached, so the next sign logs in once.
	require.NoError(t, v.setToken(t.Context(), client))
	require.Equal(t, "token-2", client.Token())
	require.Equal(t, 2, client.logins)
}

func TestTokenCacheSignForbiddenLoginErrorIsRetryable(t *testing.T) {
	useTokenCache(t, newTestClock())
	csrPEM := generateCSR(t, generateRSAPrivateKey(t))
	v, client := newSigningVault("uid-login-fail")
	next := numberedTokens(3600)
	client.login = next
	primeTokenCache(t, v, client)

	counter, resp, signErr := countedBody()
	client.sign = func(string) (*vaultapi.Response, error) {
		return resp, signErr
	}
	client.login = func() (string, int, error) {
		return "", 0, errors.New("vault unavailable")
	}

	_, _, err := v.Sign(csrPEM, time.Minute)
	cause, ok := TokenRefreshCause(err)
	require.True(t, ok)
	require.ErrorContains(t, cause, "error logging in to Vault server: vault unavailable")
	require.Equal(t, []string{"token-1"}, client.signTokens)
	require.Equal(t, 2, client.logins)
	require.Equal(t, 1, counter.n)

	// The rejected token was dropped and the failed login was not stored.
	client.login = next
	require.NoError(t, v.setToken(t.Context(), client))
	require.Equal(t, "token-2", client.Token())
	require.Equal(t, 3, client.logins)
}

func TestTokenCacheSignForbiddenLoginErrorHidesResponseBody(t *testing.T) {
	useTokenCache(t, newTestClock())
	csrPEM := generateCSR(t, generateRSAPrivateKey(t))
	v, client := newSigningVault("uid-login-body")
	primeTokenCache(t, v, client)

	const sentinel = "secret-from-the-vault-proxy"
	client.sign = func(string) (*vaultapi.Response, error) {
		_, resp, err := countedBody()
		return resp, err
	}
	client.login = func() (string, int, error) {
		return "", 0, &vaultapi.ResponseError{
			StatusCode: http.StatusBadGateway,
			RawError:   true,
			Errors:     []string{sentinel},
		}
	}

	_, _, err := v.Sign(csrPEM, time.Minute)
	cause, ok := TokenRefreshCause(err)
	require.True(t, ok)
	require.NotContains(t, err.Error(), sentinel)
	require.NotContains(t, cause.Error(), sentinel)
	require.ErrorContains(t, cause, "HTTP 502")
	var respErr *vaultapi.ResponseError
	require.ErrorAs(t, cause, &respErr)
}

func TestTokenRefreshCauseKeepsInvalidData(t *testing.T) {
	err := sanitizeError(NewTokenRefreshError(cmerrors.NewInvalidData("bad %s", "issuer")))
	cause, ok := TokenRefreshCause(err)
	require.True(t, ok)
	require.True(t, cmerrors.IsInvalidData(cause))
}

func TestTokenCacheSignForbiddenOnFreshTokenDoesNotRetry(t *testing.T) {
	useTokenCache(t, newTestClock())
	csrPEM := generateCSR(t, generateRSAPrivateKey(t))
	v, client := newSigningVault("uid-fresh")
	require.NoError(t, v.setToken(t.Context(), client))

	client.sign = func(string) (*vaultapi.Response, error) {
		_, resp, err := countedBody()
		return resp, err
	}

	_, _, err := v.Sign(csrPEM, time.Minute)
	require.ErrorContains(t, err, "failed to sign certificate by vault")
	require.ErrorContains(t, err, "permission denied")
	_, retry := TokenRefreshCause(err)
	require.False(t, retry)
	require.Equal(t, []string{"token-1"}, client.signTokens)
	require.Equal(t, 1, client.logins)

	require.NoError(t, v.setToken(t.Context(), client))
	require.Equal(t, "token-1", client.Token())
	require.Equal(t, 1, client.logins)
}

func TestTokenCacheSignForbiddenWithoutCacheDoesNotRetry(t *testing.T) {
	DisableTokenCache()
	t.Cleanup(DisableTokenCache)

	csrPEM := generateCSR(t, generateRSAPrivateKey(t))
	v, client := newSigningVault("uid-off")
	client.SetToken("static")
	sets := client.sets
	client.sign = func(string) (*vaultapi.Response, error) {
		_, resp, err := countedBody()
		return resp, err
	}

	_, _, err := v.Sign(csrPEM, time.Minute)
	require.ErrorContains(t, err, "failed to sign certificate by vault")
	require.ErrorContains(t, err, "permission denied")
	require.Equal(t, []string{"static"}, client.signTokens)
	require.Equal(t, 0, client.logins)
	require.Equal(t, sets, client.sets)
}

func TestTokenCacheSignErrorDoesNotDropCachedToken(t *testing.T) {
	useTokenCache(t, newTestClock())
	csrPEM := generateCSR(t, generateRSAPrivateKey(t))

	t.Run("server error", func(t *testing.T) {
		assertSignKeepsCachedToken(t, csrPEM, "uid-500", func(string) (*vaultapi.Response, error) {
			return &vaultapi.Response{Response: &http.Response{
				StatusCode: http.StatusInternalServerError,
				Body:       io.NopCloser(strings.NewReader(`{"errors":["internal error"]}`)),
				Header:     make(http.Header),
			}}, &vaultapi.ResponseError{
				StatusCode: http.StatusInternalServerError,
				Errors:     []string{"internal error"},
			}
		}, "internal error")
	})

	t.Run("transport error", func(t *testing.T) {
		assertSignKeepsCachedToken(t, csrPEM, "uid-transport", func(string) (*vaultapi.Response, error) {
			return nil, errors.New("request failed")
		}, "failed to sign certificate by vault: request failed")
	})
}

func assertSignKeepsCachedToken(t *testing.T, csrPEM []byte, uid string, sign func(string) (*vaultapi.Response, error), wantErr string) {
	t.Helper()
	v, client := newSigningVault(uid)
	client.sign = sign
	require.NoError(t, v.setToken(t.Context(), client))

	_, _, err := v.Sign(csrPEM, time.Minute)
	require.ErrorContains(t, err, wantErr)
	require.Equal(t, []string{"token-1"}, client.signTokens)
	require.Equal(t, 1, client.logins)

	require.NoError(t, v.setToken(t.Context(), client))
	require.Equal(t, "token-1", client.Token())
	require.Equal(t, 1, client.logins)
}

func TestTokenCacheSignForbiddenWithTokenSecretRefDoesNotRetry(t *testing.T) {
	useTokenCache(t, newTestClock())
	csrPEM := generateCSR(t, generateRSAPrivateKey(t))

	// tokenSecretRef wins over AppRole, matching setToken. The secret token
	// is presented as-is, and a 403 stays a 403.
	iss := gen.Issuer("issuer", gen.SetIssuerVault(cmapiv1.VaultIssuer{
		Server: "https://vault.example.com:8200",
		Path:   "pki/sign/role",
		Auth: cmapiv1.VaultAuth{
			TokenSecretRef: &cmmeta.SecretKeySelector{
				Name: "vault-token",
				Key:  "token",
			},
			AppRole: &cmapiv1.VaultAppRole{
				RoleId: "role-1",
				SecretRef: cmmeta.SecretKeySelector{
					LocalObjectReference: cmmeta.LocalObjectReference{Name: "approle"},
					Key:                  "secret-id",
				},
			},
		},
	}))
	iss.Namespace = "ns"
	iss.UID = "uid-token-ref"
	client := &signScript{
		login: numberedTokens(3600),
		sign: func(string) (*vaultapi.Response, error) {
			_, resp, err := countedBody()
			return resp, err
		},
	}
	v := appRoleVault(iss, &corev1.Secret{Data: map[string][]byte{
		"token":     []byte("static-token"),
		"secret-id": []byte("s3cr3t"),
	}})
	v.client = client
	client.SetToken("static-token")
	sets := client.sets

	_, _, err := v.Sign(csrPEM, time.Minute)
	require.ErrorContains(t, err, "permission denied")
	require.Equal(t, []string{"static-token"}, client.signTokens)
	require.Equal(t, 0, client.logins)
	require.Equal(t, sets, client.sets)
}
