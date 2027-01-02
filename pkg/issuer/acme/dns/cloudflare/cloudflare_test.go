// +skip_license_check

/*
This file contains portions of code directly taken from the 'xenolf/lego' project.
A copy of the license for this code can be found in the file named LICENSE in
this directory.
*/

package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/cert-manager/cert-manager/pkg/issuer/acme/dns/util"
)

var (
	cflareLiveTest bool
	cflareEmail    string
	cflareAPIKey   string
	cflareAPIToken string
	cflareDomain   string
)

type DNSProviderMock struct {
	mock.Mock
}

func (c *DNSProviderMock) makeRequest(ctx context.Context, method, uri string, body io.Reader) (json.RawMessage, error) {
	// stub makeRequest
	args := c.Called(method, uri, nil)
	return args.Get(0).([]uint8), args.Error(1)
}

func init() {
	cflareEmail = os.Getenv("CLOUDFLARE_EMAIL")
	cflareAPIKey = os.Getenv("CLOUDFLARE_API_KEY")
	cflareAPIToken = os.Getenv("CLOUDFLARE_API_TOKEN")
	cflareDomain = os.Getenv("CLOUDFLARE_DOMAIN")
	if len(cflareEmail) > 0 && (len(cflareAPIKey) > 0 || len(cflareAPIToken) > 0) && len(cflareDomain) > 0 {
		cflareLiveTest = true
	}
}

func TestNewDNSProviderValidAPIKey(t *testing.T) {
	t.Setenv("CLOUDFLARE_EMAIL", "")
	t.Setenv("CLOUDFLARE_API_KEY", "")
	_, err := NewDNSProviderCredentials("123", "123", "", util.RecursiveNameservers, "cert-manager-test")
	assert.NoError(t, err)
}

func TestNewDNSProviderValidAPIToken(t *testing.T) {
	t.Setenv("CLOUDFLARE_EMAIL", "")
	t.Setenv("CLOUDFLARE_API_KEY", "")
	_, err := NewDNSProviderCredentials("123", "", "123", util.RecursiveNameservers, "cert-manager-test")
	assert.NoError(t, err)
}

func TestNewDNSProviderKeyAndTokenProvided(t *testing.T) {
	t.Setenv("CLOUDFLARE_EMAIL", "")
	t.Setenv("CLOUDFLARE_API_KEY", "")
	_, err := NewDNSProviderCredentials("123", "123", "123", util.RecursiveNameservers, "cert-manager-test")
	assert.EqualError(t, err, "the Cloudflare API key and API token cannot be both present simultaneously")
}

func TestNewDNSProviderValidApiKeyEnv(t *testing.T) {
	t.Setenv("CLOUDFLARE_EMAIL", "test@example.com")
	t.Setenv("CLOUDFLARE_API_KEY", "123")
	_, err := NewDNSProvider(util.RecursiveNameservers, "cert-manager-test")
	assert.NoError(t, err)
}

func TestNewDNSProviderMissingCredErr(t *testing.T) {
	t.Setenv("CLOUDFLARE_EMAIL", "")
	t.Setenv("CLOUDFLARE_API_KEY", "")
	_, err := NewDNSProvider(util.RecursiveNameservers, "cert-manager-test")
	assert.EqualError(t, err, "no Cloudflare credential has been given (can be either an API key or an API token)")
}

func TestFindNearestZoneForFQDN(t *testing.T) {
	dnsProvider := new(DNSProviderMock)

	noResult := []byte(`[]`)

	dnsProvider.On("makeRequest", "GET", "/zones?name=_acme-challenge.test.sub.domain.com", mock.Anything).Maybe().Return(noResult, nil)
	dnsProvider.On("makeRequest", "GET", "/zones?name=test.sub.domain.com", mock.Anything).Maybe().Return(noResult, nil)
	dnsProvider.On("makeRequest", "GET", "/zones?name=sub.domain.com", mock.Anything).Return([]byte(`[
		{"id":"1a23cc4567b8def91a01c23a456e78cd","name":"sub.domain.com"}
	]`), nil)

	zone, err := FindNearestZoneForFQDN(t.Context(), dnsProvider, "_acme-challenge.test.sub.domain.com.")

	assert.NoError(t, err)
	assert.Equal(t, zone, DNSZone{ID: "1a23cc4567b8def91a01c23a456e78cd", Name: "sub.domain.com"})
}

func TestFindNearestZoneForFQDNInvalidToken(t *testing.T) {
	dnsProvider := new(DNSProviderMock)

	noResult := []byte(`[]`)

	dnsProvider.On("makeRequest", "GET", "/zones?name=_acme-challenge.test.sub.domain.com", mock.Anything).Maybe().Return(noResult, nil)
	dnsProvider.On("makeRequest", "GET", "/zones?name=test.sub.domain.com", mock.Anything).Maybe().Return(noResult, nil)
	dnsProvider.On("makeRequest", "GET", "/zones?name=sub.domain.com", mock.Anything).Maybe().Return(noResult, nil)
	dnsProvider.On("makeRequest", "GET", "/zones?name=domain.com", mock.Anything).Return(noResult,
		fmt.Errorf(`while attempting to find Zones for domain _acme-challenge.test.sub.domain.com
while querying the Cloudflare API for GET "/zones?name=_acme-challenge.test.sub.domain.com"
	 Error: 9109: Invalid access token`))

	_, err := FindNearestZoneForFQDN(t.Context(), dnsProvider, "_acme-challenge.test.sub.domain.com.")

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "Invalid access token")
}

func TestFindNearestZoneForFQDNNonASCII(t *testing.T) {
	dnsProvider := new(DNSProviderMock)
	noResult := []byte(`[]`)

	const (
		full = "_acme-challenge.b\u00fccher.example.com"
		mid  = "b\u00fccher.example.com"
		apex = "example.com"
	)

	dnsProvider.On("makeRequest", "GET", "/zones?name="+full, mock.Anything).Return(noResult, nil)
	dnsProvider.On("makeRequest", "GET", "/zones?name="+mid, mock.Anything).Return(noResult, nil)
	dnsProvider.On("makeRequest", "GET", "/zones?name="+apex, mock.Anything).Return([]byte(`[
		{"id":"zone1","name":"example.com"}
	]`), nil)

	zone, err := FindNearestZoneForFQDN(t.Context(), dnsProvider, full+".")

	assert.NoError(t, err)
	assert.Equal(t, DNSZone{ID: "zone1", Name: "example.com"}, zone)
}

func TestFindNearestZoneForFQDNNonASCIIWildcard(t *testing.T) {
	dnsProvider := new(DNSProviderMock)
	noResult := []byte(`[]`)

	const (
		full = "*.b\u00fccher.example.com"
		mid  = "b\u00fccher.example.com"
		apex = "example.com"
	)

	dnsProvider.On("makeRequest", "GET", "/zones?name="+mid, mock.Anything).Return(noResult, nil)
	dnsProvider.On("makeRequest", "GET", "/zones?name="+apex, mock.Anything).Return([]byte(`[
		{"id":"zone1","name":"example.com"}
	]`), nil)

	zone, err := FindNearestZoneForFQDN(t.Context(), dnsProvider, full+".")

	assert.NoError(t, err)
	assert.Equal(t, DNSZone{ID: "zone1", Name: "example.com"}, zone)
}

func TestFindNearestZoneForFQDNLongNonASCIILabel(t *testing.T) {
	dnsProvider := new(DNSProviderMock)
	noResult := []byte(`[]`)

	label := strings.Repeat("\u00e4", 10)
	full := "_acme-challenge." + label + ".example.com"
	mid := label + ".example.com"

	dnsProvider.On("makeRequest", "GET", "/zones?name="+full, mock.Anything).Return(noResult, nil)
	dnsProvider.On("makeRequest", "GET", "/zones?name="+mid, mock.Anything).Return(noResult, nil)
	dnsProvider.On("makeRequest", "GET", "/zones?name=example.com", mock.Anything).Return([]byte(`[
		{"id":"zone1","name":"example.com"}
	]`), nil)

	zone, err := FindNearestZoneForFQDN(t.Context(), dnsProvider, full+".")

	assert.NoError(t, err)
	assert.Equal(t, DNSZone{ID: "zone1", Name: "example.com"}, zone)
}

func TestFindNearestZoneForFQDNAdvancesOnError(t *testing.T) {
	t.Run("continues to parent zone after subdomain error", func(t *testing.T) {
		dnsProvider := new(DNSProviderMock)
		noResult := []byte(`[]`)

		dnsProvider.On("makeRequest", "GET", "/zones?name=_acme-challenge.a.example.com", mock.Anything).
			Once().Return(noResult, fmt.Errorf("unauthorized for subdomain"))
		dnsProvider.On("makeRequest", "GET", "/zones?name=a.example.com", mock.Anything).
			Once().Return(noResult, nil)
		dnsProvider.On("makeRequest", "GET", "/zones?name=example.com", mock.Anything).
			Once().Return([]byte(`[{"id":"zone1","name":"example.com"}]`), nil)

		zone, err := FindNearestZoneForFQDN(t.Context(), dnsProvider, "_acme-challenge.a.example.com.")

		require.NoError(t, err)
		assert.Equal(t, DNSZone{ID: "zone1", Name: "example.com"}, zone)
		dnsProvider.AssertExpectations(t)
	})

	t.Run("advances across consecutive errors and returns last error", func(t *testing.T) {
		dnsProvider := new(DNSProviderMock)
		noResult := []byte(`[]`)

		dnsProvider.On("makeRequest", "GET", "/zones?name=_acme-challenge.a.example.com", mock.Anything).
			Once().Return(noResult, fmt.Errorf("error 1"))
		dnsProvider.On("makeRequest", "GET", "/zones?name=a.example.com", mock.Anything).
			Once().Return(noResult, fmt.Errorf("error 2"))
		dnsProvider.On("makeRequest", "GET", "/zones?name=example.com", mock.Anything).
			Once().Return(noResult, fmt.Errorf("error 3"))

		_, err := FindNearestZoneForFQDN(t.Context(), dnsProvider, "_acme-challenge.a.example.com.")

		require.Error(t, err)
		assert.Contains(t, err.Error(), "error 3")
		dnsProvider.AssertExpectations(t)
	})
}

func TestCloudFlarePresent(t *testing.T) {
	if !cflareLiveTest {
		t.Skip("skipping live test")
	}

	provider, err := NewDNSProviderCredentials(cflareEmail, cflareAPIKey, cflareAPIToken, util.RecursiveNameservers, "cert-manager-test")
	assert.NoError(t, err)

	err = provider.Present(t.Context(), cflareDomain, "_acme-challenge."+cflareDomain+".", "123d==")
	assert.NoError(t, err)
}

func TestCloudFlareCleanUp(t *testing.T) {
	if !cflareLiveTest {
		t.Skip("skipping live test")
	}

	time.Sleep(time.Second * 2)

	provider, err := NewDNSProviderCredentials(cflareEmail, cflareAPIKey, cflareAPIToken, util.RecursiveNameservers, "cert-manager-test")
	assert.NoError(t, err)

	err = provider.CleanUp(t.Context(), cflareDomain, "_acme-challenge."+cflareDomain+".", "123d==")
	assert.NoError(t, err)
}

func TestNewDNSProviderFromOptions(t *testing.T) {
	tests := []struct {
		name    string
		options []DNSProviderOption
		wantErr string
	}{
		{
			name: "valid API key auth",
			options: []DNSProviderOption{
				Email("123"), APIKey("123"),
				UserAgent("cert-manager-test"),
			},
		},
		{
			name: "valid API token auth",
			options: []DNSProviderOption{
				APIToken("123"),
				UserAgent("cert-manager-test"),
			},
		},
		{
			name: "API key with embedded newline",
			options: []DNSProviderOption{
				Email("test@example.com"), APIKey("key\nvalue"),
				UserAgent("cert-manager-test"),
			},
			wantErr: "the Cloudflare API key is invalid (does the API key contain a newline?)",
		},
		{
			name: "API token with embedded newline",
			options: []DNSProviderOption{
				APIToken("token\nvalue"),
				UserAgent("cert-manager-test"),
			},
			wantErr: "the Cloudflare API token is invalid (does the API token contain a newline?)",
		},
		{
			name: "key and token both provided",
			options: []DNSProviderOption{
				Email("123"), APIKey("123"), APIToken("123"),
				UserAgent("cert-manager-test"),
			},
			wantErr: "the Cloudflare API key and API token cannot be both present simultaneously",
		},
		{
			name: "key without email",
			options: []DNSProviderOption{
				APIKey("123"),
				UserAgent("cert-manager-test"),
			},
			wantErr: "no Cloudflare credential has been given (can be either an API key or an API token)",
		},
		{
			name: "no credentials",
			options: []DNSProviderOption{
				UserAgent("cert-manager-test"),
			},
			wantErr: "no Cloudflare credential has been given (can be either an API key or an API token)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewDNSProviderFromOptions(t.Context(), tt.options...)
			if tt.wantErr != "" {
				assert.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestNewDNSProviderFromOptionsEnvironment(t *testing.T) {
	tests := []struct {
		name        string
		environment string
		wantURL     string
		wantErr     string
	}{
		{
			name:    "defaults to commercial",
			wantURL: "https://api.cloudflare.com/client/v4",
		},
		{
			name:        "commercial",
			environment: "Commercial",
			wantURL:     "https://api.cloudflare.com/client/v4",
		},
		{
			name:        "FedRAMP High",
			environment: "FedRAMPHigh",
			wantURL:     "https://api.fed.cloudflare.com/client/v4",
		},
		{
			name:        "unknown environment does not fall back to commercial",
			environment: "fedramphigh",
			wantErr:     `unknown Cloudflare environment "fedramphigh"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, err := NewDNSProviderFromOptions(t.Context(), APIToken("123"), Environment(tt.environment))
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantURL, provider.apiURL)
		})
	}
}

func TestMakeRequestUsesConfiguredAPIURL(t *testing.T) {
	var gotPath, gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{"success":true,"result":[]}`)
	}))
	defer server.Close()

	provider, err := NewDNSProviderFromOptions(t.Context(), APIToken("123"))
	require.NoError(t, err)
	provider.apiURL = server.URL + "/client/v4"

	_, err = provider.makeRequest(t.Context(), http.MethodGet, "/zones", nil)
	require.NoError(t, err)
	assert.Equal(t, "/client/v4/zones", gotPath)
	assert.Equal(t, "Bearer 123", gotAuth)
}
