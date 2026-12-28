// +skip_license_check

package cloudflare

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cert-manager/cert-manager/pkg/issuer/acme/dns/util"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestFindTxtRecordCaseInsensitiveName(t *testing.T) {
	origTransport := http.DefaultTransport
	t.Cleanup(func() {
		http.DefaultTransport = origTransport
	})

	http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var body string
		switch {
		case strings.HasPrefix(req.URL.Path, "/client/v4/zones") && req.URL.Path == "/client/v4/zones":
			body = `{"success":true,"result":[{"id":"zone-1","name":"example.com"}]}`
		case req.URL.Path == "/client/v4/zones/zone-1/dns_records":
			// Cloudflare API returns lowercased DNS record names.
			body = `{"success":true,"result":[{"id":"rec-1","type":"TXT","name":"_acme-challenge.app.example.com","content":"token-123"}]}`
		default:
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL.String())
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})

	p, err := NewDNSProviderCredentials("", "", "dummy-token", util.RecursiveNameservers, "cert-manager-test")
	require.NoError(t, err)

	rec, err := p.findTxtRecord(t.Context(), "_acme-challenge.APP.Example.COM.", "token-123")
	require.NoError(t, err)
	assert.Equal(t, "rec-1", rec.ID)
	assert.Equal(t, "zone-1", rec.ZoneID)
}
