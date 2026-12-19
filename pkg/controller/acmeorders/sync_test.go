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

package acmeorders

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	coretesting "k8s.io/client-go/testing"
	"k8s.io/component-base/featuregate"
	featuregatetesting "k8s.io/component-base/featuregate/testing"
	fakeclock "k8s.io/utils/clock/testing"

	"github.com/cert-manager/cert-manager/internal/controller/feature"
	"github.com/cert-manager/cert-manager/internal/pem"
	accountstest "github.com/cert-manager/cert-manager/pkg/acme/accounts/test"
	acmecl "github.com/cert-manager/cert-manager/pkg/acme/client"
	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	v1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	testpkg "github.com/cert-manager/cert-manager/pkg/controller/test"
	logf "github.com/cert-manager/cert-manager/pkg/logs"
	schedulertest "github.com/cert-manager/cert-manager/pkg/scheduler/test"
	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	"github.com/cert-manager/cert-manager/test/unit/gen"
	acmeapi "github.com/cert-manager/cert-manager/third_party/forked/acme"
)

func TestSync(t *testing.T) {
	defer func(d time.Duration) { FinalizeTimeout = d }(FinalizeTimeout)
	FinalizeTimeout = 100 * time.Millisecond

	nowTime := time.Now().Truncate(time.Second)
	nowMetaTime := metav1.NewTime(nowTime)
	fixedClock := fakeclock.NewFakeClock(nowTime)

	testIssuerHTTP01 := gen.Issuer("testissuer", gen.SetIssuerACME(cmacme.ACMEIssuer{
		Solvers: []cmacme.ACMEChallengeSolver{
			{
				HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
					Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
				},
			},
		},
	}))

	testIssuerHTTP01TestCom := gen.Issuer("testissuer", gen.SetIssuerACME(cmacme.ACMEIssuer{
		Solvers: []cmacme.ACMEChallengeSolver{
			{
				Selector: &cmacme.CertificateDNSNameSelector{
					DNSNames: []string{"test.com"},
				},
				HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
					Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
				},
			},
		},
	}))

	testIssuerHTTP01TestComPreferredChain := gen.Issuer("testissuer", gen.SetIssuerACME(cmacme.ACMEIssuer{
		PreferredChain: "DST Root CA X3", // This is the common name of the root certificate in the testAltCert
		Solvers: []cmacme.ACMEChallengeSolver{
			{
				Selector: &cmacme.CertificateDNSNameSelector{
					DNSNames: []string{"test.com"},
				},
				HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
					Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
				},
			},
		},
	}))

	testOrder := gen.Order("testorder",
		gen.SetOrderCommonName("test.com"),
		gen.SetOrderIssuer(cmmeta.IssuerReference{
			Name: testIssuerHTTP01TestCom.Name,
		}),
	)

	testOrderWithProfile := gen.OrderFrom(testOrder, gen.SetOrderProfile("shortlived"))

	testOrderIP := gen.Order("testorder",
		gen.SetOrderCommonName("10.0.0.2"),
		gen.SetOrderIssuer(cmmeta.IssuerReference{
			Name: testIssuerHTTP01.Name,
		}),
		gen.SetOrderIPAddresses("10.0.0.1"))

	const ipv6AddressOne = "2001:4860:4860::8888"
	const ipv6AddressTwo = "2001:4860:4860::8844"

	testOrderIPV6 := gen.Order("testorder",
		gen.SetOrderCommonName(ipv6AddressOne),
		gen.SetOrderIssuer(cmmeta.IssuerReference{
			Name: testIssuerHTTP01.Name,
		}),
		gen.SetOrderIPAddresses(ipv6AddressTwo))

	testOrderReplacesID := gen.OrderFrom(testOrder,
		gen.SetOrderReplacesID("testorder-old"))

	pendingStatus := cmacme.OrderStatus{
		State:       cmacme.Pending,
		URL:         "http://testurl.com/abcde",
		FinalizeURL: "http://testurl.com/abcde/finalize",
		Authorizations: []cmacme.ACMEAuthorization{
			{
				URL:        "http://authzurl",
				Identifier: "test.com",
				Challenges: []cmacme.ACMEChallenge{
					{
						URL:   "http://chalurl",
						Token: "token",
						Type:  "http-01",
					},
				},
			},
		},
	}

	erroredStatus := cmacme.OrderStatus{
		State: cmacme.Errored,
	}

	erroredStatusWithDetail := cmacme.OrderStatus{
		State:       cmacme.Errored,
		FailureTime: &nowMetaTime,
		URL:         "http://testurl.com/abcde",
		FinalizeURL: "http://testurl.com/abcde/finalize",
		Reason:      "Failed to finalize Order: 429 : some error",
		Authorizations: []cmacme.ACMEAuthorization{
			{
				URL:          "http://authzurl",
				Identifier:   "test.com",
				InitialState: cmacme.Valid,
				Challenges: []cmacme.ACMEChallenge{
					{
						URL:   "http://chalurl",
						Token: "token",
						Type:  "http-01",
					},
				},
			},
		},
	}

	acmeError429 := acmeapi.Error{
		StatusCode: 429,
		Detail:     "some error",
	}
	acmeError403 := acmeapi.Error{
		StatusCode: 403,
		Detail:     "some error",
	}

	// testCert is using the following Let's Encrypt chain (X1 is not included):
	//   leaf -> R3 -> ISRG Root X1
	testCert := `-----BEGIN CERTIFICATE-----
MIIEZjCCA06gAwIBAgISAx0TG3o1EufZi/OTOnR9vqt/MA0GCSqGSIb3DQEBCwUA
MDIxCzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBFbmNyeXB0MQswCQYDVQQD
EwJSMzAeFw0yMzEyMTkxNjIwMjFaFw0yNDAzMTgxNjIwMjBaMBoxGDAWBgNVBAMT
D2NlcnQtbWFuYWdlci5pbzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCRoMZW8
FQpb9R2fNhLps2Jms1e058hkiz9PzfyVZT4n0ONmV2OlnNXg7Y3F8v47yc5tq5W6
8oum8TN+Y2v3u2CjggJXMIICUzAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYI
KwYBBQUHAwEGCCsGAQUFBwMCMAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFBljJ3oq
zwwTlkvYYFNit4ol03klMB8GA1UdIwQYMBaAFBQusxe3WFbLrlAJQOYfr52LFMLG
MFUGCCsGAQUFBwEBBEkwRzAhBggrBgEFBQcwAYYVaHR0cDovL3IzLm8ubGVuY3Iu
b3JnMCIGCCsGAQUFBzAChhZodHRwOi8vcjMuaS5sZW5jci5vcmcvMF4GA1UdEQRX
MFWCD2NlcnQtbWFuYWdlci5pb4IUZG9jcy5jZXJ0LW1hbmFnZXIuaW+CF25ldGxp
ZnkuY2VydC1tYW5hZ2VyLmlvghN3d3cuY2VydC1tYW5hZ2VyLmlvMBMGA1UdIAQM
MAowCAYGZ4EMAQIBMIIBBgYKKwYBBAHWeQIEAgSB9wSB9ADyAHcASLDja9qmRzQP
5WoC+p0w6xxSActW3SyB2bu/qznYhHMAAAGMgxfC6wAABAMASDBGAiEA1Ac3K8oT
EGY509sNj0/hZ4x5Td6aA3HsElojcF0DOMwCIQDxXgjEDmg0vS4u5BHEndIecmHe
2cMTnTIRM8c9IW0ZTgB3AKLiv9Ye3i8vB6DWTm03p9xlQ7DGtS6i2reK+Jpt9RfY
AAABjIMXwyAAAAQDAEgwRgIhAI9E0vDiqkNXYqtVmQBxM1Nk6eOmeMtZSGoojfBW
IsHBAiEA4S+mvJMqrVQ78UtAT+SGJ9Mr6fb/T45rDmID0PDhuXEwDQYJKoZIhvcN
AQELBQADggEBAJuZ66ArEUG/98Aaz+xYPbpRAfNmllyk9o6exmmZWrAvTBgzCF+D
T+UN8XtOwVW4lTJGHBsXmY9mGtP4lPehGwSD26fJsHTGZYTUGHFwStHrhbu1tyKc
hQg/wgviBN0oRsPWcBqMp0jZkHDNUZPq6fmVGXWeX+sx6Cu+iC8BrdQiEzD8DtrJ
11n6zDjy3mW64D/8MNCGzESbJ9F9N5162Yd3JWHO2eA9FXvcDg6lY2lBitQECqz1
m8/A7QoPnC9uk/LvEnaqmLbZy7+yK/5+wDbW1y6AbIeo7On1UAXymn5zBTKlEkVm
Q+Rh9actCRTGKaeLO4ar2i59xZ9OnqZhx9c=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFFjCCAv6gAwIBAgIRAJErCErPDBinU/bWLiWnX1owDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMjAwOTA0MDAwMDAw
WhcNMjUwOTE1MTYwMDAwWjAyMQswCQYDVQQGEwJVUzEWMBQGA1UEChMNTGV0J3Mg
RW5jcnlwdDELMAkGA1UEAxMCUjMwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQC7AhUozPaglNMPEuyNVZLD+ILxmaZ6QoinXSaqtSu5xUyxr45r+XXIo9cP
R5QUVTVXjJ6oojkZ9YI8QqlObvU7wy7bjcCwXPNZOOftz2nwWgsbvsCUJCWH+jdx
sxPnHKzhm+/b5DtFUkWWqcFTzjTIUu61ru2P3mBw4qVUq7ZtDpelQDRrK9O8Zutm
NHz6a4uPVymZ+DAXXbpyb/uBxa3Shlg9F8fnCbvxK/eG3MHacV3URuPMrSXBiLxg
Z3Vms/EY96Jc5lP/Ooi2R6X/ExjqmAl3P51T+c8B5fWmcBcUr2Ok/5mzk53cU6cG
/kiFHaFpriV1uxPMUgP17VGhi9sVAgMBAAGjggEIMIIBBDAOBgNVHQ8BAf8EBAMC
AYYwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMBMBIGA1UdEwEB/wQIMAYB
Af8CAQAwHQYDVR0OBBYEFBQusxe3WFbLrlAJQOYfr52LFMLGMB8GA1UdIwQYMBaA
FHm0WeZ7tuXkAXOACIjIGlj26ZtuMDIGCCsGAQUFBwEBBCYwJDAiBggrBgEFBQcw
AoYWaHR0cDovL3gxLmkubGVuY3Iub3JnLzAnBgNVHR8EIDAeMBygGqAYhhZodHRw
Oi8veDEuYy5sZW5jci5vcmcvMCIGA1UdIAQbMBkwCAYGZ4EMAQIBMA0GCysGAQQB
gt8TAQEBMA0GCSqGSIb3DQEBCwUAA4ICAQCFyk5HPqP3hUSFvNVneLKYY611TR6W
PTNlclQtgaDqw+34IL9fzLdwALduO/ZelN7kIJ+m74uyA+eitRY8kc607TkC53wl
ikfmZW4/RvTZ8M6UK+5UzhK8jCdLuMGYL6KvzXGRSgi3yLgjewQtCPkIVz6D2QQz
CkcheAmCJ8MqyJu5zlzyZMjAvnnAT45tRAxekrsu94sQ4egdRCnbWSDtY7kh+BIm
lJNXoB1lBMEKIq4QDUOXoRgffuDghje1WrG9ML+Hbisq/yFOGwXD9RiX8F6sw6W4
avAuvDszue5L3sz85K+EC4Y/wFVDNvZo4TYXao6Z0f+lQKc0t8DQYzk1OXVu8rp2
yJMC6alLbBfODALZvYH7n7do1AZls4I9d1P4jnkDrQoxB3UqQ9hVl3LEKQ73xF1O
yK5GhDDX8oVfGKF5u+decIsH4YaTw7mP3GFxJSqv3+0lUFJoi5Lc5da149p90Ids
hCExroL1+7mryIkXPeFM5TgO9r0rvZaBFOvV2z0gp35Z0+L4WPlbuEjN/lxPFin+
HlUjr8gRsI3qfJOQFy/9rKIJR0Y/8Omwt/8oTWgy1mdeHmmjk7j1nYsvC9JSQ6Zv
MldlTTKB3zhThV1+XWYp6rjd5JW1zbVWEkLNxE7GJThEUG3szgBVGP7pSWTUTsqX
nLRbwHOoq7hHwg==
-----END CERTIFICATE-----
`

	// testCert is using the following Let's Encrypt chain (DST Root CA X3 is not included):
	//   leaf -> R3 -> ISRG Root X1 -> DST Root CA X3
	testAltCert := testCert + `-----BEGIN CERTIFICATE-----
MIIFYDCCBEigAwIBAgIQQAF3ITfU6UK47naqPGQKtzANBgkqhkiG9w0BAQsFADA/
MSQwIgYDVQQKExtEaWdpdGFsIFNpZ25hdHVyZSBUcnVzdCBDby4xFzAVBgNVBAMT
DkRTVCBSb290IENBIFgzMB4XDTIxMDEyMDE5MTQwM1oXDTI0MDkzMDE4MTQwM1ow
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwggIiMA0GCSqGSIb3DQEB
AQUAA4ICDwAwggIKAoICAQCt6CRz9BQ385ueK1coHIe+3LffOJCMbjzmV6B493XC
ov71am72AE8o295ohmxEk7axY/0UEmu/H9LqMZshftEzPLpI9d1537O4/xLxIZpL
wYqGcWlKZmZsj348cL+tKSIG8+TA5oCu4kuPt5l+lAOf00eXfJlII1PoOK5PCm+D
LtFJV4yAdLbaL9A4jXsDcCEbdfIwPPqPrt3aY6vrFk/CjhFLfs8L6P+1dy70sntK
4EwSJQxwjQMpoOFTJOwT2e4ZvxCzSow/iaNhUd6shweU9GNx7C7ib1uYgeGJXDR5
bHbvO5BieebbpJovJsXQEOEO3tkQjhb7t/eo98flAgeYjzYIlefiN5YNNnWe+w5y
sR2bvAP5SQXYgd0FtCrWQemsAXaVCg/Y39W9Eh81LygXbNKYwagJZHduRze6zqxZ
Xmidf3LWicUGQSk+WT7dJvUkyRGnWqNMQB9GoZm1pzpRboY7nn1ypxIFeFntPlF4
FQsDj43QLwWyPntKHEtzBRL8xurgUBN8Q5N0s8p0544fAQjQMNRbcTa0B7rBMDBc
SLeCO5imfWCKoqMpgsy6vYMEG6KDA0Gh1gXxG8K28Kh8hjtGqEgqiNx2mna/H2ql
PRmP6zjzZN7IKw0KKP/32+IVQtQi0Cdd4Xn+GOdwiK1O5tmLOsbdJ1Fu/7xk9TND
TwIDAQABo4IBRjCCAUIwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYw
SwYIKwYBBQUHAQEEPzA9MDsGCCsGAQUFBzAChi9odHRwOi8vYXBwcy5pZGVudHJ1
c3QuY29tL3Jvb3RzL2RzdHJvb3RjYXgzLnA3YzAfBgNVHSMEGDAWgBTEp7Gkeyxx
+tvhS5B1/8QVYIWJEDBUBgNVHSAETTBLMAgGBmeBDAECATA/BgsrBgEEAYLfEwEB
ATAwMC4GCCsGAQUFBwIBFiJodHRwOi8vY3BzLnJvb3QteDEubGV0c2VuY3J5cHQu
b3JnMDwGA1UdHwQ1MDMwMaAvoC2GK2h0dHA6Ly9jcmwuaWRlbnRydXN0LmNvbS9E
U1RST09UQ0FYM0NSTC5jcmwwHQYDVR0OBBYEFHm0WeZ7tuXkAXOACIjIGlj26Ztu
MA0GCSqGSIb3DQEBCwUAA4IBAQAKcwBslm7/DlLQrt2M51oGrS+o44+/yQoDFVDC
5WxCu2+b9LRPwkSICHXM6webFGJueN7sJ7o5XPWioW5WlHAQU7G75K/QosMrAdSW
9MUgNTP52GE24HGNtLi1qoJFlcDyqSMo59ahy2cI2qBDLKobkx/J3vWraV0T9VuG
WCLKTVXkcGdtwlfFRjlBz4pYg1htmf5X6DYO8A4jqv2Il9DjXA6USbW1FzXSLr9O
he8Y4IWS6wY7bCkjCWDcRQJMEhg76fsO3txE+FiYruq9RUWhiF1myv4Q6W+CyBFC
Dfvp7OOGAN6dEOM4+qR9sdjoSYKEBpsr6GtPAQw4dy753ec5
-----END CERTIFICATE-----
`

	decodeAll := func(pemBytes []byte) [][]byte {
		var blocks [][]byte
		for {
			block, rest, _ := pem.SafeDecodeCertificateBundle(pemBytes)
			if block == nil {
				break
			}

			blocks = append(blocks, block.Bytes)
			pemBytes = rest
		}
		return blocks
	}

	rawTestCert := decodeAll([]byte(testCert))
	if _, err := pki.ParseSingleCertificateChainPEM([]byte(testCert)); err != nil {
		t.Fatalf("error parsing test certificate: %v", err)
	}

	rawTestAltCert := decodeAll([]byte(testAltCert))
	if _, err := pki.ParseSingleCertificateChainPEM([]byte(testAltCert)); err != nil {
		t.Fatalf("error parsing test certificate: %v", err)
	}

	testOrderPending := gen.OrderFrom(testOrder, gen.SetOrderStatus(pendingStatus))
	testOrderInvalid := testOrderPending.DeepCopy()
	testOrderInvalid.Status.State = cmacme.Invalid
	testOrderInvalid.Status.FailureTime = &nowMetaTime
	testOrderErrored := gen.OrderFrom(testOrder, gen.SetOrderStatus(erroredStatus))
	testOrderErrored.Status.FailureTime = &nowMetaTime
	testOrderErroredWithDetail := gen.OrderFrom(testOrderPending, gen.SetOrderStatus(erroredStatusWithDetail))
	testOrderValid := testOrderPending.DeepCopy()
	testOrderValid.Status.State = cmacme.Valid
	// pem encoded word 'test'
	testOrderValid.Status.Certificate = []byte(testCert)
	testOrderReady := testOrderPending.DeepCopy()
	testOrderReady.Status.State = cmacme.Ready

	testOrderValidAltCert := gen.OrderFrom(testOrder, gen.SetOrderStatus(pendingStatus))
	testOrderValidAltCert.Status.State = cmacme.Valid
	testOrderValidAltCert.Status.Certificate = []byte(testAltCert)

	fakeHTTP01ACMECl := &acmecl.FakeACME{
		FakeHTTP01ChallengeResponse: func(s string) (string, error) {
			// TODO: assert s = "token"
			return "key", nil
		},
	}
	testAuthorizationChallenge, err := buildPartialChallenge(t.Context(), testIssuerHTTP01TestCom, testOrderPending, testOrderPending.Status.Authorizations[0])
	if err != nil {
		t.Fatalf("error building Challenge resource test fixture: %v", err)
	}
	key, err := fakeHTTP01ACMECl.FakeHTTP01ChallengeResponse(testAuthorizationChallenge.Spec.Token)
	if err != nil {
		t.Fatalf("error building Challenge resource test fixture: %v", err)
	}
	testAuthorizationChallenge.Spec.Key = key
	testAuthorizationChallengeValid := testAuthorizationChallenge.DeepCopy()
	testAuthorizationChallengeValid.Status.State = cmacme.Valid
	testAuthorizationChallengeInvalid := testAuthorizationChallenge.DeepCopy()
	testAuthorizationChallengeInvalid.Status.State = cmacme.Invalid

	testACMEAuthorizationPending := &acmeapi.Authorization{
		URI:    "http://authzurl",
		Status: acmeapi.StatusPending,
		Identifier: acmeapi.AuthzID{
			Value: "test.com",
		},
		Challenges: []*acmeapi.Challenge{
			{
				Type:  "http-01",
				Token: "token",
			},
		},
	}

	testACMEOrderPending := &acmeapi.Order{
		URI: testOrderPending.Status.URL,
		Identifiers: []acmeapi.AuthzID{
			{
				Type:  "dns",
				Value: "test.com",
			},
		},
		FinalizeURL: testOrderPending.Status.FinalizeURL,
		AuthzURLs:   []string{"http://authzurl"},
		Status:      acmeapi.StatusPending,
	}
	// shallow copy
	testACMEOrderValid := &acmeapi.Order{}
	*testACMEOrderValid = *testACMEOrderPending
	testACMEOrderValid.Status = acmeapi.StatusValid
	testACMEOrderValid.CertURL = "http://testurl"
	// shallow copy
	testACMEOrderReady := &acmeapi.Order{}
	*testACMEOrderReady = *testACMEOrderPending
	testACMEOrderReady.Status = acmeapi.StatusReady
	// shallow copy
	testACMEOrderInvalid := &acmeapi.Order{}
	*testACMEOrderInvalid = *testACMEOrderPending
	testACMEOrderInvalid.Status = acmeapi.StatusInvalid

	// shallow copy
	testACMEOrderProcessing := &acmeapi.Order{}
	*testACMEOrderProcessing = *testACMEOrderPending
	testACMEOrderProcessing.Status = acmeapi.StatusProcessing
	testACMEOrderProcessing.Expires = nowTime.Add(time.Hour)
	// shallow copy
	testACMEOrderProcessingExpired := &acmeapi.Order{}
	*testACMEOrderProcessingExpired = *testACMEOrderProcessing
	testACMEOrderProcessingExpired.Expires = nowTime.Add(-time.Minute)

	// shallow copies
	testACMEOrderProcessingRetryAfter := &acmeapi.Order{}
	*testACMEOrderProcessingRetryAfter = *testACMEOrderProcessing
	testACMEOrderProcessingRetryAfter.RetryAfter = 2 * time.Minute
	testACMEOrderProcessingLongRetryAfter := &acmeapi.Order{}
	*testACMEOrderProcessingLongRetryAfter = *testACMEOrderProcessing
	testACMEOrderProcessingLongRetryAfter.RetryAfter = 3 * time.Hour
	testACMEOrderProcessingNoExpiry := &acmeapi.Order{}
	*testACMEOrderProcessingNoExpiry = *testACMEOrderProcessing
	testACMEOrderProcessingNoExpiry.Expires = time.Time{}

	testOrderProcessing := testOrderPending.DeepCopy()
	testOrderProcessing.Status.State = cmacme.Processing
	// A recently created Order whose ACME order has no expiry time.
	testOrderProcessingNew := testOrderProcessing.DeepCopy()
	testOrderProcessingNew.CreationTimestamp = nowMetaTime
	// An Order older than ProcessingTimeout whose ACME order has no expiry time.
	testOrderProcessingOld := testOrderProcessing.DeepCopy()
	testOrderProcessingOld.CreationTimestamp = metav1.NewTime(nowTime.Add(-ProcessingTimeout - time.Minute))
	testOrderProcessingOldErrored := testOrderPending.DeepCopy()
	testOrderProcessingOldErrored.CreationTimestamp = testOrderProcessingOld.CreationTimestamp
	testOrderProcessingOldErrored.Status.State = cmacme.Errored
	testOrderProcessingOldErrored.Status.FailureTime = &nowMetaTime
	testOrderProcessingOldErrored.Status.Reason = fmt.Sprintf("ACME server did not issue the certificate before the order expired at %s", testOrderProcessingOld.CreationTimestamp.Add(ProcessingTimeout).Format(time.RFC3339))
	testOrderProcessingExpired := testOrderPending.DeepCopy()
	testOrderProcessingExpired.Status.State = cmacme.Errored
	testOrderProcessingExpired.Status.FailureTime = &nowMetaTime
	testOrderProcessingExpired.Status.Reason = fmt.Sprintf("ACME server did not issue the certificate before the order expired at %s", testACMEOrderProcessingExpired.Expires.Format(time.RFC3339))

	retryAfterTime := metav1.NewTime(nowTime.Add(25 * time.Hour))
	acmeRateLimited := &acmeapi.Error{
		StatusCode:  http.StatusTooManyRequests,
		ProblemType: "urn:ietf:params:acme:error:rateLimited",
		Detail:      "test rate limit",
		Header:      http.Header{"Retry-After": {"90000"}},
	}
	rateLimitedOrder := testOrder.DeepCopy()
	rateLimitedOrder.Status.State = cmacme.Pending
	rateLimitedOrder.Status.RetryAfter = &retryAfterTime
	rateLimitedOrder.Status.Reason = fmt.Sprintf("ACME server rate limited Order creation, retrying after %s: %v", retryAfterTime.Format(time.RFC3339), acmeRateLimited)
	elapsedRateLimitedOrder := rateLimitedOrder.DeepCopy()
	elapsedRateLimitedOrder.Status.RetryAfter = new(nowMetaTime)
	absoluteRateLimitError := *acmeRateLimited
	absoluteRateLimitError.Header = http.Header{"Retry-After": {retryAfterTime.UTC().Format(http.TimeFormat)}}
	extendedRateLimitedOrder := rateLimitedOrder.DeepCopy()
	extendedRateLimitedOrder.Status.Reason = fmt.Sprintf("ACME server rate limited Order creation, retrying after %s: %v", retryAfterTime.UTC().Format(time.RFC3339), &absoluteRateLimitError)
	createdOrder := testOrder.DeepCopy()
	createdOrder.Status = cmacme.OrderStatus{State: cmacme.Pending, URL: testACMEOrderPending.URI, FinalizeURL: testACMEOrderPending.FinalizeURL, Authorizations: []cmacme.ACMEAuthorization{{URL: "http://authzurl"}}}
	failedRateLimitedOrder := testOrder.DeepCopy()
	failedRateLimitedOrder.Status.State = cmacme.Errored
	failedRateLimitedOrder.Status.FailureTime = &nowMetaTime
	noRetryAfterError := *acmeRateLimited
	noRetryAfterError.Header = nil
	failedRateLimitedOrder.Status.Reason = fmt.Sprintf("Failed to create Order: %v", &noRetryAfterError)
	unavailableRateLimit := *acmeRateLimited
	unavailableRateLimit.StatusCode = http.StatusServiceUnavailable
	unavailableRateLimit.Header = http.Header{"Retry-After": {"invalid"}}
	failedUnavailableOrder := failedRateLimitedOrder.DeepCopy()
	failedUnavailableOrder.Status.Reason = fmt.Sprintf("Failed to create Order: %v", &unavailableRateLimit)

	tests := map[string]testT{
		"use issuance backoff for a rate limit problem with HTTP 503 and an invalid Retry-After": {
			order: testOrder,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrder},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"), "status", failedUnavailableOrder.Namespace, failedUnavailableOrder)),
				},
			},
			acmeClient: &acmecl.FakeACME{FakeAuthorizeOrder: func(context.Context, []acmeapi.AuthzID, ...acmeapi.OrderOption) (*acmeapi.Order, error) {
				return nil, &unavailableRateLimit
			}},
		},
		"persist and schedule an ACME rate limit Retry-After on newOrder": {
			order: testOrder,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrder},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"), "status", rateLimitedOrder.Namespace, rateLimitedOrder)),
				},
			},
			acmeClient: &acmecl.FakeACME{FakeAuthorizeOrder: func(context.Context, []acmeapi.AuthzID, ...acmeapi.OrderOption) (*acmeapi.Order, error) {
				return nil, acmeRateLimited
			}},
			shouldSchedule: true,
			scheduleDelay:  25 * time.Hour,
		},
		"honor a persisted newOrder rate limit deadline after a restart or informer event": {
			order: rateLimitedOrder,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, rateLimitedOrder},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient:     &acmecl.FakeACME{},
			shouldSchedule: true,
			scheduleDelay:  25 * time.Hour,
		},
		"retry a rate limited newOrder after its deadline and clear the delay": {
			order: elapsedRateLimitedOrder,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, elapsedRateLimitedOrder},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"), "status", createdOrder.Namespace, createdOrder)),
				},
			},
			acmeClient: &acmecl.FakeACME{FakeAuthorizeOrder: func(context.Context, []acmeapi.AuthzID, ...acmeapi.OrderOption) (*acmeapi.Order, error) {
				return testACMEOrderPending, nil
			}},
		},
		"reschedule a repeated rate limit with an HTTP-date Retry-After": {
			order: elapsedRateLimitedOrder,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, elapsedRateLimitedOrder},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"), "status", extendedRateLimitedOrder.Namespace, extendedRateLimitedOrder)),
				},
			},
			acmeClient: &acmecl.FakeACME{FakeAuthorizeOrder: func(context.Context, []acmeapi.AuthzID, ...acmeapi.OrderOption) (*acmeapi.Order, error) {
				return nil, &absoluteRateLimitError
			}},
			shouldSchedule: true,
			scheduleDelay:  25 * time.Hour,
		},
		"fail a rate limited newOrder without a usable Retry-After to use issuance backoff": {
			order: testOrder,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrder},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"), "status", failedRateLimitedOrder.Namespace, failedRateLimitedOrder)),
				},
			},
			acmeClient: &acmecl.FakeACME{FakeAuthorizeOrder: func(context.Context, []acmeapi.AuthzID, ...acmeapi.OrderOption) (*acmeapi.Order, error) {
				return nil, &noRetryAfterError
			}},
		},

		"create a new order with the acme server, set the order url on the status resource and return nil to avoid cache timing issues": {
			order: testOrder,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrder},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderPending.Namespace,
						gen.OrderFrom(testOrder, gen.SetOrderStatus(cmacme.OrderStatus{
							State:       cmacme.Pending,
							URL:         "http://testurl.com/abcde",
							FinalizeURL: "http://testurl.com/abcde/finalize",
							Authorizations: []cmacme.ACMEAuthorization{
								{
									URL: "http://authzurl",
								},
							},
						})))),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeAuthorizeOrder: func(ctx context.Context, id []acmeapi.AuthzID, opt ...acmeapi.OrderOption) (*acmeapi.Order, error) {
					return testACMEOrderPending, nil
				},
				FakeGetAuthorization: func(ctx context.Context, url string) (*acmeapi.Authorization, error) {
					if url != "http://authzurl" {
						return nil, fmt.Errorf("Invalid URL: expected http://authzurl got %q", url)
					}
					return testACMEAuthorizationPending, nil
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
		},
		"create a new order with the acme server with an IPv4 address": {
			order: testOrderIP,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01, testOrderIP},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderPending.Namespace,
						gen.OrderFrom(testOrderIP, gen.SetOrderStatus(cmacme.OrderStatus{
							State:       cmacme.Pending,
							URL:         "http://testurl.com/abcde",
							FinalizeURL: "http://testurl.com/abcde/finalize",
							Authorizations: []cmacme.ACMEAuthorization{
								{
									URL: "http://authzurl",
								},
							},
						})))),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeAuthorizeOrder: func(ctx context.Context, id []acmeapi.AuthzID, opt ...acmeapi.OrderOption) (*acmeapi.Order, error) {
					if id[0].Value != "10.0.0.1" || id[0].Type != "ip" {
						return nil, errors.New("AuthzID needs to be the IP")
					}
					if id[1].Value != "10.0.0.2" || id[1].Type != "ip" {
						return nil, errors.New("AuthzID needs to be the IP")
					}
					return testACMEOrderPending, nil
				},
				FakeGetAuthorization: func(ctx context.Context, url string) (*acmeapi.Authorization, error) {
					if url != "http://authzurl" {
						return nil, fmt.Errorf("Invalid URL: expected http://authzurl got %q", url)
					}
					return testACMEAuthorizationPending, nil
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
		},
		"create a new order with the acme server with an IPv6 address": {
			order: testOrderIPV6,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01, testOrderIPV6},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderPending.Namespace,
						gen.OrderFrom(testOrderIPV6, gen.SetOrderStatus(cmacme.OrderStatus{
							State:       cmacme.Pending,
							URL:         "http://testurl.com/abcde",
							FinalizeURL: "http://testurl.com/abcde/finalize",
							Authorizations: []cmacme.ACMEAuthorization{
								{
									URL: "http://authzurl",
								},
							},
						})))),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeAuthorizeOrder: func(ctx context.Context, id []acmeapi.AuthzID, opt ...acmeapi.OrderOption) (*acmeapi.Order, error) {
					if id[0].Value != ipv6AddressTwo || id[0].Type != "ip" {
						return nil, fmt.Errorf("AuthzID 1 needs to be expected IPv6 address: wanted value=%s but got %s", ipv6AddressTwo, id[0].Value)
					}

					if id[1].Value != ipv6AddressOne || id[1].Type != "ip" {
						return nil, fmt.Errorf("AuthzID 2 needs to be expected IPv6 address: wanted value=%s but got %s", ipv6AddressOne, id[1].Value)
					}

					return testACMEOrderPending, nil
				},
				FakeGetAuthorization: func(ctx context.Context, url string) (*acmeapi.Authorization, error) {
					if url != "http://authzurl" {
						return nil, fmt.Errorf("Invalid URL: expected http://authzurl got %q", url)
					}
					return testACMEAuthorizationPending, nil
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
		},
		"create a challenge resource for the test.com dnsName on the order": {
			order: testOrderPending,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderPending},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewCreateAction(cmacme.SchemeGroupVersion.WithResource("challenges"), testAuthorizationChallenge.Namespace, testAuthorizationChallenge)),
				},
				ExpectedEvents: []string{
					//nolint: dupword
					`Normal Created Created Challenge resource "testorder-2580184217" for domain "test.com"`,
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
		},
		"should refuse to create a challenge if only an unknown challenge type is offered": {
			order: gen.OrderFrom(testOrderPending, gen.SetOrderStatus(cmacme.OrderStatus{
				State:       cmacme.Pending,
				URL:         "http://testurl.com/abcde",
				FinalizeURL: "http://testurl.com/abcde/finalize",
				Authorizations: []cmacme.ACMEAuthorization{
					{
						URL:        "http://authzurl",
						Identifier: "test.com",
						Challenges: []cmacme.ACMEChallenge{
							{
								URL:   "http://chalurl",
								Token: "token",
								Type:  "unknown-type",
							},
						},
					},
				},
			})),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{
					testIssuerHTTP01TestCom,
				},
				ExpectedEvents: []string{
					// the 'unsupported challenge type' text is not printed here as the code that 'selects'
					// a solver to use for a challenge filters out unsupported challenge types earlier
					// in its selection routine.
					`Warning Solver Failed to determine a valid solver configuration for the set of domains on the Order: no configured challenge solvers can be used for this challenge`,
				},
			},
		},
		"skip creating a Challenge for an already valid authorization, reschedule if the ACME Order is still pending": {
			order: gen.OrderFrom(testOrder, gen.SetOrderStatus(
				cmacme.OrderStatus{
					State:       cmacme.Pending,
					URL:         "http://testurl.com/abcde",
					FinalizeURL: "http://testurl.com/abcde/finalize",
					Authorizations: []cmacme.ACMEAuthorization{
						{
							URL:          "http://authzurl",
							Identifier:   "test.com",
							InitialState: cmacme.Valid,
							Challenges: []cmacme.ACMEChallenge{
								{
									URL:   "http://chalurl",
									Token: "token",
									Type:  "http-01",
								},
							},
						},
					},
				},
			)),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderPending},
				ExpectedActions:    []testpkg.Action{},
				ExpectedEvents:     []string{},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(ctx context.Context, url string) (*acmeapi.Order, error) {
					return &acmeapi.Order{
						URI:         "http://testurl.com/abcde",
						Status:      acmeapi.StatusPending,
						FinalizeURL: "http://testurl.com/abcde/finalize",
						CertURL:     "",
					}, nil
				},
			},
			shouldSchedule: true,
		},
		"skip creating a Challenge for an already valid authorization": {
			order: gen.OrderFrom(testOrder, gen.SetOrderStatus(
				cmacme.OrderStatus{
					State:       cmacme.Pending,
					URL:         "http://testurl.com/abcde",
					FinalizeURL: "http://testurl.com/abcde/finalize",
					Authorizations: []cmacme.ACMEAuthorization{
						{
							URL:          "http://authzurl",
							Identifier:   "test.com",
							InitialState: cmacme.Valid,
							Challenges: []cmacme.ACMEChallenge{
								{
									URL:   "http://chalurl",
									Token: "token",
									Type:  "http-01",
								},
							},
						},
					},
				},
			)),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderPending},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrder.Namespace, gen.OrderFrom(testOrder, gen.SetOrderStatus(
							cmacme.OrderStatus{
								// The 'state' field should be updated to reflect the
								// Order returned by FakeGetOrder
								State:       cmacme.Valid,
								URL:         "http://testurl.com/abcde",
								FinalizeURL: "http://testurl.com/abcde/finalize",
								Authorizations: []cmacme.ACMEAuthorization{
									{
										URL:          "http://authzurl",
										Identifier:   "test.com",
										InitialState: cmacme.Valid,
										Challenges: []cmacme.ACMEChallenge{
											{
												URL:   "http://chalurl",
												Token: "token",
												Type:  "http-01",
											},
										},
									},
								},
							},
						)),
					)),
				},
				ExpectedEvents: []string{},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(ctx context.Context, url string) (*acmeapi.Order, error) {
					return &acmeapi.Order{
						URI:         "http://testurl.com/abcde",
						Status:      acmeapi.StatusValid,
						FinalizeURL: "http://testurl.com/abcde/finalize",
						CertURL:     "",
					}, nil
				},
			},
		},
		"do nothing if the challenge for test.com is still pending": {
			order: testOrderPending,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderPending, testAuthorizationChallenge},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
		},
		"call GetOrder and update the order state to 'ready' if all challenges are 'valid'": {
			order: testOrderPending,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderPending, testAuthorizationChallengeValid},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderReady.Namespace, testOrderReady)),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderReady, nil
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
		},
		"call FinalizeOrder and update the order state to 'valid' if finalize succeeds": {
			order: testOrderReady,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderReady, testAuthorizationChallengeValid},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderValid.Namespace, testOrderValid)),
				},
				ExpectedEvents: []string{
					"Normal Complete Order completed successfully",
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderValid, nil
				},
				FakeCreateCertFromOrder: func(_ context.Context, order *acmeapi.Order, csr []byte, bundle bool) ([][]byte, string, error) {
					if order.URI != testOrderReady.Status.URL || order.FinalizeURL != testOrderReady.Status.FinalizeURL {
						return nil, "", fmt.Errorf("Invalid order: expected URI %q and FinalizeURL %q, got %q and %q",
							testOrderReady.Status.URL, testOrderReady.Status.FinalizeURL, order.URI, order.FinalizeURL)
					}
					return rawTestCert, testACMEOrderValid.CertURL, nil
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
		},
		"call FinalizeOrder and update the order state to 'errored' if finalize fails with a 4xx ACME error": {
			order: gen.OrderFrom(testOrderErroredWithDetail, gen.SetOrderState(cmacme.Ready)),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, gen.OrderFrom(testOrderErroredWithDetail, gen.SetOrderState(cmacme.Ready))},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderErroredWithDetail.Namespace, testOrderErroredWithDetail)),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderReady, nil
				},
				FakeCreateCertFromOrder: func(_ context.Context, _ *acmeapi.Order, csr []byte, bundle bool) ([][]byte, string, error) {
					return nil, "", &acmeError429
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
		},
		"call FinalizeOrder, return error if finalize fails with an unspecified error": {
			order: gen.OrderFrom(testOrderErroredWithDetail, gen.SetOrderState(cmacme.Ready)),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, gen.OrderFrom(testOrderErroredWithDetail, gen.SetOrderState(cmacme.Ready))},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderReady, nil
				},
				FakeCreateCertFromOrder: func(_ context.Context, _ *acmeapi.Order, csr []byte, bundle bool) ([][]byte, string, error) {
					return nil, "", errors.New("some error")
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
			expectErr: true,
		},
		"call FinalizeOrder, re-queue the Order as 'processing' if the ACME server has not issued the certificate before the finalize timeout": {
			order: testOrderReady,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderReady, testAuthorizationChallengeValid},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderProcessing.Namespace, testOrderProcessing)),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderProcessing, nil
				},
				FakeCreateCertFromOrder: func(ctx context.Context, _ *acmeapi.Order, csr []byte, bundle bool) ([][]byte, string, error) {
					// An ACME server that never finishes processing the order.
					<-ctx.Done()
					return nil, "", ctx.Err()
				},
			},
			shouldSchedule: true,
			scheduleDelay:  ProcessingRequeuePeriod,
		},
		"re-queue a 'processing' Order while the ACME server is still processing it": {
			order: testOrderProcessing,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderProcessing, testAuthorizationChallengeValid},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderProcessing, nil
				},
			},
			shouldSchedule: true,
			scheduleDelay:  ProcessingRequeuePeriod,
		},
		"mark a 'processing' Order as errored once the ACME order has expired": {
			order: testOrderProcessing,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderProcessing, testAuthorizationChallengeValid},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderProcessingExpired.Namespace, testOrderProcessingExpired)),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderProcessingExpired, nil
				},
			},
		},
		"re-queue a 'processing' Order after the Retry-After interval the ACME server asked for": {
			order: testOrderProcessing,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderProcessing, testAuthorizationChallengeValid},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderProcessingRetryAfter, nil
				},
			},
			shouldSchedule: true,
			scheduleDelay:  2 * time.Minute,
		},
		"re-queue a 'processing' Order no later than the ACME order expires, even if Retry-After is longer": {
			order: testOrderProcessing,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderProcessing, testAuthorizationChallengeValid},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderProcessingLongRetryAfter, nil
				},
			},
			shouldSchedule: true,
			scheduleDelay:  time.Hour,
		},
		"keep re-queuing a 'processing' Order whose ACME order has no expiry time until it is older than ProcessingTimeout": {
			order: testOrderProcessingNew,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderProcessingNew, testAuthorizationChallengeValid},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderProcessingNoExpiry, nil
				},
			},
			shouldSchedule: true,
			scheduleDelay:  ProcessingRequeuePeriod,
		},
		"mark a 'processing' Order as errored when it is older than ProcessingTimeout and the ACME order has no expiry time": {
			order: testOrderProcessingOld,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderProcessingOld, testAuthorizationChallengeValid},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderProcessingOldErrored.Namespace, testOrderProcessingOldErrored)),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderProcessingNoExpiry, nil
				},
			},
		},
		"call FinalizeOrder, re-queue the Order soon if the order is no longer 'processing' after the finalize timeout": {
			order: testOrderReady,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderReady, testAuthorizationChallengeValid},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderReady, nil
				},
				FakeCreateCertFromOrder: func(ctx context.Context, _ *acmeapi.Order, csr []byte, bundle bool) ([][]byte, string, error) {
					<-ctx.Done()
					return nil, "", ctx.Err()
				},
			},
			shouldSchedule: true,
			scheduleDelay:  RequeuePeriod,
		},
		"call FinalizeOrder, return an error and do not re-queue if the status refresh after the finalize timeout fails": {
			order: testOrderReady,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderReady, testAuthorizationChallengeValid},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return nil, errors.New("connection reset")
				},
				FakeCreateCertFromOrder: func(ctx context.Context, _ *acmeapi.Order, csr []byte, bundle bool) ([][]byte, string, error) {
					<-ctx.Done()
					return nil, "", ctx.Err()
				},
			},
			expectErr: true,
		},
		"call FinalizeOrder, re-queue the Order if finalize fails because the order is already 'processing'": {
			order: testOrderReady,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderReady, testAuthorizationChallengeValid},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderProcessing.Namespace, testOrderProcessing)),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderProcessing, nil
				},
				FakeCreateCertFromOrder: func(_ context.Context, _ *acmeapi.Order, csr []byte, bundle bool) ([][]byte, string, error) {
					return nil, "", &acmeError403
				},
			},
			shouldSchedule: true,
			scheduleDelay:  ProcessingRequeuePeriod,
		},
		"call FinalizeOrder, recover if finalize fails because order is already finalized": {
			order: testOrderReady,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderReady, testAuthorizationChallengeValid},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderValid.Namespace, testOrderValid)),
				},
				ExpectedEvents: []string{
					"Normal Complete Order completed successfully",
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderValid, nil
				},
				FakeCreateCertFromOrder: func(_ context.Context, _ *acmeapi.Order, csr []byte, bundle bool) ([][]byte, string, error) {
					return nil, "", &acmeError403
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
				FakeFetchCert: func(_ context.Context, url string, bundle bool) ([][]byte, error) {
					if url != testACMEOrderValid.CertURL {
						return nil, errors.New("Cert URL is incorrect")
					}
					if !bundle {
						return nil, errors.New("Expecting to be called with bundle=true")
					}
					return rawTestCert, nil
				},
			},
			expectErr: false,
		},
		"call FinalizeOrder, recover if finalize fails because order is already finalized and fetch alternate cert chain": {
			order: testOrderReady,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestComPreferredChain, testOrderReady, testAuthorizationChallengeValid},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderValid.Namespace, testOrderValidAltCert)),
				},
				ExpectedEvents: []string{
					"Normal Complete Order completed successfully",
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderValid, nil
				},
				FakeCreateCertFromOrder: func(_ context.Context, _ *acmeapi.Order, csr []byte, bundle bool) ([][]byte, string, error) {
					return nil, "", &acmeError403
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
				FakeListCertAlternates: func(_ context.Context, url string) ([]string, error) {
					if url != testACMEOrderValid.CertURL {
						return nil, errors.New("Cert URL is incorrect")
					}
					return []string{"http://alturl"}, nil
				},
				FakeFetchCert: func(_ context.Context, url string, bundle bool) ([][]byte, error) {
					if url != testACMEOrderValid.CertURL && url != "http://alturl" {
						return nil, errors.New("Cert URL is incorrect")
					}
					if !bundle {
						return nil, errors.New("Expecting to be called with bundle=true")
					}
					if url == testACMEOrderValid.CertURL {
						return rawTestCert, nil
					}
					return rawTestAltCert, nil
				},
			},
			expectErr: false,
		},
		"call FinalizeOrder fetch alternate cert chain": {
			order: testOrderReady.DeepCopy(),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestComPreferredChain, testOrderReady, testAuthorizationChallengeValid},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderValid.Namespace, testOrderValidAltCert)),
				},
				ExpectedEvents: []string{
					"Normal Complete Order completed successfully",
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderValid, nil
				},
				FakeCreateCertFromOrder: func(_ context.Context, _ *acmeapi.Order, csr []byte, bundle bool) ([][]byte, string, error) {
					return rawTestCert, testACMEOrderValid.CertURL, nil
				},
				FakeListCertAlternates: func(_ context.Context, url string) ([]string, error) {
					if url != testACMEOrderValid.CertURL {
						return nil, errors.New("Cert URL is incorrect")
					}
					return []string{"http://alturl"}, nil
				},
				FakeFetchCert: func(_ context.Context, url string, bundle bool) ([][]byte, error) {
					if url != "http://alturl" {
						return nil, errors.New("Cert URL is incorrect: expected http://alturl got " + url)
					}
					if !bundle {
						return nil, errors.New("Expecting to be called with bundle=true")
					}
					return rawTestAltCert, nil
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
		},
		"preferred chain is default cert chain": {
			order: testOrderReady.DeepCopy(),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{
					gen.IssuerFrom(testIssuerHTTP01TestComPreferredChain, gen.SetIssuerACMEPreferredChain("ISRG Root X1")),
					testOrderReady, testAuthorizationChallengeValid,
				},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderValid.Namespace, testOrderValid)),
				},
				ExpectedEvents: []string{
					"Normal Complete Order completed successfully",
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderValid, nil
				},
				FakeCreateCertFromOrder: func(_ context.Context, _ *acmeapi.Order, csr []byte, bundle bool) ([][]byte, string, error) {
					return rawTestCert, testACMEOrderValid.CertURL, nil
				},
				FakeListCertAlternates: func(_ context.Context, url string) ([]string, error) {
					return nil, errors.New("should not be called")
				},
				FakeFetchCert: func(_ context.Context, url string, bundle bool) ([][]byte, error) {
					return nil, errors.New("should not be called")
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
		},
		"call GetOrder and update the order state if the challenge is 'failed'": {
			order: testOrderPending,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderPending, testAuthorizationChallengeInvalid},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderInvalid.Namespace, testOrderInvalid)),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderInvalid, nil
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					return "key", nil
				},
			},
		},
		"should leave the order state as-is if the challenge is marked invalid but the acme order is pending": {
			order: testOrderPending,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderPending, testAuthorizationChallengeInvalid},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetOrder: func(_ context.Context, url string) (*acmeapi.Order, error) {
					return testACMEOrderPending, nil
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					// TODO: assert s = "token"
					return "key", nil
				},
			},
		},
		"do nothing if the order is valid": {
			order: testOrderValid,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderValid},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{},
		},
		"do nothing if the order is invalid": {
			order: testOrderInvalid,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderInvalid},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{},
		},
		"do nothing if the order is in errored state with no url or finalize url on status": {
			order: testOrderErrored,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderErrored},
				ExpectedActions:    []testpkg.Action{},
			},
			acmeClient: &acmecl.FakeACME{},
		},
		"acme-profiles:profiles-not-implemented": {
			// Simulate an attempt to create an order with a profile on an ACME
			// server which does not support profiles.
			order: testOrderWithProfile,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01, testOrderWithProfile},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(
						coretesting.NewUpdateSubresourceAction(
							cmacme.SchemeGroupVersion.WithResource("orders"),
							"status",
							testOrderWithProfile.Namespace,
							gen.OrderFrom(
								testOrderErrored,
								gen.SetOrderProfile("shortlived"),
								gen.SetOrderReason("Failed to create Order: ACME server does not advertise support for profiles"),
							),
						)),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeDiscover: func(ctx context.Context) (acmeapi.Directory, error) {
					return acmeapi.Directory{}, nil
				},
				FakeAuthorizeOrder: func(ctx context.Context, id []acmeapi.AuthzID, opt ...acmeapi.OrderOption) (*acmeapi.Order, error) {
					return nil, errors.New("AuthorizeOrder must not be called when the profile is not supported")
				},
			},
		},
		"acme-profiles:profile-not-supported": {
			// Simulate an attempt to create an order with a profile which the
			// ACME server does not provide.
			order: testOrderWithProfile,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01, testOrderWithProfile},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(
						coretesting.NewUpdateSubresourceAction(
							cmacme.SchemeGroupVersion.WithResource("orders"),
							"status",
							testOrderWithProfile.Namespace,
							gen.OrderFrom(
								testOrderErrored,
								gen.SetOrderProfile("shortlived"),
								gen.SetOrderReason(`Failed to create Order: ACME server does not advertise the requested profile: "shortlived" (supported profiles: classic, tlsserver)`),
							),
						)),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeDiscover: func(ctx context.Context) (acmeapi.Directory, error) {
					return acmeapi.Directory{Profiles: map[acmeapi.ProfileName]string{
						"tlsserver": "https://example.com/tlsserver",
						"classic":   "https://example.com/classic",
					}}, nil
				},
				FakeAuthorizeOrder: func(ctx context.Context, id []acmeapi.AuthzID, opt ...acmeapi.OrderOption) (*acmeapi.Order, error) {
					return nil, errors.New("AuthorizeOrder must not be called when the profile is not supported")
				},
			},
		},
		"acme-profiles:profile-supported": {
			// The profile is advertised, so the order is created with it.
			order: testOrderWithProfile,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01, testOrderWithProfile},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(
						coretesting.NewUpdateSubresourceAction(
							cmacme.SchemeGroupVersion.WithResource("orders"),
							"status",
							testOrderWithProfile.Namespace,
							gen.OrderFrom(testOrderWithProfile, gen.SetOrderStatus(cmacme.OrderStatus{
								State:       cmacme.Pending,
								URL:         "http://testurl.com/abcde",
								FinalizeURL: "http://testurl.com/abcde/finalize",
								Authorizations: []cmacme.ACMEAuthorization{
									{
										URL: "http://authzurl",
									},
								},
							})),
						)),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeDiscover: func(ctx context.Context) (acmeapi.Directory, error) {
					return acmeapi.Directory{Profiles: map[acmeapi.ProfileName]string{
						"shortlived": "https://example.com/shortlived",
					}}, nil
				},
				FakeAuthorizeOrder: func(ctx context.Context, id []acmeapi.AuthzID, opt ...acmeapi.OrderOption) (*acmeapi.Order, error) {
					for _, o := range opt {
						v := reflect.ValueOf(o)
						if v.Kind() == reflect.String && v.String() == "shortlived" {
							return testACMEOrderPending, nil
						}
					}
					return nil, errors.New("expected profile option to be set on AuthorizeOrder call")
				},
				FakeGetAuthorization: func(ctx context.Context, url string) (*acmeapi.Authorization, error) {
					return testACMEAuthorizationPending, nil
				},
			},
		},
		"create order with replaces id of the certificate that is being renewed": {
			order: testOrderReplacesID,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderReplacesID},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderPending.Namespace,
						gen.OrderFrom(testOrderReplacesID, gen.SetOrderStatus(cmacme.OrderStatus{
							State:       cmacme.Pending,
							URL:         "http://testurl.com/abcde",
							FinalizeURL: "http://testurl.com/abcde/finalize",
							Authorizations: []cmacme.ACMEAuthorization{
								{
									URL: "http://authzurl",
								},
							},
						})))),
				},
			},
			featureGates: map[featuregate.Feature]bool{feature.ACMEUseARI: true},
			acmeClient: &acmecl.FakeACME{
				FakeDiscover: func(ctx context.Context) (acmeapi.Directory, error) {
					return acmeapi.Directory{RenewalInfo: "http://testurl.com/renewalInfo"}, nil
				},
				FakeAuthorizeOrder: func(ctx context.Context, id []acmeapi.AuthzID, opt ...acmeapi.OrderOption) (*acmeapi.Order, error) {
					foundReplaces := false
					for _, o := range opt {
						v := reflect.ValueOf(o)
						if v.Kind() == reflect.String && v.String() == "testorder-old" {
							foundReplaces = true
						}
					}
					if !foundReplaces {
						return nil, errors.New("expected replaces option to be set on AuthorizeOrder call")
					}
					return testACMEOrderPending, nil
				},
				FakeGetAuthorization: func(ctx context.Context, url string) (*acmeapi.Authorization, error) {
					if url != "http://authzurl" {
						return nil, fmt.Errorf("Invalid URL: expected http://authzurl got %q", url)
					}
					return testACMEAuthorizationPending, nil
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					return "key", nil
				},
			},
		},
		"retry order without replaces when the ACME server rejects it as unauthorized": {
			order: testOrderReplacesID,
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrderReplacesID},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("orders"),
						"status",
						testOrderPending.Namespace,
						gen.OrderFrom(testOrderReplacesID, gen.SetOrderStatus(cmacme.OrderStatus{
							State:       cmacme.Pending,
							URL:         "http://testurl.com/abcde",
							FinalizeURL: "http://testurl.com/abcde/finalize",
							Authorizations: []cmacme.ACMEAuthorization{
								{
									URL: "http://authzurl",
								},
							},
						})))),
				},
			},
			featureGates: map[featuregate.Feature]bool{feature.ACMEUseARI: true},
			acmeClient: &acmecl.FakeACME{
				FakeDiscover: func(ctx context.Context) (acmeapi.Directory, error) {
					return acmeapi.Directory{RenewalInfo: "http://testurl.com/renewalInfo"}, nil
				},
				FakeAuthorizeOrder: func(ctx context.Context, id []acmeapi.AuthzID, opt ...acmeapi.OrderOption) (*acmeapi.Order, error) {
					for _, o := range opt {
						v := reflect.ValueOf(o)
						if v.Kind() == reflect.String && v.String() == "testorder-old" {
							return nil, &acmeapi.Error{
								StatusCode:  http.StatusForbidden,
								ProblemType: "urn:ietf:params:acme:error:unauthorized",
								Detail:      "Could not validate ARI 'replaces' field :: requester account did not request the certificate being replaced by this order",
							}
						}
					}
					return testACMEOrderPending, nil
				},
				FakeGetAuthorization: func(ctx context.Context, url string) (*acmeapi.Authorization, error) {
					if url != "http://authzurl" {
						return nil, fmt.Errorf("Invalid URL: expected http://authzurl got %q", url)
					}
					return testACMEAuthorizationPending, nil
				},
				FakeHTTP01ChallengeResponse: func(s string) (string, error) {
					return "key", nil
				},
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			for gate, value := range test.featureGates {
				featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultFeatureGate, gate, value)
			}
			// reset the fixedClock at the start of each test
			fixedClock.SetTime(nowTime)
			// always use the fixedClock unless otherwise specified
			if test.builder.Clock == nil {
				test.builder.Clock = fixedClock
			}
			runTest(t, test)
		})
	}

	t.Run("retries a failed status write without calling newOrder again", func(t *testing.T) {
		builder := &testpkg.Builder{
			T:                  t,
			Clock:              fakeclock.NewFakeClock(nowTime),
			CertManagerObjects: []runtime.Object{testIssuerHTTP01TestCom, testOrder},
		}
		builder.Init()
		defer builder.Stop()
		cw := &controllerWrapper{}
		if _, _, err := cw.Register(builder.Context); err != nil {
			t.Fatal(err)
		}
		var calls int
		cw.accountRegistry = &accountstest.FakeRegistry{
			GetClientFunc: func(string) (acmecl.Interface, error) {
				return &acmecl.FakeACME{FakeAuthorizeOrder: func(context.Context, []acmeapi.AuthzID, ...acmeapi.OrderOption) (*acmeapi.Order, error) {
					calls++
					return nil, acmeRateLimited
				}}, nil
			},
		}
		cw.scheduledWorkQueue = &schedulertest.FakeScheduler{AddFunc: func(_ types.NamespacedName, delay time.Duration) {
			if delay != 25*time.Hour {
				t.Errorf("retry delay = %v, want 25h", delay)
			}
		}}
		var writes int
		builder.FakeCMClient().PrependReactor("update", "orders", func(action coretesting.Action) (bool, runtime.Object, error) {
			if action.GetSubresource() == "status" {
				writes++
				if writes == 1 {
					return true, nil, errors.New("simulated status update failure")
				}
			}
			return false, nil, nil
		})
		builder.Start()
		if err := cw.Sync(t.Context(), testOrder); err == nil {
			t.Fatal("expected status update to fail")
		}
		for range 2 {
			// The next reconcile retries the write. Further stale-cache
			// reconciles should wait without writing or contacting the CA.
			if err := cw.Sync(t.Context(), testOrder); err != nil {
				t.Fatal(err)
			}
		}
		if calls != 1 || writes != 2 {
			t.Errorf("got %d ACME calls and %d status writes, want one and two", calls, writes)
		}
		order, err := cw.cmClient.AcmeV1().Orders(testOrder.Namespace).Get(t.Context(), testOrder.Name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !retryAfterTime.Equal(order.Status.RetryAfter) {
			t.Errorf("persisted deadline = %v, want %v", order.Status.RetryAfter, retryAfterTime)
		}
	})
}

func TestNewOrderRetryTime(t *testing.T) {
	now := time.Date(2026, time.January, 1, 0, 0, 0, 500_000_000, time.UTC)
	if got, want := newOrderRetryTime(now, "60"), now.Truncate(time.Second).Add(61*time.Second); !got.Equal(want) {
		t.Errorf("rounded retry time = %v, want %v", got, want)
	}
	for _, header := range []string{"", "0", "-2", "+60", "0.5", "9223372036854775807", "Thu, 01 Jan 2026 00:00:00 GMT"} {
		if got := newOrderRetryTime(now, header); !got.IsZero() {
			t.Errorf("retry time for %q = %v, want no deadline", header, got)
		}
	}
}

type testT struct {
	order          *cmacme.Order
	builder        *testpkg.Builder
	acmeClient     acmecl.Interface
	shouldSchedule bool
	// scheduleDelay, when not zero, is the delay the Order must be re-queued with.
	scheduleDelay time.Duration
	expectErr     bool
	featureGates  map[featuregate.Feature]bool
}

func runTest(t *testing.T, test testT) {
	test.builder.T = t
	test.builder.Init()
	defer test.builder.Stop()

	cw := &controllerWrapper{}
	_, _, err := cw.Register(test.builder.Context)
	if err != nil {
		t.Errorf("Error registering the controller: %v", err)
	}

	// Set some fields on the embedded controller.
	cw.accountRegistry = &accountstest.FakeRegistry{
		GetClientFunc: func(_ string) (acmecl.Interface, error) {
			return test.acmeClient, nil
		},
	}
	gotScheduled := false
	var gotDelay time.Duration
	fakeScheduler := schedulertest.FakeScheduler{
		AddFunc: func(obj types.NamespacedName, duration time.Duration) {
			gotScheduled = true
			gotDelay = duration
		},
	}
	cw.scheduledWorkQueue = &fakeScheduler

	test.builder.Start()

	err = cw.Sync(t.Context(), test.order)
	if err != nil && !test.expectErr {
		t.Errorf("Expected function to not error, but got: %v", err)
	}
	if err == nil && test.expectErr {
		t.Errorf("Expected function to get an error, but got: %v", err)
	}
	if gotScheduled != test.shouldSchedule {
		t.Errorf("Expected Order to be re-queued: %v got re-queued: %v", test.shouldSchedule, gotScheduled)
	}
	if test.scheduleDelay != 0 && gotDelay != test.scheduleDelay {
		t.Errorf("Expected Order to be re-queued after %v, got %v", test.scheduleDelay, gotDelay)
	}

	test.builder.CheckAndFinish(err)
}

func TestIsARIReplacesRejection(t *testing.T) {
	tests := map[string]struct {
		err  error
		want bool
	}{
		"CA without ARI support": {err: acmeapi.ErrCADoesNotSupportARI, want: true},
		"certificate already replaced": {
			err:  &acmeapi.Error{ProblemType: "urn:ietf:params:acme:error:alreadyReplaced"},
			want: true,
		},
		"malformed replaces field": {
			err:  &acmeapi.Error{ProblemType: "urn:ietf:params:acme:error:malformed", Detail: "parsing ARI CertID failed"},
			want: true,
		},
		"replaced certificate requested by another account": {
			err: &acmeapi.Error{
				ProblemType: "urn:ietf:params:acme:error:unauthorized",
				Detail:      "Could not validate ARI 'replaces' field :: requester account did not request the certificate being replaced by this order",
			},
			want: true,
		},
		"replaced certificate requested by another account, Pebble wording": {
			err:  &acmeapi.Error{ProblemType: "urn:ietf:params:acme:error:unauthorized", Detail: "requester account did not request the certificate being replaced by this order"},
			want: true,
		},
		"rate limited": {
			err:  &acmeapi.Error{ProblemType: "urn:ietf:params:acme:error:rateLimited", Detail: "too many new orders"},
			want: false,
		},
		"server error": {
			err:  &acmeapi.Error{ProblemType: "urn:ietf:params:acme:error:serverInternal"},
			want: false,
		},
		"not an ACME problem": {err: errors.New("connection reset"), want: false},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if got := isARIReplacesRejection(test.err); got != test.want {
				t.Errorf("isARIReplacesRejection() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestFinalizeOrder(t *testing.T) {
	tests := map[string]struct {
		cl               acmecl.Interface
		o                *cmacme.Order
		createRequestLog string
		getOrderLog      string
		logCount         int
	}{
		"CreateOrderRequest - Succeed, UpdateOrderStatus - Succeed": {
			cl: &acmecl.FakeACME{
				FakeCreateCertFromOrder: func(ctx context.Context, order *acmeapi.Order, csr []byte, bundle bool) (der [][]byte, certURL string, err error) {
					return nil, "", nil
				},
				FakeGetOrder: func(ctx context.Context, url string) (*acmeapi.Order, error) {
					return nil, nil
				},
			},
			o: &cmacme.Order{
				Spec: cmacme.OrderSpec{
					DNSNames: []string{
						"example.com",
					},
					IPAddresses: []string{
						"1.2.3.4",
					},
				},
			},
			logCount: 0,
		},
		"CreateOrderRequest - Fail, UpdateOrderStatus - Succeed": {
			cl: &acmecl.FakeACME{
				FakeCreateCertFromOrder: func(ctx context.Context, order *acmeapi.Order, csr []byte, bundle bool) (der [][]byte, certURL string, err error) {
					return nil, "", &acmeapi.Error{
						StatusCode: 500,
						Header: http.Header{
							"header1": []string{"header2"},
						},
					}
				},
			},
			o: &cmacme.Order{
				Spec: cmacme.OrderSpec{
					DNSNames: []string{
						"example.com",
					},
					IPAddresses: []string{
						"1.2.3.4",
					},
				},
			},
			createRequestLog: "acme server fatal error err=\"500 : \" [errorCode 500 dnsNames [example.com] ipAddresses [1.2.3.4] responseHeaders map[header1:[header2]]]",
			logCount:         1,
		},
		"CreateOrderRequest - Fail, UpdateOrderStatus - Fail": {
			cl: &acmecl.FakeACME{
				FakeCreateCertFromOrder: func(ctx context.Context, order *acmeapi.Order, csr []byte, bundle bool) (der [][]byte, certURL string, err error) {
					return nil, "", &acmeapi.Error{
						StatusCode: 501,
						Header: http.Header{
							"header1": []string{"header2"},
						},
					}
				},
				FakeGetOrder: func(ctx context.Context, url string) (*acmeapi.Order, error) {
					return nil, &acmeapi.Error{
						StatusCode: 502,
						Header: http.Header{
							"header3": []string{"header4"},
						},
					}
				},
			},
			o: &cmacme.Order{
				Spec: cmacme.OrderSpec{
					DNSNames: []string{
						"example.com",
					},
					IPAddresses: []string{
						"1.2.3.4",
					},
				},
				Status: cmacme.OrderStatus{
					URL: "example@example.com",
				},
			},
			createRequestLog: "acme server fatal error err=\"501 : \" [errorCode 501 dnsNames [example.com] ipAddresses [1.2.3.4] responseHeaders map[header1:[header2]]]",
			getOrderLog:      "acme server fatal error err=\"502 : \" [errorCode 502 dnsNames [example.com] ipAddresses [1.2.3.4] responseHeaders map[header3:[header4]]]",
			logCount:         2,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			s := newFakeLogSink()
			logger := logr.New(s)
			ctx := context.Background()
			ctx = logf.NewContext(ctx, logger)

			i := &v1.Issuer{}
			cw := &controllerWrapper{}

			_ = cw.finalizeOrder(ctx, test.cl, test.o, i)
			if len(s.errMessages) != test.logCount {
				t.Errorf("Unexpected error message count. Expected %d, got %d", test.logCount, len(s.errMessages))
			}

			if test.createRequestLog != "" && s.errMessages[0] != test.createRequestLog {
				t.Errorf("Incorrect log message got %q, expected %q", s.errMessages[0], test.createRequestLog)
			}
			if test.getOrderLog != "" && s.errMessages[1] != test.getOrderLog {
				t.Errorf("Incorrect log message got %q, expected %q", s.errMessages[1], test.getOrderLog)
			}
		})
	}
}

type fakeLogSink struct {
	messages    []string
	errMessages []string
}

func (l *fakeLogSink) Init(info logr.RuntimeInfo) {
}

func (l *fakeLogSink) Enabled(level int) bool {
	return true
}

func (l *fakeLogSink) WithValues(keysAndValues ...any) logr.LogSink {
	return l
}

func (l *fakeLogSink) WithName(name string) logr.LogSink {
	return l
}

func newFakeLogSink() *fakeLogSink {
	return &fakeLogSink{}
}

func (l *fakeLogSink) Info(level int, msg string, keysAndValues ...any) {
	l.messages = append(l.messages, fmt.Sprintf("%s %s", msg, keysAndValues))
}

func (l *fakeLogSink) Error(err error, msg string, keysAndValues ...any) {
	l.errMessages = append(l.errMessages, fmt.Sprintf("%s err=%q %v", msg, err, keysAndValues))
}

func (l *fakeLogSink) String() string {
	out := make([]string, len(l.messages))
	for i := range l.messages {
		out[i] = "\t-" + l.messages[i]
	}
	return strings.Join(out, "\n")
}
