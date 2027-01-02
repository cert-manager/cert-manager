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
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/sdk/helper/certutil"
	"github.com/hashicorp/vault/sdk/helper/jsonutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientcorev1 "k8s.io/client-go/listers/core/v1"

	vaultfake "github.com/cert-manager/cert-manager/internal/vault/fake"
	cmapiv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	"github.com/cert-manager/cert-manager/test/unit/gen"
	"github.com/cert-manager/cert-manager/test/unit/listers"
)

const (
	testLeafCertificate = `-----BEGIN CERTIFICATE-----
MIIFFTCCAv2gAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwRjELMAkGA1UEBhMCVVMx
CzAJBgNVBAgMAkNBMRQwEgYDVQQKDAtDRVJUTUFOQUdFUjEUMBIGA1UEAwwLZm9v
LmJhci5pbnQwHhcNMjAxMDAyMTQ1NzMwWhcNMjExMDEyMTQ1NzMwWjBKMQswCQYD
VQQGEwJVUzELMAkGA1UECAwCQ0ExFDASBgNVBAoMC0NFUlRNQU5BR0VSMRgwFgYD
VQQDDA9leGFtcGxlLmZvby5iYXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQC8yTGzYIX3OoRma11vewbNf8dgKHc9GgvJJ29SVjaNwRAJjKOXokGOwcyQ
7Ieb1puYQ5KdSPC1IxyUx77URovIvd3Wql+J1gIxyrdN3om3uQdJ2ck6xatBZ8BI
Y3Z+6WpUQ2067Wk4KpUGfMrbGg5zVcesh6zc8J9yEiItUENeR+6GyEf+B8IJ0xqe
5lps2LaxZp6I6vaKeMELjj17Nb9r81Rjyk8BN7yX74tFE1mUGX9o75tsODU9IrYW
nqSl5gr2PO9Zb/bd6zhoncLJr9kj2tk6cLRPht+JOPoA2LAP6D0aEdC3a2XWuj2E
EsUYJR9e5C/X49VQaak0VdNnhO6RAgMBAAGjggEHMIIBAzAJBgNVHRMEAjAAMBEG
CWCGSAGG+EIBAQQEAwIGQDAzBglghkgBhvhCAQ0EJhYkT3BlblNTTCBHZW5lcmF0
ZWQgU2VydmVyIENlcnRpZmljYXRlMB0GA1UdDgQWBBQ41U/GiA2rQtuMz6tNL55C
o4pnBDBqBgNVHSMEYzBhgBSfus9cb7UA/PCfHJAGtL6ot2EpLKFFpEMwQTEPMA0G
A1UEAwwGYmFyLmNhMQswCQYDVQQGEwJVUzELMAkGA1UECAwCQ0ExFDASBgNVBAoM
C0NFUlRNQU5BR0VSggIQADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYB
BQUHAwEwDQYJKoZIhvcNAQELBQADggIBAFFTJNqKSkkJNWWt+R7WFNIEKoaPcFH5
yupCQRYX9LK2cXdBQpF458/PFxREyt5jKFUcDyzQhOglFYq0hfcoAc2EB3Vw8Ww9
c4QCiCU6ehJVMRt7MzZ9uUVGCRVOA+Fa1tIFfL3dKlI+4pTSbDhNHRqDtFhfWOZK
bgtruQEUOW1lQR61AsidOF1iwDBU6ckpVY9Lc2SHEAfQFs0MoXmJ8B4MqFptF4+H
al+IAeQ1bC/2EccFYg3tq9+YKHDCyghHf8qeKJR9tZslvkHrAzuX56e0MHxM3AD6
D0L8nG3DsrHcjK0MlVUWmq0QFnY5t+78iocLoQZzpILZYuZn3p+XNlUdW4lcqSBn
y5fUwQ3RIuvN66GBhTeDV4vzYPa7g3i9PoBFoG50Ayr6VtIVn08rnl03lgp57Edv
A5oRrSHcd8Hd8/lk0Y9BpFTnZEg7RLhFhh9nazVp1/pjwaGx449uHIGEoxREQoPq
9Q+KLGMJR2IqiNI6+U1z2j8BChTOPkuAvsnSuAXyotu4BXBL5zbDzfDoggEk1ps1
bfHWnmdelE0WP7h7B0PSA0EXn0pdg2VQIQsknV6y3MCzFQCCSAog/OSguokXG1PG
l6fctDJ3+AF07EjtgArOBkUn7Nt3/CgMN8I1rnBZ1Vmd8yrHEP0E3yRXBL7cDj5j
Fqmd89NQLlGs
-----END CERTIFICATE-----
`

	testIntermediateCa = `-----BEGIN CERTIFICATE-----
MIIFaTCCA1GgAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwQTEPMA0GA1UEAwwGYmFy
LmNhMQswCQYDVQQGEwJVUzELMAkGA1UECAwCQ0ExFDASBgNVBAoMC0NFUlRNQU5B
R0VSMB4XDTIwMTAwMjE0NTY1MFoXDTMwMDkzMDE0NTY1MFowRjELMAkGA1UEBhMC
VVMxCzAJBgNVBAgMAkNBMRQwEgYDVQQKDAtDRVJUTUFOQUdFUjEUMBIGA1UEAwwL
Zm9vLmJhci5pbnQwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQCv1hQq
Gg5LN0zekkaOzu/Xk2PUDA3ysEOXfzjL1EQ5guno93sH5WCG0tUbGQbzQyCXuyG+
bbeGiUXhF3vPPH5yAHNoLz14GQ9WRe3Y93Lco0qD3jcgw90ctrEcOsq69Eqr6PB/
fV3P5fKmqZcy3kywaM+suvZ3AvMVMHXKODpPSo9f8uuXd5VYvjqUUllA+iGJNUu8
hfThn+pUMDbdAEXckIfDHqZlDQxRmRsySi0kHB1Tjgo3eH/Mj+00ZSbxEhxj2HFs
0Vn81Uo0lVjvQ6oPIm19KIo2/nOZowuy94idXSWkdXCv1UjVSVRo2NHWlH3meKWs
pALeV8Z68shyVC8HjHBAbElumBTLiWQfpQYOa0MNaBRBvp3x8ajDcx5RfqG7n45i
Ezd/UrC0mcnC0dzhFySEjPgkqZ35vEcxoDDfUJ/aLt7laBL4MPZ2U2BddQjfJVQA
A0mP1l7MPBk3+qrwErci8D+iYT4I4sQs31ip/Ht5sfc9zsF9wVlOgMx44LN0AWrE
FK+ufWeB8npJAwkfwoyfwlyvJGwwhP7PMR57y24nQvife29FnqjYdA43QQzhgXO5
iktI0B9ApVw12/cxfMFC64fcUZF8ENpCMIM0IpoYMeFNyvod4UV0OZY06zUGindh
4qwh8U3qxQ4+bTTF9hkuiKq+9nd52GRt7BSpxwIDAQABo2YwZDAdBgNVHQ4EFgQU
n7rPXG+1APzwnxyQBrS+qLdhKSwwHwYDVR0jBBgwFoAUl2WJOv19aAspu+JphX7I
PkCr2ogwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAYYwDQYJKoZI
hvcNAQELBQADggIBAGLWfRG5rHuf+t+ebU+XJj0QFUWxt08glVwJLvR7EBTxMtfa
D4Da3OYCyY78SIqWHpa51UC727GRUxKZxFrNtyPBQaBmLF4lm0xRoM1EZTqtF+Qf
yJTd92YQQJNYUCZS8NvCt2+9h9d7Gb11wOc/r5IqQ9boRP2VW7UjqmqZeBeo+Dfw
5VBg8ytF+XvrEJtp2nEobbGK2ZXPkOBt1aUVz57e3BpDw6bRbWnz8fbiEsN2b7Zs
Z5JtP8NaX81ZMV8MYeX2GRH5z8xeXjdb5xyVZHlv8mWrlN7uaRhK4AlWJ9Cdcq+x
Z5rhvg7nTfd4GoTuAhGIgW8qBNGdn6DVGURu33+w1roZn4J1tfD+Se2Oo5TScM+F
068TweDlwfYP0p+2YMKmUvQxB5R74x0Y2+49btpXXHSd/euT1PVHtc84g3acTwfK
rFQvv3jOPJ99IUpYpJydpv0Rfds3zMy2FJ6uex8gmlF7+XDZUSLQLuuFcjyHybfB
zwZlUQ6EVmjOWLDdAmpeIAIkNEiogPuSz9E7xKdU+5bFYSgm6uxe8tFZSge2VEMC
vPY2RcZ6uPZwpItqPmna8beydzlYohPcNcs4eK3hblLLacBV6eltP+q4/td+y87N
yNCb90/k5dhi3YML4qoFeZjYfbY65RKHTztv5iqHH36dIZos0LucuphEWlKK
-----END CERTIFICATE-----
`
	testRootCa = `-----BEGIN CERTIFICATE-----
MIIFczCCA1ugAwIBAgIUcq3TKhc/RJfQOLCF2UQ805R+lkIwDQYJKoZIhvcNAQEL
BQAwQTEPMA0GA1UEAwwGYmFyLmNhMQswCQYDVQQGEwJVUzELMAkGA1UECAwCQ0Ex
FDASBgNVBAoMC0NFUlRNQU5BR0VSMB4XDTIwMTAwMjE0NTY0MVoXDTQwMDkyNzE0
NTY0MVowQTEPMA0GA1UEAwwGYmFyLmNhMQswCQYDVQQGEwJVUzELMAkGA1UECAwC
Q0ExFDASBgNVBAoMC0NFUlRNQU5BR0VSMIICIjANBgkqhkiG9w0BAQEFAAOCAg8A
MIICCgKCAgEAmEzgpmKns5FOmfjmOm6WBcdAZ8N0oXpVmx3atfsTeedavgi71AyL
NTwL1cwi3Y6UANMvSk0tca4YAZ2phVSvgaUmNXWXNbrrS/K5R73XpDos3igHTTvP
0kuVXgYSY2iXELA+UmzQFMpjCwBOeriz3oFA0JZxQaX4h7vZqSsabOArywTihwNt
SMH8a3ErdKwkYx9DNZYIwsU8+YIViJgx55Covenj/qoJ3ULsm5B3ILlvN4KDcVeQ
UPKPa5B5MeMS5XNoX1wNzwpLGV+9QVFQScxLAm9rcksWLm3xoUkPvNZkT3891VPo
MHT5kXFmM/7ynTC/fvG5Z4vxWm105d2WwYOJqmJR7q8/TmsNzL8+J8SojqWL1xYQ
wds4/5XYgdXBMVaaFAOYDOczIU7v3hu6Zn4UGJWSlgNiC1+xBRY0iYQSnNrhtwev
w+oO8qvXZYN05/g1/o21iJRdbquE7gU7PRIzNQKZg6mMqloJxzeh1HDoOq1LIMj0
TSYxX8971lUZVmv7ydWafzLY5JV0FM1tGANhyTuHJtDwVy8qZYiTjl75WQ3CLFof
SsoS3gFR09XhZ/2wKE5sGLGsQvlAA3arPgi9Sv5qUjye3ZpZWrjd0hSVfTNpKDxc
hIoIem892zq0KHnV7xhu1L80b6oQ9ZSGhw7drRMBoljYxNqmn4UYKp0CAwEAAaNj
MGEwHQYDVR0OBBYEFJdliTr9fWgLKbviaYV+yD5Aq9qIMB8GA1UdIwQYMBaAFJdl
iTr9fWgLKbviaYV+yD5Aq9qIMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD
AgGGMA0GCSqGSIb3DQEBCwUAA4ICAQBXwhW6hoG0ooL6B8Mr6GlqQ40Jesv9lEHS
rhLjd3RpCoK162eL7RJQsZAKfj8wViV2FjD1t0N4L94NnkGo1fuVds3auw1ghrFd
1HEdr37s/nMvpFu6SS4bGwzdYZEEweRr2iQGxPXTXMu+Vu7EDGTXkqDKeSYZoHNX
3GfR0I8eXfNfqW+tdCYzBCOGGTQAHmfyM9YiCnMAQtHQu0ljnBdMhkoBi2EzULAR
lDWBxQE5NmzTCxhd0JHXroKXBvq2Sig2FdKsFIbN9y7colJga6eSN8xARLoLO99q
7dzly9gVOrzBkdX5kRQyzu9CesXbPc0EAqUzj3mXaxeVchZzQ1IlUQO31Mzl5y/z
e1WvQuW1BJQdcIkYp0JVEacYGi6CjjcDphFiaAajRsi7rtiODo8pidMOTXxBitD6
O4MslwSiWvenq5apF9PzvwDndFIfSKzIE6A7/gyKKKuMYz87FTiHipsA/GAOjNUO
8kQ91o6TIF7YTjNS3u8xICa7M8qTxQIHsbsRWzPqAxRnYQkY0aRjO9+5Qqqsg5j4
Pc7TUJiY8gW9SWhPVUPaMkTIBgfN11c6BzLlhzN2r1zaZyghXr8QmcG4kWywkX7k
oXeN5eS8iO5fx0EOvIcYQ4yRZLGafZxsLHlsZmt32N/ZZtcl4KDP5LRE7iZEOaE/
UXY5wAUH2A==
-----END CERTIFICATE-----
`
	testClientCertificate = `-----BEGIN CERTIFICATE-----
MIIDuzCCAqOgAwIBAgIBATANBgkqhkiG9w0BAQsFADBZMQswCQYDVQQGEwJVUzEL
MAkGA1UECAwCQ0ExFjAUBgNVBAcMDVNhbiBGcmFuY2lzY28xFDASBgNVBAoMC0NF
UlRNQU5BR0VSMQ8wDQYDVQQDDAZiYXIuY2EwHhcNMjQwMTA0MTAxMzQ3WhcNNDMx
MjMwMTAxMzQ3WjBgMQswCQYDVQQGEwJVUzELMAkGA1UECAwCQ0ExFjAUBgNVBAcM
DVNhbiBGcmFuY2lzY28xFDASBgNVBAoMC0NFUlRNQU5BR0VSMRYwFAYDVQQDDA1j
bGllbnQuYmFyLmNhMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvFLC
dXqU33bG8TrVQ2mwTZF6UxNgrQCjLYJZWgK7AUvOzdsMUiZfQ51GVRLw7inRYgYn
QuIjPwgXQDYCHfQJEsBghSMNze+QjmGYwT2dy2QZm47Q0lGi57n2rtgRrM2Q+19E
SlEOZhi45ZVaU2NAEMAD8jIj3XznukrZLUZQSt7lN0xS2w1IvhO7Xb1n+wFcjwMt
f4ciRQyKprHQGTcaTzGn4Fjhua3kyFydg7elE1U23UJT42TbZ0WfgNG9KLGLWYpD
pMDnAgkgwMggguQz4izgFyeD2NnvDIviGbwnTC9WAlogwBZx2SOrBGIjoyWNmfIj
9uu5CytBgCdmhzMx1QIDAQABo4GGMIGDMAkGA1UdEwQCMAAwEQYJYIZIAYb4QgEB
BAQDAgeAMB0GA1UdDgQWBBRQlAnVwsjjnb3lu44c2Rt/zz4l3zAfBgNVHSMEGDAW
gBR/PgLMjVGMUxKzqRqcocLfB500ETAOBgNVHQ8BAf8EBAMCBeAwEwYDVR0lBAww
CgYIKwYBBQUHAwIwDQYJKoZIhvcNAQELBQADggEBACXv/vfiuC8VXnvFo+Cvpn1H
eG1qsjOHOnPFhvHaMY55wsFchnZd7t0aqRNwkqLEvqpMIMDiXh7nw5pQZZu5IGBi
+cNDtfadmFi6NMFZNqlgPsYmb6pCI6OOG2r8VkmG+OdIg8QOdH60FQamT3MYKelE
JHxBQYgtiJr+vNTzBdrq9/qDgDJdx0OVo2U8+igFKkrWqgbPeJDLJb1NpVJBIhSG
ntdrtA87wmrLkV09SLUpvTYuTm3NMMrlD3hSBBBm3evb+65tsJg9/M5QjtAb8pQT
gtrc5PnSjjZzCeL94DkWQ+A7oLQStJMVePFvizMTozlnjCpVaJJN25nf+yVm22E=
-----END CERTIFICATE-----
`
	testClientCertificatePrivateKey = `-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC8UsJ1epTfdsbx
OtVDabBNkXpTE2CtAKMtgllaArsBS87N2wxSJl9DnUZVEvDuKdFiBidC4iM/CBdA
NgId9AkSwGCFIw3N75COYZjBPZ3LZBmbjtDSUaLnufau2BGszZD7X0RKUQ5mGLjl
lVpTY0AQwAPyMiPdfOe6StktRlBK3uU3TFLbDUi+E7tdvWf7AVyPAy1/hyJFDIqm
sdAZNxpPMafgWOG5reTIXJ2Dt6UTVTbdQlPjZNtnRZ+A0b0osYtZikOkwOcCCSDA
yCCC5DPiLOAXJ4PY2e8Mi+IZvCdML1YCWiDAFnHZI6sEYiOjJY2Z8iP267kLK0GA
J2aHMzHVAgMBAAECggEACAEWfcrHgBX6z675+IMJ+MoJonVM4x2HUfxb0t0R2LTB
pfM8+1LhMq0BG8WR0vWZDisHySp2aAvufQ6umVpRdmgR0ibSw+F+SebxCKmXRtlK
01dHHeFVZLb9OqI5YhhcpKqAaw415/X+CdgGvkuWIgAfStCBwLy51quuvmNiL0Rm
XEq0tUAhJ8Z0G4z1e7PCabjq1eGPfsA6K3V/Bguo9ePIXls7AKn8xtyvQHL67RPy
wiupVB77RuViDYArx0ybMIvSKu8n2GAB0cBOICFe9MU8RiSGHl9MbgfDvW4BU/Fj
+YIrGjBV2MYdvjMCb2wlxyR11Yaaupd4u1e0eYxp4wKBgQDdaGHDgYQvTVOlgHrr
pYJoML50OIi9rh5q5HVRb3iLziSCaDUSBg7HuwC1vGLvZjfX3GVHpvwGaV9ZTk1c
C4jTtDAVibbCeL0/t9OzIE1EZbEwpMg0BXm0Jt97PhEKqxM2QHPGBAXKMxzJHYEO
HUHQpMCeHm5fLxZgv9qcTWisGwKBgQDZvxpCJ2qkRVyEhFYDJKBZ7KTlgH1TDZq6
XvbVL/Q6c+6/iM+7TvytfnN36yb/p22eaBRf19ZkPHjGUqnCQnudwsK/bdyf0smh
6zZVirTL5/5qWIUPgIgWv5trqksMRm0NtRyo6ZwGWJnKTKPoxZJiW/d8v5bUw5IR
boLBMiCYzwKBgH4FCZAzyb76rl+HD2/M1rri86RHAV2lG18QBc6COgSpIpKvKXXG
yObaA39taIqGjcZphaQQ4WXs1/6G2PVJA2osJyo7JjDudBkuUmqkOhZyIzZitCkX
7LujXJRTMXP3B4pbiQnuBDWgfgPirTARawKMo63b+EppDL2otY89aBR9AoGBAK8q
VcRcEyTdC4UrNEpI/5n3jdt2FttmOU+uL2Dmt9ECDFEWjQ4Ah7JF5DvW9sN4++0P
izxi1HxETWA1hYzZkLojwCjhBzenCT9xiX8dGz5hfcAtP7Vtz4yFTVE6aC8SxI3f
YZPcggB07Bratoz9yznHA/vd4Ed+oJXXUeZ7Hc/vAoGBAKOpdDIzkKIkUIrbIKVI
DjlJQMrnnVpHB+7q2z+EnmVHzfn5zduL77hEBA/tXnkIvOyLm8WXDo/9K4E1xa93
nUclMMQnJneyw8RRXGvgiy7EsLnRY8EhR/AgjoHY37etpj+v6kcaA+B7Q2oSYr11
beE8ft41eEFS8AnSJd5hE9Ym
-----END PRIVATE KEY-----
`
)

// testChain is a certificate chain generated for a test: a self-signed root, an
// intermediate signed by that root, and two leaves signed by the intermediate.
type testChain struct {
	rootPEM         string
	intermediatePEM string
	// leafPEM carries the key that was passed to newTestChain.
	leafPEM string
	// otherKeyLeafPEM carries a different key, which is what Vault returns
	// when the path points at the "issue" endpoint.
	otherKeyLeafPEM string
}

// newTestChain builds a root, an intermediate, and two leaves. Vault returns a
// chain that cert-manager verifies link by link, so a leaf has to be signed by
// a CA that the bundle also carries. A self-signed leaf fails to parse before
// any key check runs.
func newTestChain(t *testing.T, leafKey crypto.Signer) testChain {
	t.Helper()

	caTemplate := func(serial int64, cn string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	leafTemplate := func(serial int64, cn string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
	}

	rootKey := generateRSAPrivateKey(t)
	rootTmpl := caTemplate(1, "test-root")
	rootPEM, rootCert, err := pki.SignCertificate(rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatalf("failed to sign root certificate: %v", err)
	}

	intKey := generateRSAPrivateKey(t)
	intPEM, intCert, err := pki.SignCertificate(caTemplate(2, "test-intermediate"), rootCert, intKey.Public(), rootKey)
	if err != nil {
		t.Fatalf("failed to sign intermediate certificate: %v", err)
	}

	leafPEM, _, err := pki.SignCertificate(leafTemplate(3, "test"), intCert, leafKey.Public(), intKey)
	if err != nil {
		t.Fatalf("failed to sign leaf certificate: %v", err)
	}

	otherLeafPEM, _, err := pki.SignCertificate(leafTemplate(4, "test"), intCert, generateRSAPrivateKey(t).Public(), intKey)
	if err != nil {
		t.Fatalf("failed to sign leaf certificate with a different key: %v", err)
	}

	return testChain{
		rootPEM:         string(rootPEM),
		intermediatePEM: string(intPEM),
		leafPEM:         string(leafPEM),
		otherKeyLeafPEM: string(otherLeafPEM),
	}
}

func generateRSAPrivateKey(t *testing.T) *rsa.PrivateKey {
	pk, err := pki.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Errorf("failed to generate private key: %v", err)
		t.FailNow()
	}
	return pk
}

func generateCSR(t *testing.T, secretKey crypto.Signer) []byte {
	csr, err := gen.CSRWithSigner(secretKey,
		gen.SetCSRCommonName("test"),
	)
	if err != nil {
		t.Fatal(err)
	}

	return csr
}

type testSignT struct {
	issuer     *cmapiv1.Issuer
	fakeLister *listers.FakeSecretLister
	fakeClient *vaultfake.FakeClient

	csrPEM       []byte
	expectedErr  error
	expectedCert string
	expectedCA   string
}

func signedCertificateSecret(certPEM, issuingCaPEM string, caPEM ...string) *certutil.Secret {
	secret := &certutil.Secret{
		Data: map[string]any{
			"certificate": certPEM,
		},
	}

	secret.Data["issuing_ca"] = issuingCaPEM

	// Vault returns ca_chain only when a certificate chain is set along with a CA certificate to Vault PKI mount
	// See https://github.com/hashicorp/vault/blob/cmapiv1.5.0/builtin/logical/pki/path_issue_sign.go#L256
	// See https://github.com/hashicorp/vault/blob/cmapiv1.5.5/sdk/helper/certutil/types.go#L627
	if len(caPEM) > 0 {
		chain := []string{issuingCaPEM}
		chain = append(chain, caPEM...)
		secret.Data["ca_chain"] = chain
	}

	return secret
}

func bundlePEM(certPEM, issuingCaPEM string, caPEM ...string) ([]byte, error) {
	secret := signedCertificateSecret(certPEM, issuingCaPEM, caPEM...)
	return jsonutil.EncodeJSON(&secret)
}

func TestSign(t *testing.T) {
	privatekey := generateRSAPrivateKey(t)
	csrPEM := generateCSR(t, privatekey)

	// The leaf carries the CSR key and is signed by the intermediate, so the
	// chain verifies and the key check passes.
	chain := newTestChain(t, privatekey)

	bundleData, err := bundlePEM(chain.leafPEM, chain.intermediatePEM)
	if err != nil {
		t.Errorf("failed to encode bundle for testing: %s", err)
		t.FailNow()
	}

	rootBundleData, err := bundlePEM(chain.leafPEM, chain.intermediatePEM, chain.rootPEM)
	if err != nil {
		t.Errorf("failed to encode root bundle for testing: %s", err)
		t.FailNow()
	}

	// The chain still verifies here, but the leaf carries a different key,
	// which is what Vault returns from the "issue" endpoint.
	mismatchBundleData, err := bundlePEM(chain.otherKeyLeafPEM, chain.intermediatePEM)
	if err != nil {
		t.Errorf("failed to encode mismatch bundle for testing: %s", err)
		t.FailNow()
	}

	tests := map[string]testSignT{
		"a garbage csr should return err": {
			csrPEM:       []byte("a bad csr"),
			expectedErr:  errors.New("failed to decode CSR for signing: error decoding certificate request PEM block"),
			expectedCert: "",
			expectedCA:   "",
		},

		"a good csr but failed request should error": {
			csrPEM: csrPEM,
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{}),
			),
			fakeClient:   vaultfake.NewFakeClient().WithRawRequest(nil, errors.New("request failed")),
			expectedErr:  errors.New("failed to sign certificate by vault: request failed"),
			expectedCert: "",
			expectedCA:   "",
		},

		"a good csr and good response with no root should return a certificate with the intermediate in the chain and as the CA": {
			csrPEM: csrPEM,
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{}),
			),
			fakeClient: vaultfake.NewFakeClient().WithRawRequest(&vault.Response{
				Response: &http.Response{
					Body: io.NopCloser(bytes.NewReader(bundleData))},
			}, nil),
			expectedErr:  nil,
			expectedCert: chain.leafPEM + chain.intermediatePEM,
			expectedCA:   chain.intermediatePEM,
		},

		"a good csr and good response with a root should return a certificate without the root in the chain but with the root as the CA": {
			csrPEM: csrPEM,
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{}),
			),
			fakeClient: vaultfake.NewFakeClient().WithRawRequest(&vault.Response{
				Response: &http.Response{
					Body: io.NopCloser(bytes.NewReader(rootBundleData))},
			}, nil),
			expectedErr:  nil,
			expectedCert: chain.leafPEM + chain.intermediatePEM,
			expectedCA:   chain.rootPEM,
		},

		"vault issuer with namespace specified": {
			csrPEM: csrPEM,
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{Namespace: "test"}),
			),
			fakeClient: vaultfake.NewFakeClient().WithRawRequest(&vault.Response{
				Response: &http.Response{
					Body: io.NopCloser(bytes.NewReader(bundleData))},
			}, nil),
			expectedErr:  nil,
			expectedCert: chain.leafPEM + chain.intermediatePEM,
			expectedCA:   chain.intermediatePEM,
		},

		"should return an error when Vault returns a certificate with a different public key than the CSR": {
			csrPEM: csrPEM,
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{}),
			),
			fakeClient: vaultfake.NewFakeClient().WithRawRequest(&vault.Response{
				Response: &http.Response{
					Body: io.NopCloser(bytes.NewReader(mismatchBundleData))},
			}, nil),
			expectedErr:  errors.New("public key in the certificate returned by Vault does not match the public key in the CSR"),
			expectedCert: "",
			expectedCA:   "",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			v := &Vault{
				namespace:     "test-namespace",
				secretsLister: test.fakeLister,
				issuer:        test.issuer,
				client:        test.fakeClient,
			}

			cert, ca, err := v.Sign(test.csrPEM, time.Minute)
			if test.expectedErr != nil {
				if err == nil {
					t.Errorf("expected error but got none, expected: %v", test.expectedErr)
				} else if !strings.Contains(err.Error(), test.expectedErr.Error()) {
					t.Errorf("unexpected error, exp=%v got=%v", test.expectedErr, err)
				}
			} else if err != nil {
				t.Errorf("unexpected error: %v", err)
			}

			if string(cert) != test.expectedCert {
				t.Errorf("unexpected certificate in response bundle, exp=%s got=%s", test.expectedCert, cert)
			}

			if test.expectedCA != string(ca) {
				t.Errorf("unexpected ca in response bundle, exp=%q got=%q", test.expectedCA, ca)
			}
		})
	}
}

type testExtractCertificatesFromVaultCertT struct {
	secret       *certutil.Secret
	expectedCert string
	expectedCA   string
}

func TestExtractCertificatesFromVaultCertificateSecretWithoutCertificate(t *testing.T) {
	// A Vault response that carries a CA but no certificate parses without
	// error, so the leaf must not reach the caller as nil.
	secret := &certutil.Secret{Data: map[string]any{
		"issuing_ca": testIntermediateCa,
	}}

	_, _, leaf, err := extractCertificatesFromVaultCertificateSecret(secret)
	require.Error(t, err)
	require.Nil(t, leaf)
}

func TestExtractCertificatesFromVaultCertificateSecret(t *testing.T) {
	tests := map[string]testExtractCertificatesFromVaultCertT{
		"when a Vault engine is a root CA": {
			secret:       signedCertificateSecret(testLeafCertificate, testIntermediateCa),
			expectedCert: testLeafCertificate + testIntermediateCa,
			expectedCA:   testIntermediateCa,
		},
		"when a Vault engine is an intermediate CA, and its parent is a root CA": {
			secret:       signedCertificateSecret(testLeafCertificate, testIntermediateCa, testRootCa),
			expectedCert: testLeafCertificate + testIntermediateCa,
			expectedCA:   testRootCa,
		},
		"when a Vault engine is an intermediate CA, and its parent is a intermediate CA": {
			secret:       signedCertificateSecret(testLeafCertificate, testIntermediateCa, testIntermediateCa, testRootCa),
			expectedCert: testLeafCertificate + testIntermediateCa,
			expectedCA:   testRootCa,
		},
	}

	for name, test := range tests {
		cert, ca, _, err := extractCertificatesFromVaultCertificateSecret(test.secret)

		if err != nil {
			t.Errorf("%s: failed to extract certificate: %s", name, err)
		}
		if test.expectedCert != string(cert) {
			t.Errorf("%s: unexpected leaf certificate, exp=%q, got=%q", name, test.expectedCert, cert)
		}
		if test.expectedCA != string(ca) {
			t.Errorf("%s: unexpected root certificate, exp=%q, got=%q", name, test.expectedCA, cert)
		}
	}
}

func TestSetToken(t *testing.T) {
	tokenSecret := &corev1.Secret{
		Data: map[string][]byte{
			"my-token-key": []byte("my-secret-token"),
		},
	}

	appRoleSecret := &corev1.Secret{
		Data: map[string][]byte{
			"my-role-key": []byte("my-secret-role-token"),
		},
	}

	kubeAuthSecret := &corev1.Secret{
		Data: map[string][]byte{
			"my-kube-key": []byte("my-secret-kube-token"),
		},
	}
	tests := map[string]struct {
		expectedToken string
		expectedErr   error

		issuer                   cmapiv1.GenericIssuer
		canUseAmbientCredentials bool
		fakeLister               *listers.FakeSecretLister
		mockCreateToken          func(t *testing.T) CreateToken

		fakeClient *vaultfake.FakeClient
	}{
		"error when no credentials are found": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth:     cmapiv1.VaultAuth{},
				}),
			),
			fakeLister:    listers.FakeSecretListerFrom(listers.NewFakeSecretLister()),
			expectedToken: "",
			expectedErr: errors.New(
				"error initializing Vault client: unable to load credentials. One of: tokenSecretRef, appRoleSecretRef, clientCertificate, Kubernetes, or AWS auth must be set",
			),
		},

		"if aws auth omits serviceAccountRef and ambient credentials are not permitted, should error without using ambient credentials": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						AWS: &cmapiv1.VaultAWSAuth{
							Role: "vault-aws-role",
						},
					},
				}),
			),
			canUseAmbientCredentials: false,
			fakeLister:               listers.FakeSecretListerFrom(listers.NewFakeSecretLister()),
			expectedToken:            "",
			expectedErr: errors.New(
				"while requesting a Vault token using the AWS auth: cannot authenticate to Vault using ambient AWS credentials: set auth.aws.serviceAccountRef, or enable ambient credentials via --issuer-ambient-credentials / --cluster-issuer-ambient-credentials",
			),
		},

		"if token secret ref is set but secret doesn't exist should error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						TokenSecretRef: &cmmeta.SecretKeySelector{
							Name: "secret-ref-name",
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(nil, errors.New("secret does not exists")),
			),
			expectedToken: "",
			expectedErr:   errors.New("secret does not exists"),
		},

		"if token secret ref set, return client using token stored": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						TokenSecretRef: &cmmeta.SecretKeySelector{
							Name: "secret-ref-name",
							Key:  "my-token-key",
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(tokenSecret, nil),
			),

			expectedToken: "my-secret-token",
			expectedErr:   nil,
		},

		"if app role set but secret token not but vault fails to return token, error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						AppRole: &cmapiv1.VaultAppRole{
							RoleId: "my-role-id",
							SecretRef: cmmeta.SecretKeySelector{
								LocalObjectReference: cmmeta.LocalObjectReference{
									Name: "secret-ref-name",
								},
								Key: "my-role-key",
							},
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(nil, errors.New("secret not found")),
			),
			expectedToken: "",
			expectedErr:   errors.New("secret not found"),
		},

		"if app role secret ref set, return client using token stored": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						AppRole: &cmapiv1.VaultAppRole{
							RoleId: "my-role-id",
							SecretRef: cmmeta.SecretKeySelector{
								LocalObjectReference: cmmeta.LocalObjectReference{
									Name: "secret-ref-name",
								},
								Key: "my-role-key",
							},
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(appRoleSecret, nil),
			),
			fakeClient: vaultfake.NewFakeClient().WithRawRequest(&vault.Response{
				Response: &http.Response{
					Body: io.NopCloser(
						strings.NewReader(
							`{"request_id":"","lease_id":"","lease_duration":0,"renewable":false,"data":null,"warnings":null,"data":{"id":"my-roleapp-token"}}`),
					),
				},
			}, nil),
			expectedToken: "my-roleapp-token",
			expectedErr:   nil,
		},

		"if clientCertificate auth is set but referenced secret doesn't exist return error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						ClientCertificate: &cmapiv1.VaultClientCertificateAuth{
							SecretName: "secret-ref-name",
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(nil, errors.New("secret does not exist")),
			),
			fakeClient:    vaultfake.NewFakeClient(),
			expectedToken: "",
			expectedErr:   errors.New("secret does not exist"),
		},

		"if clientCertificate auth set but referenced secret doesn't contain tls.crt return error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						ClientCertificate: &cmapiv1.VaultClientCertificateAuth{
							SecretName: "secret-ref-name",
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(&corev1.Secret{
					Data: map[string][]byte{
						"tls.key": []byte(testLeafCertificate),
					},
				}, nil),
			),
			fakeClient:    vaultfake.NewFakeClient(),
			expectedToken: "",
			expectedErr:   errors.New("no data for tls.crt in secret 'test-namespace/secret-ref-name'"),
		},

		"if clientCertificate auth set but referenced secret doesn't contain tls.key return error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						ClientCertificate: &cmapiv1.VaultClientCertificateAuth{
							SecretName: "secret-ref-name",
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(&corev1.Secret{
					Data: map[string][]byte{
						"tls.crt": []byte(testLeafCertificate),
					},
				}, nil),
			),
			fakeClient:    vaultfake.NewFakeClient(),
			expectedToken: "",
			expectedErr:   errors.New("no data for tls.key in secret 'test-namespace/secret-ref-name'"),
		},

		"if clientCertificate auth set but there is no secret referenced, do not return error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						ClientCertificate: &cmapiv1.VaultClientCertificateAuth{},
					},
				}),
			),
			fakeClient: vaultfake.NewFakeClient().WithRawRequest(&vault.Response{
				Response: &http.Response{
					Body: io.NopCloser(
						strings.NewReader(
							`{"request_id":"","lease_id":"","lease_duration":0,"renewable":false,"data":null,"warnings":null,"data":{"id":"my-token"}}`),
					),
				},
			}, nil),
			expectedToken: "my-token",
			expectedErr:   nil,
		},

		"if kubernetes role auth set but reference secret doesn't exist return error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						Kubernetes: &cmapiv1.VaultKubernetesAuth{
							Role: "kube-vault-role",
							SecretRef: cmmeta.SecretKeySelector{
								LocalObjectReference: cmmeta.LocalObjectReference{
									Name: "secret-ref-name",
								},
								Key: "my-kube-key",
							},
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(nil, errors.New("secret does not exists")),
			),
			expectedToken: "",
			expectedErr:   errors.New("error reading Kubernetes service account token from secret-ref-name: secret does not exists"),
		},

		"if kubernetes role auth set but reference secret doesn't contain data at key error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						Kubernetes: &cmapiv1.VaultKubernetesAuth{
							Role: "kube-vault-role",
							SecretRef: cmmeta.SecretKeySelector{
								LocalObjectReference: cmmeta.LocalObjectReference{
									Name: "secret-ref-name",
								},
								Key: "my-kube-key",
							},
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(&corev1.Secret{}, nil),
			),
			expectedToken: "",
			expectedErr:   errors.New(`error reading Kubernetes service account token from secret-ref-name: no data for "my-kube-key" in secret 'test-namespace/secret-ref-name'`),
		},

		"if kubernetes role auth set but errors with a raw request should error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						Kubernetes: &cmapiv1.VaultKubernetesAuth{
							Role: "kube-vault-role",
							SecretRef: cmmeta.SecretKeySelector{
								LocalObjectReference: cmmeta.LocalObjectReference{
									Name: "secret-ref-name",
								},
								Key: "my-kube-key",
							},
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(kubeAuthSecret, nil),
			),
			fakeClient:    vaultfake.NewFakeClient().WithRawRequest(nil, errors.New("raw request error")),
			expectedToken: "",
			expectedErr:   errors.New("error reading Kubernetes service account token from secret-ref-name: error calling Vault server: raw request error"),
		},

		"foo": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						Kubernetes: &cmapiv1.VaultKubernetesAuth{
							Role: "kube-vault-role",
							SecretRef: cmmeta.SecretKeySelector{
								LocalObjectReference: cmmeta.LocalObjectReference{
									Name: "secret-ref-name",
								},
								Key: "my-kube-key",
							},
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(kubeAuthSecret, nil),
			),
			fakeClient: vaultfake.NewFakeClient().WithRawRequest(&vault.Response{
				Response: &http.Response{
					Body: io.NopCloser(
						strings.NewReader(
							`{"request_id":"","lease_id":"","lease_duration":0,"renewable":false,"data":null,"warnings":null,"data":{"id":"my-token"}}`),
					),
				},
			}, nil),
			expectedToken: "my-token",
			expectedErr:   nil,
		},

		"if appRole.secretRef, tokenSecretRef set, take preference on tokenSecretRef": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						AppRole: &cmapiv1.VaultAppRole{
							RoleId: "my-role-id",
							SecretRef: cmmeta.SecretKeySelector{
								LocalObjectReference: cmmeta.LocalObjectReference{
									Name: "secret-ref-name",
								},
								Key: "my-role-key",
							},
						},
						TokenSecretRef: &cmmeta.SecretKeySelector{
							Name: "secret-ref-name",
							Key:  "my-token-key",
						},
					},
				}),
			),
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(tokenSecret, nil),
			),
			expectedToken: "my-secret-token",
			expectedErr:   nil,
		},

		"if kubernetes.serviceAccountRef set, request token and exchange it for a vault token (Issuer)": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Server:   "https://vault.example.com",
					Auth: cmapiv1.VaultAuth{
						Kubernetes: &cmapiv1.VaultKubernetesAuth{
							Role: "kube-vault-role",
							ServiceAccountRef: &cmapiv1.ServiceAccountRef{
								Name: "my-service-account",
							},
							Path: "my-path",
						},
					},
				}),
			),
			mockCreateToken: func(t *testing.T) CreateToken {
				return func(_ context.Context, saName string, req *authv1.TokenRequest, _ metav1.CreateOptions) (*authv1.TokenRequest, error) {
					assert.Equal(t, "my-service-account", saName)
					assert.Contains(t, req.Spec.Audiences, "vault://default-unit-test-ns/vault-issuer")
					assert.Contains(t, req.Spec.Audiences, "https://vault.example.com")
					assert.Equal(t, int64(600), *req.Spec.ExpirationSeconds)
					return &authv1.TokenRequest{Status: authv1.TokenRequestStatus{
						Token: "kube-sa-token",
					}}, nil
				}
			},
			fakeClient: vaultfake.NewFakeClient().WithRawRequestFn(func(t *testing.T, req *vault.Request) (*vault.Response, error) {
				// Vault exchanges the Kubernetes token with a Vault token.
				assert.Equal(t, "kube-sa-token", req.Obj.(map[string]string)["jwt"])
				assert.Equal(t, "kube-vault-role", req.Obj.(map[string]string)["role"])
				return &vault.Response{Response: &http.Response{Body: io.NopCloser(strings.NewReader(
					`{"request_id":"","lease_id":"","lease_duration":0,"renewable":false,"data":null,"warnings":null,"data":{"id":"vault-token"}}`,
				))}}, nil
			}),
			expectedToken: "vault-token",
			expectedErr:   nil,
		},

		"if kubernetes.serviceAccountRef set, request token and exchange it for a vault token (ClusterIssuer)": {
			issuer: gen.ClusterIssuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Server:   "https://vault.example.com",
					Auth: cmapiv1.VaultAuth{
						Kubernetes: &cmapiv1.VaultKubernetesAuth{
							Role: "kube-vault-role",
							ServiceAccountRef: &cmapiv1.ServiceAccountRef{
								Name: "my-service-account",
							},
							Path: "my-path",
						},
					},
				}),
			),
			mockCreateToken: func(t *testing.T) CreateToken {
				return func(_ context.Context, saName string, req *authv1.TokenRequest, _ metav1.CreateOptions) (*authv1.TokenRequest, error) {
					assert.Equal(t, "my-service-account", saName)
					assert.Contains(t, req.Spec.Audiences, "vault://vault-issuer")
					assert.Contains(t, req.Spec.Audiences, "https://vault.example.com")
					assert.Equal(t, int64(600), *req.Spec.ExpirationSeconds)
					return &authv1.TokenRequest{Status: authv1.TokenRequestStatus{
						Token: "kube-sa-token",
					}}, nil
				}
			},
			fakeClient: vaultfake.NewFakeClient().WithRawRequestFn(func(t *testing.T, req *vault.Request) (*vault.Response, error) {
				// Vault exchanges the Kubernetes token with a Vault token.
				assert.Equal(t, "kube-sa-token", req.Obj.(map[string]string)["jwt"])
				assert.Equal(t, "kube-vault-role", req.Obj.(map[string]string)["role"])
				return &vault.Response{Response: &http.Response{Body: io.NopCloser(strings.NewReader(
					`{"request_id":"","lease_id":"","lease_duration":0,"renewable":false,"data":null,"warnings":null,"data":{"id":"vault-token"}}`,
				))}}, nil
			}),
			expectedToken: "vault-token",
			expectedErr:   nil,
		},

		"if kubernetes.serviceAccountRef set and audiences are provided, request token and exchange it for a vault token (Issuer)": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Server:   "https://vault.example.com",
					Auth: cmapiv1.VaultAuth{
						Kubernetes: &cmapiv1.VaultKubernetesAuth{
							Role: "kube-vault-role",
							ServiceAccountRef: &cmapiv1.ServiceAccountRef{
								Name: "my-service-account",
								TokenAudiences: []string{
									"https://custom-audience",
								},
							},
							Path: "my-path",
						},
					},
				}),
			),
			mockCreateToken: func(t *testing.T) CreateToken {
				return func(_ context.Context, saName string, req *authv1.TokenRequest, _ metav1.CreateOptions) (*authv1.TokenRequest, error) {
					assert.Equal(t, "my-service-account", saName)
					assert.Len(t, req.Spec.Audiences, 3)
					assert.Contains(t, req.Spec.Audiences, "https://custom-audience")
					assert.Contains(t, req.Spec.Audiences, "vault://default-unit-test-ns/vault-issuer")
					assert.Contains(t, req.Spec.Audiences, "https://vault.example.com")
					assert.Equal(t, int64(600), *req.Spec.ExpirationSeconds)
					return &authv1.TokenRequest{Status: authv1.TokenRequestStatus{
						Token: "kube-sa-token",
					}}, nil
				}
			},
			fakeClient: vaultfake.NewFakeClient().WithRawRequestFn(func(t *testing.T, req *vault.Request) (*vault.Response, error) {
				// Vault exchanges the Kubernetes token with a Vault token.
				assert.Equal(t, "kube-sa-token", req.Obj.(map[string]string)["jwt"])
				assert.Equal(t, "kube-vault-role", req.Obj.(map[string]string)["role"])
				return &vault.Response{Response: &http.Response{Body: io.NopCloser(strings.NewReader(
					`{"request_id":"","lease_id":"","lease_duration":0,"renewable":false,"data":null,"warnings":null,"data":{"id":"vault-token"}}`,
				))}}, nil
			}),
			expectedToken: "vault-token",
			expectedErr:   nil,
		},

		"if kubernetes.serviceAccountRef set and audiences are provided, request token and exchange it for a vault token (ClusterIssuer)": {
			issuer: gen.ClusterIssuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Server:   "https://vault.example.com",
					Auth: cmapiv1.VaultAuth{
						Kubernetes: &cmapiv1.VaultKubernetesAuth{
							Role: "kube-vault-role",
							ServiceAccountRef: &cmapiv1.ServiceAccountRef{
								Name: "my-service-account",
								TokenAudiences: []string{
									"https://custom-audience",
								},
							},
							Path: "my-path",
						},
					},
				}),
			),
			mockCreateToken: func(t *testing.T) CreateToken {
				return func(_ context.Context, saName string, req *authv1.TokenRequest, _ metav1.CreateOptions) (*authv1.TokenRequest, error) {
					assert.Equal(t, "my-service-account", saName)
					assert.Len(t, req.Spec.Audiences, 3)
					assert.Contains(t, req.Spec.Audiences, "https://custom-audience")
					assert.Contains(t, req.Spec.Audiences, "vault://vault-issuer")
					assert.Contains(t, req.Spec.Audiences, "https://vault.example.com")
					assert.Equal(t, int64(600), *req.Spec.ExpirationSeconds)
					return &authv1.TokenRequest{Status: authv1.TokenRequestStatus{
						Token: "kube-sa-token",
					}}, nil
				}
			},
			fakeClient: vaultfake.NewFakeClient().WithRawRequestFn(func(t *testing.T, req *vault.Request) (*vault.Response, error) {
				// Vault exchanges the Kubernetes token with a Vault token.
				assert.Equal(t, "kube-sa-token", req.Obj.(map[string]string)["jwt"])
				assert.Equal(t, "kube-vault-role", req.Obj.(map[string]string)["role"])
				return &vault.Response{Response: &http.Response{Body: io.NopCloser(strings.NewReader(
					`{"request_id":"","lease_id":"","lease_duration":0,"renewable":false,"data":null,"warnings":null,"data":{"id":"vault-token"}}`,
				))}}, nil
			}),
			expectedToken: "vault-token",
			expectedErr:   nil,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if test.fakeClient == nil {
				test.fakeClient = &vaultfake.FakeClient{T: t}
			} else {
				test.fakeClient.T = t
			}
			var mockCreateToken CreateToken
			if test.mockCreateToken != nil {
				mockCreateToken = test.mockCreateToken(t)
			}

			v := &Vault{
				namespace:                "test-namespace",
				secretsLister:            test.fakeLister,
				createToken:              mockCreateToken,
				issuer:                   test.issuer,
				canUseAmbientCredentials: test.canUseAmbientCredentials,
			}

			err := v.setToken(t.Context(), test.fakeClient)
			if ((test.expectedErr == nil) != (err == nil)) &&
				test.expectedErr != nil &&
				test.expectedErr.Error() != err.Error() {
				t.Errorf("unexpected error, exp=%v got=%v",
					test.expectedErr, err)
			}

			if test.fakeClient.GotToken != test.expectedToken {
				t.Errorf("got unexpected client token, exp=%s got=%s",
					test.expectedToken, test.fakeClient.GotToken)
			}
		})
	}
}

// Verifies that the Vault AWS IAM auth path refuses to fall back to the controller's
// ambient AWS credentials unless the issuer is permitted to use them.
func TestRequestTokenWithAWSAuthAmbientCredentialsGate(t *testing.T) {
	awsIssuer := gen.Issuer("vault-issuer",
		gen.SetIssuerVault(cmapiv1.VaultIssuer{
			CABundle: []byte(testLeafCertificate),
			Auth: cmapiv1.VaultAuth{
				AWS: &cmapiv1.VaultAWSAuth{
					Role: "vault-aws-role",
				},
			},
		}),
	)

	v := &Vault{
		namespace:                "test-namespace",
		issuer:                   awsIssuer,
		canUseAmbientCredentials: false,
	}

	// The fake client errors on any Write call; the gate must fire before the
	// login request is ever sent, so a Write error would indicate the gate was
	// bypassed.
	_, err := v.requestTokenWithAWSAuth(t.Context(), &vaultfake.FakeClient{T: t}, awsIssuer.GetSpec().Vault.Auth.AWS)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot authenticate to Vault using ambient AWS credentials")
}

// Verifies the path that requestTokenWithAWSAuth sends the login to, including the
// default mount path.
func TestRequestTokenWithAWSAuthLoginPath(t *testing.T) {
	// The ambient credentials resolve from the environment without a network call.
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	tests := map[string]struct {
		mountPath string
		wantPath  string
	}{
		"default mount path":               {mountPath: "", wantPath: "auth/aws/login"},
		"custom mount path with v1 prefix": {mountPath: "/v1/auth/foo", wantPath: "auth/foo/login"},
		"mount path without v1 prefix":     {mountPath: "auth/foo", wantPath: "auth/foo/login"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			awsIssuer := gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: []byte(testLeafCertificate),
					Auth: cmapiv1.VaultAuth{
						AWS: &cmapiv1.VaultAWSAuth{
							Role:      "vault-aws-role",
							MountPath: tt.mountPath,
						},
					},
				}),
			)
			v := &Vault{
				namespace:                "test-namespace",
				issuer:                   awsIssuer,
				canUseAmbientCredentials: true,
			}

			var gotPath string
			client := &vaultfake.FakeClient{
				T: t,
				WriteFn: func(path string, _ map[string]any) (*vault.Secret, error) {
					gotPath = path
					return &vault.Secret{Auth: &vault.SecretAuth{ClientToken: "token"}}, nil
				},
			}

			token, err := v.requestTokenWithAWSAuth(t.Context(), client, awsIssuer.GetSpec().Vault.Auth.AWS)
			require.NoError(t, err)
			assert.Equal(t, "token", token)
			assert.Equal(t, tt.wantPath, gotPath)
		})
	}
}

type testAppRoleRefT struct {
	expectedRoleID   string
	expectedSecretID string
	expectedErr      error

	appRole *cmapiv1.VaultAppRole

	fakeLister *listers.FakeSecretLister
}

func TestAppRoleRef(t *testing.T) {
	errSecretGet := errors.New("no secret found")

	basicAppRoleRef := &cmapiv1.VaultAppRole{
		RoleId: "my-role-id",
	}

	tests := map[string]testAppRoleRefT{
		"failing to get secret should error": {
			appRole: basicAppRoleRef,
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(nil, errSecretGet),
			),
			expectedRoleID:   "",
			expectedSecretID: "",
			expectedErr:      errSecretGet,
		},

		"no data in key should fail": {
			appRole: &cmapiv1.VaultAppRole{
				RoleId: "",
				SecretRef: cmmeta.SecretKeySelector{
					LocalObjectReference: cmmeta.LocalObjectReference{
						Name: "secret-name",
					},
					Key: "my-key",
				},
			},
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(
					&corev1.Secret{
						Data: map[string][]byte{
							"foo": []byte("bar"),
						},
					}, nil),
			),
			expectedRoleID:   "",
			expectedSecretID: "",
			expectedErr:      errors.New(`no data for "my-key" in secret 'test-namespace/secret-name'`),
		},

		"should return roleID and secretID with trimmed space": {
			appRole: &cmapiv1.VaultAppRole{
				RoleId: "    my-role-id  ",
				SecretRef: cmmeta.SecretKeySelector{
					LocalObjectReference: cmmeta.LocalObjectReference{
						Name: "secret-name",
					},
					Key: "my-key",
				},
			},
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(
					&corev1.Secret{
						Data: map[string][]byte{
							"foo":    []byte("bar"),
							"my-key": []byte("    my-key-data   "),
						},
					}, nil),
			),
			expectedRoleID:   "my-role-id",
			expectedSecretID: "my-key-data",
			expectedErr:      nil,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			v := &Vault{
				namespace:     "test-namespace",
				secretsLister: test.fakeLister,
				issuer:        nil,
			}

			roleID, secretID, err := v.appRoleRef(test.appRole)
			if ((test.expectedErr == nil) != (err == nil)) &&
				test.expectedErr != nil &&
				test.expectedErr.Error() != err.Error() {
				t.Errorf("unexpected error, exp=%v got=%v",
					test.expectedErr, err)
			}

			if test.expectedRoleID != roleID {
				t.Errorf("got unexpected roleID, exp=%s got=%s",
					test.expectedRoleID, roleID)
			}

			if test.expectedSecretID != secretID {
				t.Errorf("got unexpected secretID, exp=%s got=%s",
					test.expectedSecretID, secretID)
			}
		})
	}
}

type testTokenRefT struct {
	expectedToken string
	expectedErr   error

	key string

	fakeLister *listers.FakeSecretLister
}

func TestTokenRef(t *testing.T) {
	errSecretGet := errors.New("no secret found")

	testName, testNamespace := "test-name", "test-namespace"

	tests := map[string]testTokenRefT{
		"failing to get secret should error": {
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(nil, errSecretGet),
			),
			key:           "a-key",
			expectedToken: "",
			expectedErr:   errSecretGet,
		},

		"if no vault at key exists then error": {
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(
					&corev1.Secret{
						Data: map[string][]byte{
							"foo": []byte("bar"),
						},
					}, nil),
			),

			key:           "a-key",
			expectedToken: "",
			expectedErr: fmt.Errorf(`no data for "a-key" in secret '%s/%s'`,
				testName, testNamespace),
		},
		"if value exists at key then return with whitespace trimmed": {
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(
					&corev1.Secret{
						Data: map[string][]byte{
							"foo":   []byte("bar"),
							"a-key": []byte(" my-token              "),
						},
					}, nil),
			),

			key:           "a-key",
			expectedToken: "my-token",
		},
		"if no key is given then it should default to 'token'": {
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(
					&corev1.Secret{
						Data: map[string][]byte{
							"foo":   []byte("bar"),
							"token": []byte(" my-token              "),
						},
					}, nil),
			),

			key:           "",
			expectedToken: "my-token",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			v := &Vault{
				namespace:     "test-namespace",
				secretsLister: test.fakeLister,
				issuer:        nil,
			}

			token, err := v.tokenRef("test-name", "test-namespace", test.key)
			if ((test.expectedErr == nil) != (err == nil)) &&
				test.expectedErr != nil &&
				test.expectedErr.Error() != err.Error() {
				t.Errorf("unexpected error, exp=%v got=%v",
					test.expectedErr, err)
			}

			if test.expectedToken != token {
				t.Errorf("got unexpected token, exp=%s got=%s",
					test.expectedToken, token)
			}
		})
	}
}

type testNewConfigT struct {
	expectedErr error
	issuer      *cmapiv1.Issuer
	checkFunc   func(cfg *vault.Config, err error) error

	fakeLister      *listers.FakeSecretLister
	fakeCreateToken func(t *testing.T) CreateToken
}

func TestNewConfig(t *testing.T) {
	caBundleSecretRefFakeSecretLister := func(namespace, secret, key, cert string) *listers.FakeSecretLister {
		return listers.FakeSecretListerFrom(listers.NewFakeSecretLister(), func(f *listers.FakeSecretLister) {
			f.SecretsFn = func(listerNamespace string) clientcorev1.SecretNamespaceLister {
				return listers.FakeSecretNamespaceListerFrom(listers.NewFakeSecretNamespaceLister(), func(fn *listers.FakeSecretNamespaceLister) {
					fn.GetFn = func(name string) (*corev1.Secret, error) {
						if name == secret && listerNamespace == namespace {
							return &corev1.Secret{
								Data: map[string][]byte{
									key: []byte(cert),
								}}, nil
						}
						return nil, errors.New("unexpected secret name or namespace passed to FakeSecretLister")
					}
				})
			}
		})
	}
	clientCertificateSecretRefFakeSecretLister := func(namespace, secret, caKey, caCert, clientKey, clientCert, privateKey, privateKeyCert string) *listers.FakeSecretLister {
		return listers.FakeSecretListerFrom(listers.NewFakeSecretLister(), func(f *listers.FakeSecretLister) {
			f.SecretsFn = func(listerNamespace string) clientcorev1.SecretNamespaceLister {
				return listers.FakeSecretNamespaceListerFrom(listers.NewFakeSecretNamespaceLister(), func(fn *listers.FakeSecretNamespaceLister) {
					fn.GetFn = func(name string) (*corev1.Secret, error) {
						if name == secret && listerNamespace == namespace {
							return &corev1.Secret{
								Data: map[string][]byte{
									caKey:      []byte(caCert),
									clientKey:  []byte(clientCert),
									privateKey: []byte(privateKeyCert),
								}}, nil
						}
						return nil, errors.New("unexpected secret name or namespace passed to FakeSecretLister")
					}
				})
			}
		})
	}
	tests := map[string]testNewConfigT{
		"no CA bundle set in issuer should return nil": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					CABundle: nil,
				}),
			),
			expectedErr: nil,
		},

		"a bad cert bundle should error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					Server:   "https://vault.example.com",
					CABundle: []byte("a bad cert bundle"),
				}),
			),
			expectedErr: errors.New("no Vault CA bundles loaded, check bundle contents"),
		},

		"a good cert bundle should be added to the config": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					Server:   "https://vault.example.com",
					CABundle: []byte(testLeafCertificate),
				}),
			),
			expectedErr: nil,
			checkFunc: func(cfg *vault.Config, err error) error {
				testCA := x509.NewCertPool()
				testCA.AppendCertsFromPEM([]byte(testLeafCertificate))
				clientCA := cfg.HttpClient.Transport.(*http.Transport).TLSClientConfig.RootCAs

				if !clientCA.Equal(testCA) {
					return fmt.Errorf("got unexpected root CAs in config, exp=%v got=%v",
						testCA, clientCA)
				}

				return nil
			},
		},

		"a good bundle from a caBundleSecretRef should be added to the config": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					Server: "https://vault.example.com",
					CABundleSecretRef: &cmmeta.SecretKeySelector{
						Key:  "my-bundle.crt",
						Name: "bundle",
					},
				},
				)),
			checkFunc: func(cfg *vault.Config, err error) error {
				if err != nil {
					return err
				}

				testCA := x509.NewCertPool()
				testCA.AppendCertsFromPEM([]byte(testLeafCertificate))
				clientCA := cfg.HttpClient.Transport.(*http.Transport).TLSClientConfig.RootCAs

				if !clientCA.Equal(testCA) {
					return fmt.Errorf("got unexpected root CAs in config, exp=%v got=%v",
						testCA, clientCA)
				}

				return nil
			},
			fakeLister: caBundleSecretRefFakeSecretLister("test-namespace", "bundle", "my-bundle.crt", testLeafCertificate),
		},
		"a good bundle from a caBundleSecretRef with default key should be added to the config": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					Server: "https://vault.example.com",
					CABundleSecretRef: &cmmeta.SecretKeySelector{
						Name: "bundle",
					},
				},
				)),
			checkFunc: func(cfg *vault.Config, err error) error {
				if err != nil {
					return err
				}

				testCA := x509.NewCertPool()
				testCA.AppendCertsFromPEM([]byte(testLeafCertificate))
				clientCA := cfg.HttpClient.Transport.(*http.Transport).TLSClientConfig.RootCAs

				if !clientCA.Equal(testCA) {
					return fmt.Errorf("got unexpected root CAs in config, exp=%v got=%v",
						testCA, clientCA)
				}

				return nil
			},
			fakeLister: caBundleSecretRefFakeSecretLister("test-namespace", "bundle", "ca.crt", testLeafCertificate),
		},
		"a bad bundle from a caBundleSecretRef should error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					Server: "https://vault.example.com",
					CABundleSecretRef: &cmmeta.SecretKeySelector{
						Key:  "my-bundle.crt",
						Name: "bundle",
					},
				},
				)),
			expectedErr: errors.New("no Vault CA bundles loaded, check bundle contents"),
			fakeLister:  caBundleSecretRefFakeSecretLister("test-namespace", "bundle", "my-bundle.crt", "not a valid certificate"),
		},
		"the tokenCreate func should be called with the correct namespace": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					Server: "https://vault.example.com",
					Path:   "my-path",
					Auth: cmapiv1.VaultAuth{
						Kubernetes: &cmapiv1.VaultKubernetesAuth{
							Role: "my-role",
							ServiceAccountRef: &cmapiv1.ServiceAccountRef{
								Name: "my-sa",
							},
						},
					}})),
			fakeCreateToken: func(t *testing.T) CreateToken {
				return func(_ context.Context, saName string, req *authv1.TokenRequest, opts metav1.CreateOptions) (*authv1.TokenRequest, error) {
					assert.Equal(t, "test-namespace", req.Namespace)
					assert.Equal(t, "my-sa", saName)
					return &authv1.TokenRequest{Status: authv1.TokenRequestStatus{
						Token: "foo",
					}}, nil
				}
			},
		},
		"a good client certificate with default key should be added to the config": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					Server: "https://vault.example.com",
					CABundleSecretRef: &cmmeta.SecretKeySelector{
						Name: "bundle",
					},
					ClientCertSecretRef: &cmmeta.SecretKeySelector{
						Name: "bundle",
					},
					ClientKeySecretRef: &cmmeta.SecretKeySelector{
						Name: "bundle",
					},
				},
				)),
			checkFunc: func(cfg *vault.Config, err error) error {
				if err != nil {
					return err
				}

				certificates := cfg.HttpClient.Transport.(*http.Transport).TLSClientConfig.Certificates
				if len(certificates) != 1 {
					return fmt.Errorf("got unexpected number of client certificates in config, exp=1 got=%d", len(certificates))
				}
				certificate, err := x509.ParseCertificate(certificates[0].Certificate[0])
				if err != nil {
					return err
				}
				if certificate.Subject.CommonName != "client.bar.ca" {
					return fmt.Errorf("got unexpected common name from the client certificate in config, exp=client.bar.ca got=%s", certificate.Subject.CommonName)
				}

				return nil
			},
			fakeLister: clientCertificateSecretRefFakeSecretLister("test-namespace", "bundle", "ca.crt", testLeafCertificate, "tls.crt", testClientCertificate, "tls.key", testClientCertificatePrivateKey),
		},
		"a bad client certificate should error": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					Server: "https://vault.example.com",
					CABundleSecretRef: &cmmeta.SecretKeySelector{
						Name: "bundle",
					},
					ClientCertSecretRef: &cmmeta.SecretKeySelector{
						Name: "bundle",
					},
					ClientKeySecretRef: &cmmeta.SecretKeySelector{
						Name: "bundle",
					},
				},
				)),
			expectedErr: errors.New("failed to load vault client certificate: could not parse the TLS certificate from Secrets 'test-namespace/bundle'(cert) and 'test-namespace/bundle'(key): tls: failed to find any PEM data in certificate input"),
			fakeLister:  clientCertificateSecretRefFakeSecretLister("test-namespace", "bundle", "ca.crt", testLeafCertificate, "tls.crt", "not a valid certificate", "tls.key", "not a valid certificate"),
		},
		"if server name is set it should be added to the config": {
			issuer: gen.Issuer("vault-issuer",
				gen.SetIssuerVault(cmapiv1.VaultIssuer{
					Server:     "https://vault.example.com",
					ServerName: "vault.example.net",
				},
				)),
			checkFunc: func(cfg *vault.Config, err error) error {
				if err != nil {
					return err
				}

				expectedServerName := "vault.example.net"
				clientServerName := cfg.HttpClient.Transport.(*http.Transport).TLSClientConfig.ServerName

				if clientServerName != expectedServerName {
					return fmt.Errorf("got unexpected server name in config, exp=%v got=%v",
						expectedServerName, clientServerName)
				}

				return nil
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			v := &Vault{
				namespace:     "test-namespace",
				secretsLister: test.fakeLister,
				issuer:        test.issuer,
			}

			cfg, err := v.newConfig()
			if test.expectedErr != nil && err != nil && test.expectedErr.Error() != err.Error() {
				t.Errorf("unexpected error, exp=%v got=%v", test.expectedErr, err)
			}

			if test.checkFunc != nil {
				if err := test.checkFunc(cfg, err); err != nil {
					t.Errorf("check function failed: %s", err)
				}
			}
		})
	}
}

type requestTokenWithAppRoleRefT struct {
	client  Client
	appRole *cmapiv1.VaultAppRole

	fakeLister *listers.FakeSecretLister

	expectedToken string
	expectedErr   error
}

func TestRequestTokenWithAppRoleRef(t *testing.T) {
	basicAppRoleRef := &cmapiv1.VaultAppRole{
		RoleId: "test-role-id",
		SecretRef: cmmeta.SecretKeySelector{
			LocalObjectReference: cmmeta.LocalObjectReference{
				Name: "test-secret",
			},
			Key: "my-key",
		},
	}

	basicSecretLister := listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
		listers.SetFakeSecretNamespaceListerGet(
			&corev1.Secret{
				Data: map[string][]byte{
					"my-key": []byte("my-key-data"),
				},
			}, nil),
	)

	tests := map[string]requestTokenWithAppRoleRefT{
		"a secret reference that does not exist should error": {
			appRole: basicAppRoleRef,
			fakeLister: listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
				listers.SetFakeSecretNamespaceListerGet(nil, errors.New("secret not found")),
			),

			expectedToken: "",
			expectedErr:   errors.New("secret not found"),
		},
		"if a raw request fails then error": {
			client:     vaultfake.NewFakeClient().WithRawRequest(nil, errors.New("request failed")),
			appRole:    basicAppRoleRef,
			fakeLister: basicSecretLister,

			expectedToken: "",
			expectedErr:   errors.New("error logging in to Vault server: request failed"),
		},
		"no id in the JSON response should return no token": {
			client: vaultfake.NewFakeClient().WithRawRequest(
				&vault.Response{
					Response: &http.Response{
						Body: io.NopCloser(
							strings.NewReader(
								`{"request_id":"","lease_id":"","lease_duration":0,"renewable":false,"data":null,"warnings":null,"data":{}}`),
						),
					},
				}, nil,
			),
			appRole:    basicAppRoleRef,
			fakeLister: basicSecretLister,

			expectedToken: "",
			expectedErr:   errors.New("no token returned"),
		},
		"an id in the JSON response should return that token": {
			client: vaultfake.NewFakeClient().WithRawRequest(
				&vault.Response{
					Response: &http.Response{
						Body: io.NopCloser(
							strings.NewReader(
								`{"request_id":"","lease_id":"","lease_duration":0,"renewable":false,"data":null,"warnings":null,"data":{"id":"my-token"}}`),
						),
					},
				}, nil,
			),
			appRole:    basicAppRoleRef,
			fakeLister: basicSecretLister,

			expectedToken: "my-token",
			expectedErr:   nil,
		},
		"a client_token present should take president over id": {
			client: vaultfake.NewFakeClient().WithRawRequest(
				&vault.Response{
					Response: &http.Response{
						Body: io.NopCloser(
							strings.NewReader(
								`{"request_id":"","lease_id":"","lease_duration":0,"renewable":false,"data":null,"warnings":null,"data":{"id":"my-token"},"auth":{"client_token":"my-client-token"}}`),
						),
					},
				}, nil,
			),
			appRole:    basicAppRoleRef,
			fakeLister: basicSecretLister,

			expectedToken: "my-client-token",
			expectedErr:   nil,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			v := &Vault{
				namespace:     "test-namespace",
				secretsLister: test.fakeLister,
				issuer: gen.Issuer("vault-issuer",
					gen.SetIssuerNamespace("namespace"),
				),
			}

			token, err := v.requestTokenWithAppRoleRef(test.client, test.appRole)
			if ((test.expectedErr == nil) != (err == nil)) &&
				test.expectedErr != nil &&
				test.expectedErr.Error() != err.Error() {
				t.Errorf("unexpected error, exp=%v got=%v",
					test.expectedErr, err)
			}

			if test.expectedToken != token {
				t.Errorf("got unexpected token, exp=%s got=%s",
					test.expectedToken, token)
			}
		})
	}
}

// TestNewWithVaultNamespaces demonstrates that New initializes two Vault
// clients, one with a namespace and one without a namespace which is used for
// interacting with root-only APIs.
func TestNewWithVaultNamespaces(t *testing.T) {
	type testCase struct {
		name    string
		vaultNS string
	}

	tests := []testCase{
		{
			name:    "without-namespace",
			vaultNS: "",
		},
		{
			name:    "with-namespace",
			vaultNS: "vault-ns-1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(
				t.Context(),
				"k8s-ns1",
				func(ns string) CreateToken { return nil },
				listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
					listers.SetFakeSecretNamespaceListerGet(
						&corev1.Secret{
							Data: map[string][]byte{
								"key1": []byte("not-used"),
							},
						}, nil),
				),
				&cmapiv1.Issuer{
					Name:      "issuer1",
					Namespace: "k8s-ns1",
					Spec: cmapiv1.IssuerSpec{
						IssuerConfig: cmapiv1.IssuerConfig{
							Vault: &cmapiv1.VaultIssuer{
								Server:    "https://vault.example.com",
								Namespace: tc.vaultNS,
								Auth: cmapiv1.VaultAuth{
									TokenSecretRef: &cmmeta.SecretKeySelector{
										Name: "secret1",
										Key:  "key1",
									},
								},
							},
						},
					},
				}, false)
			require.NoError(t, err)
			assert.Equal(t, tc.vaultNS, c.(*Vault).client.(*vaultClientWrapper).Client.Namespace(),
				"The vault client should have the namespace provided in the Issuer resource")
			assert.Equal(t, "", c.(*Vault).clientSys.(*vaultClientWrapper).Client.Namespace(),
				"The vault sys client should never have a namespace")
		})
	}
}

// TestIsVaultInitiatedAndUnsealedIntegration demonstrates that it interacts only with the
// sys/health endpoint and that it supplies the Vault token but not a Vault namespace header.
func TestIsVaultInitiatedAndUnsealedIntegration(t *testing.T) {

	const vaultToken = "token1"

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sys/health", func(response http.ResponseWriter, request *http.Request) {
		assert.Empty(t, request.Header.Values("X-Vault-Namespace"), "Unexpected Vault namespace header for root-only API path")
		assert.Equal(t, vaultToken, request.Header.Get("X-Vault-Token"), "Expected the Vault token for root-only API path")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	v, err := New(
		t.Context(),
		"k8s-ns1",
		func(ns string) CreateToken { return nil },
		listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
			listers.SetFakeSecretNamespaceListerGet(
				&corev1.Secret{
					Data: map[string][]byte{
						"key1": []byte(vaultToken),
					},
				}, nil),
		),
		&cmapiv1.Issuer{
			Name:      "issuer1",
			Namespace: "k8s-ns1",
			Spec: cmapiv1.IssuerSpec{
				IssuerConfig: cmapiv1.IssuerConfig{
					Vault: &cmapiv1.VaultIssuer{
						Server:    server.URL,
						Namespace: "ns1",
						Auth: cmapiv1.VaultAuth{
							TokenSecretRef: &cmmeta.SecretKeySelector{
								Name: "secret1",
								Key:  "key1",
							},
						},
					},
				},
			},
		}, false)
	require.NoError(t, err)

	err = v.IsVaultInitializedAndUnsealed()
	require.NoError(t, err)
}

// TestSignIntegration demonstrates that it interacts only with the API endpoint
// path supplied in the Issuer resource and that it supplies the Vault namespace
// and token to that endpoint.
func TestSignIntegration(t *testing.T) {
	const (
		vaultToken     = "token1"
		vaultNamespace = "vault-ns-1"
		vaultPath      = "my_pki_mount/sign/my-role-name"
	)

	privatekey := generateRSAPrivateKey(t)
	csrPEM := generateCSR(t, privatekey)

	chain := newTestChain(t, privatekey)
	rootBundleData, err := bundlePEM(chain.leafPEM, chain.intermediatePEM, chain.rootPEM)
	require.NoError(t, err)

	mux := http.NewServeMux()
	mux.HandleFunc(fmt.Sprintf("/v1/%s", vaultPath), func(response http.ResponseWriter, request *http.Request) {
		assert.Equal(t, vaultNamespace, request.Header.Get("X-Vault-Namespace"), "Expected Vault namespace header for namespaced API path")
		assert.Equal(t, vaultToken, request.Header.Get("X-Vault-Token"), "Expected the Vault token for root-only API path")
		_, err := response.Write(rootBundleData)
		require.NoError(t, err)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	v, err := New(
		t.Context(),
		"k8s-ns1",
		func(ns string) CreateToken { return nil },
		listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
			listers.SetFakeSecretNamespaceListerGet(
				&corev1.Secret{
					Data: map[string][]byte{
						"key1": []byte(vaultToken),
					},
				}, nil),
		),
		&cmapiv1.Issuer{
			Name:      "issuer1",
			Namespace: "k8s-ns1",
			Spec: cmapiv1.IssuerSpec{
				IssuerConfig: cmapiv1.IssuerConfig{
					Vault: &cmapiv1.VaultIssuer{
						Server:    server.URL,
						Path:      vaultPath,
						Namespace: vaultNamespace,
						Auth: cmapiv1.VaultAuth{
							TokenSecretRef: &cmmeta.SecretKeySelector{
								Name: "secret1",
								Key:  "key1",
							},
						},
					},
				},
			},
		}, false)
	require.NoError(t, err)

	certPEM, caPEM, err := v.Sign(csrPEM, time.Hour)
	require.NoError(t, err)
	require.NotEmpty(t, certPEM)
	require.NotEmpty(t, caPEM)
}

// TestCloseIntegration demonstrates that Close revokes a token issued by a
// Vault login, in the Vault namespace it was issued in, and leaves alone a token
// from tokenSecretRef, a batch token, and a token that owns the lease of a
// certificate it signed.
func TestCloseIntegration(t *testing.T) {
	const (
		loginToken     = "login-token"
		secretToken    = "secret-token"
		vaultNamespace = "vault-ns-1"
		vaultPath      = "my_pki_mount/sign/my-role-name"
	)

	privatekey := generateRSAPrivateKey(t)
	csrPEM := generateCSR(t, privatekey)
	chain := newTestChain(t, privatekey)
	certificate := signedCertificateSecret(chain.leafPEM, chain.intermediatePEM)

	basicAppRoleRef := &cmapiv1.VaultAppRole{
		RoleId: "my-role-id",
		SecretRef: cmmeta.SecretKeySelector{
			Name: "secret1",
			Key:  "key1",
		},
	}

	tests := map[string]struct {
		auth          cmapiv1.VaultAuth
		loginAccessor string
		sign          bool
		signLeaseID   string
		revokeStatus  int
		expectRevoked []string
	}{
		"token issued by a login is revoked": {
			auth:          cmapiv1.VaultAuth{AppRole: basicAppRoleRef},
			loginAccessor: "login-accessor",
			revokeStatus:  http.StatusNoContent,
			expectRevoked: []string{loginToken},
		},
		"failed revocation is ignored": {
			auth:          cmapiv1.VaultAuth{AppRole: basicAppRoleRef},
			loginAccessor: "login-accessor",
			revokeStatus:  http.StatusForbidden,
			expectRevoked: []string{loginToken},
		},
		"token is revoked after signing a certificate without a lease": {
			auth:          cmapiv1.VaultAuth{AppRole: basicAppRoleRef},
			loginAccessor: "login-accessor",
			sign:          true,
			revokeStatus:  http.StatusNoContent,
			expectRevoked: []string{loginToken},
		},
		"token that owns the lease of a signed certificate is not revoked": {
			auth:          cmapiv1.VaultAuth{AppRole: basicAppRoleRef},
			loginAccessor: "login-accessor",
			sign:          true,
			signLeaseID:   "my_pki_mount/sign/my-role-name/lease1",
			revokeStatus:  http.StatusNoContent,
			expectRevoked: nil,
		},
		"batch token is not revoked": {
			auth:          cmapiv1.VaultAuth{AppRole: basicAppRoleRef},
			revokeStatus:  http.StatusNoContent,
			expectRevoked: nil,
		},
		"token from tokenSecretRef is not revoked": {
			auth: cmapiv1.VaultAuth{
				TokenSecretRef: &cmmeta.SecretKeySelector{
					Name: "secret1",
					Key:  "key1",
				},
			},
			revokeStatus:  http.StatusNoContent,
			expectRevoked: nil,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var revoked []string

			signResponse, err := jsonutil.EncodeJSON(&vault.Secret{
				LeaseID: test.signLeaseID,
				Data:    certificate.Data,
			})
			require.NoError(t, err)

			mux := http.NewServeMux()
			mux.HandleFunc("/v1/auth/approle/login", func(response http.ResponseWriter, _ *http.Request) {
				_, err := fmt.Fprintf(response, `{"auth":{"client_token":%q,"accessor":%q}}`, loginToken, test.loginAccessor)
				assert.NoError(t, err)
			})
			mux.HandleFunc(fmt.Sprintf("/v1/%s", vaultPath), func(response http.ResponseWriter, _ *http.Request) {
				_, err := response.Write(signResponse)
				assert.NoError(t, err)
			})
			mux.HandleFunc("/v1/auth/token/revoke-self", func(response http.ResponseWriter, request *http.Request) {
				assert.Equal(t, http.MethodPost, request.Method)
				assert.Equal(t, vaultNamespace, request.Header.Get("X-Vault-Namespace"))
				revoked = append(revoked, request.Header.Get("X-Vault-Token"))
				response.WriteHeader(test.revokeStatus)
			})
			server := httptest.NewServer(mux)
			defer server.Close()

			v, err := New(
				t.Context(),
				"k8s-ns1",
				func(ns string) CreateToken { return nil },
				listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
					listers.SetFakeSecretNamespaceListerGet(
						&corev1.Secret{
							Data: map[string][]byte{
								"key1": []byte(secretToken),
							},
						}, nil),
				),
				&cmapiv1.Issuer{
					Name:      "issuer1",
					Namespace: "k8s-ns1",
					Spec: cmapiv1.IssuerSpec{
						IssuerConfig: cmapiv1.IssuerConfig{
							Vault: &cmapiv1.VaultIssuer{
								Server:    server.URL,
								Path:      vaultPath,
								Namespace: vaultNamespace,
								Auth:      test.auth,
							},
						},
					},
				}, false)
			require.NoError(t, err)

			if test.sign {
				_, _, err := v.Sign(csrPEM, time.Hour)
				require.NoError(t, err)
			}

			v.Close(t.Context())
			assert.Equal(t, test.expectRevoked, revoked)
		})
	}
}

// TestExportedFunctionsDoNotLeakResponseBodies pins the invariant that the
// exported surface of this package never returns an error carrying a response
// body chosen by whatever spec.vault.server points at. Callers render these
// errors into Issuer, CertificateRequest and CertificateSigningRequest
// conditions and into the Kubernetes Events raised alongside them, all of which
// are persisted to the API server, so the sanitising has to happen here rather
// than at each of those sinks.
func TestExportedFunctionsDoNotLeakResponseBodies(t *testing.T) {
	const (
		vaultToken = "token1"
		vaultPath  = "my_pki_mount/sign/my-role-name"
	)

	privatekey := generateRSAPrivateKey(t)
	csrPEM := generateCSR(t, privatekey)

	// An endpoint which is not Vault, reflecting content of its own choosing.
	// The body is not a Vault error response, so the Vault client hands it back
	// verbatim.
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusInternalServerError)
		_, err := fmt.Fprintf(response, "<html><body>%s</body></html>", sentinel)
		assert.NoError(t, err)
	}))
	defer server.Close()

	secretsLister := listers.FakeSecretListerFrom(listers.NewFakeSecretLister(),
		listers.SetFakeSecretNamespaceListerGet(
			&corev1.Secret{
				Data: map[string][]byte{
					"key1": []byte(vaultToken),
				},
			}, nil),
	)

	secretRef := cmmeta.SecretKeySelector{
		Name: "secret1",
		Key:  "key1",
	}

	newIssuer := func(auth cmapiv1.VaultAuth) *cmapiv1.Issuer {
		return &cmapiv1.Issuer{
			Name:      "issuer1",
			Namespace: "k8s-ns1",
			Spec: cmapiv1.IssuerSpec{
				IssuerConfig: cmapiv1.IssuerConfig{
					Vault: &cmapiv1.VaultIssuer{
						Server: server.URL,
						Path:   vaultPath,
						Auth:   auth,
					},
				},
			},
		}
	}

	newVaultForIssuer := func(t *testing.T, auth cmapiv1.VaultAuth) (Interface, error) {
		t.Helper()

		return New(t.Context(), "k8s-ns1", func(ns string) CreateToken { return nil },
			secretsLister, newIssuer(auth), false)
	}

	// Token auth reads the token from a Secret without talking to the server, so
	// it is what gets us a client for the calls whose own request must be the
	// one that fails.
	tokenAuth := cmapiv1.VaultAuth{TokenSecretRef: &secretRef}

	newClient := func(t *testing.T) Interface {
		t.Helper()

		v, err := newVaultForIssuer(t, tokenAuth)
		require.NoError(t, err)

		return v
	}

	tests := map[string]func(t *testing.T) error{
		"New": func(t *testing.T) error {
			// AppRole auth logs in to the server, which makes New itself the
			// call that sees the response.
			_, err := newVaultForIssuer(t, cmapiv1.VaultAuth{
				AppRole: &cmapiv1.VaultAppRole{
					RoleId:    "role1",
					SecretRef: secretRef,
				},
			})

			return err
		},
		"Sign": func(t *testing.T) error {
			_, _, err := newClient(t).Sign(csrPEM, time.Hour)

			return err
		},
		"IsVaultInitializedAndUnsealed": func(t *testing.T) error {
			return newClient(t).IsVaultInitializedAndUnsealed()
		},
	}

	for name, call := range tests {
		t.Run(name, func(t *testing.T) {
			err := call(t)
			require.Error(t, err)

			// Error is what the callers render into a condition and an Event,
			// whether or not they remember to ask for a safe message.
			assert.NotContains(t, err.Error(), sentinel,
				"the error returned to the caller leaks the response body")
			assert.LessOrEqual(t, len(err.Error()), maxVaultErrorMessageLength,
				"the error returned to the caller is not bounded")

			// The detail withheld from the API server is still available to
			// whoever can read the controller logs.
			assert.Contains(t, LoggableErrorMessage(err), sentinel,
				"the response body should remain recoverable for the logs")
		})
	}
}

func TestAWSLoginPath(t *testing.T) {
	tests := map[string]struct {
		mountPath string
		want      string
	}{
		"default mount path":                 {mountPath: "/v1/auth/aws", want: "auth/aws/login"},
		"custom mount path with v1 prefix":   {mountPath: "/v1/auth/foo", want: "auth/foo/login"},
		"mount path without v1 prefix":       {mountPath: "auth/foo", want: "auth/foo/login"},
		"leading slash without v1 prefix":    {mountPath: "/auth/foo", want: "auth/foo/login"},
		"trailing slash":                     {mountPath: "/v1/auth/aws/", want: "auth/aws/login"},
		"mount path nested below the mount":  {mountPath: "/v1/auth/team/aws", want: "auth/team/aws/login"},
		"mount named v1/aws with the prefix": {mountPath: "/v1/v1/aws", want: "v1/aws/login"},
		"v1/aws is read as /v1/aws":          {mountPath: "v1/aws", want: "aws/login"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.want, awsLoginPath(tt.mountPath))
		})
	}
}

// Write prepends "/v1/" to the path it is given, so the login path must not
// carry the "/v1" of the mount path, which the default "/v1/auth/aws" does.
func TestAWSLoginPathReachesLoginEndpoint(t *testing.T) {
	tests := map[string]struct {
		mountPath string
		wantPath  string
	}{
		"default mount path":               {mountPath: "/v1/auth/aws", wantPath: "/v1/auth/aws/login"},
		"custom mount path with v1 prefix": {mountPath: "/v1/auth/foo", wantPath: "/v1/auth/foo/login"},
		"mount path without v1 prefix":     {mountPath: "auth/foo", wantPath: "/v1/auth/foo/login"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var gotPath, gotMethod string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				gotMethod = r.Method
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"auth":{"client_token":"token"}}`))
			}))
			defer srv.Close()

			cfg := vault.DefaultConfig()
			cfg.Address = srv.URL
			client, err := vault.NewClient(cfg)
			require.NoError(t, err)

			_, err = (&vaultClientWrapper{Client: client}).Write(awsLoginPath(tt.mountPath), map[string]any{"role": "role"})
			require.NoError(t, err)
			assert.Equal(t, tt.wantPath, gotPath)
			// Vault routes a PUT or POST to the login handler, a GET is a read.
			assert.Equal(t, http.MethodPut, gotMethod)
		})
	}
}
