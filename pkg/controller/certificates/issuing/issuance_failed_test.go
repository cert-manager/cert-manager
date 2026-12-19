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

package issuing

import (
	"testing"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
)

func TestIssuanceFailedReason(t *testing.T) {
	tests := []struct {
		name string
		cond *cmapi.CertificateRequestCondition
		want string
	}{
		{
			name: "nil",
			want: cmapi.CertificateIssuanceFailedReasonRetrying,
		},
		{
			name: "ready failed is retried",
			cond: &cmapi.CertificateRequestCondition{
				Type:   cmapi.CertificateRequestConditionReady,
				Status: cmmeta.ConditionFalse,
				Reason: cmapi.CertificateRequestReasonFailed,
			},
			want: cmapi.CertificateIssuanceFailedReasonRetrying,
		},
		{
			name: "stalled partial write is retried",
			cond: &cmapi.CertificateRequestCondition{
				Type:   cmapi.CertificateRequestConditionReady,
				Status: cmmeta.ConditionFalse,
				Reason: reasonStalled,
			},
			want: cmapi.CertificateIssuanceFailedReasonRetrying,
		},
		{
			name: "denied needs a person",
			cond: &cmapi.CertificateRequestCondition{
				Type:   cmapi.CertificateRequestConditionDenied,
				Status: cmmeta.ConditionTrue,
				Reason: "DeniedByPolicy",
			},
			want: cmapi.CertificateIssuanceFailedReasonUserActionRequired,
		},
		{
			name: "invalid request needs a person",
			cond: &cmapi.CertificateRequestCondition{
				Type:   cmapi.CertificateRequestConditionInvalidRequest,
				Status: cmmeta.ConditionTrue,
				Reason: "BadCSR",
			},
			want: cmapi.CertificateIssuanceFailedReasonUserActionRequired,
		},
		{
			name: "unusable issued certificate needs a person",
			cond: &cmapi.CertificateRequestCondition{
				Type:   cmapi.CertificateRequestConditionReady,
				Status: cmmeta.ConditionFalse,
				Reason: "InvalidCertificate",
			},
			want: cmapi.CertificateIssuanceFailedReasonUserActionRequired,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := issuanceFailedReason(tt.cond); got != tt.want {
				t.Fatalf("issuanceFailedReason() = %q, want %q", got, tt.want)
			}
		})
	}
}
