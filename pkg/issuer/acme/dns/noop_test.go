package dns

import (
	"testing"

	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
)

func TestNoopDNS01DoesNotTouchDNS(t *testing.T) {
	s := &Solver{}
	ch := &cmacme.Challenge{}
	ch.Spec.DNSName = "example.com"
	ch.Spec.Key = "token"
	ch.Spec.Solver.DNS01 = &cmacme.ACMEChallengeSolverDNS01{Noop: &cmacme.ACMEIssuerDNS01ProviderNoop{}}

	if err := s.Present(t.Context(), nil, ch); err != nil {
		t.Fatal(err)
	}
	if err := s.Check(t.Context(), nil, ch); err != nil {
		t.Fatal(err)
	}
	if err := s.CleanUp(t.Context(), ch); err != nil {
		t.Fatal(err)
	}
}
