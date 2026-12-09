package validation

import (
	"testing"

	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
)

func TestValidateOrderUpdateNonOrderNewObjNoPanic(t *testing.T) {
	oldOrder := &cmacme.Order{}
	errs, warnings := ValidateOrderUpdate(nil, oldOrder, &cmacme.Challenge{})
	if len(errs) != 0 || len(warnings) != 0 {
		t.Fatalf("expected (nil, nil) for non-Order newObj, got (%v, %v)", errs, warnings)
	}
	errs, warnings = ValidateOrderUpdate(nil, oldOrder, nil)
	if len(errs) != 0 || len(warnings) != 0 {
		t.Fatalf("expected (nil, nil) for nil newObj, got (%v, %v)", errs, warnings)
	}
}
