package audit_test

import (
	"testing"

	"github.com/yunzaixi-dev/lintyrant/audit"
)

func TestIncompleteAudit(t *testing.T) {
	p := audit.Project{Rules: "absent.go"}
	if ds, err := p.Run(t.Context(), t.TempDir(), ""); err == nil || len(ds) != 0 {
		t.Fatalf("missing rules: %+v: %v", ds, err)
	}
}
