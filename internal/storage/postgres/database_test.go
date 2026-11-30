package postgres

import (
	"errors"
	"testing"
)

func TestFmtDatabasePreservesErrorContract(t *testing.T) {
	if err := fmtDatabase("successful operation", nil); err != nil {
		t.Fatalf("success was turned into an error: %v", err)
	}
	cause := errors.New("database failure")
	err := fmtDatabase("load record", cause)
	if !errors.Is(err, cause) || err.Error() != "load record: database failure" {
		t.Fatalf("error contract was not preserved: %v", err)
	}
}
