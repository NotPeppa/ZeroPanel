//go:build unix

package database

import (
	"strings"
	"testing"
)

func TestPostgresEscapingAndRandomDollarTag(t *testing.T) {
	// Backslashes must NOT be doubled in PostgreSQL standard_conforming_strings=on
	got, err := escapePostgresLiteral(`p@ss\w'rd$$;DROP TABLE x;`)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got != `p@ss\w''rd$$;DROP TABLE x;` {
		t.Fatalf("unexpected postgres literal escaping: %q", got)
	}
	if _, err := escapePostgresLiteral("bad\x00pass"); err == nil {
		t.Fatal("expected NUL byte in postgres password rejected")
	}

	tag1, err := randomDollarQuoteTag()
	if err != nil {
		t.Fatal(err)
	}
	tag2, err := randomDollarQuoteTag()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tag1, "$zp_") || !strings.HasSuffix(tag1, "$") || tag1 == tag2 {
		t.Fatalf("expected unique random dollar-quote tags, got %q and %q", tag1, tag2)
	}
}
