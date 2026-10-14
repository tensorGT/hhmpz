package tenant

import "testing"

func TestTestRegex(t *testing.T) {
	matches, err := TestRegex(`acme_live_[A-Za-z0-9]{12}`, "acme_live_", "token=acme_live_AbCdEf123456 and other")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(matches) != 1 || matches[0] != "acme_live_••••3456" {
		t.Fatalf("unexpected matches: %#v", matches)
	}

	if _, err := TestRegex(`[invalid(`, "acme_", "test"); err == nil {
		t.Fatal("expected invalid regex error")
	}
}
