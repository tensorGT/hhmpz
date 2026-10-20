package scanner

import "testing"

func TestShannonEntropy(t *testing.T) {
	low := shannonEntropy("aaaaaaaaaaaaaaaaaaaa")
	if low != 0 {
		t.Fatalf("expected 0 entropy for repeated chars, got %f", low)
	}

	high := shannonEntropy("acme_live_9xK2mP7qR4tV8wZ1bN5c")
	if high < 3.5 {
		t.Fatalf("expected high entropy >= 3.5, got %f", high)
	}
}

func TestShouldIgnore(t *testing.T) {
	ignores := []string{"acme_live_test_", "acme_live_example_"}
	if !shouldIgnore("acme_live_test_123456", ignores) {
		t.Fatal("expected test key to be ignored")
	}
	if shouldIgnore("acme_live_prod_123456", ignores) {
		t.Fatal("did not expect prod key to be ignored")
	}
}
