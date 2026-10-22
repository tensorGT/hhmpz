package verifier

import "testing"

func TestCircuitBreakerOpensAfterFiveFailures(t *testing.T) {
	wp := &WorkerPool{circuits: make(map[string]*circuitState)}
	if !wp.allowCall("v1") {
		t.Fatal("expected initial call allowed")
	}
	for i := 0; i < 5; i++ {
		wp.recordFailure("v1")
	}
	if wp.allowCall("v1") {
		t.Fatal("expected circuit to be open after 5 consecutive failures")
	}
}
