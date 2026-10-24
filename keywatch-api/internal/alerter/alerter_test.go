package alerter

import (
	"log/slog"
	"os"
	"testing"
)

func TestSSEBrokerSubscribePublishUnsubscribe(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	svc := NewService(nil, make([]byte, 32), logger)

	sub := svc.Subscribe("org-1")
	svc.Publish("org-1", []byte(`{"id":"f1","status":"live"}`))
	svc.Publish("org-2", []byte(`{"id":"f2","status":"live"}`))

	select {
	case msg := <-sub:
		if string(msg) != `{"id":"f1","status":"live"}` {
			t.Fatalf("unexpected message: %s", msg)
		}
	default:
		t.Fatal("expected message for org-1")
	}

	select {
	case msg := <-sub:
		t.Fatalf("did not expect message from org-2, got: %s", msg)
	default:
	}

	svc.Unsubscribe("org-1", sub)
	if _, open := <-sub; open {
		t.Fatal("expected channel to be closed after Unsubscribe")
	}
}
