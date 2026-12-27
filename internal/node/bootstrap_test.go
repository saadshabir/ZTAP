package node

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/rest/fake"
)

func TestBootstrapPodListScope(t *testing.T) {
	requests := 0
	httpClient := fake.CreateHTTPClient(func(r *http.Request) (*http.Response, error) {
		requests++
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/pods" ||
			r.URL.Query().Get("fieldSelector") != "spec.nodeName=node-a,spec.hostNetwork=true" {
			t.Fatalf("unexpected bootstrap request %s %s", r.Method, r.URL)
		}
		status := http.StatusOK
		body := `{"apiVersion":"v1","kind":"PodList","items":[{"status":{"phase":"Pending"}}]}`
		if requests > 1 {
			status = http.StatusBadRequest
			body = `{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"BadRequest","code":400}`
		}
		return &http.Response{
			StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(body)),
		}, nil
	})
	client, err := coreclient.NewForConfigAndClient(&rest.Config{Host: "https://api.invalid"}, httpClient)
	if err != nil {
		t.Fatal(err)
	}
	pods, err := listBootstrapPods(t.Context(), client, "node-a")
	if err != nil || len(pods.Items) != 1 || pods.Items[0].Status.Phase != "Pending" {
		t.Fatalf("expected pending initializer, got %v, err=%v", pods, err)
	}
	// A rejected selector must fail the refresh without a broader fallback.
	if _, err := listBootstrapPods(t.Context(), client, "node-a"); !apierrors.IsBadRequest(err) || requests != 2 {
		t.Fatalf("refresh error = %v, total requests = %d", err, requests)
	}
}

func TestBootstrapDeadlines(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	var first context.Context
	err := runNodeBootstrap(ctx, time.Millisecond, func(attempt context.Context) error {
		deadline, ok := attempt.Deadline()
		if !ok || time.Until(deadline) > time.Minute || attempt.Err() != nil {
			t.Fatal("every publication must start with a live, bounded context")
		}
		calls++
		if calls == 1 {
			first = attempt
		} else {
			if first.Err() == nil {
				t.Fatal("first deadline still active during refresh")
			}
			cancel()
		}
		return nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("got %d attempts: %v", calls, err)
	}
	if err := runNodeBootstrap(t.Context(), time.Second, func(context.Context) error {
		return context.DeadlineExceeded
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("initial failure must terminate the initializer: %v", err)
	}
}
