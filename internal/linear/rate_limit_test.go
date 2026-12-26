package linear

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	gosync "sync"
	"testing"
	"time"

	"github.com/tesslio/snyk-linear-sync/internal/config"
	"github.com/tesslio/snyk-linear-sync/internal/httpx"
	"github.com/tesslio/snyk-linear-sync/internal/model"
)

type scriptedReply struct {
	status int
	header map[string]string
	body   string
}

// scriptedLinear serves the given replies in order, then repeats the last.
type scriptedLinear struct {
	mu                   gosync.Mutex
	replies              []scriptedReply
	arrived              []time.Time
	firstReplyResetAfter time.Duration
}

func (s *scriptedLinear) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	index := len(s.arrived)
	reply := s.replies[min(index, len(s.replies)-1)]
	arrival := time.Now()
	s.arrived = append(s.arrived, arrival)
	s.mu.Unlock()
	for k, v := range reply.header {
		w.Header().Set(k, v)
	}
	if index == 0 && s.firstReplyResetAfter > 0 {
		reset := arrival.Add(s.firstReplyResetAfter).UnixMilli()
		w.Header().Set("X-RateLimit-Requests-Reset", strconv.FormatInt(reset, 10))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(reply.status)
	_, _ = io.WriteString(w, reply.body)
}

func (s *scriptedLinear) calls() []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Time(nil), s.arrived...)
}

// rateLimitedClient is the real client, transport and pacing against script,
// with the team and its states already resolved.
func rateLimitedClient(t *testing.T, script *scriptedLinear) *Client {
	t.Helper()
	server := httptest.NewServer(script)
	t.Cleanup(server.Close)
	client := NewWithEndpoint(config.LinearConfig{TeamID: "11111111-1111-4111-8111-111111111111", States: config.StateConfig{Todo: "Todo"}}, server.URL, 1, slog.New(slog.NewTextHandler(io.Discard, nil)))
	client.resolvedTeam = "11111111-1111-4111-8111-111111111111"
	client.statesByName = map[string]string{"todo": "state-1"}
	client.statesByType = map[string]string{"unstarted": "state-1"}
	return client
}

func resetIn(d time.Duration) string {
	return strconv.FormatInt(time.Now().Add(d).UnixMilli(), 10)
}

const (
	refusedBody = `{"errors":[{"message":"Rate limit exceeded","extensions":{"code":"RATELIMITED"}}]}`
	createdBody = `{"data":{"issueCreate0":{"success":true,"issue":{"id":"issue-1","identifier":"SNYK-1"}}}}`
)

func TestCreateRefusedForRateLimitIsSentAgainAfterReset(t *testing.T) {
	const resetAfter = 300 * time.Millisecond
	script := &scriptedLinear{replies: []scriptedReply{
		{http.StatusTooManyRequests, map[string]string{"X-RateLimit-Requests-Remaining": "0"}, refusedBody},
		{http.StatusOK, nil, createdBody},
	}, firstReplyResetAfter: resetAfter}
	client := rateLimitedClient(t, script)
	outcomes, err := client.CreateIssues(httpx.WithoutRetries(t.Context()), []model.DesiredIssue{{State: model.StateTodo}})
	if err != nil {
		t.Fatal(err)
	}
	calls := script.calls()
	if len(calls) != 2 || !outcomes[0].Acknowledged || outcomes[0].ID != "issue-1" {
		t.Fatalf("calls=%d outcomes=%+v", len(calls), outcomes)
	}
	reset := time.UnixMilli(calls[0].Add(resetAfter).UnixMilli())
	if calls[1].Before(reset) {
		t.Fatalf("resent %s before the announced reset", reset.Sub(calls[1]))
	}
}

func TestCreateIsNotSentAgainUnlessRefusalIsProven(t *testing.T) {
	limited := map[string]string{"X-RateLimit-Requests-Remaining": "0", "X-RateLimit-Requests-Reset": resetIn(100 * time.Millisecond)}
	for name, reply := range map[string]scriptedReply{
		"refusal with data":     {http.StatusTooManyRequests, limited, `{"data":{"issueCreate0":{"success":true,"issue":{"id":"issue-1","identifier":"SNYK-1"}}},"errors":[{"message":"Rate limit exceeded","extensions":{"code":"RATELIMITED"}}]}`},
		"refusal and another":   {http.StatusTooManyRequests, limited, `{"errors":[{"message":"Rate limit exceeded","extensions":{"code":"RATELIMITED"}},{"message":"internal error"}]}`},
		"message without code":  {http.StatusBadRequest, limited, `{"errors":[{"message":"Rate limit exceeded"}]}`},
		"server error":          {http.StatusServiceUnavailable, limited, `unavailable`},
		"success status errors": {http.StatusOK, limited, `{"errors":[{"message":"Rate limit exceeded","extensions":{"code":"OTHER"}}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			script := &scriptedLinear{replies: []scriptedReply{reply, {http.StatusOK, nil, createdBody}}}
			client := rateLimitedClient(t, script)
			_, err := client.CreateIssues(httpx.WithoutRetries(t.Context()), []model.DesiredIssue{{State: model.StateTodo}})
			if err == nil || len(script.calls()) != 1 {
				t.Fatalf("calls=%d error=%v", len(script.calls()), err)
			}
		})
	}
}

func TestRateLimitWaitEndsWithTheRunDeadline(t *testing.T) {
	script := &scriptedLinear{replies: []scriptedReply{
		{http.StatusTooManyRequests, map[string]string{"X-RateLimit-Requests-Remaining": "0", "X-RateLimit-Requests-Reset": resetIn(time.Hour)}, refusedBody},
	}}
	client := rateLimitedClient(t, script)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := client.CreateIssues(httpx.WithoutRetries(ctx), []model.DesiredIssue{{State: model.StateTodo}})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second || len(script.calls()) != 1 {
		t.Fatalf("calls=%d after %s: %v", len(script.calls()), time.Since(start), err)
	}
}

func TestExhaustedComplexityQuotaDelaysTheNextRequest(t *testing.T) {
	script := &scriptedLinear{replies: []scriptedReply{
		{http.StatusOK, map[string]string{"X-RateLimit-Requests-Remaining": "100", "X-RateLimit-Complexity-Remaining": "0", "X-RateLimit-Complexity-Reset": resetIn(300 * time.Millisecond)}, createdBody},
		{http.StatusOK, nil, createdBody},
	}}
	client := rateLimitedClient(t, script)
	for range 2 {
		if _, err := client.CreateIssues(httpx.WithoutRetries(t.Context()), []model.DesiredIssue{{State: model.StateTodo}}); err != nil {
			t.Fatal(err)
		}
	}
	calls := script.calls()
	if len(calls) != 2 {
		t.Fatalf("calls=%d, want the successful request answered once", len(calls))
	}
	if wait := calls[1].Sub(calls[0]); wait < 200*time.Millisecond {
		t.Fatalf("next request after %s, want the complexity reset", wait)
	}
}

func TestCreateRefusalWithOnlyRetryAfterWaitsForIt(t *testing.T) {
	script := &scriptedLinear{replies: []scriptedReply{
		{http.StatusTooManyRequests, map[string]string{"Retry-After": "1"}, refusedBody},
		{http.StatusOK, nil, createdBody},
	}}
	client := rateLimitedClient(t, script)
	if _, err := client.CreateIssues(httpx.WithoutRetries(t.Context()), []model.DesiredIssue{{State: model.StateTodo}}); err != nil {
		t.Fatal(err)
	}
	calls := script.calls()
	if len(calls) != 2 {
		t.Fatalf("calls=%d", len(calls))
	}
	if wait := calls[1].Sub(calls[0]); wait < 900*time.Millisecond || wait > 4*time.Second {
		t.Fatalf("resent after %s, want the Retry-After cooldown", wait)
	}
}
