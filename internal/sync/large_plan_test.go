package sync

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"github.com/tesslio/snyk-linear-sync/internal/linear"
	"github.com/tesslio/snyk-linear-sync/internal/model"
)

// fakeLinearServer is a GraphQL double of the Linear operations a bound run
// uses. It meters requests against a quota that refills every window and,
// like Linear, answers each request with the quota headers and refuses a
// request over the quota with HTTP 429 and a RATELIMITED error, without
// running it. Every drainEvery-th request, it spends the rest of the window's
// quota after answering, as another API key of the same Linear user would:
// the next request is then refused although the last answer showed quota left.
type fakeLinearServer struct {
	t          *testing.T
	quota      int
	window     time.Duration
	drainEvery int

	mu          gosync.Mutex
	windowStart time.Time
	used        int
	windows     int
	exhausted   int
	served      int
	refused     int
	issues      []map[string]any
	created     map[string]int
	createCalls int
}

var operationName = regexp.MustCompile(`^\s*(?:query|mutation)\s+(\w+)`)

func newFakeLinearServer(t *testing.T, quota int, window time.Duration, drainEvery int) *fakeLinearServer {
	return &fakeLinearServer{t: t, quota: quota, window: window, drainEvery: drainEvery, created: map[string]int{}}
}

func (s *fakeLinearServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Query     string                     `json:"query"`
		Variables map[string]json.RawMessage `json:"variables"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.Sub(s.windowStart) >= s.window {
		s.windowStart, s.used = now, 0
		s.windows++
	}
	reset := s.windowStart.Add(s.window)
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("X-RateLimit-Requests-Limit", strconv.Itoa(s.quota))
	header.Set("X-RateLimit-Requests-Reset", strconv.FormatInt(reset.UnixMilli(), 10))
	header.Set("X-RateLimit-Complexity-Remaining", "1000000")
	header.Set("X-RateLimit-Complexity-Reset", strconv.FormatInt(reset.UnixMilli(), 10))
	if s.used >= s.quota {
		s.refused++
		header.Set("X-RateLimit-Requests-Remaining", "0")
		header.Set("Retry-After", strconv.Itoa(int(time.Until(reset)/time.Second)+1))
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"errors":[{"message":"Rate limit exceeded","extensions":{"code":"RATELIMITED"}}]}`))
		return
	}
	s.used++
	s.served++
	header.Set("X-RateLimit-Requests-Remaining", strconv.Itoa(s.quota-s.used))
	if s.used == s.quota {
		s.exhausted++
	} else if s.drainEvery > 0 && s.served%s.drainEvery == 0 {
		s.used = s.quota
		s.exhausted++
	}

	match := operationName.FindStringSubmatch(body.Query)
	if match == nil {
		s.t.Errorf("unnamed GraphQL operation")
		http.Error(w, "unnamed operation", http.StatusBadRequest)
		return
	}
	data, err := s.answer(match[1], body.Variables)
	if err != nil {
		s.t.Error(err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func (s *fakeLinearServer) answer(operation string, variables map[string]json.RawMessage) (any, error) {
	noMorePages := map[string]any{"hasNextPage": false, "endCursor": nil}
	switch operation {
	case "teamStates":
		var nodes []map[string]any
		for _, state := range [][2]string{{"Todo", "unstarted"}, {"Backlog", "backlog"}, {"In Progress", "started"}, {"Done", "completed"}, {"Cancelled", "canceled"}} {
			nodes = append(nodes, map[string]any{"id": "state-" + state[0], "name": state[0], "type": state[1]})
		}
		return map[string]any{"team": map[string]any{"states": map[string]any{"nodes": nodes, "pageInfo": noMorePages}}}, nil
	case "managedIssueLabels":
		var name string
		if err := json.Unmarshal(variables["name"], &name); err != nil {
			return nil, err
		}
		node := map[string]any{"id": "label-" + name, "name": name, "team": nil, "parent": nil}
		return map[string]any{"issueLabels": map[string]any{"nodes": []any{node}, "pageInfo": noMorePages}}, nil
	case "existingIssues":
		var after string
		if raw := variables["after"]; len(raw) > 0 && string(raw) != "null" {
			if err := json.Unmarshal(raw, &after); err != nil {
				return nil, err
			}
		}
		start := 0
		if after != "" {
			var err error
			if start, err = strconv.Atoi(after); err != nil {
				return nil, err
			}
		}
		end := min(start+100, len(s.issues))
		nodes := append([]map[string]any{}, s.issues[start:end]...)
		page := map[string]any{"hasNextPage": end < len(s.issues), "endCursor": strconv.Itoa(end)}
		return map[string]any{"issues": map[string]any{"nodes": nodes, "pageInfo": page}}, nil
	case "issueCreateBatch":
		s.createCalls++
		data := map[string]any{}
		for i := 0; ; i++ {
			raw, ok := variables[fmt.Sprintf("input%d", i)]
			if !ok {
				break
			}
			var input struct {
				Title       string   `json:"title"`
				Description string   `json:"description"`
				StateID     string   `json:"stateId"`
				Priority    int      `json:"priority"`
				LabelIDs    []string `json:"labelIds"`
				DueDate     *string  `json:"dueDate"`
			}
			if err := json.Unmarshal(raw, &input); err != nil {
				return nil, err
			}
			s.created[input.Description]++
			n := len(s.issues) + 1
			labels := []any{}
			for _, id := range input.LabelIDs {
				labels = append(labels, map[string]any{"id": id, "name": strings.TrimPrefix(id, "label-"), "parent": nil})
			}
			issue := map[string]any{
				"id": fmt.Sprintf("issue-id-%d", n), "identifier": fmt.Sprintf("SNYK-%d", n),
				"title": input.Title, "description": input.Description,
				"url": fmt.Sprintf("https://linear.example.test/issue/SNYK-%d", n), "priority": input.Priority,
				"dueDate": input.DueDate, "archivedAt": nil, "createdAt": time.Now().UTC().Format(time.RFC3339),
				"completedAt": nil, "canceledAt": nil,
				"state":  map[string]any{"id": input.StateID, "name": strings.TrimPrefix(input.StateID, "state-")},
				"labels": map[string]any{"nodes": labels},
			}
			s.issues = append(s.issues, issue)
			data[fmt.Sprintf("issueCreate%d", i)] = map[string]any{"success": true, "issue": map[string]any{"id": issue["id"], "identifier": issue["identifier"]}}
		}
		return data, nil
	default:
		return nil, fmt.Errorf("fake Linear does not serve operation %q", operation)
	}
}

// TestBoundRunCreatesFullScopePlanAcrossRateLimitWindows runs one bound plan
// of 20,000 creates, whose plan file is over 60 MB, through the real Linear
// client and transport against a Linear double whose request quota is spent
// several times over. Every ticket must be created exactly once and the run
// must finish with complete receipts.
func TestBoundRunCreatesFullScopePlanAcrossRateLimitWindows(t *testing.T) {
	if testing.Short() {
		t.Skip("load test")
	}
	const creates = 20000
	const minPlanBytes = 60_000_000

	cfg := boundCfg(t)
	limit := int64(creates)
	cfg.MaxCreates = &limit
	cfg.Sync.Workers = 4
	// Label every ticket the way a deployment does, with tool, origin,
	// create-only and protected labels, each recorded in every plan record.
	// The label set sizes each create's record to about 3 KB, as in plans of
	// real findings.
	cfg.Linear.Labels.ToolDefault = "scanner-open-source-dependencies"
	cfg.Linear.Labels.OriginDefault = "origin-source-repository"
	cfg.Linear.Labels.CreateOnly = []string{"initial-triage", "security-review-pending", "imported-by-scanner-sync", "owner-confirmation-needed", "service-ownership-unconfirmed", "needs-ownership-review"}
	for i := range 16 {
		cfg.Linear.Labels.Protected = append(cfg.Linear.Labels.Protected, fmt.Sprintf("human-owned-decision-label-%02d-do-not-touch", i))
	}

	// Pad each finding so a create carries a payload of the size seen for
	// real findings, whose dependency paths are long.
	path := strings.Repeat("package-a@1 > ", 180)
	findings := make([]model.Finding, creates)
	for i := range findings {
		f := planFixtureFinding(fmt.Sprintf("issue-%05d", i))
		f.IntroducedThrough = path
		findings[i] = f
	}

	server := newFakeLinearServer(t, 150, time.Second, 97)
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()
	client := linear.NewWithEndpoint(cfg.Linear, httpServer.URL, cfg.Sync.Workers, discardLogger())
	store := &fakeCache{ignoreRows: true}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	start := time.Now()
	result, err := New(cfg, discardLogger(), &planSnyk{snapshot: planSnapshot(findings...)}, client, store).Run(ctx)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(cfg.PlanJSON)
	if err != nil {
		t.Fatal(err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	t.Logf("plan bytes=%d creates=%d requests served=%d refused=%d create requests=%d quota windows=%d exhausted=%d elapsed=%s",
		info.Size(), len(server.issues), server.served, server.refused, server.createCalls, server.windows, server.exhausted, elapsed.Round(time.Millisecond))

	if info.Size() < minPlanBytes {
		t.Fatalf("plan is %d bytes, want at least %d", info.Size(), minPlanBytes)
	}
	if result.PlannedCreates != creates || len(server.issues) != creates || len(server.created) != creates {
		t.Fatalf("planned %d, created %d issues for %d distinct tickets, want %d", result.PlannedCreates, len(server.issues), len(server.created), creates)
	}
	for _, count := range server.created {
		if count != 1 {
			t.Fatal("a ticket was created more than once")
		}
	}
	if server.exhausted < 3 || server.refused == 0 {
		t.Fatalf("quota exhausted %d times with %d refusals, want several of each", server.exhausted, server.refused)
	}
	attempt := readBound[BoundAttempt](t, cfg, "attempt.json")
	final := readBound[BoundResult](t, cfg, "result.json")
	if final.Status != "success" || final.PlanSHA256 != attempt.PlanSHA256 || final.BatchesAttempted != creates/10 || final.BatchesAcknowledged != creates/10 || final.CacheStatus != "saved" {
		t.Fatalf("wrong receipt: %+v", final)
	}
	if len(store.saved.LinearHashes) != creates {
		t.Fatalf("cache holds %d tickets, want %d", len(store.saved.LinearHashes), creates)
	}
}
