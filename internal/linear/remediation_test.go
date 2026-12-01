package linear

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"git.sr.ht/~emersion/gqlclient"
	"github.com/tesslio/snyk-linear-sync/internal/httpx"
)

func TestRemediationUpdateUsesOnlyIntendedFields(t *testing.T) {
	for _, state := range []string{"", "completed"} {
		t.Run(state, func(t *testing.T) {
			calls := 0
			c := &Client{gql: gqlclient.New("http://linear.test/graphql", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if !httpx.RetriesDisabled(r.Context()) {
					t.Fatal("write may retry")
				}
				var p struct {
					Variables struct {
						ID    string
						Input map[string]string
					}
				}
				if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
					t.Fatal(err)
				}
				size := 1
				if state != "" {
					size = 2
				}
				if p.Variables.ID != "child" || len(p.Variables.Input) != size || p.Variables.Input["description"] != "audit" || p.Variables.Input["stateId"] != state {
					t.Fatalf("unexpected mutation: %+v", p)
				}
				return jsonResponse(t, `{"data":{"issueUpdate":{"success":true}}}`), nil
			})})}
			if err := c.UpdateRemediationIssue(context.Background(), "child", "audit", state); err != nil || calls != 1 {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
		})
	}
}

func TestRemediationWorkProtection(t *testing.T) {
	var n remediationNode
	if err := json.Unmarshal([]byte(`{"description":"<!-- snyk-remediation-id:SNYK-100 -->","attachments":{"nodes":[],"pageInfo":{"hasNextPage":false}},"children":{"nodes":[],"pageInfo":{"hasNextPage":false}},"relations":{"nodes":[{"type":"related","relatedIssue":{"identifier":"SNYK-100"}}],"pageInfo":{"hasNextPage":false}},"inverseRelations":{"nodes":[],"pageInfo":{"hasNextPage":false}}}`), &n); err != nil {
		t.Fatal(err)
	}
	if n.model().Protected {
		t.Fatal("the original source relation alone is not independent work")
	}
	n.Relations.Nodes[0].RelatedIssue.Identifier = "SNYK-200"
	if !n.model().Protected {
		t.Fatal("unrelated recorded work must be protected")
	}
	n.Relations.Nodes[0].RelatedIssue.Identifier = "SNYK-100"
	n.Delegate = &struct{ ID string }{ID: "agent"}
	if n.model().DelegateID != "agent" || n.model().Protected {
		t.Fatal("delegate must be surfaced separately from work protection")
	}
}

func TestRemediationProtectsPartialConnections(t *testing.T) {
	const complete = `"nodes":[],"pageInfo":{"hasNextPage":false}`
	for _, conn := range []string{"attachments", "children", "relations", "inverseRelations"} {
		for _, partial := range []string{
			`"pageInfo":{"hasNextPage":false}`,
			`"nodes":null,"pageInfo":{"hasNextPage":false}`,
			`"nodes":[],"pageInfo":{}`,
			`"nodes":[],"pageInfo":{"hasNextPage":null}`,
			`"nodes":[],"pageInfo":{"hasNextPage":true}`,
		} {
			body := `{"attachments":{` + complete + `},"children":{` + complete + `},"relations":{` + complete + `},"inverseRelations":{` + complete + `}}`
			body = strings.Replace(body, `"`+conn+`":{`+complete, `"`+conn+`":{`+partial, 1)
			var node remediationNode
			if err := json.Unmarshal([]byte(body), &node); err != nil {
				t.Fatal(err)
			}
			if !node.model().Protected {
				t.Errorf("%s with %s should be protected", conn, partial)
			}
		}
	}
}

func TestRemediationDelegateIdle(t *testing.T) {
	const ended = `{"id":"session","status":"complete","appUser":{"id":"agent"}}`
	const completePage = `{"hasNextPage":false}`
	for _, tc := range []struct {
		name, nodes, page, updated string
		want                       bool
	}{
		{"complete", "[" + ended + "]", completePage, "now", true},
		{"changed issue", "[" + ended + "]", completePage, "later", false},
		{"no proof", "[]", completePage, "now", false},
		{"another owner only", "[" + strings.Replace(ended, `"agent"`, `"other"`, 1) + "]", completePage, "now", false},
		{"missing sessions", "null", completePage, "now", false},
		{"incomplete page", "[" + ended + "]", `{"hasNextPage":true}`, "now", false},
		{"unknown page", "[" + ended + "]", `{}`, "now", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Client{gql: gqlclient.New("http://linear.test/graphql", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return jsonResponse(t, `{"data":{"issue":{"id":"child","updatedAt":"`+tc.updated+`","delegate":{"id":"agent"},"agentSessions":{"nodes":`+tc.nodes+`,"pageInfo":`+tc.page+`}}}}`), nil
			})})}
			got, err := c.RemediationDelegateIdle(t.Context(), "child", "agent", "now")
			if err != nil || got != tc.want {
				t.Fatalf("idle=%v err=%v want=%v", got, err, tc.want)
			}
		})
	}
	for _, status := range []string{"pending", "active", "awaitingInput", "stale", "unknown"} {
		t.Run(status, func(t *testing.T) {
			c := &Client{gql: gqlclient.New("http://linear.test/graphql", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return jsonResponse(t, `{"data":{"issue":{"id":"child","updatedAt":"now","delegate":{"id":"agent"},"agentSessions":{"nodes":[`+ended+`,{"id":"second","status":"`+status+`","appUser":{"id":"agent"}}],"pageInfo":`+completePage+`}}}}`), nil
			})})}
			if got, err := c.RemediationDelegateIdle(t.Context(), "child", "agent", "now"); err != nil || got {
				t.Fatalf("idle=%v err=%v", got, err)
			}
		})
	}
}

func TestRemediationTeamStates(t *testing.T) {
	const valid = `[{"id":"idle","name":"Waiting","type":"started","team":{"id":"team-a"}},{"id":"done","name":"Finished","type":"completed","team":{"id":"team-a"}}]`
	for name, nodes := range map[string]string{
		"valid": valid, "missing": "[]", "foreign": strings.Replace(valid, "team-a", "team-b", 1),
		"wrong category": strings.Replace(valid, "completed", "canceled", 1),
		"ambiguous":      strings.Replace(valid, "Finished", "Waiting", 1),
		"same ID":        strings.Replace(valid, "\"done\"", "\"idle\"", 1),
		"incomplete":     valid,
	} {
		t.Run(name, func(t *testing.T) {
			page := `{"hasNextPage":false}`
			if name == "incomplete" {
				page = `{"hasNextPage":true}`
			}
			c := &Client{gql: gqlclient.New("http://linear.test/graphql", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var body struct {
					Query     string
					Variables struct {
						Team  string
						Names []string
					}
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if body.Variables.Team != "team-a" || strings.Join(body.Variables.Names, ",") != "Waiting,Finished" ||
					!strings.Contains(body.Query, "team: {id: {eq: $team}}") {
					t.Fatalf("unexpected workflow query: %+v", body)
				}
				return jsonResponse(t, `{"data":{"workflowStates":{"nodes":`+nodes+`,"pageInfo":`+page+`}}}`), nil
			})})}
			idle, done, err := c.RemediationTeamStates(t.Context(), "team-a", "Waiting", "Finished")
			if err != nil || name == "valid" && (idle != "idle" || done != "done") ||
				name != "valid" && (idle != "" || done != "") {
				t.Fatalf("idle=%q done=%q err=%v", idle, done, err)
			}
		})
	}
}

func TestListMarkedRemediationIssues(t *testing.T) {
	c := &Client{gql: gqlclient.New("http://linear.test/graphql", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var payload struct{ Variables map[string]json.RawMessage }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		var filter map[string]json.RawMessage
		if err := json.Unmarshal(payload.Variables["filter"], &filter); err != nil {
			t.Fatal(err)
		}
		if len(filter) != 2 || string(filter["description"]) != `{"contains":"snyk-remediation-id:"}` ||
			string(filter["state"]) != `{"name":{"in":["Waiting"]}}` {
			t.Fatalf("unexpected filter: %s", payload.Variables["filter"])
		}
		return jsonResponse(t, `{"data":{"issues":{"nodes":[],"pageInfo":{"hasNextPage":false}}}}`), nil
	})})}
	if issues, err := c.ListMarkedRemediationIssues(t.Context(), "Waiting"); err != nil || len(issues) != 0 {
		t.Fatalf("issues=%v err=%v", issues, err)
	}
}

func TestRemediationUndelegatedSessionProtection(t *testing.T) {
	for _, tc := range []struct {
		delegate, nodes string
		want            bool
	}{
		{`null`, `[]`, true},
		{`null`, `[{"id":"active","status":"active","appUser":{"id":"agent"}}]`, false},
		{`{"id":"agent"}`, `[]`, false},
		{`null`, `null`, false},
	} {
		c := &Client{gql: gqlclient.New("http://linear.test/graphql", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(t, `{"data":{"issue":{"id":"child","updatedAt":"now","delegate":`+tc.delegate+
				`,"agentSessions":{"nodes":`+tc.nodes+`,"pageInfo":{"hasNextPage":false}}}}}`), nil
		})})}
		got, err := c.RemediationDelegateIdle(t.Context(), "child", "", "now")
		if err != nil || got != tc.want {
			t.Fatalf("delegate=%s nodes=%s idle=%v err=%v", tc.delegate, tc.nodes, got, err)
		}
	}
}
