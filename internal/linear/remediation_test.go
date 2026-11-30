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
	if !n.model().Protected {
		t.Fatal("delegated work must be protected")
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
