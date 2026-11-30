package linear

import (
	"context"
	"fmt"

	"git.sr.ht/~emersion/gqlclient"
	"github.com/tesslio/snyk-linear-sync/internal/httpx"
	"github.com/tesslio/snyk-linear-sync/internal/model"
)

const remediationFields = `
 id description updatedAt archivedAt completedAt canceledAt
 project { id } team { id } state { id type } assignee { id } delegate { id }
 attachments(first: 1) { nodes { id } pageInfo { hasNextPage } }
 children(first: 1) { nodes { id } pageInfo { hasNextPage } }
 relations(first: 10) { nodes { type relatedIssue { identifier } } pageInfo { hasNextPage } }
 inverseRelations(first: 10) { nodes { type issue { identifier } } pageInfo { hasNextPage } }
`

type remediationPageInfo struct{ HasNextPage *bool }

func (p *remediationPageInfo) complete() bool {
	return p != nil && p.HasNextPage != nil && !*p.HasNextPage
}

type remediationConnection struct {
	Nodes    []struct{ ID string }
	PageInfo *remediationPageInfo
}
type remediationRelations struct {
	Nodes []struct {
		Type                string
		Issue, RelatedIssue *struct{ Identifier string }
	}
	PageInfo *remediationPageInfo
}
type remediationSessions struct {
	Nodes []struct {
		ID, Status string
		AppUser    *struct{ ID string }
	}
	PageInfo *remediationPageInfo
}

type remediationNode struct {
	ID, UpdatedAt                                    string
	Description, ArchivedAt, CompletedAt, CanceledAt *string
	Project, Team, Assignee, Delegate                *struct{ ID string }
	State                                            *struct{ ID, Type string }
	Attachments, Children                            *remediationConnection
	Relations, InverseRelations                      *remediationRelations
}

func (n remediationNode) model() model.RemediationIssue {
	out := model.RemediationIssue{ID: n.ID, Description: deref(n.Description), UpdatedAt: n.UpdatedAt}
	if n.Project != nil {
		out.ProjectID = n.Project.ID
	}
	if n.Team != nil {
		out.TeamID = n.Team.ID
	}
	if n.State != nil {
		out.StateID, out.StateType = n.State.ID, n.State.Type
	}
	out.Protected = n.ArchivedAt != nil || n.CompletedAt != nil || n.CanceledAt != nil || n.Assignee != nil ||
		n.Attachments == nil || !n.Attachments.PageInfo.complete() || n.Attachments.Nodes == nil || len(n.Attachments.Nodes) != 0 ||
		n.Children == nil || !n.Children.PageInfo.complete() || n.Children.Nodes == nil || len(n.Children.Nodes) != 0
	if n.Delegate != nil {
		out.DelegateID = n.Delegate.ID
		out.Protected = out.Protected || out.DelegateID == ""
	}
	for _, conn := range []struct {
		atInverse bool
		conn      *remediationRelations
	}{{false, n.Relations}, {true, n.InverseRelations}} {
		if conn.conn == nil || !conn.conn.PageInfo.complete() || conn.conn.Nodes == nil {
			out.Protected = true
			continue
		}
		for _, rel := range conn.conn.Nodes {
			other := rel.RelatedIssue
			if conn.atInverse {
				other = rel.Issue
			}
			// Any relationship other than the recorded source is independent work.
			if other == nil || rel.Type != "related" || !model.IsRemediationSourceLink(out.Description, other.Identifier) {
				out.Protected = true
			}
		}
	}
	return out
}

func (c *Client) CheckRemediationStates(ctx context.Context, idleStateID, doneStateID string) (string, error) {
	op := gqlclient.NewOperation(`query RemediationStates($idle: String!, $done: String!) {
  idle: workflowState(id: $idle) { id type team { id } }
  done: workflowState(id: $done) { id type team { id } }
 }`)
	op.Var("idle", idleStateID)
	op.Var("done", doneStateID)
	var resp struct {
		Idle, Done *struct {
			ID, Type string
			Team     struct{ ID string }
		}
	}
	if err := c.execute(ctx, op, &resp); err != nil {
		return "", err
	}
	if resp.Idle == nil || resp.Done == nil || resp.Idle.ID != idleStateID || resp.Done.ID != doneStateID ||
		resp.Idle.Team.ID == "" || resp.Idle.Team.ID != resp.Done.Team.ID || resp.Done.Type != "completed" {
		return "", fmt.Errorf("remediation idle and completed states must be on the same team")
	}
	switch resp.Idle.Type {
	case "backlog", "unstarted", "started", "triage":
		return resp.Idle.Team.ID, nil
	}
	return "", fmt.Errorf("remediation idle state must be open")
}

func (c *Client) ListRemediationIssues(ctx context.Context, projectID, idleStateID string) ([]model.RemediationIssue, error) {
	var after *string
	seen := map[string]bool{}
	var result []model.RemediationIssue
	for range maxSnapshotPages {
		op := gqlclient.NewOperation(`query RemediationIssues($filter: IssueFilter!, $after: String) {
   issues(first: 100, after: $after, filter: $filter) { nodes {` + remediationFields + `} pageInfo { hasNextPage endCursor } }
  }`)
		op.Var("filter", map[string]any{"project": map[string]any{"id": map[string]string{"eq": projectID}}, "state": map[string]any{"id": map[string]string{"eq": idleStateID}}})
		op.Var("after", after)
		var resp struct {
			Issues *struct {
				Nodes    []remediationNode
				PageInfo *struct {
					HasNextPage *bool
					EndCursor   string
				}
			}
		}
		if err := c.execute(ctx, op, &resp); err != nil {
			return nil, err
		}
		if resp.Issues == nil || resp.Issues.Nodes == nil || resp.Issues.PageInfo == nil || resp.Issues.PageInfo.HasNextPage == nil {
			return nil, fmt.Errorf("missing remediation page")
		}
		for _, n := range resp.Issues.Nodes {
			result = append(result, n.model())
		}
		page := resp.Issues.PageInfo
		if !*page.HasNextPage {
			return result, nil
		}
		if page.EndCursor == "" || seen[page.EndCursor] {
			return nil, fmt.Errorf("invalid remediation page cursor")
		}
		seen[page.EndCursor] = true
		after = &page.EndCursor
	}
	return nil, fmt.Errorf("remediation pagination exceeded its bound")
}

func (c *Client) ReadRemediationIssue(ctx context.Context, id string) (model.RemediationIssue, error) {
	op := gqlclient.NewOperation(`query RemediationIssue($id: String!) { issue(id: $id) {` + remediationFields + `} }`)
	op.Var("id", id)
	var resp struct{ Issue *remediationNode }
	if err := c.execute(ctx, op, &resp); err != nil {
		return model.RemediationIssue{}, err
	}
	if resp.Issue == nil || resp.Issue.ID != id {
		return model.RemediationIssue{}, fmt.Errorf("remediation issue not found")
	}
	return resp.Issue.model(), nil
}

// RemediationDelegateIdle requires an explicit, complete session history.
// Missing access or an ambiguous session is not evidence of inactivity.
func (c *Client) RemediationDelegateIdle(ctx context.Context, id, delegateID, updatedAt string) (bool, error) {
	op := gqlclient.NewOperation(`query RemediationDelegateIdle($id: String!) {
  issue(id: $id) { id updatedAt delegate { id }
   agentSessions(first: 100) { nodes { id status appUser { id } } pageInfo { hasNextPage } }
  }
 }`)
	op.Var("id", id)
	var resp struct {
		Issue *struct {
			ID, UpdatedAt string
			Delegate      *struct{ ID string }
			AgentSessions *remediationSessions
		}
	}
	if err := c.execute(ctx, op, &resp); err != nil {
		return false, err
	}
	i := resp.Issue
	if i == nil || i.ID != id || i.UpdatedAt != updatedAt || i.Delegate == nil || i.Delegate.ID != delegateID ||
		i.AgentSessions == nil || !i.AgentSessions.PageInfo.complete() || i.AgentSessions.Nodes == nil {
		return false, nil
	}
	confirmed := false
	for _, s := range i.AgentSessions.Nodes {
		if s.ID == "" || s.AppUser == nil || s.AppUser.ID == "" || (s.Status != "complete" && s.Status != "error") {
			return false, nil
		}
		confirmed = confirmed || s.AppUser.ID == delegateID
	}
	return confirmed, nil
}

func (c *Client) UpdateRemediationIssue(ctx context.Context, id, description, stateID string) error {
	op := gqlclient.NewOperation(`mutation RemediationUpdate($id: String!, $input: IssueUpdateInput!) {
  issueUpdate(id: $id, input: $input) { success }
 }`)
	input := map[string]string{"description": description}
	if stateID != "" {
		input["stateId"] = stateID
	}
	op.Var("id", id)
	op.Var("input", input)
	var resp struct{ IssueUpdate *struct{ Success bool } }
	if err := c.execute(httpx.WithoutRetries(ctx), op, &resp); err != nil {
		return err
	}
	if resp.IssueUpdate == nil || !resp.IssueUpdate.Success {
		return fmt.Errorf("remediation update was not acknowledged")
	}
	return nil
}
