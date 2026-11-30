package sync

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/tesslio/snyk-linear-sync/internal/model"
)

type RemediationStore interface {
	ListRemediationIssues(ctx context.Context, projectID, idleStateID string) ([]model.RemediationIssue, error)
	ReadRemediationIssue(ctx context.Context, id string) (model.RemediationIssue, error)
	RemediationDelegateIdle(ctx context.Context, id, delegateID, updatedAt string) (bool, error)
	LoadIssueByIdentifier(ctx context.Context, identifier string) (model.ExistingIssue, error)
	LoadSnapshot(context.Context) ([]model.ExistingIssue, error)
	CheckRemediationStates(ctx context.Context, idleStateID, doneStateID string) (teamID string, err error)
	UpdateRemediationIssue(ctx context.Context, id, description, stateID string) error
}

type RemediationOptions struct {
	ProjectID, SourceTeamID, IdleStateID, DoneStateID, IdleDelegateID string
	MaxWrites                                                         int
	DryRun                                                            bool
}

type remediationAction struct{ reason, replacement string }

type remediationEvidence struct {
	active, inactive    map[string]struct{}
	byFingerprint       map[string][]model.Finding
	liveByIdentity      map[string][]model.Finding
	linearByFingerprint map[string][]model.ExistingIssue
	linearByIdentifier  map[string][]model.ExistingIssue
}

func newRemediationEvidence(snapshot model.SnykSnapshot, issues []model.ExistingIssue) remediationEvidence {
	e := remediationEvidence{
		active: snapshot.ProjectIDs, inactive: snapshot.InactiveProjectIDs,
		byFingerprint: map[string][]model.Finding{}, liveByIdentity: map[string][]model.Finding{},
		linearByFingerprint: map[string][]model.ExistingIssue{}, linearByIdentifier: map[string][]model.ExistingIssue{},
	}
	for _, f := range snapshot.Findings {
		fp := model.CanonicalFingerprint(f.Fingerprint)
		e.byFingerprint[fp] = append(e.byFingerprint[fp], f)
		if id := model.FindingIdentity(f); id != "" && (f.Status == model.FindingOpen || f.Status == model.FindingSnoozed || f.Status == model.FindingAwaitingFix) && e.activeProject(fp) {
			e.liveByIdentity[id] = append(e.liveByIdentity[id], f)
		}
	}
	for _, i := range issues {
		fp := model.CanonicalFingerprint(i.Fingerprint)
		e.linearByFingerprint[fp] = append(e.linearByFingerprint[fp], i)
		e.linearByIdentifier[i.Identifier] = append(e.linearByIdentifier[i.Identifier], i)
	}
	return e
}

func (e remediationEvidence) activeProject(fp string) bool {
	p, ok := FingerprintProjectID(fp)
	_, active := e.active[p]
	_, inactive := e.inactive[p]
	return ok && active && !inactive
}

func (e remediationEvidence) decide(source model.ExistingIssue) remediationAction {
	fp := model.CanonicalFingerprint(source.Fingerprint)
	if !strings.HasPrefix(fp, "snyk:") {
		return remediationAction{reason: "unmanaged-source"}
	}
	if source.ArchivedAt == nil && source.ClosedAt == nil {
		return remediationAction{reason: "source-still-open"}
	}
	if candidates := e.liveByIdentity[source.Identity]; len(candidates) != 0 {
		if len(candidates) == 1 {
			currentFP := model.CanonicalFingerprint(candidates[0].Fingerprint)
			matches := e.linearByFingerprint[currentFP]
			if candidates[0].Status == model.FindingOpen && currentFP != fp && len(matches) == 1 && matches[0].Identifier != source.Identifier &&
				matches[0].Identity == source.Identity && matches[0].ArchivedAt == nil && matches[0].ClosedAt == nil {
				return remediationAction{reason: "exact-live-replacement", replacement: matches[0].Identifier}
			}
		}
		return remediationAction{reason: "ambiguous-live-replacement"}
	}
	if !e.activeProject(fp) {
		return remediationAction{reason: "source-project-not-active"}
	}
	findings := e.byFingerprint[fp]
	if len(findings) != 1 {
		return remediationAction{reason: "source-disposition-not-verified"}
	}
	f := findings[0]
	if f.Status == model.FindingFixed {
		return remediationAction{reason: "verified-fixed"}
	}
	// Zero-valued ignore fields do not prove that Snyk supplied permanent
	// ignore metadata. Leave ignored findings alone rather than completing work.
	if f.Status == model.FindingIgnored {
		return remediationAction{reason: "ignore-not-proof-of-fix"}
	}
	return remediationAction{reason: "source-disposition-not-terminal"}
}

// ReconcileRemediation is a separate, bounded follow-up for the caller's
// successful source sync. It never changes source tickets or their cache.
func ReconcileRemediation(ctx context.Context, opts RemediationOptions, logger *slog.Logger, snyk SnykClient, linear RemediationStore) (map[string]int, error) {
	counts := map[string]int{}
	if opts.ProjectID == "" || opts.SourceTeamID == "" || opts.IdleStateID == "" || opts.DoneStateID == "" || opts.IdleStateID == opts.DoneStateID || opts.MaxWrites < 1 || opts.MaxWrites > 100 {
		return counts, fmt.Errorf("remediation follow-up requires an explicit project, distinct states and a write limit of 1 to 100")
	}
	teamID, err := linear.CheckRemediationStates(ctx, opts.IdleStateID, opts.DoneStateID)
	if err != nil {
		return counts, err
	}
	if teamID == "" || teamID == opts.SourceTeamID {
		return counts, fmt.Errorf("remediation states must belong to a different team from the source")
	}
	children, err := linear.ListRemediationIssues(ctx, opts.ProjectID, opts.IdleStateID)
	if err != nil {
		return counts, err
	}
	if len(children) == 0 {
		return counts, nil
	}
	snapshot, err := snyk.LoadSnapshot(ctx)
	if err != nil {
		return counts, err
	}
	if len(snapshot.ProjectIDs) == 0 {
		return counts, fmt.Errorf("empty Snyk project snapshot")
	}
	issues, err := linear.LoadSnapshot(ctx)
	if err != nil {
		return counts, err
	}
	evidence := newRemediationEvidence(snapshot, issues)
	slices.SortFunc(children, func(a, b model.RemediationIssue) int { return strings.Compare(a.ID, b.ID) })
	seen := map[string]bool{}
	for _, child := range children {
		if child.ID == "" || seen[child.ID] {
			return counts, fmt.Errorf("incomplete remediation inventory")
		}
		seen[child.ID] = true
	}
	writes := 0
	for _, child := range children {
		if child.Protected || child.TeamID != teamID || child.ProjectID != opts.ProjectID || child.StateID != opts.IdleStateID || child.UpdatedAt == "" {
			counts["protected"]++
			continue
		}
		id, ok := model.RemediationSource(child.Description)
		if !ok {
			counts["missing-or-ambiguous-marker"]++
			continue
		}
		// Verify that the exact source is drawn from the configured managed team
		// snapshot. Older archived records outside the snapshot stay untouched.
		sources := evidence.linearByIdentifier[id]
		if len(sources) != 1 {
			counts["source-not-in-managed-snapshot"]++
			continue
		}
		source := sources[0]
		action := evidence.decide(source)
		if action.replacement == "" && action.reason != "verified-fixed" {
			counts[action.reason]++
			continue
		}
		if child.DelegateID != "" && (child.DelegateID != opts.IdleDelegateID || action.reason != "verified-fixed") {
			counts["protected"]++
			continue
		}
		if writes >= opts.MaxWrites {
			counts["deferred-by-limit"]++
			continue
		}

		if opts.DryRun && child.DelegateID != "" {
			idle, err := linear.RemediationDelegateIdle(ctx, child.ID, child.DelegateID, child.UpdatedAt)
			if err != nil {
				return counts, fmt.Errorf("could not verify delegate inactivity: %w", err)
			}
			if !idle {
				counts["delegate-session-not-confirmed-idle"]++
				continue
			}
		}
		if opts.DryRun {
			writes++
			counts["would-"+action.reason]++
			continue
		}
		// Re-read both records immediately before writing. Any change or missing
		// work metadata causes a skip; uncertainty after a write stops the pass.
		latest, err := linear.LoadIssueByIdentifier(ctx, id)
		if err != nil {
			return counts, err
		}
		if latest.ID != source.ID || latest.Description != source.Description || latest.StateID != source.StateID || evidence.decide(latest) != action {
			counts["source-changed-since-read"]++
			continue
		}
		desc, state := child.Description, opts.DoneStateID
		if action.replacement != "" {
			replacement, err := linear.LoadIssueByIdentifier(ctx, action.replacement)
			if err != nil {
				return counts, err
			}
			matches := evidence.byFingerprint[model.CanonicalFingerprint(replacement.Fingerprint)]
			if replacement.Identity != source.Identity || replacement.ClosedAt != nil || replacement.ArchivedAt != nil ||
				len(matches) != 1 || matches[0].Status != model.FindingOpen || model.FindingIdentity(matches[0]) != source.Identity {
				counts["replacement-changed-since-read"]++
				continue
			}
			desc = model.ReplaceRemediationSource(desc, action.replacement)
			desc += "\n\n<!-- snyk-remediation-previous-source:" + id + " -->"
			state = ""
		}
		desc += "\n\nSnyk remediation reconciliation: " + action.reason + " (source " + id + ")."
		fresh, err := linear.ReadRemediationIssue(ctx, child.ID)
		if err != nil {
			return counts, err
		}
		if fresh != child {
			counts["changed-since-read"]++
			continue
		}
		if fresh.DelegateID != "" {
			idle, err := linear.RemediationDelegateIdle(ctx, fresh.ID, fresh.DelegateID, fresh.UpdatedAt)
			if err != nil {
				return counts, fmt.Errorf("could not verify delegate inactivity: %w", err)
			}
			if !idle {
				counts["delegate-session-not-confirmed-idle"]++
				continue
			}
		}
		writes++
		if err := linear.UpdateRemediationIssue(ctx, child.ID, desc, state); err != nil {
			return counts, err
		}
		checked, err := linear.ReadRemediationIssue(ctx, child.ID)
		if err != nil {
			return counts, err
		}
		expectedState := child.StateID
		if state != "" {
			expectedState = state
		}
		expectedMarker := id
		if action.replacement != "" {
			expectedMarker = action.replacement
		}
		marker, ok := model.RemediationSource(checked.Description)
		if checked.ID != child.ID || checked.TeamID != child.TeamID || checked.ProjectID != child.ProjectID || checked.StateID != expectedState || !ok || marker != expectedMarker || !strings.Contains(checked.Description, "Snyk remediation reconciliation: "+action.reason) {
			return counts, fmt.Errorf("remediation update could not be verified")
		}
		logger.Info("verified remediation update", "issue_id", child.ID, "reason", action.reason)
		counts[action.reason]++
	}
	return counts, nil
}
