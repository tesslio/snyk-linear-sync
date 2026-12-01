package sync

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/tesslio/snyk-linear-sync/internal/model"
)

type fakeRemediation struct {
	issues                                             []model.ExistingIssue
	children                                           []model.RemediationIssue
	snapshot                                           model.SnykSnapshot
	failSnapshot, changeChild, failWrite, failReadback bool
	writes, sessionReads                               int
	delegateIdle, delegateUnavailable                  bool
}

func (f *fakeRemediation) LoadSnapshot(context.Context) ([]model.ExistingIssue, error) {
	return f.issues, nil
}
func (f *fakeRemediation) LoadIssueByIdentifier(_ context.Context, id string) (model.ExistingIssue, error) {
	for _, i := range f.issues {
		if i.Identifier == id {
			return i, nil
		}
	}
	return model.ExistingIssue{}, errors.New("not found")
}
func (f *fakeRemediation) CheckRemediationStates(context.Context, string, string) (string, error) {
	return "child-team", nil
}
func (f *fakeRemediation) ListRemediationIssues(context.Context, string, string) ([]model.RemediationIssue, error) {
	return append([]model.RemediationIssue(nil), f.children...), nil
}
func (f *fakeRemediation) ListMarkedRemediationIssues(context.Context, string) ([]model.RemediationIssue, error) {
	return append([]model.RemediationIssue(nil), f.children...), nil
}
func (f *fakeRemediation) RemediationTeamStates(_ context.Context, team, idle, done string) (string, string, error) {
	if team == "unknown" {
		return "", "", nil
	}
	return team + "-idle", team + "-done", nil
}
func (f *fakeRemediation) ReadRemediationIssue(_ context.Context, id string) (model.RemediationIssue, error) {
	for _, c := range f.children {
		if c.ID == id {
			if f.changeChild {
				c.Protected = true
			}
			if f.failReadback && f.writes > 0 {
				return c, errors.New("unverified")
			}
			return c, nil
		}
	}
	return model.RemediationIssue{}, errors.New("not found")
}
func (f *fakeRemediation) RemediationDelegateIdle(context.Context, string, string, string) (bool, error) {
	f.sessionReads++
	if f.delegateUnavailable {
		return false, errors.New("session read unavailable")
	}
	return f.delegateIdle, nil
}
func (f *fakeRemediation) UpdateRemediationIssue(_ context.Context, id, desc, state string) error {
	f.writes++
	if f.failWrite {
		return errors.New("uncertain")
	}
	for i, c := range f.children {
		if c.ID == id {
			f.children[i].Description = desc
			if state != "" {
				f.children[i].StateID = state
			}
			return nil
		}
	}
	return errors.New("not found")
}

type fakeRemediationScanner struct{ f *fakeRemediation }

func (s fakeRemediationScanner) LoadSnapshot(context.Context) (model.SnykSnapshot, error) {
	if s.f.failSnapshot {
		return model.SnykSnapshot{}, errors.New("incomplete")
	}
	return s.f.snapshot, nil
}

func TestRemediationEvidence(t *testing.T) {
	fp := "snyk:project-a:issue-1:location"
	source := model.ExistingIssue{Identifier: "SNYK-100", Fingerprint: fp, ArchivedAt: new(time.Now())}
	finding := model.Finding{Fingerprint: fp, Status: model.FindingFixed}
	type tc struct {
		active, inactive bool
		findings         []model.Finding
		reason           string
	}
	ignored := finding
	ignored.Status = model.FindingIgnored
	expiring := ignored
	expiring.IgnoreExpiresAt = time.Now().Add(time.Hour)
	untilFix := ignored
	untilFix.DisregardIfFixable = true
	for name, c := range map[string]tc{
		"fixed":                            {true, false, []model.Finding{finding}, "verified-fixed"},
		"ignore with zero-valued metadata": {true, false, []model.Finding{ignored}, "ignore-not-proof-of-fix"},
		"expires":                          {true, false, []model.Finding{expiring}, "ignore-not-proof-of-fix"},
		"until fix":                        {true, false, []model.Finding{untilFix}, "ignore-not-proof-of-fix"},
		"missing project":                  {false, false, nil, "source-project-not-active"},
		"inactive project":                 {true, true, []model.Finding{finding}, "source-project-not-active"},
		"missing finding":                  {true, false, nil, "source-disposition-not-verified"},
		"conflicting rows":                 {true, false, []model.Finding{finding, ignored}, "source-disposition-not-verified"},
	} {
		t.Run(name, func(t *testing.T) {
			s := model.SnykSnapshot{ProjectIDs: map[string]struct{}{}, InactiveProjectIDs: map[string]struct{}{}, Findings: c.findings}
			if c.active {
				s.ProjectIDs["project-a"] = struct{}{}
			}
			if c.inactive {
				s.InactiveProjectIDs["project-a"] = struct{}{}
			}
			if a := newRemediationEvidence(s, nil).decide(source); a.reason != c.reason {
				t.Fatalf("got %s, want %s", a.reason, c.reason)
			}
		})
	}
}

func TestRemediationFollowup(t *testing.T) {
	for _, which := range []string{"fixed", "delegate idle", "delegate active", "delegate unknown", "delegate not approved", "replacement", "protected", "ambiguous marker", "uncertain write", "unverified write", "incomplete source", "changed child", "dry run", "bounded"} {
		t.Run(which, func(t *testing.T) {
			fp := "snyk:project-a:issue-1:location"
			fixed := model.Finding{Fingerprint: fp, ProjectName: "target", SnykIssueKey: "issue-key", Status: model.FindingFixed}
			parent := model.ExistingIssue{ID: "source", Identifier: "SNYK-100", Fingerprint: fp, StateID: "source-done", ClosedAt: new(time.Now()), Identity: model.FindingIdentity(fixed)}
			child := model.RemediationIssue{ID: "child", ProjectID: "remediation-project", TeamID: "child-team", StateID: "idle", UpdatedAt: "unchanged", Description: "unchanged human description\n\n`<!-- snyk-remediation-id:SNYK-100 -->`"}
			f := &fakeRemediation{issues: []model.ExistingIssue{parent}, children: []model.RemediationIssue{child}, snapshot: model.SnykSnapshot{ProjectIDs: map[string]struct{}{"project-a": {}}, Findings: []model.Finding{fixed}}}
			opts := RemediationOptions{ProjectID: "remediation-project", SourceTeamID: "source-team", IdleStateID: "idle", DoneStateID: "done", MaxWrites: 1}
			expectWrites, expectReason, expectState, expectMarker, expectErr := 1, "verified-fixed", "done", "SNYK-100", false
			switch which {
			case "delegate idle", "delegate active", "delegate unknown", "delegate not approved":
				f.children[0].DelegateID = "agent"
				if which != "delegate not approved" {
					opts.IdleDelegateID = "agent"
				}
				switch which {
				case "delegate idle":
					f.delegateIdle = true
				case "delegate active":
					expectWrites, expectReason = 0, "delegate-session-not-confirmed-idle"
				case "delegate unknown":
					f.delegateUnavailable = true
					expectWrites, expectErr = 0, true
				case "delegate not approved":
					expectWrites, expectReason = 0, "protected"
				}
			case "replacement":
				replacement := fixed
				replacement.Fingerprint = "snyk:project-b:issue-2:location"
				replacement.Status = model.FindingOpen
				f.snapshot.ProjectIDs["project-b"] = struct{}{}
				f.snapshot.Findings = append(f.snapshot.Findings, replacement)
				f.issues = append(f.issues, model.ExistingIssue{ID: "replacement", Identifier: "SNYK-101", Fingerprint: replacement.Fingerprint, Identity: parent.Identity})
				expectReason, expectState, expectMarker = "exact-live-replacement", "idle", "SNYK-101"
			case "protected":
				f.children[0].Protected = true
				expectWrites, expectReason = 0, "protected"
			case "ambiguous marker":
				f.children[0].Description += "\n<!-- snyk-remediation-id:SNYK-999 -->"
				expectWrites, expectReason = 0, "missing-or-ambiguous-marker"
			case "uncertain write":
				f.failWrite = true
				expectErr = true
			case "unverified write":
				f.failReadback = true
				expectErr = true
			case "incomplete source":
				f.failSnapshot = true
				expectWrites, expectErr = 0, true
			case "changed child":
				f.changeChild = true
				expectWrites, expectReason = 0, "changed-since-read"
			case "dry run":
				opts.DryRun = true
				expectWrites, expectReason = 0, "would-verified-fixed"
			case "bounded":
				second := child
				second.ID = "other"
				f.children = append(f.children, second)
			}
			run := func() (map[string]int, error) {
				return ReconcileRemediation(context.Background(), opts, slog.New(slog.NewTextHandler(io.Discard, nil)), fakeRemediationScanner{f}, f)
			}
			counts, err := run()
			if (err != nil) != expectErr || f.writes != expectWrites {
				t.Fatalf("writes=%d err=%v counts=%v", f.writes, err, counts)
			}
			if expectErr {
				return
			}
			if counts[expectReason] != 1 {
				t.Fatalf("counts=%v", counts)
			}
			if which == "bounded" && counts["deferred-by-limit"] != 1 {
				t.Fatalf("counts=%v", counts)
			}
			if expectWrites == 0 {
				return
			}
			marker, _ := model.RemediationSource(f.children[0].Description)
			if f.children[0].StateID != expectState || marker != expectMarker || !strings.HasPrefix(f.children[0].Description, "unchanged human description") {
				t.Fatalf("bad mutation: %+v", f.children[0])
			}
			if which == "replacement" || which == "fixed" {
				if _, err = run(); err != nil || f.writes != 1 {
					t.Fatalf("second pass churned: %d %v", f.writes, err)
				}
			}
		})
	}
}

func TestRemediationAcrossTeams(t *testing.T) {
	fixed := model.Finding{Fingerprint: "snyk:project-a:issue-1:location", Status: model.FindingFixed}
	source := model.ExistingIssue{ID: "source", Identifier: "SNYK-100", Fingerprint: fixed.Fingerprint, ClosedAt: new(time.Now())}
	for _, cap := range []int{1, 2} {
		child := func(id, team string) model.RemediationIssue {
			return model.RemediationIssue{ID: id, TeamID: team, StateID: team + "-idle", StateName: "Waiting",
				UpdatedAt: "unchanged", Description: "<!-- snyk-remediation-id:SNYK-100 -->"}
		}
		a, b, wrong, human, sourceTeam, unknown := child("a", "team-a"), child("b", "team-b"),
			child("0-wrong", "team-b"), child("0-human", "team-b"), child("0-source", "source-team"), child("0-unknown", "unknown")
		a.ProjectID = "project-one"
		wrong.StateID = a.StateID
		human.Protected = true
		f := &fakeRemediation{issues: []model.ExistingIssue{source},
			children: []model.RemediationIssue{a, b, wrong, human, sourceTeam, unknown}, delegateIdle: true,
			snapshot: model.SnykSnapshot{ProjectIDs: map[string]struct{}{"project-a": {}}, Findings: []model.Finding{fixed}}}
		counts, err := ReconcileRemediation(t.Context(), RemediationOptions{AcrossTeams: true, SourceTeamID: "source-team",
			IdleStateName: "Waiting", DoneStateName: "Finished", MaxWrites: cap}, slog.New(slog.NewTextHandler(io.Discard, nil)), fakeRemediationScanner{f}, f)
		if err != nil || f.writes != cap || counts["verified-fixed"] != cap ||
			counts["protected"] != 2 || counts["team-workflow-not-confirmed"] != 2 ||
			counts["deferred-by-limit"] != 2-cap {
			t.Fatalf("cap=%d writes=%d err=%v counts=%v", cap, f.writes, err, counts)
		}
		if f.children[0].StateID != "team-a-done" || cap == 2 && f.children[1].StateID != "team-b-done" ||
			cap == 1 && f.children[1].StateID != "team-b-idle" || f.children[2] != wrong ||
			f.children[3] != human || f.children[4] != sourceTeam || f.children[5] != unknown {
			t.Fatalf("wrong team or scope mutated: %+v", f.children)
		}
	}
}

func TestRemediationStopsAfterRepeatedSessionReadFailures(t *testing.T) {
	fixed := model.Finding{Fingerprint: "snyk:project-a:issue-1:location", Status: model.FindingFixed}
	source := model.ExistingIssue{ID: "source", Identifier: "SNYK-100", Fingerprint: fixed.Fingerprint, ClosedAt: new(time.Now())}
	for _, dryRun := range []bool{false, true} {
		f := &fakeRemediation{issues: []model.ExistingIssue{source}, delegateUnavailable: true,
			snapshot: model.SnykSnapshot{ProjectIDs: map[string]struct{}{"project-a": {}}, Findings: []model.Finding{fixed}}}
		for _, id := range []string{"a", "b", "c", "d"} {
			f.children = append(f.children, model.RemediationIssue{ID: id, TeamID: "team-a", StateID: "team-a-idle",
				StateName: "Waiting", UpdatedAt: "unchanged", Description: "<!-- snyk-remediation-id:SNYK-100 -->"})
		}
		counts, err := ReconcileRemediation(t.Context(), RemediationOptions{AcrossTeams: true, SourceTeamID: "source-team",
			IdleStateName: "Waiting", DoneStateName: "Finished", MaxWrites: 1, DryRun: dryRun},
			slog.New(slog.NewTextHandler(io.Discard, nil)), fakeRemediationScanner{f}, f)
		if err != nil || f.writes != 0 || f.sessionReads != 3 ||
			counts["session-read-failed"] != 3 || counts["stopped-after-session-read-failures"] != 1 {
			t.Fatalf("dry=%v writes=%d reads=%d counts=%v err=%v", dryRun, f.writes, f.sessionReads, counts, err)
		}
	}
}
