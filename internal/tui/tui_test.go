package tui

import (
	"context"
	"strings"
	"testing"

	"github.com/NolanCotter/labdns/internal/app"
	"github.com/NolanCotter/labdns/internal/dns"
	"github.com/NolanCotter/labdns/internal/transaction"
	tea "github.com/charmbracelet/bubbletea"
)

type fakeBackend struct {
	services   []dns.Service
	plan       app.Plan
	report     app.Report
	applyCalls int
	applied    *app.Plan
}

func (f *fakeBackend) Discover(context.Context) ([]dns.Service, error) { return f.services, nil }
func (f *fakeBackend) CreatePlan(context.Context) (app.Plan, error)    { return f.plan, nil }
func (f *fakeBackend) Apply(_ context.Context, p app.Plan) (transaction.Result, error) {
	f.applyCalls++
	cp := p
	f.applied = &cp
	return transaction.Result{ID: "tx-1", Applied: []dns.AppliedChange{{Change: p.Changes[0]}}}, nil
}
func (f *fakeBackend) Doctor(context.Context) app.Report { return f.report }

func press(m Model, key string) (Model, tea.Cmd) {
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)})
	return next.(Model), cmd
}

func drive(t *testing.T, m Model, key string) Model {
	t.Helper()
	m, cmd := press(m, key)
	if cmd == nil {
		t.Fatalf("key %q produced no command", key)
	}
	msg := cmd()
	next, _ := m.Update(msg)
	return next.(Model)
}

func fakePlan() app.Plan {
	return app.Plan{
		Desired: []dns.DesiredRecord{{ServiceID: "svc1", Zone: "home.arpa", Name: "web.home.arpa", Type: dns.RecordA, Value: "10.0.0.20"}},
		Changes: []dns.Change{{Type: dns.ChangeCreate, Record: dns.DNSRecord{Name: "web.home.arpa", Type: dns.RecordA, Value: "10.0.0.20"}, Reason: "record does not exist"}},
	}
}

func TestDiscoverPlanApplyFlow(t *testing.T) {
	fake := &fakeBackend{
		services: []dns.Service{{ID: "svc1", Name: "web"}},
		plan:     fakePlan(),
		report:   app.Report{OK: true, Checks: []app.Check{{Name: "configuration", Status: "pass", Evidence: "valid"}}},
	}
	m := NewWithBackend("fake", "home.arpa", fake)

	// Apply before any plan must be a no-op with guidance.
	m2, cmd := press(m, "a")
	if cmd != nil {
		t.Fatal("apply without plan should not produce a command")
	}
	if !strings.Contains(m2.View(), "No plan loaded") {
		t.Fatalf("view missing guidance:\n%s", m2.View())
	}

	m = drive(t, m, "d")
	if !strings.Contains(m.View(), "Services (1): web") {
		t.Fatalf("discover view wrong:\n%s", m.View())
	}
	m = drive(t, m, "p")
	if !strings.Contains(m.View(), "1 actionable") || !strings.Contains(m.View(), "web.home.arpa") {
		t.Fatalf("plan view wrong:\n%s", m.View())
	}
	m = drive(t, m, "a")
	if fake.applyCalls != 1 || fake.applied == nil || len(fake.applied.Desired) != 1 {
		t.Fatalf("apply calls=%d applied=%#v", fake.applyCalls, fake.applied)
	}
	if !strings.Contains(m.View(), "Applied transaction tx-1") {
		t.Fatalf("apply view wrong:\n%s", m.View())
	}
	m = drive(t, m, "v")
	if !strings.Contains(m.View(), "[pass] configuration") {
		t.Fatalf("doctor view wrong:\n%s", m.View())
	}
	// Help toggle.
	m, _ = press(m, "?")
	if !strings.Contains(m.View(), "Keys:") {
		t.Fatalf("help view wrong:\n%s", m.View())
	}
	// Quit.
	_, cmd = press(m, "q")
	if cmd == nil {
		t.Fatal("q should produce quit command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("q command = %T, want tea.QuitMsg", cmd())
	}
}

func TestNoBackendAndDoctorFailure(t *testing.T) {
	m := New("pihole", "home.arpa")
	if m.Init() != nil {
		t.Fatal("Init without backend should be nil")
	}
	m2, cmd := press(m, "d")
	if cmd != nil || !strings.Contains(m2.View(), "No backend") {
		t.Fatalf("no-backend discover: cmd=%v view=\n%s", cmd, m2.View())
	}
	fake := &fakeBackend{report: app.Report{OK: false, Checks: []app.Check{{Name: "state database", Status: "fail", Evidence: "corrupt"}}}}
	m3 := drive(t, NewWithBackend("fake", "home.arpa", fake), "v")
	if !strings.Contains(m3.View(), "critical checks failed") {
		t.Fatalf("doctor failure view wrong:\n%s", m3.View())
	}
}
