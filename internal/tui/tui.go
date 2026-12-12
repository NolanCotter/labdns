// Package tui is the interactive dashboard. It drives the same
// application layer as the CLI; Apply is only ever invoked for a plan
// that was created (and shown) in this session.
package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/NolanCotter/labdns/internal/app"
	"github.com/NolanCotter/labdns/internal/dns"
	"github.com/NolanCotter/labdns/internal/transaction"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Backend is the subset of the application layer the TUI needs.
type Backend interface {
	Discover(ctx context.Context) ([]dns.Service, error)
	CreatePlan(ctx context.Context) (app.Plan, error)
	Apply(ctx context.Context, plan app.Plan) (transaction.Result, error)
	Doctor(ctx context.Context) app.Report
}

type Model struct {
	Provider string
	Zone     string
	Status   string

	backend  Backend
	services []dns.Service
	plan     *app.Plan
	doctor   *app.Report
	loading  bool
	showHelp bool
	quitting bool
	width    int
}

type resultMsg struct {
	kind     string
	services []dns.Service
	plan     *app.Plan
	tx       *transaction.Result
	report   *app.Report
	err      error
}

func New(provider, zone string) Model {
	return Model{Provider: provider, Zone: zone, Status: "Run Discover (D) to refresh service state."}
}

func NewWithBackend(provider, zone string, backend Backend) Model {
	m := New(provider, zone)
	m.backend = backend
	return m
}

func (m Model) Init() tea.Cmd {
	if m.backend == nil {
		return nil
	}
	return m.discoverCmd()
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		return m, nil
	case resultMsg:
		m.loading = false
		if msg.err != nil {
			m.Status = "Error: " + msg.err.Error()
			return m, nil
		}
		switch msg.kind {
		case "discover":
			m.services = msg.services
			m.Status = fmt.Sprintf("Discovered %d service(s). Press P to plan.", len(msg.services))
		case "plan":
			m.plan = msg.plan
			m.Status = fmt.Sprintf("Plan ready: %d change(s). Press A to apply.", actionable(msg.plan.Changes))
		case "apply":
			m.Status = fmt.Sprintf("Applied transaction %s (%d applied, rolled back: %v). Press P to re-plan.", msg.tx.ID, len(msg.tx.Applied), msg.tx.RolledBack)
		case "doctor":
			m.doctor = msg.report
			if msg.report.OK {
				m.Status = "Doctor: all critical checks passed."
			} else {
				m.Status = "Doctor: one or more critical checks failed (see below)."
			}
		}
		return m, nil
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			m.quitting = true
			return m, tea.Quit
		case "?", "h":
			m.showHelp = !m.showHelp
			return m, nil
		case "d", "r":
			if m.backend == nil {
				m.Status = "No backend configured; use the CLI discover command."
				return m, nil
			}
			if m.loading {
				return m, nil
			}
			m.loading = true
			m.Status = "Discovering…"
			return m, m.discoverCmd()
		case "p":
			if m.backend == nil {
				m.Status = "No backend configured; use the CLI plan command."
				return m, nil
			}
			if m.loading {
				return m, nil
			}
			m.loading = true
			m.Status = "Planning…"
			return m, m.planCmd()
		case "a":
			if m.backend == nil {
				m.Status = "No backend configured; use the CLI apply command."
				return m, nil
			}
			if m.loading {
				return m, nil
			}
			if m.plan == nil {
				m.Status = "No plan loaded — press P to create a plan before applying."
				return m, nil
			}
			m.loading = true
			m.Status = "Applying plan…"
			plan := *m.plan
			return m, m.applyCmd(plan)
		case "v":
			if m.backend == nil {
				m.Status = "No backend configured; use the CLI doctor command."
				return m, nil
			}
			if m.loading {
				return m, nil
			}
			m.loading = true
			m.Status = "Running doctor checks…"
			return m, m.doctorCmd()
		}
	}
	return m, nil
}

func actionable(changes []dns.Change) int {
	n := 0
	for _, c := range changes {
		if c.Type != dns.ChangeNoChange {
			n++
		}
	}
	return n
}

func (m Model) discoverCmd() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		services, e := m.backend.Discover(ctx)
		return resultMsg{kind: "discover", services: services, err: e}
	}
}
func (m Model) planCmd() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		plan, e := m.backend.CreatePlan(ctx)
		if e != nil {
			return resultMsg{kind: "plan", err: e}
		}
		return resultMsg{kind: "plan", plan: &plan}
	}
}
func (m Model) applyCmd(plan app.Plan) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		tx, e := m.backend.Apply(ctx, plan)
		if e != nil {
			return resultMsg{kind: "apply", err: e}
		}
		return resultMsg{kind: "apply", tx: &tx}
	}
}
func (m Model) doctorCmd() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		report := m.backend.Doctor(ctx)
		return resultMsg{kind: "doctor", report: &report}
	}
}

func (m Model) View() string {
	if m.quitting {
		return ""
	}
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("86")).Render("LabDNS ─ Internal DNS")
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n", title)
	fmt.Fprintf(&b, "Provider        %s\n", m.Provider)
	fmt.Fprintf(&b, "Zone            %s\n", m.Zone)
	fmt.Fprintf(&b, "Status          %s\n", m.Status)
	if len(m.services) > 0 {
		names := make([]string, 0, len(m.services))
		for _, s := range m.services {
			names = append(names, s.Name)
		}
		fmt.Fprintf(&b, "\nServices (%d): %s\n", len(m.services), strings.Join(names, ", "))
	}
	if m.plan != nil {
		fmt.Fprintf(&b, "\nPlan: %d desired, %d actionable change(s)\n", len(m.plan.Desired), actionable(m.plan.Changes))
		for _, c := range m.plan.Changes {
			fmt.Fprintf(&b, "  %-9s %-28s %-5s %s — %s\n", c.Type, c.Record.Name, c.Record.Type, c.Record.Value, c.Reason)
		}
	}
	if m.doctor != nil {
		fmt.Fprintf(&b, "\nDoctor (ok=%v):\n", m.doctor.OK)
		for _, c := range m.doctor.Checks {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", c.Status, c.Name, c.Evidence)
		}
	}
	if m.showHelp {
		b.WriteString("\nKeys: D/R discover · P plan · A apply loaded plan · V doctor · ? help · Q quit\n")
		b.WriteString("Apply only acts on the plan shown above; create a fresh plan (P) after discovery changes.\n")
	}
	b.WriteString("\n[D] Discover  [P] Plan  [A] Apply  [V] Doctor  [?] Help  [Q] Quit\n")
	return b.String()
}
