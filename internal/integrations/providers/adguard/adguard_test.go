package adguard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NolanCotter/labdns/internal/dns"
)

type mockServer struct {
	mu          sync.Mutex
	rewrites    []rewrite
	requireAuth bool
	always401   bool
}

func (m *mockServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.always401 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if m.requireAuth {
			u, p, ok := r.BasicAuth()
			if !ok || u != "admin" || p != "secretpw" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/control/status":
			_, _ = w.Write([]byte(`{"dns_addresses":["10.0.0.2"]}`))
		case "/control/rewrite/list":
			_ = json.NewEncoder(w).Encode(m.rewrites)
		case "/control/rewrite/add":
			var rw rewrite
			_ = json.NewDecoder(r.Body).Decode(&rw)
			m.rewrites = append(m.rewrites, rw)
		case "/control/rewrite/delete":
			var rw rewrite
			_ = json.NewDecoder(r.Body).Decode(&rw)
			out := m.rewrites[:0]
			for _, x := range m.rewrites {
				if x != rw {
					out = append(out, x)
				}
			}
			m.rewrites = out
		default:
			http.NotFound(w, r)
		}
	})
}

func newMock(t *testing.T, m *mockServer) (*Provider, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(m.handler())
	t.Cleanup(srv.Close)
	return New(srv.URL, "admin", "env:LABDNS_TEST_ADGUARD_PASSWORD"), srv
}

func TestDetectValidateCapabilities(t *testing.T) {
	t.Setenv("LABDNS_TEST_ADGUARD_PASSWORD", "secretpw")
	m := &mockServer{requireAuth: true}
	p, _ := newMock(t, m)
	ctx := context.Background()
	inst, e := p.Detect(ctx)
	if e != nil || len(inst) != 1 || inst[0].ID != "adguard" {
		t.Fatalf("detect=%#v err=%v", inst, e)
	}
	if e := p.Validate(ctx, inst[0], ""); e != nil {
		t.Fatal(e)
	}
	caps, e := p.Capabilities(ctx, inst[0])
	if e != nil || !caps.SupportsA || !caps.SupportsAAAA || !caps.SupportsCNAME || caps.SupportsTXT {
		t.Fatalf("caps=%#v err=%v", caps, e)
	}
}

func TestAuthFailure(t *testing.T) {
	t.Setenv("LABDNS_TEST_ADGUARD_PASSWORD", "wrong")
	m := &mockServer{requireAuth: true}
	p, _ := newMock(t, m)
	if _, e := p.Detect(context.Background()); e == nil || !strings.Contains(e.Error(), "authentication") {
		t.Fatalf("expected authentication error, got %v", e)
	}
}

func TestListApplyUpdateRollbackVerify(t *testing.T) {
	t.Setenv("LABDNS_TEST_ADGUARD_PASSWORD", "secretpw")
	m := &mockServer{requireAuth: true, rewrites: []rewrite{
		{Domain: "jellyfin.home.arpa", Answer: "10.0.0.20"},
		{Domain: "other.example.com", Answer: "10.0.0.99"},
		{Domain: "v6.home.arpa", Answer: "fd00::20"},
		{Domain: "alias.home.arpa", Answer: "jellyfin.home.arpa"},
	}}
	p, _ := newMock(t, m)
	ctx := context.Background()
	recs, e := p.ListRecords(ctx, "home.arpa")
	if e != nil || len(recs) != 3 {
		t.Fatalf("list=%#v err=%v", recs, e)
	}
	byName := map[string]dns.DNSRecord{}
	for _, r := range recs {
		byName[r.Name] = r
	}
	if byName["jellyfin.home.arpa"].Type != dns.RecordA || byName["v6.home.arpa"].Type != dns.RecordAAAA || byName["alias.home.arpa"].Type != dns.RecordCNAME {
		t.Fatalf("record types wrong: %#v", byName)
	}
	// Create, then verify via provider listing.
	create := dns.Change{Type: dns.ChangeCreate, Record: dns.DNSRecord{Name: "sonarr.home.arpa", Type: dns.RecordA, Value: "10.0.0.21", TTL: time.Minute}}
	createApplied, e := p.Apply(ctx, []dns.Change{create})
	applied := createApplied
	if e != nil || len(applied) != 1 {
		t.Fatalf("apply=%#v err=%v", applied, e)
	}
	checks, e := p.Verify(ctx, []dns.DesiredRecord{{Name: "sonarr.home.arpa", Type: dns.RecordA, Value: "10.0.0.21"}})
	if e != nil || len(checks) != 1 || checks[0].Status != dns.CheckPass {
		t.Fatalf("verify=%#v err=%v", checks, e)
	}
	// Update the existing jellyfin record, then roll it back.
	old := byName["jellyfin.home.arpa"]
	upd := dns.Change{Type: dns.ChangeUpdate, Record: dns.DNSRecord{Name: "jellyfin.home.arpa", Type: dns.RecordA, Value: "10.0.0.22"}, Previous: &old}
	applied, e = p.Apply(ctx, []dns.Change{upd})
	if e != nil {
		t.Fatal(e)
	}
	recs, _ = p.ListRecords(ctx, "home.arpa")
	found := ""
	for _, r := range recs {
		if r.Name == "jellyfin.home.arpa" {
			found = r.Value
		}
	}
	if found != "10.0.0.22" {
		t.Fatalf("after update jellyfin=%q recs=%#v", found, recs)
	}
	if e := p.Rollback(ctx, applied); e != nil {
		t.Fatal(e)
	}
	recs, _ = p.ListRecords(ctx, "home.arpa")
	found = ""
	for _, r := range recs {
		if r.Name == "jellyfin.home.arpa" {
			found = r.Value
		}
	}
	if found != "10.0.0.20" {
		t.Fatalf("after rollback jellyfin=%q, want 10.0.0.20", found)
	}
	// Rollback of the create removes sonarr.
	if e := p.Rollback(ctx, createApplied); e != nil {
		t.Fatal(e)
	}
	recs, _ = p.ListRecords(ctx, "home.arpa")
	for _, r := range recs {
		if r.Name == "sonarr.home.arpa" {
			t.Fatalf("sonarr still present after rollback: %#v", r)
		}
	}
}

func TestPlanRejectsUnsupportedTypes(t *testing.T) {
	p := New("http://127.0.0.1:1", "admin", "")
	_, e := p.Plan(context.Background(), []dns.DesiredRecord{{Name: "x.home.arpa", Type: dns.RecordTXT, Value: "v"}}, nil)
	if e == nil || !strings.Contains(e.Error(), "TXT") {
		t.Fatalf("expected TXT rejection, got %v", e)
	}
}
