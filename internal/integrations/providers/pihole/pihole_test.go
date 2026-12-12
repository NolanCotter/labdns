package pihole

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/NolanCotter/labdns/internal/dns"
)

// mockState emulates the Pi-hole v6 API surface the adapter uses:
// POST /api/auth, GET /api/info/version, GET/PATCH dns.hosts config.
type mockState struct {
	records map[string]string // name -> ip
	reject  bool
}

func (m *mockState) hostsList() []string {
	names := make([]string, 0, len(m.records))
	for name := range m.records {
		names = append(names, name)
	}
	sort.Strings(names)
	out := []string{}
	for _, name := range names {
		out = append(out, m.records[name]+" "+name)
	}
	return out
}

func (m *mockState) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session": map[string]any{"valid": true, "sid": "test-sid", "validity": 1800, "message": "password correct"},
			})
		case r.URL.Path == "/api/info/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": map[string]any{"core": map[string]any{"local": map[string]any{"version": "v6.6"}}}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/config/dns/hosts":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"config": map[string]any{"dns": map[string]any{"hosts": m.hostsList()}},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/config":
			if m.reject {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "rejected by mock"}})
				return
			}
			var payload struct {
				Config struct {
					DNS struct {
						Hosts []string `json:"hosts"`
					} `json:"dns"`
				} `json:"config"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			m.records = map[string]string{}
			for _, line := range payload.Config.DNS.Hosts {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					m.records[fields[1]] = fields[0]
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"took": 0.1})
		default:
			http.NotFound(w, r)
		}
	})
}

func TestListAndApply(t *testing.T) {
	m := &mockState{records: map[string]string{"jellyfin.home.arpa": "10.0.0.20"}}
	s := httptest.NewServer(m.handler())
	defer s.Close()
	p := New(s.URL, "")
	records, e := p.ListRecords(context.Background(), "home.arpa")
	if e != nil || len(records) != 1 || records[0].Value != "10.0.0.20" {
		t.Fatalf("records=%#v err=%v", records, e)
	}
	_, e = p.Apply(context.Background(), []dns.Change{{Type: dns.ChangeCreate, Record: dns.DNSRecord{Name: "sonarr.home.arpa", Value: "10.0.0.20", Type: dns.RecordA, TTL: time.Minute}}})
	if e != nil || m.records["sonarr.home.arpa"] != "10.0.0.20" {
		t.Fatalf("apply failed: %v records=%#v", e, m.records)
	}
	// Unrelated existing hosts survive the whole-list PATCH.
	if m.records["jellyfin.home.arpa"] != "10.0.0.20" {
		t.Fatalf("existing host lost: %#v", m.records)
	}
}

func TestAuthTransportUsesSIDHeader(t *testing.T) {
	t.Setenv("LABDNS_TEST_PIHOLE_PW", "correct-horse")
	m := &mockState{records: map[string]string{}}
	gated := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth" {
			m.handler().ServeHTTP(w, r)
			return
		}
		if r.Header.Get("sid") != "test-sid" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "Unauthorized"}})
			return
		}
		m.handler().ServeHTTP(w, r)
	})
	s := httptest.NewServer(gated)
	defer s.Close()
	p := New(s.URL, "env:LABDNS_TEST_PIHOLE_PW")
	ctx := context.Background()
	if e := p.Validate(ctx, dns.ProviderInstance{}, "env:LABDNS_TEST_PIHOLE_PW"); e != nil {
		t.Fatalf("validate with sid auth: %v", e)
	}
	if _, e := p.Apply(ctx, []dns.Change{{Type: dns.ChangeCreate, Record: dns.DNSRecord{Name: "auth.home.arpa", Value: "10.0.0.40", Type: dns.RecordA}}}); e != nil {
		t.Fatalf("apply with sid auth: %v", e)
	}
	if m.records["auth.home.arpa"] != "10.0.0.40" {
		t.Fatalf("record missing after authed apply: %#v", m.records)
	}
}

func TestListTypesAndZoneBoundary(t *testing.T) {
	m := &mockState{records: map[string]string{
		"jellyfin.home.arpa": "10.0.0.20",
		"v6.home.arpa":       "fd00::20",
		"evilhome.arpa":      "10.0.0.66",
		"bad.home.arpa":      "not-an-ip",
	}}
	s := httptest.NewServer(m.handler())
	defer s.Close()
	p := New(s.URL, "")
	ctx := context.Background()
	if _, e := p.Detect(ctx); e != nil {
		t.Fatal(e)
	}
	caps, _ := p.Capabilities(ctx, dns.ProviderInstance{})
	if !caps.SupportsA || !caps.SupportsAAAA {
		t.Fatalf("caps=%#v", caps)
	}
	recs, e := p.ListRecords(ctx, "home.arpa")
	if e != nil || len(recs) != 2 {
		t.Fatalf("list=%#v err=%v (evilhome.arpa suffix attack and invalid IP must be excluded)", recs, e)
	}
	types := map[string]dns.RecordType{}
	for _, r := range recs {
		types[r.Name] = r.Type
	}
	if types["jellyfin.home.arpa"] != dns.RecordA || types["v6.home.arpa"] != dns.RecordAAAA {
		t.Fatalf("types=%#v", types)
	}
}

func TestPlanRejectsUnsupportedTypes(t *testing.T) {
	p := New("http://127.0.0.1:1", "")
	for _, typ := range []dns.RecordType{dns.RecordTXT, dns.RecordCNAME, dns.RecordSRV, dns.RecordPTR} {
		if _, e := p.Plan(context.Background(), []dns.DesiredRecord{{Name: "x.home.arpa", Type: typ, Value: "v"}}, nil); e == nil || !strings.Contains(e.Error(), string(typ)) {
			t.Fatalf("type %s: expected rejection, got %v", typ, e)
		}
	}
}

func TestApplyUpdateRollbackAndRejection(t *testing.T) {
	m := &mockState{records: map[string]string{"jellyfin.home.arpa": "10.0.0.20"}}
	s := httptest.NewServer(m.handler())
	defer s.Close()
	p := New(s.URL, "")
	ctx := context.Background()
	old := dns.DNSRecord{Name: "jellyfin.home.arpa", Type: dns.RecordA, Value: "10.0.0.20"}
	upd := dns.Change{Type: dns.ChangeUpdate, Record: dns.DNSRecord{Name: "jellyfin.home.arpa", Type: dns.RecordA, Value: "10.0.0.22"}, Previous: &old}
	applied, e := p.Apply(ctx, []dns.Change{upd})
	if e != nil || m.records["jellyfin.home.arpa"] != "10.0.0.22" {
		t.Fatalf("after update records=%#v err=%v", m.records, e)
	}
	if e := p.Rollback(ctx, applied); e != nil {
		t.Fatal(e)
	}
	if m.records["jellyfin.home.arpa"] != "10.0.0.20" {
		t.Fatalf("after rollback records=%#v", m.records)
	}
	m.reject = true
	_, e = p.Apply(ctx, []dns.Change{{Type: dns.ChangeCreate, Record: dns.DNSRecord{Name: "new.home.arpa", Type: dns.RecordA, Value: "10.0.0.30"}}})
	if e == nil || !strings.Contains(fmt.Sprint(e), "rejected") {
		t.Fatalf("expected rejection error, got %v", e)
	}
}
