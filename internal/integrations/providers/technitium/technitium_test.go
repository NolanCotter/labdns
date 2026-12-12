package technitium

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NolanCotter/labdns/internal/dns"
)

type storedRecord struct {
	Name  string
	Type  string
	TTL   int
	Value string
}

type mockServer struct {
	mu           sync.Mutex
	records      []storedRecord
	token        string
	errorMode    bool
	unauthorized bool
	lastAddZone  string
}

func encodeRecord(s storedRecord) record {
	r := record{Name: s.Name, Type: s.Type, TTL: s.TTL, RData: map[string]any{}}
	switch s.Type {
	case "A", "AAAA":
		r.RData["ipAddress"] = s.Value
	case "CNAME":
		r.RData["cname"] = s.Value
	case "PTR":
		r.RData["ptrName"] = s.Value
	case "SRV":
		f := strings.Fields(s.Value)
		pri, _ := strconv.Atoi(f[0])
		weight, _ := strconv.Atoi(f[1])
		port, _ := strconv.Atoi(f[2])
		r.RData["priority"] = pri
		r.RData["weight"] = weight
		r.RData["port"] = port
		r.RData["target"] = f[3]
	case "TXT":
		r.RData["text"] = []any{s.Value}
	}
	return r
}

func (m *mockServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.unauthorized {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if m.token != "" && r.URL.Query().Get("token") != m.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if m.errorMode {
			_, _ = w.Write([]byte(`{"status":"error","errorMessage":"boom from server","response":{}}`))
			return
		}
		q := r.URL.Query()
		switch r.URL.Path {
		case "/api/zones/list":
			_ = json.NewEncoder(w).Encode(apiResponse{Status: "ok", Response: struct {
				Zones   []zone   `json:"zones"`
				Records []record `json:"records"`
			}{Zones: []zone{{Name: "home.arpa"}}}})
		case "/api/zones/records/get":
			recs := make([]record, 0, len(m.records))
			for _, s := range m.records {
				recs = append(recs, encodeRecord(s))
			}
			_ = json.NewEncoder(w).Encode(apiResponse{Status: "ok", Response: struct {
				Zones   []zone   `json:"zones"`
				Records []record `json:"records"`
			}{Records: recs}})
		case "/api/zones/records/add":
			m.lastAddZone = q.Get("zone")
			ttl, _ := strconv.Atoi(q.Get("ttl"))
			if ttl == 0 {
				ttl = 300
			}
			m.records = append(m.records, storedRecord{Name: q.Get("domain"), Type: q.Get("type"), TTL: ttl, Value: q.Get("value")})
			_, _ = w.Write([]byte(`{"status":"ok","response":{}}`))
		case "/api/zones/records/delete":
			out := m.records[:0]
			for _, s := range m.records {
				if !(s.Name == q.Get("domain") && s.Type == q.Get("type") && s.Value == q.Get("value")) {
					out = append(out, s)
				}
			}
			m.records = out
			_, _ = w.Write([]byte(`{"status":"ok","response":{}}`))
		default:
			http.NotFound(w, r)
		}
	})
}

func newMock(t *testing.T, m *mockServer) *Provider {
	t.Helper()
	srv := httptest.NewServer(m.handler())
	t.Cleanup(srv.Close)
	return New(srv.URL, "home.arpa", "env:LABDNS_TEST_TECH_TOKEN")
}

func TestDetectValidateCapabilities(t *testing.T) {
	t.Setenv("LABDNS_TEST_TECH_TOKEN", "tok123")
	m := &mockServer{token: "tok123"}
	p := newMock(t, m)
	ctx := context.Background()
	inst, e := p.Detect(ctx)
	if e != nil || len(inst) != 1 {
		t.Fatalf("detect=%#v err=%v", inst, e)
	}
	if e := p.Validate(ctx, inst[0], ""); e != nil {
		t.Fatal(e)
	}
	caps, e := p.Capabilities(ctx, inst[0])
	if e != nil || !caps.SupportsA || !caps.SupportsAAAA || !caps.SupportsCNAME || !caps.SupportsPTR || !caps.SupportsSRV || !caps.SupportsTXT || !caps.SupportsZones {
		t.Fatalf("caps=%#v err=%v", caps, e)
	}
}

func TestListConvertsAllTypes(t *testing.T) {
	t.Setenv("LABDNS_TEST_TECH_TOKEN", "tok123")
	m := &mockServer{token: "tok123", records: []storedRecord{
		{Name: "a.home.arpa", Type: "A", TTL: 300, Value: "10.0.0.20"},
		{Name: "a.home.arpa", Type: "AAAA", TTL: 300, Value: "fd00::20"},
		{Name: "alias.home.arpa", Type: "CNAME", TTL: 300, Value: "a.home.arpa"},
		{Name: "20.0.0.10.in-addr.arpa", Type: "PTR", TTL: 300, Value: "a.home.arpa"},
		{Name: "_a._tcp.home.arpa", Type: "SRV", TTL: 300, Value: "0 5 8080 a.home.arpa"},
		{Name: "a.home.arpa", Type: "TXT", TTL: 300, Value: "managed-by=labdns"},
	}}
	p := newMock(t, m)
	recs, e := p.ListRecords(context.Background(), "home.arpa")
	if e != nil || len(recs) != 6 {
		t.Fatalf("list=%#v err=%v", recs, e)
	}
	got := map[string]string{}
	for _, r := range recs {
		got[string(r.Type)+" "+r.Name] = r.Value
		if r.TTL != 300*time.Second {
			t.Fatalf("ttl=%v want 300s", r.TTL)
		}
	}
	want := map[string]string{
		"A a.home.arpa":              "10.0.0.20",
		"AAAA a.home.arpa":           "fd00::20",
		"CNAME alias.home.arpa":      "a.home.arpa",
		"PTR 20.0.0.10.in-addr.arpa": "a.home.arpa",
		"SRV _a._tcp.home.arpa":      "0 5 8080 a.home.arpa",
		"TXT a.home.arpa":            "managed-by=labdns",
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("got[%q]=%q want %q (all=%#v)", k, got[k], v, got)
		}
	}
}

func TestApplyAndRollback(t *testing.T) {
	t.Setenv("LABDNS_TEST_TECH_TOKEN", "tok123")
	m := &mockServer{token: "tok123"}
	p := newMock(t, m)
	ctx := context.Background()
	create := dns.Change{Type: dns.ChangeCreate, Record: dns.DNSRecord{Zone: "home.arpa", Name: "svc.home.arpa", Type: dns.RecordSRV, Value: "0 0 443 svc.home.arpa", TTL: 5 * time.Minute}}
	applied, e := p.Apply(ctx, []dns.Change{create})
	if e != nil {
		t.Fatal(e)
	}
	checks, e := p.Verify(ctx, []dns.DesiredRecord{{Name: "svc.home.arpa", Type: dns.RecordSRV, Value: "0 0 443 svc.home.arpa"}})
	if e != nil || len(checks) != 1 || checks[0].Status != dns.CheckPass {
		t.Fatalf("verify=%#v err=%v", checks, e)
	}
	if e := p.Rollback(ctx, applied); e != nil {
		t.Fatal(e)
	}
	recs, _ := p.ListRecords(ctx, "home.arpa")
	if len(recs) != 0 {
		t.Fatalf("records remain after rollback: %#v", recs)
	}
}

func TestPTRUsesRecordZoneNotConfiguredZone(t *testing.T) {
	t.Setenv("LABDNS_TEST_TECH_TOKEN", "tok123")
	m := &mockServer{token: "tok123"}
	p := newMock(t, m)
	ctx := context.Background()
	ptr := dns.Change{Type: dns.ChangeCreate, Record: dns.DNSRecord{Zone: "in-addr.arpa", Name: "20.0.0.10.in-addr.arpa", Type: dns.RecordPTR, Value: "svc.home.arpa", TTL: 5 * time.Minute}}
	if _, e := p.Apply(ctx, []dns.Change{ptr}); e != nil {
		t.Fatal(e)
	}
	if m.lastAddZone != "in-addr.arpa" {
		t.Fatalf("PTR added to zone %q, want in-addr.arpa (provider zone is home.arpa)", m.lastAddZone)
	}
	checks, e := p.Verify(ctx, []dns.DesiredRecord{{Zone: "in-addr.arpa", Name: "20.0.0.10.in-addr.arpa", Type: dns.RecordPTR, Value: "svc.home.arpa"}})
	if e != nil || len(checks) != 1 || checks[0].Status != dns.CheckPass {
		t.Fatalf("verify PTR=%#v err=%v", checks, e)
	}
}

func TestServerErrorAndAuth(t *testing.T) {
	t.Setenv("LABDNS_TEST_TECH_TOKEN", "tok123")
	p := newMock(t, &mockServer{token: "tok123", errorMode: true})
	if _, e := p.ListRecords(context.Background(), "home.arpa"); e == nil || !strings.Contains(e.Error(), "boom") {
		t.Fatalf("want boom error, got %v", e)
	}
	p2 := newMock(t, &mockServer{unauthorized: true})
	if _, e := p2.Detect(context.Background()); e == nil || !strings.Contains(e.Error(), fmt.Sprint("authentication")) {
		t.Fatalf("want authentication error, got %v", e)
	}
}
