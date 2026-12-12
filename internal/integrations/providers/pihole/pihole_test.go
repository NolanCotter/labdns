package pihole

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NolanCotter/labdns/internal/dns"
)

func TestListAndApply(t *testing.T) {
	var calls []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.RawQuery)
		if r.URL.Query().Get("customdns") == "" {
			_, _ = w.Write([]byte(`{"data":[["10.0.0.20","jellyfin.home.arpa"]]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer s.Close()
	p := New(s.URL, "")
	records, e := p.ListRecords(context.Background(), "home.arpa")
	if e != nil || len(records) != 1 || records[0].Value != "10.0.0.20" {
		t.Fatalf("records=%#v err=%v", records, e)
	}
	_, e = p.Apply(context.Background(), []dns.Change{{Type: dns.ChangeCreate, Record: dns.DNSRecord{Name: "sonarr.home.arpa", Value: "10.0.0.20", Type: dns.RecordA, TTL: time.Minute}}})
	if e != nil || len(calls) < 2 {
		t.Fatalf("apply failed: %v %#v", e, calls)
	}
}

type mockState struct {
	records map[string]string // name -> ip
	reject  bool
}

func (m *mockState) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		switch q.Get("customdns") {
		case "":
			data := [][]string{}
			for name, ip := range m.records {
				data = append(data, []string{ip, name})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
		case "add", "delete":
			if m.reject {
				_, _ = w.Write([]byte(`{"success":false}`))
				return
			}
			if q.Get("customdns") == "add" {
				m.records[q.Get("domain")] = q.Get("ip")
			} else {
				delete(m.records, q.Get("domain"))
			}
			_, _ = w.Write([]byte(`{"success":true}`))
		default:
			http.NotFound(w, r)
		}
	})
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
