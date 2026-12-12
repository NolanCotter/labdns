package rfc2136

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/NolanCotter/labdns/internal/dns"
	mdns "github.com/miekg/dns"
)

func reply(req *mdns.Msg, rcode int) *mdns.Msg {
	m := new(mdns.Msg)
	m.SetReply(req)
	m.Rcode = rcode
	return m
}

func TestListRecordsFromAXFR(t *testing.T) {
	p := New("127.0.0.1:53", "home.arpa", "", "", "")
	p.TransferFn = func(m *mdns.Msg, server string) (chan *mdns.Envelope, error) {
		if got := m.Question[0].Name; got != "home.arpa." {
			t.Errorf("AXFR question=%q want home.arpa.", got)
		}
		ch := make(chan *mdns.Envelope, 1)
		hdr := func(name string, typ uint16) mdns.RR_Header {
			return mdns.RR_Header{Name: name, Rrtype: typ, Class: mdns.ClassINET, Ttl: 300}
		}
		ch <- &mdns.Envelope{RR: []mdns.RR{
			&mdns.SOA{Hdr: hdr("home.arpa.", mdns.TypeSOA), Ns: "ns1.home.arpa.", Mbox: "hostmaster.home.arpa.", Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minttl: 60},
			&mdns.A{Hdr: hdr("a.home.arpa.", mdns.TypeA), A: net.ParseIP("10.0.0.20")},
			&mdns.AAAA{Hdr: hdr("a.home.arpa.", mdns.TypeAAAA), AAAA: net.ParseIP("fd00::20")},
			&mdns.CNAME{Hdr: hdr("alias.home.arpa.", mdns.TypeCNAME), Target: "a.home.arpa."},
			&mdns.PTR{Hdr: hdr("20.0.0.10.in-addr.arpa.", mdns.TypePTR), Ptr: "a.home.arpa."},
			&mdns.SRV{Hdr: hdr("_a._tcp.home.arpa.", mdns.TypeSRV), Priority: 0, Weight: 5, Port: 8080, Target: "a.home.arpa."},
			&mdns.TXT{Hdr: hdr("a.home.arpa.", mdns.TypeTXT), Txt: []string{"managed-by=labdns"}},
		}}
		close(ch)
		return ch, nil
	}
	recs, e := p.ListRecords(context.Background(), "home.arpa")
	if e != nil || len(recs) != 6 {
		t.Fatalf("list=%#v err=%v", recs, e)
	}
	got := map[string]string{}
	for _, r := range recs {
		got[string(r.Type)+" "+r.Name] = r.Value
	}
	for k, v := range map[string]string{
		"A a.home.arpa":              "10.0.0.20",
		"AAAA a.home.arpa":           "fd00::20",
		"CNAME alias.home.arpa":      "a.home.arpa",
		"PTR 20.0.0.10.in-addr.arpa": "a.home.arpa",
		"SRV _a._tcp.home.arpa":      "0 5 8080 a.home.arpa",
		"TXT a.home.arpa":            "managed-by=labdns",
	} {
		if got[k] != v {
			t.Fatalf("got[%q]=%q want %q (all=%#v)", k, got[k], v, got)
		}
	}
}

func TestApplyCapturesUpdateMessagesAndRollback(t *testing.T) {
	p := New("127.0.0.1:53", "home.arpa", "", "", "")
	var sent []*mdns.Msg
	p.ExchangeFn = func(m *mdns.Msg, server string) (*mdns.Msg, error) {
		sent = append(sent, m)
		return reply(m, mdns.RcodeSuccess), nil
	}
	ctx := context.Background()
	create := dns.Change{Type: dns.ChangeCreate, Record: dns.DNSRecord{Zone: "home.arpa", Name: "svc.home.arpa", Type: dns.RecordA, Value: "10.0.0.30", TTL: 300 * time.Second}}
	applied, e := p.Apply(ctx, []dns.Change{create})
	if e != nil || len(applied) != 1 || len(sent) != 1 {
		t.Fatalf("applied=%#v sent=%d err=%v", applied, len(sent), e)
	}
	m := sent[0]
	if m.Opcode != mdns.OpcodeUpdate || m.Question[0].Name != "home.arpa." {
		t.Fatalf("update header wrong: opcode=%d zone=%q", m.Opcode, m.Question[0].Name)
	}
	if len(m.Ns) != 1 || !strings.Contains(m.Ns[0].String(), "10.0.0.30") {
		t.Fatalf("insert section wrong: %#v", m.Ns)
	}
	if e := p.Rollback(ctx, applied); e != nil {
		t.Fatal(e)
	}
	if len(sent) != 2 {
		t.Fatalf("rollback did not send an update, sent=%d", len(sent))
	}
	// miekg Remove() marks the RR with ClassNONE and TTL 0.
	if len(sent[1].Ns) != 1 || sent[1].Ns[0].Header().Class != mdns.ClassNONE {
		t.Fatalf("rollback section wrong: %#v", sent[1].Ns)
	}
	// Update = remove old + insert new in one message.
	old := dns.DNSRecord{Zone: "home.arpa", Name: "svc.home.arpa", Type: dns.RecordA, Value: "10.0.0.30", TTL: 300 * time.Second}
	upd := dns.Change{Type: dns.ChangeUpdate, Record: dns.DNSRecord{Zone: "home.arpa", Name: "svc.home.arpa", Type: dns.RecordA, Value: "10.0.0.31"}, Previous: &old}
	if _, e := p.Apply(ctx, []dns.Change{upd}); e != nil {
		t.Fatal(e)
	}
	last := sent[len(sent)-1]
	if len(last.Ns) != 2 {
		t.Fatalf("update should remove+insert, Ns=%#v", last.Ns)
	}
}

func TestInvalidValuesRejected(t *testing.T) {
	p := New("127.0.0.1:53", "home.arpa", "", "", "")
	p.ExchangeFn = func(m *mdns.Msg, server string) (*mdns.Msg, error) {
		return reply(m, mdns.RcodeSuccess), nil
	}
	ctx := context.Background()
	for _, r := range []dns.DNSRecord{
		{Zone: "home.arpa", Name: "x.home.arpa", Type: dns.RecordA, Value: "fd00::1"},
		{Zone: "home.arpa", Name: "x.home.arpa", Type: dns.RecordAAAA, Value: "10.0.0.1"},
		{Zone: "home.arpa", Name: "_x._tcp.home.arpa", Type: dns.RecordSRV, Value: "not-a-srv"},
		{Zone: "home.arpa", Name: "_x._tcp.home.arpa", Type: dns.RecordSRV, Value: "a b c target.home.arpa"},
		{Zone: "home.arpa", Name: "_x._tcp.home.arpa", Type: dns.RecordSRV, Value: "0 0 70000 target.home.arpa"},
		{Zone: "home.arpa", Name: "_x._tcp.home.arpa", Type: dns.RecordSRV, Value: "-1 0 80 target.home.arpa"},
	} {
		_, e := p.Apply(ctx, []dns.Change{{Type: dns.ChangeCreate, Record: r}})
		if e == nil {
			t.Fatalf("expected error for %#v", r)
		}
	}
}

func TestProbeRcodes(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		rcode int
		ok    bool
	}{
		{mdns.RcodeSuccess, true},
		{mdns.RcodeNameError, true},
		{mdns.RcodeServerFailure, false},
	} {
		p := New("127.0.0.1:53", "home.arpa", "", "", "")
		p.ExchangeFn = func(m *mdns.Msg, server string) (*mdns.Msg, error) {
			return reply(m, tc.rcode), nil
		}
		e := p.probe(ctx)
		if tc.ok && e != nil {
			t.Fatalf("rcode %d: unexpected error %v", tc.rcode, e)
		}
		if !tc.ok && e == nil {
			t.Fatalf("rcode %d: expected error", tc.rcode)
		}
	}
	p := New("127.0.0.1:53", "home.arpa", "", "", "")
	p.ExchangeFn = func(m *mdns.Msg, server string) (*mdns.Msg, error) {
		return nil, fmt.Errorf("dial failed")
	}
	if e := p.probe(ctx); e == nil {
		t.Fatal("expected transport error")
	}
	caps, _ := p.Capabilities(ctx, dns.ProviderInstance{})
	if !caps.SupportsA || !caps.SupportsAAAA || !caps.SupportsPTR || !caps.SupportsSRV || !caps.SupportsTXT || !caps.SupportsAtomicEdit {
		t.Fatalf("caps=%#v", caps)
	}
}
