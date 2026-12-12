package verification

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/NolanCotter/labdns/internal/dns"
	mdns "github.com/miekg/dns"
)

func dnsServer(t *testing.T, handler mdns.HandlerFunc) string {
	t.Helper()
	pc, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	srv := &mdns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestDirectPassAndFail(t *testing.T) {
	addr := dnsServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if q.Name == "app.home.arpa." && q.Qtype == mdns.TypeA {
			m.Answer = append(m.Answer, &mdns.A{Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("10.0.0.5")})
		}
		if q.Name == "prefix.home.arpa." && q.Qtype == mdns.TypeA {
			m.Answer = append(m.Answer, &mdns.A{Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("10.0.0.55")})
		}
		_ = w.WriteMsg(m)
	})
	desired := []dns.DesiredRecord{
		{Name: "app.home.arpa", Type: dns.RecordA, Value: "10.0.0.5"},
		{Name: "missing.home.arpa", Type: dns.RecordA, Value: "10.0.0.6"},
		// Answer is 10.0.0.55: substring matching would falsely pass
		// the desired prefix 10.0.0.5.
		{Name: "prefix.home.arpa", Type: dns.RecordA, Value: "10.0.0.5"},
	}
	got := Direct(context.Background(), addr, desired, time.Second)
	if len(got) != 3 || got[0].Status != dns.CheckPass || got[1].Status != dns.CheckFail || got[2].Status != dns.CheckFail {
		t.Fatalf("results=%#v", got)
	}
	if got[0].Duration <= 0 {
		t.Fatal("duration not recorded")
	}
}

type fakeResolver struct {
	ips    []net.IP
	target string
	err    error
}

func (f fakeResolver) LookupIP(context.Context, string, string) ([]net.IP, error) {
	return f.ips, f.err
}
func (f fakeResolver) LookupCNAME(context.Context, string) (string, error) { return f.target, f.err }
func (f fakeResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, f.err
}
func (f fakeResolver) LookupTXT(context.Context, string) ([]string, error) { return nil, f.err }
func (f fakeResolver) LookupNS(context.Context, string) ([]*net.NS, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []*net.NS{{Host: "ns1.home.arpa."}}, nil
}

func TestSystemResolverPassAndWarn(t *testing.T) {
	old := stdResolver
	defer func() { stdResolver = old }()
	stdResolver = fakeResolver{ips: []net.IP{net.ParseIP("10.0.0.5")}, target: "app.home.arpa."}
	desired := []dns.DesiredRecord{
		{Name: "app.home.arpa", Type: dns.RecordA, Value: "10.0.0.5"},
		{Name: "other.home.arpa", Type: dns.RecordA, Value: "10.0.0.9"},
		{Name: "www.home.arpa", Type: dns.RecordCNAME, Value: "app.home.arpa"},
		{Name: "20.0.0.10.in-addr.arpa", Type: dns.RecordPTR, Value: "app.home.arpa"},
	}
	got := System(context.Background(), desired, time.Second)
	if len(got) != 4 {
		t.Fatalf("results=%#v", got)
	}
	// System diagnostics warn on divergence; they never fail (a fail
	// would roll back a direct-verified apply in transaction.Apply).
	for i, g := range got {
		if g.Status == dns.CheckFail {
			t.Fatalf("result[%d] must never fail: %#v", i, g)
		}
	}
	if got[0].Status != dns.CheckPass || got[2].Status != dns.CheckPass {
		t.Fatalf("expected passes: %#v", got)
	}
	if got[1].Status != dns.CheckWarn || got[3].Status != dns.CheckWarn {
		t.Fatalf("expected warns: %#v", got)
	}
	if e := ProbeSystem(context.Background(), "home.arpa", time.Second); e != nil {
		t.Fatalf("probe: %v", e)
	}
}

func TestDirectWithoutServerWarns(t *testing.T) {
	got := Direct(context.Background(), "", []dns.DesiredRecord{{Name: "a", Type: dns.RecordA, Value: "10.0.0.1"}}, time.Second)
	if len(got) != 1 || got[0].Status != dns.CheckWarn || got[0].Severity != dns.SeverityWarning {
		t.Fatalf("results=%#v", got)
	}
}

func TestDirectHandlesQueryErrors(t *testing.T) {
	got := Direct(context.Background(), "127.0.0.1:1", []dns.DesiredRecord{{Name: "a", Type: dns.RecordA, Value: "10.0.0.1"}}, 50*time.Millisecond)
	if len(got) != 1 || got[0].Status != dns.CheckFail {
		t.Fatalf("results=%#v", got)
	}
}

func TestAnswerMatchesExactValues(t *testing.T) {
	hdr := func(typ uint16) mdns.RR_Header {
		return mdns.RR_Header{Name: "x.home.arpa.", Rrtype: typ, Class: mdns.ClassINET, Ttl: 60}
	}
	cases := []struct {
		rr   mdns.RR
		want dns.DesiredRecord
		ok   bool
	}{
		{&mdns.A{Hdr: hdr(mdns.TypeA), A: net.ParseIP("10.0.0.55")}, dns.DesiredRecord{Type: dns.RecordA, Value: "10.0.0.5"}, false},
		{&mdns.A{Hdr: hdr(mdns.TypeA), A: net.ParseIP("10.0.0.5")}, dns.DesiredRecord{Type: dns.RecordA, Value: "10.0.0.5"}, true},
		{&mdns.CNAME{Hdr: hdr(mdns.TypeCNAME), Target: "App.Home.Arpa."}, dns.DesiredRecord{Type: dns.RecordCNAME, Value: "app.home.arpa"}, true},
		{&mdns.PTR{Hdr: hdr(mdns.TypePTR), Ptr: "app.home.arpa."}, dns.DesiredRecord{Type: dns.RecordPTR, Value: "other.home.arpa"}, false},
		{&mdns.SRV{Hdr: hdr(mdns.TypeSRV), Priority: 0, Weight: 5, Port: 8080, Target: "app.home.arpa."}, dns.DesiredRecord{Type: dns.RecordSRV, Value: "0 5 8080 app.home.arpa"}, true},
		{&mdns.SRV{Hdr: hdr(mdns.TypeSRV), Priority: 0, Weight: 5, Port: 8080, Target: "app.home.arpa."}, dns.DesiredRecord{Type: dns.RecordSRV, Value: "0 5 8080 other.home.arpa"}, false},
		{&mdns.TXT{Hdr: hdr(mdns.TypeTXT), Txt: []string{"managed-by=labdns"}}, dns.DesiredRecord{Type: dns.RecordTXT, Value: "managed-by=labdns"}, true},
		{&mdns.TXT{Hdr: hdr(mdns.TypeTXT), Txt: []string{"managed-by=labdns"}}, dns.DesiredRecord{Type: dns.RecordTXT, Value: "managed"}, false},
		{&mdns.A{Hdr: hdr(mdns.TypeA), A: net.ParseIP("10.0.0.5")}, dns.DesiredRecord{Type: dns.RecordAAAA, Value: "10.0.0.5"}, false},
	}
	for i, tc := range cases {
		if got := answerMatches(tc.rr, tc.want); got != tc.ok {
			t.Fatalf("case %d: answerMatches(%v, %#v)=%v want %v", i, tc.rr, tc.want, got, tc.ok)
		}
	}
}

func TestTypeCode(t *testing.T) {
	cases := map[dns.RecordType]uint16{
		dns.RecordA:     mdns.TypeA,
		dns.RecordAAAA:  mdns.TypeAAAA,
		dns.RecordCNAME: mdns.TypeCNAME,
		dns.RecordPTR:   mdns.TypePTR,
		dns.RecordSRV:   mdns.TypeSRV,
		dns.RecordTXT:   mdns.TypeTXT,
	}
	for typ, want := range cases {
		if got := typeCode(typ); got != want {
			t.Fatalf("typeCode(%s) = %d, want %d", typ, got, want)
		}
	}
}

func TestProbe(t *testing.T) {
	addr := dnsServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})
	if e := Probe(context.Background(), addr, time.Second); e != nil {
		t.Fatal(e)
	}
	if e := Probe(context.Background(), "", time.Second); e == nil {
		t.Fatal("expected error for empty server")
	}
	if e := Probe(context.Background(), "127.0.0.1:1", 50*time.Millisecond); e == nil {
		t.Fatal("expected error for unreachable server")
	}
}
