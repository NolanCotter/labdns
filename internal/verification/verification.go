package verification

import (
	"context"
	"fmt"
	"github.com/NolanCotter/labdns/internal/dns"
	"github.com/google/uuid"
	mdns "github.com/miekg/dns"
	"strings"
	"time"
)

func Direct(ctx context.Context, server string, desired []dns.DesiredRecord, timeout time.Duration) []dns.CheckResult {
	out := make([]dns.CheckResult, 0, len(desired))
	for _, d := range desired {
		start := time.Now()
		r := dns.CheckResult{ID: uuid.NewString(), Name: d.Name, Target: d.Value, Status: dns.CheckFail, Severity: dns.SeverityCritical, Duration: 0}
		if server == "" {
			r.Status = dns.CheckWarn
			r.Severity = dns.SeverityWarning
			r.Evidence = "direct DNS server is not configured"
			out = append(out, r)
			continue
		}
		q := new(mdns.Msg)
		q.SetQuestion(mdns.Fqdn(d.Name), typeCode(d.Type))
		client := mdns.Client{Timeout: timeout}
		resp, _, e := client.ExchangeContext(ctx, q, server)
		r.Duration = time.Since(start)
		if e != nil {
			r.Evidence = "DNS query failed: " + e.Error()
			out = append(out, r)
			continue
		}
		if resp.Rcode != mdns.RcodeSuccess {
			r.Evidence = fmt.Sprintf("DNS response code %s", mdns.RcodeToString[resp.Rcode])
			out = append(out, r)
			continue
		}
		for _, a := range resp.Answer {
			if answerMatches(a, d) {
				r.Status = dns.CheckPass
				r.Evidence = "direct DNS server returned expected answer"
				break
			}
		}
		if r.Status != dns.CheckPass {
			r.Evidence = "direct DNS server did not return expected answer"
		}
		out = append(out, r)
	}
	return out
}

// answerMatches reports whether a single answer RR carries exactly the
// desired value. Substring matching must not be used: an answer of
// 10.0.0.20 would otherwise "verify" a desired value of 10.0.0.2.
func answerMatches(rr mdns.RR, d dns.DesiredRecord) bool {
	trim := func(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }
	switch v := rr.(type) {
	case *mdns.A:
		return d.Type == dns.RecordA && v.A.String() == d.Value
	case *mdns.AAAA:
		return d.Type == dns.RecordAAAA && v.AAAA.String() == d.Value
	case *mdns.CNAME:
		return d.Type == dns.RecordCNAME && trim(v.Target) == trim(d.Value)
	case *mdns.PTR:
		return d.Type == dns.RecordPTR && trim(v.Ptr) == trim(d.Value)
	case *mdns.SRV:
		if d.Type != dns.RecordSRV {
			return false
		}
		want := fmt.Sprintf("%d %d %d %s", v.Priority, v.Weight, v.Port, trim(v.Target))
		got := strings.Join(strings.Fields(d.Value), " ")
		if f := strings.Fields(got); len(f) == 4 {
			got = strings.Join([]string{f[0], f[1], f[2], trim(f[3])}, " ")
		}
		return got == want
	case *mdns.TXT:
		if d.Type != dns.RecordTXT {
			return false
		}
		// TXT records may be split into character-strings; providers in
		// this codebase join them with a single space.
		return strings.Join(v.Txt, " ") == d.Value
	}
	return false
}
func typeCode(t dns.RecordType) uint16 {
	switch t {
	case dns.RecordAAAA:
		return mdns.TypeAAAA
	case dns.RecordCNAME:
		return mdns.TypeCNAME
	case dns.RecordPTR:
		return mdns.TypePTR
	case dns.RecordSRV:
		return mdns.TypeSRV
	case dns.RecordTXT:
		return mdns.TypeTXT
	default:
		return mdns.TypeA
	}
}

// Probe checks that a DNS server is reachable and answers a simple query.
func Probe(ctx context.Context, server string, timeout time.Duration) error {
	if server == "" {
		return fmt.Errorf("DNS server is not configured")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	q := new(mdns.Msg)
	q.SetQuestion(".", mdns.TypeNS)
	client := mdns.Client{Timeout: timeout}
	_, _, e := client.ExchangeContext(ctx, q, server)
	if e != nil {
		return fmt.Errorf("DNS server %s: %w", server, e)
	}
	return nil
}
