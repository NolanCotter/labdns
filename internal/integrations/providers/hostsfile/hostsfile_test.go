package hostsfile

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NolanCotter/labdns/internal/dns"
)

const fixture = `# lab hosts
127.0.0.1 localhost
10.0.0.20 jellyfin.home.arpa # labdns:managed svc1
10.0.0.30 multi.home.arpa other.home.arpa
192.168.1.5 printer.home.arpa
notanip bogus.home.arpa
`

func newProvider(t *testing.T) (*Provider, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hosts")
	if e := os.WriteFile(path, []byte(fixture), 0644); e != nil {
		t.Fatal(e)
	}
	return New(path), path
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func TestListRecords(t *testing.T) {
	p, _ := newProvider(t)
	ctx := context.Background()
	inst, e := p.Detect(ctx)
	if e != nil || len(inst) != 1 {
		t.Fatalf("detect=%#v err=%v", inst, e)
	}
	if e := p.Validate(ctx, inst[0], ""); e != nil {
		t.Fatal(e)
	}
	caps, _ := p.Capabilities(ctx, inst[0])
	if !caps.SupportsA || !caps.SupportsAAAA || caps.SupportsTXT {
		t.Fatalf("caps=%#v", caps)
	}
	recs, e := p.ListRecords(ctx, "home.arpa")
	if e != nil {
		t.Fatal(e)
	}
	byName := map[string]dns.DNSRecord{}
	for _, r := range recs {
		byName[r.Name] = r
	}
	jelly, ok := byName["jellyfin.home.arpa"]
	if !ok || !jelly.Managed || jelly.SourceID != "svc1" || jelly.Value != "10.0.0.20" {
		t.Fatalf("jellyfin=%#v ok=%v", jelly, ok)
	}
	if byName["printer.home.arpa"].Managed {
		t.Fatal("printer must be unmanaged")
	}
	if _, ok := byName["localhost"]; ok {
		t.Fatal("localhost is outside home.arpa zone and must be filtered")
	}
	if len(recs) != 4 {
		t.Fatalf("want 4 home.arpa records (jellyfin, multi, other, printer), got %#v", recs)
	}
	if _, ok := byName["bogus.home.arpa"]; ok {
		t.Fatal("line with a non-IP first field must not become a record")
	}
}

func TestApplyPreservesUnmanagedAndMultiNameLines(t *testing.T) {
	p, path := newProvider(t)
	ctx := context.Background()
	prev := dns.DNSRecord{Name: "jellyfin.home.arpa", Type: dns.RecordA, Value: "10.0.0.20", SourceID: "svc1", Managed: true}
	prevMulti := dns.DNSRecord{Name: "multi.home.arpa", Type: dns.RecordA, Value: "10.0.0.30"}
	changes := []dns.Change{
		{Type: dns.ChangeCreate, Record: dns.DNSRecord{Name: "sonarr.home.arpa", Type: dns.RecordA, Value: "10.0.0.21", SourceID: "svc2", TTL: time.Minute}},
		{Type: dns.ChangeUpdate, Record: dns.DNSRecord{Name: "jellyfin.home.arpa", Type: dns.RecordA, Value: "10.0.0.22", SourceID: "svc1"}, Previous: &prev},
		{Type: dns.ChangeDelete, Record: prevMulti, Previous: &prevMulti},
	}
	applied, e := p.Apply(ctx, changes)
	if e != nil {
		t.Fatal(e)
	}
	content := read(t, path)
	for _, want := range []string{
		"# lab hosts",
		"127.0.0.1 localhost",
		"192.168.1.5 printer.home.arpa",
		"sonarr.home.arpa",
		"10.0.0.22 jellyfin.home.arpa",
		"other.home.arpa", // sibling name on the deleted record's line survives
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("hosts file missing %q:\n%s", want, content)
		}
	}
	if strings.Contains(content, "multi.home.arpa") || strings.Contains(content, "10.0.0.20 jellyfin") {
		t.Fatalf("stale entries remain:\n%s", content)
	}
	checks, e := p.Verify(ctx, []dns.DesiredRecord{{Name: "sonarr.home.arpa", Type: dns.RecordA, Value: "10.0.0.21"}})
	if e != nil || len(checks) != 1 || checks[0].Status != dns.CheckPass {
		t.Fatalf("verify=%#v err=%v", checks, e)
	}
	// Rollback restores the pre-apply file semantics.
	if e := p.Rollback(ctx, applied); e != nil {
		t.Fatal(e)
	}
	content = read(t, path)
	for _, want := range []string{"10.0.0.20 jellyfin.home.arpa", "multi.home.arpa", "other.home.arpa"} {
		if !strings.Contains(content, want) {
			t.Fatalf("after rollback missing %q:\n%s", want, content)
		}
	}
	if strings.Contains(content, "sonarr.home.arpa") {
		t.Fatalf("sonarr remains after rollback:\n%s", content)
	}
}

func TestPlanRejectsUnsupportedAndMissingFile(t *testing.T) {
	p, _ := newProvider(t)
	if _, e := p.Plan(context.Background(), []dns.DesiredRecord{{Name: "x.home.arpa", Type: dns.RecordTXT, Value: "v"}}, nil); e == nil || !strings.Contains(e.Error(), "TXT") {
		t.Fatalf("want TXT rejection, got %v", e)
	}
	missing := New(filepath.Join(t.TempDir(), "does-not-exist"))
	if _, e := missing.Detect(context.Background()); e == nil {
		t.Fatal("expected error for missing hosts file")
	}
}
