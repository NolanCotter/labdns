package app

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NolanCotter/labdns/internal/config"
	"github.com/NolanCotter/labdns/internal/dns"
	"github.com/NolanCotter/labdns/internal/records"
	"github.com/NolanCotter/labdns/internal/state"
)

type fakeProvider struct {
	records     map[string]dns.DNSRecord // name|type -> record
	caps        dns.Capabilities
	detectErr   error
	emptyDetect bool
}

func fakeKey(name string, t dns.RecordType) string { return name + "|" + string(t) }
func newFake() *fakeProvider {
	return &fakeProvider{records: map[string]dns.DNSRecord{}, caps: dns.Capabilities{SupportsA: true, SupportsAAAA: true, SupportsCNAME: true, SupportsPTR: true, SupportsSRV: true, SupportsTXT: true}}
}
func (f *fakeProvider) ID() string          { return "fake" }
func (f *fakeProvider) DisplayName() string { return "Fake" }
func (f *fakeProvider) Detect(context.Context) ([]dns.ProviderInstance, error) {
	if f.detectErr != nil {
		return nil, f.detectErr
	}
	if f.emptyDetect {
		return nil, nil
	}
	return []dns.ProviderInstance{{ID: "fake", BaseURL: "http://fake"}}, nil
}
func (f *fakeProvider) Validate(context.Context, dns.ProviderInstance, dns.SecretRef) error {
	return nil
}
func (f *fakeProvider) Capabilities(context.Context, dns.ProviderInstance) (dns.Capabilities, error) {
	return f.caps, nil
}
func (f *fakeProvider) ListRecords(_ context.Context, zone string) ([]dns.DNSRecord, error) {
	out := []dns.DNSRecord{}
	for _, r := range f.records {
		if zone != "" && r.Zone != "" && !strings.EqualFold(r.Zone, zone) {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}
func (f *fakeProvider) Plan(ctx context.Context, d []dns.DesiredRecord, e []dns.DNSRecord) ([]dns.Change, error) {
	return records.Plan(ctx, d, e)
}
func (f *fakeProvider) Apply(_ context.Context, changes []dns.Change) ([]dns.AppliedChange, error) {
	applied := []dns.AppliedChange{}
	for _, c := range changes {
		if c.Type == dns.ChangeNoChange {
			continue
		}
		if c.Type == dns.ChangeConflict || c.Type == dns.ChangeBlocked {
			return applied, fmt.Errorf("cannot apply blocked plan: %s", c.Reason)
		}
		switch c.Type {
		case dns.ChangeCreate, dns.ChangeUpdate:
			f.records[fakeKey(c.Record.Name, c.Record.Type)] = c.Record
		case dns.ChangeDelete:
			delete(f.records, fakeKey(c.Record.Name, c.Record.Type))
		}
		applied = append(applied, dns.AppliedChange{Change: c, AppliedAt: time.Now().UTC()})
	}
	return applied, nil
}
func (f *fakeProvider) Verify(_ context.Context, desired []dns.DesiredRecord) ([]dns.CheckResult, error) {
	out := []dns.CheckResult{}
	for _, d := range desired {
		st := dns.CheckFail
		if r, ok := f.records[fakeKey(d.Name, d.Type)]; ok && r.Value == d.Value {
			st = dns.CheckPass
		}
		out = append(out, dns.CheckResult{Name: d.Name, Status: st})
	}
	return out, nil
}
func (f *fakeProvider) Rollback(_ context.Context, changes []dns.AppliedChange) error {
	for i := len(changes) - 1; i >= 0; i-- {
		c := changes[i].Change
		switch c.Type {
		case dns.ChangeCreate:
			delete(f.records, fakeKey(c.Record.Name, c.Record.Type))
		case dns.ChangeDelete, dns.ChangeUpdate:
			if c.Previous != nil {
				f.records[fakeKey(c.Previous.Name, c.Previous.Type)] = *c.Previous
			}
		}
	}
	return nil
}

func newTestApp(t *testing.T, fake *fakeProvider) *App {
	t.Helper()
	cfg := config.Default()
	cfg.Installation.DataDirectory = t.TempDir()
	cfg.Discovery.Docker.Enabled = false
	cfg.Verification.DirectDNSServer = ""
	cfg.Verification.SystemResolver = false
	store, e := state.Open(cfg.Installation.DataDirectory)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { store.Close() })
	return &App{Config: cfg, Store: store, Provider: fake}
}

func webService() dns.Service {
	return dns.Service{
		ID: "svc1", Name: "Web", Source: dns.SourceDocker, HostID: "docker-host",
		IPv4Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.20")},
		IPv6Addresses: []netip.Addr{netip.MustParseAddr("fd00::20")},
		Ports:         []dns.ServicePort{{Port: 18080, Protocol: "tcp", Published: true}},
		Labels:        map[string]string{},
	}
}

func TestDesiredAdvancedRecords(t *testing.T) {
	a := newTestApp(t, newFake())
	a.Config.Domain.CreateIPv6 = true
	a.Config.Domain.CreatePTR = true
	a.Config.Domain.PTRZone = "in-addr.arpa"
	a.Config.Domain.CreateSRV = true
	a.Config.Domain.CreateTXT = true
	a.DiscoverOverride = func(context.Context) ([]dns.Service, error) {
		containerOnly := webService()
		containerOnly.ID = "svc2"
		containerOnly.Name = "internal"
		containerOnly.Metadata = map[string]string{"address_class": "container-only"}
		noAddr := webService()
		noAddr.ID = "svc3"
		noAddr.Name = "empty"
		noAddr.IPv4Addresses = nil
		noAddr.IPv6Addresses = nil
		return []dns.Service{webService(), containerOnly, noAddr}, nil
	}
	plan, e := a.CreatePlan(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	got := map[string]dns.DesiredRecord{}
	for _, d := range plan.Desired {
		got[string(d.Type)+" "+d.Name] = d
	}
	want := map[string]string{
		"A web.home.arpa":            "10.0.0.20",
		"AAAA web.home.arpa":         "fd00::20",
		"TXT web.home.arpa":          "managed-by=labdns service=web.home.arpa source=docker",
		"SRV _web._tcp.home.arpa":    "0 0 18080 web.home.arpa",
		"PTR 20.0.0.10.in-addr.arpa": "web.home.arpa",
		// IPv6 PTR lands in ip6.arpa even though ptr_zone is in-addr.arpa.
		"PTR " + "0.2" + strings.Repeat(".0", 28) + ".d.f.ip6.arpa": "web.home.arpa",
	}
	for k, v := range want {
		d, ok := got[k]
		if !ok || d.Value != v {
			t.Fatalf("desired[%q]=%#v ok=%v want value %q; all=%#v", k, d, ok, v, plan.Desired)
		}
	}
	if len(plan.Desired) != len(want) {
		t.Fatalf("unexpected desired set: %#v", plan.Desired)
	}
	if got["PTR 20.0.0.10.in-addr.arpa"].Zone != "in-addr.arpa" {
		t.Fatalf("ptr zone wrong: %#v", got["PTR 20.0.0.10.in-addr.arpa"])
	}
	if got["PTR "+"0.2"+strings.Repeat(".0", 28)+".d.f.ip6.arpa"].Zone != "ip6.arpa" {
		t.Fatalf("ipv6 ptr zone wrong: %#v", got["PTR "+"0.2"+strings.Repeat(".0", 28)+".d.f.ip6.arpa"])
	}
}

func TestDesiredMultiPortSRV(t *testing.T) {
	a := newTestApp(t, newFake())
	a.Config.Domain.CreateSRV = true
	svc := webService()
	svc.Ports = []dns.ServicePort{
		{Port: 8080, Protocol: "tcp", Published: true},
		{Port: 8443, Protocol: "tcp", Published: true},
		{Port: 8080, Protocol: "tcp", Published: true},
		{Port: 5353, Protocol: "udp", Published: true},
	}
	a.DiscoverOverride = func(context.Context) ([]dns.Service, error) {
		return []dns.Service{svc}, nil
	}
	plan, e := a.CreatePlan(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	srv := map[string]bool{}
	for _, d := range plan.Desired {
		if d.Type == dns.RecordSRV {
			srv[d.Name+" -> "+d.Value] = true
		}
	}
	want := map[string]bool{
		"_web._tcp.home.arpa -> 0 0 8080 web.home.arpa": true,
		"_web._tcp.home.arpa -> 0 0 8443 web.home.arpa": true,
		"_web._udp.home.arpa -> 0 0 5353 web.home.arpa": true,
	}
	if len(srv) != len(want) {
		t.Fatalf("srv set = %#v, want %#v", srv, want)
	}
	for k := range want {
		if !srv[k] {
			t.Fatalf("missing SRV %q in %#v", k, srv)
		}
	}
}

func TestDesiredCNAMEAliases(t *testing.T) {
	a := newTestApp(t, newFake())
	svc := webService()
	svc.Labels = map[string]string{"labdns.cname": "www, Blog!, web"}
	a.DiscoverOverride = func(context.Context) ([]dns.Service, error) {
		return []dns.Service{svc}, nil
	}
	// Disabled by default: no CNAME desired records.
	plan, e := a.CreatePlan(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	for _, d := range plan.Desired {
		if d.Type == dns.RecordCNAME {
			t.Fatalf("unexpected CNAME with create_cname disabled: %#v", d)
		}
	}
	a.Config.Domain.CreateCNAME = true
	plan, e = a.CreatePlan(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	got := map[string]string{}
	for _, d := range plan.Desired {
		if d.Type == dns.RecordCNAME {
			got[d.Name] = d.Value
		}
	}
	want := map[string]string{"www.home.arpa": "web.home.arpa", "blog.home.arpa": "web.home.arpa"}
	if len(got) != len(want) {
		t.Fatalf("cname set = %#v, want %#v; all=%#v", got, want, plan.Desired)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("cname[%q]=%q want %q", k, got[k], v)
		}
	}
}

func TestReverseNameV6(t *testing.T) {
	got := reverseName(netip.MustParseAddr("fd00::20"))
	want := "0.2" + strings.Repeat(".0", 28) + ".d.f.ip6.arpa"
	if got != want {
		t.Fatalf("reverseName=%q want %q", got, want)
	}
	if got4 := reverseName(netip.MustParseAddr("10.0.0.20")); got4 != "20.0.0.10.in-addr.arpa" {
		t.Fatalf("v4 reverse=%q", got4)
	}
}

func TestUnmanagedConflictThenAdopt(t *testing.T) {
	fake := newFake()
	fake.records[fakeKey("web.home.arpa", dns.RecordA)] = dns.DNSRecord{ProviderID: "fake", Zone: "home.arpa", Name: "web.home.arpa", Type: dns.RecordA, Value: "10.0.0.99"}
	a := newTestApp(t, fake)
	a.DiscoverOverride = func(context.Context) ([]dns.Service, error) { return []dns.Service{webService()}, nil }
	ctx := context.Background()
	plan, e := a.CreatePlan(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if len(plan.Changes) != 1 || plan.Changes[0].Type != dns.ChangeConflict {
		t.Fatalf("want conflict, got %#v", plan.Changes)
	}
	if _, e := a.Apply(ctx, plan); e == nil {
		t.Fatal("apply of blocked plan must fail")
	}
	if fake.records[fakeKey("web.home.arpa", dns.RecordA)].Value != "10.0.0.99" {
		t.Fatal("unmanaged record was overwritten")
	}
	rec, e := a.Adopt(ctx, "web.home.arpa", dns.RecordA, "svc1")
	if e != nil || !rec.Managed {
		t.Fatalf("adopt=%#v err=%v", rec, e)
	}
	plan, e = a.CreatePlan(ctx)
	if e != nil || len(plan.Changes) != 1 || plan.Changes[0].Type != dns.ChangeUpdate {
		t.Fatalf("after adopt want update, got %#v err=%v", plan.Changes, e)
	}
	if _, e := a.Apply(ctx, plan); e != nil {
		t.Fatal(e)
	}
	if got := fake.records[fakeKey("web.home.arpa", dns.RecordA)].Value; got != "10.0.0.20" {
		t.Fatalf("provider value=%q want 10.0.0.20", got)
	}
	ok, _ := a.Store.IsManaged("fake", "home.arpa", "web.home.arpa", "A")
	if !ok {
		t.Fatal("record not managed after apply")
	}
	if _, e := a.Adopt(ctx, "missing.home.arpa", dns.RecordA, "svc1"); e == nil {
		t.Fatal("adopting a missing record must fail")
	}
}

func TestApplyStaleAndPruneLifecycle(t *testing.T) {
	fake := newFake()
	a := newTestApp(t, fake)
	a.Config.Reconciliation.StaleGracePeriod = time.Hour
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	now := t0
	a.NowFunc = func() time.Time { return now }
	services := []dns.Service{webService()}
	a.DiscoverOverride = func(context.Context) ([]dns.Service, error) { return services, nil }
	ctx := context.Background()
	plan, e := a.CreatePlan(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := a.Apply(ctx, plan); e != nil {
		t.Fatal(e)
	}
	// Service disappears; an (empty) apply marks the managed record stale.
	services = nil
	plan, e = a.CreatePlan(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := a.Apply(ctx, plan); e != nil {
		t.Fatal(e)
	}
	stale, e := a.Stale(ctx, t0.Add(2*time.Hour))
	if e != nil || len(stale) != 1 {
		t.Fatalf("stale after grace=%#v err=%v", stale, e)
	}
	stale, _ = a.Stale(ctx, t0.Add(-time.Minute))
	if len(stale) != 0 {
		t.Fatalf("stale before grace=%#v", stale)
	}
	// Prune before the grace deadline is a no-op; after it, the record goes.
	if _, pruned, e := a.Prune(ctx, t0.Add(-time.Minute)); e != nil || len(pruned) != 0 {
		t.Fatalf("early prune pruned=%#v err=%v", pruned, e)
	}
	if _, pruned, e := a.Prune(ctx, t0.Add(2*time.Hour)); e != nil || len(pruned) != 1 {
		t.Fatalf("prune pruned=%#v err=%v", pruned, e)
	}
	if len(fake.records) != 0 {
		t.Fatalf("provider still has records: %#v", fake.records)
	}
	ok, _ := a.Store.IsManaged("fake", "home.arpa", "web.home.arpa", "A")
	if ok {
		t.Fatal("pruned record still marked managed")
	}
}

func TestDoctor(t *testing.T) {
	ctx := context.Background()
	// Happy path: A+AAAA supported, no direct DNS server configured (warn only).
	a := newTestApp(t, newFake())
	a.Config.Domain.CreateIPv6 = true
	rep := a.Doctor(ctx)
	if !rep.OK {
		t.Fatalf("doctor not ok: %#v", rep.Checks)
	}
	// Provider lacking AAAA while IPv6 creation is requested -> critical fail.
	fake := newFake()
	fake.caps.SupportsAAAA = false
	a2 := newTestApp(t, fake)
	a2.Config.Domain.CreateIPv6 = true
	rep = a2.Doctor(ctx)
	if rep.OK {
		t.Fatalf("doctor should fail on missing AAAA: %#v", rep.Checks)
	}
	found := false
	for _, c := range rep.Checks {
		if c.Name == "provider capabilities" && c.Status == "fail" && strings.Contains(c.Evidence, "AAAA") {
			found = true
		}
	}
	if !found {
		t.Fatalf("capability check not reported: %#v", rep.Checks)
	}
	// Empty detection result must not panic.
	fake3 := newFake()
	fake3.emptyDetect = true
	a3 := newTestApp(t, fake3)
	rep = a3.Doctor(ctx)
	if rep.OK {
		t.Fatalf("empty detection should fail doctor: %#v", rep.Checks)
	}
	// Detection error path.
	fake4 := newFake()
	fake4.detectErr = fmt.Errorf("connection refused")
	a4 := newTestApp(t, fake4)
	if rep := a4.Doctor(ctx); rep.OK {
		t.Fatalf("detect error should fail doctor: %#v", rep.Checks)
	}
}

func TestExportAndBackup(t *testing.T) {
	fake := newFake()
	a := newTestApp(t, fake)
	a.Config.Installation.Name = "test-lab"
	a.DiscoverOverride = func(context.Context) ([]dns.Service, error) { return []dns.Service{webService()}, nil }
	ctx := context.Background()
	plan, _ := a.CreatePlan(ctx)
	if _, e := a.Apply(ctx, plan); e != nil {
		t.Fatal(e)
	}
	out, e := a.Export()
	if e != nil || out.Version != 1 || out.Provider != "fake" || out.Domain != "home.arpa" || len(out.State.Managed) != 1 {
		t.Fatalf("export=%#v err=%v", out, e)
	}
	backupPath := filepath.Join(t.TempDir(), "sub", "backup.db")
	if e := a.Backup(backupPath); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(backupPath)
	if e != nil || len(b) == 0 {
		t.Fatalf("backup unreadable: %v", e)
	}
	restoreDir := t.TempDir()
	if e := os.WriteFile(filepath.Join(restoreDir, "labdns.db"), b, 0600); e != nil {
		t.Fatal(e)
	}
	restored, e := state.Open(restoreDir)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	list, e := restored.ListManaged("fake")
	if e != nil || len(list) != 1 || list[0].Name != "web.home.arpa" {
		t.Fatalf("restored=%#v err=%v", list, e)
	}
}

func TestReconcileOnceQuietTickDoesNotAdopt(t *testing.T) {
	ctx := context.Background()
	fake := newFake()
	// Pre-existing unmanaged record whose content already matches desired.
	fake.records[fakeKey("web.home.arpa", dns.RecordA)] = dns.DNSRecord{ProviderID: "fake", Zone: "home.arpa", Name: "web.home.arpa", Type: dns.RecordA, Value: "10.0.0.20"}
	a := newTestApp(t, fake)
	a.DiscoverOverride = func(context.Context) ([]dns.Service, error) { return []dns.Service{webService()}, nil }
	res, e := a.ReconcileOnce(ctx)
	if e != nil || res.Applied || res.Pending {
		t.Fatalf("quiet reconcile res=%#v err=%v", res, e)
	}
	ok, _ := a.Store.IsManaged("fake", "home.arpa", "web.home.arpa", "A")
	if ok {
		t.Fatal("quiet daemon tick silently adopted an unmanaged record")
	}
}

func TestReconcileOnceModes(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	now := t0
	// Automatic updates off: pending, provider untouched.
	fake := newFake()
	a := newTestApp(t, fake)
	a.NowFunc = func() time.Time { return now }
	a.Config.Reconciliation.AutomaticUpdates = false
	a.Config.Reconciliation.StaleGracePeriod = time.Hour
	a.DiscoverOverride = func(context.Context) ([]dns.Service, error) { return []dns.Service{webService()}, nil }
	res, e := a.ReconcileOnce(ctx)
	if e != nil || !res.Pending || res.Applied || len(fake.records) != 0 {
		t.Fatalf("manual mode res=%#v err=%v records=%#v", res, e, fake.records)
	}
	// Turn automatic updates on: applied.
	a.Config.Reconciliation.AutomaticUpdates = true
	res, e = a.ReconcileOnce(ctx)
	if e != nil || res.Pending || !res.Applied || len(fake.records) != 1 {
		t.Fatalf("auto mode res=%#v err=%v records=%#v", res, e, fake.records)
	}
	// Service disappears and automatic deletes on: first quiet pass marks
	// stale (grace not yet elapsed at marking time), a later pass prunes.
	a.Config.Reconciliation.AutomaticDeletes = true
	a.DiscoverOverride = func(context.Context) ([]dns.Service, error) { return nil, nil }
	now = t0.Add(2 * time.Hour)
	res, e = a.ReconcileOnce(ctx)
	if e != nil || len(res.Pruned) != 0 || len(fake.records) != 1 {
		t.Fatalf("mark-stale pass res=%#v err=%v records=%#v", res, e, fake.records)
	}
	now = t0.Add(3 * time.Hour)
	res, e = a.ReconcileOnce(ctx)
	if e != nil || len(res.Pruned) != 1 || len(fake.records) != 0 {
		t.Fatalf("prune pass res=%#v err=%v records=%#v", res, e, fake.records)
	}
}
