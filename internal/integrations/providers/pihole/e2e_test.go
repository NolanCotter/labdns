//go:build e2e

package pihole

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/NolanCotter/labdns/internal/dns"
)

// Live end-to-end check against a real Pi-hole instance:
//
//	go test -tags e2e ./internal/integrations/providers/pihole/ -run TestE2EPiHoleLive -v
//
// Requires LABDNS_E2E_PIHOLE_URL (e.g. http://127.0.0.1:18081) and
// LABDNS_E2E_PIHOLE_PASSWORD_REF (a secret reference such as
// env:PIHOLE_PASSWORD). This is the test that pins down Pi-hole's auth
// transport against a live instance.
func TestE2EPiHoleLive(t *testing.T) {
	baseURL := os.Getenv("LABDNS_E2E_PIHOLE_URL")
	if baseURL == "" {
		t.Skip("LABDNS_E2E_PIHOLE_URL not set; live Pi-hole e2e skipped")
	}
	ref := dns.SecretRef(os.Getenv("LABDNS_E2E_PIHOLE_PASSWORD_REF"))
	p := New(baseURL, ref)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	instances, err := p.Detect(ctx)
	if err != nil || len(instances) != 1 {
		t.Fatalf("Detect: instances=%v err=%v", instances, err)
	}
	if err := p.Validate(ctx, instances[0], ref); err != nil {
		t.Fatalf("Validate (auth transport): %v", err)
	}
	caps, err := p.Capabilities(ctx, instances[0])
	if err != nil || !caps.SupportsA {
		t.Fatalf("Capabilities: %+v err=%v", caps, err)
	}

	desired := []dns.DesiredRecord{{
		ServiceID: "labdns-e2e", Zone: "home.arpa", Name: "labdns-e2e.home.arpa",
		Type: dns.RecordA, Value: "10.0.0.99", TTL: time.Minute,
	}}
	changes, err := p.Plan(ctx, desired, nil)
	if err != nil || len(changes) != 1 || changes[0].Type != dns.ChangeCreate {
		t.Fatalf("Plan create: %#v err=%v", changes, err)
	}
	if _, err := p.Apply(ctx, changes); err != nil {
		t.Fatalf("Apply create: %v", err)
	}
	defer func() {
		recs, err := p.ListRecords(ctx, "home.arpa")
		if err != nil {
			t.Logf("cleanup list: %v", err)
			return
		}
		for _, r := range recs {
			if r.Name == "labdns-e2e.home.arpa" && r.Type == dns.RecordA {
				c := dns.Change{ID: "e2e-cleanup", Type: dns.ChangeDelete, Record: r, Previous: &r, Destructive: true}
				if _, err := p.Apply(ctx, []dns.Change{c}); err != nil {
					t.Logf("cleanup delete: %v", err)
				}
			}
		}
	}()
	recs, err := p.ListRecords(ctx, "home.arpa")
	if err != nil {
		t.Fatalf("ListRecords after apply: %v", err)
	}
	found := false
	for _, r := range recs {
		if r.Name == "labdns-e2e.home.arpa" && r.Type == dns.RecordA && r.Value == "10.0.0.99" {
			found = true
		}
	}
	if !found {
		t.Fatalf("created record not listed: %#v", recs)
	}
}
