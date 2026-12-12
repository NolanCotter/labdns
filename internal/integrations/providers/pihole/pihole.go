// Package pihole implements Pi-hole v6's REST API (FTL).
//
// The legacy /admin/api.php interface was removed in Pi-hole v6, so
// this adapter speaks the v6 API:
//
//   - Auth: POST /api/auth {"password": ...} returns a session id,
//     sent back as the `sid` request header on subsequent calls.
//   - Local DNS records live in the `dns.hosts` config element
//     ("<ip> <name>" lines), read via GET /api/config/dns/hosts and
//     written as a whole-list PATCH /api/config.
package pihole

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/NolanCotter/labdns/internal/dns"
	"github.com/NolanCotter/labdns/internal/records"
	"github.com/NolanCotter/labdns/internal/secrets"
	"github.com/google/uuid"
)

type Provider struct {
	Instance   dns.ProviderInstance
	Credential dns.SecretRef
	Client     *http.Client

	mu     sync.Mutex
	sid    string
	sidExp time.Time
}

func New(baseURL string, credential dns.SecretRef) *Provider {
	return &Provider{Instance: dns.ProviderInstance{ID: "pihole", BaseURL: strings.TrimRight(baseURL, "/")}, Credential: credential, Client: &http.Client{Timeout: 10 * time.Second}}
}
func (p *Provider) ID() string          { return "pihole" }
func (p *Provider) DisplayName() string { return "Pi-hole" }
func (p *Provider) Detect(ctx context.Context) ([]dns.ProviderInstance, error) {
	if _, status, err := p.call(ctx, http.MethodGet, "/api/info/version", nil); err != nil {
		return nil, err
	} else if status >= 300 {
		return nil, fmt.Errorf("Pi-hole detection returned status %d", status)
	}
	return []dns.ProviderInstance{p.Instance}, nil
}
func (p *Provider) Validate(ctx context.Context, _ dns.ProviderInstance, credential dns.SecretRef) error {
	if credential != "" {
		p.Credential = credential
	}
	if p.Credential != "" {
		p.mu.Lock()
		p.sid = ""
		p.mu.Unlock()
		if _, err := p.login(ctx); err != nil {
			return fmt.Errorf("Pi-hole authentication failed: %w", err)
		}
	}
	_, status, err := p.call(ctx, http.MethodGet, "/api/info/version", nil)
	if err != nil {
		return err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return fmt.Errorf("Pi-hole authentication failed")
	}
	if status >= 300 {
		return fmt.Errorf("Pi-hole validation returned status %d", status)
	}
	return nil
}
func (p *Provider) Capabilities(context.Context, dns.ProviderInstance) (dns.Capabilities, error) {
	return dns.Capabilities{SupportsA: true, SupportsAAAA: true}, nil
}

// --- v6 API transport ---

type loginResponse struct {
	Session struct {
		Valid    bool   `json:"valid"`
		SID      string `json:"sid"`
		Validity int    `json:"validity"`
		Message  string `json:"message"`
	} `json:"session"`
}

func (p *Provider) login(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sid != "" && time.Until(p.sidExp) > time.Minute {
		return p.sid, nil
	}
	if p.Credential == "" {
		return "", nil
	}
	token, err := secrets.Resolve(p.Credential)
	if err != nil {
		return "", err
	}
	payload, _ := json.Marshal(map[string]string{"password": token})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Instance.BaseURL+"/api/auth", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("login returned status %d: %s", resp.StatusCode, apiErrorMessage(body))
	}
	var lr loginResponse
	if err := json.Unmarshal(body, &lr); err != nil {
		return "", err
	}
	if !lr.Session.Valid || lr.Session.SID == "" {
		return "", fmt.Errorf("login rejected: %s", lr.Session.Message)
	}
	p.sid = lr.Session.SID
	ttl := time.Duration(lr.Session.Validity) * time.Second
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	p.sidExp = time.Now().Add(ttl)
	return p.sid, nil
}

func apiErrorMessage(body []byte) string {
	var wire struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &wire) == nil && wire.Error.Message != "" {
		return wire.Error.Message
	}
	return strings.TrimSpace(string(body))
}

// call performs an authenticated API request, retrying once after a
// fresh login if the cached session was rejected (401).
func (p *Provider) call(ctx context.Context, method, path string, payload any) ([]byte, int, error) {
	var body []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		body = b
	}
	do := func() ([]byte, int, error) {
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, p.Instance.BaseURL+path, rdr)
		if err != nil {
			return nil, 0, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if p.Credential != "" {
			sid, err := p.login(ctx)
			if err != nil {
				return nil, 0, err
			}
			if sid != "" {
				req.Header.Set("sid", sid)
			}
		}
		resp, err := p.Client.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return b, resp.StatusCode, nil
	}
	respBody, status, err := do()
	if err == nil && status == http.StatusUnauthorized && p.Credential != "" {
		p.mu.Lock()
		p.sid = ""
		p.mu.Unlock()
		respBody, status, err = do()
	}
	return respBody, status, err
}

func (p *Provider) getHosts(ctx context.Context) ([]string, error) {
	body, status, err := p.call(ctx, http.MethodGet, "/api/config/dns/hosts", nil)
	if err != nil {
		return nil, err
	}
	if status >= 300 {
		return nil, fmt.Errorf("Pi-hole list records: status %d: %s", status, apiErrorMessage(body))
	}
	var wire struct {
		Config struct {
			DNS struct {
				Hosts []string `json:"hosts"`
			} `json:"dns"`
		} `json:"config"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil, err
	}
	if wire.Config.DNS.Hosts == nil {
		return []string{}, nil
	}
	return wire.Config.DNS.Hosts, nil
}

func (p *Provider) setHosts(ctx context.Context, hosts []string) error {
	if hosts == nil {
		hosts = []string{}
	}
	payload := map[string]any{"config": map[string]any{"dns": map[string]any{"hosts": hosts}}}
	body, status, err := p.call(ctx, http.MethodPatch, "/api/config", payload)
	if err != nil {
		return err
	}
	if status >= 300 {
		return fmt.Errorf("Pi-hole rejected hosts update: status %d: %s", status, apiErrorMessage(body))
	}
	return nil
}

// --- record operations ---

func (p *Provider) ListRecords(ctx context.Context, zone string) ([]dns.DNSRecord, error) {
	hosts, err := p.getHosts(ctx)
	if err != nil {
		return nil, err
	}
	out := []dns.DNSRecord{}
	z := strings.TrimSuffix(strings.ToLower(zone), ".")
	for _, line := range hosts {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		t := dns.RecordAAAA
		if ip.Is4() {
			t = dns.RecordA
		} else if !ip.Is6() {
			continue
		}
		for _, rawName := range fields[1:] {
			name := strings.TrimSuffix(strings.ToLower(rawName), ".")
			if z != "" && name != z && !strings.HasSuffix(name, "."+z) {
				continue
			}
			out = append(out, dns.DNSRecord{ID: uuid.NewString(), ProviderID: p.ID(), Zone: zone, Name: name, Type: t, Value: ip.String(), TTL: 0, Managed: false})
		}
	}
	return out, nil
}
func (p *Provider) Plan(ctx context.Context, d []dns.DesiredRecord, e []dns.DNSRecord) ([]dns.Change, error) {
	for _, r := range d {
		if r.Type != dns.RecordA && r.Type != dns.RecordAAAA {
			return nil, fmt.Errorf("Pi-hole custom DNS does not support %s records", r.Type)
		}
	}
	return records.Plan(ctx, d, e)
}
func (p *Provider) Apply(ctx context.Context, changes []dns.Change) ([]dns.AppliedChange, error) {
	applied := []dns.AppliedChange{}
	for _, c := range changes {
		if c.Type == dns.ChangeNoChange {
			continue
		}
		if c.Type == dns.ChangeConflict || c.Type == dns.ChangeBlocked {
			return applied, fmt.Errorf("cannot apply blocked plan: %s", c.Reason)
		}
		if e := p.mutate(ctx, c); e != nil {
			return applied, e
		}
		applied = append(applied, dns.AppliedChange{Change: c, AppliedAt: time.Now().UTC()})
	}
	return applied, nil
}
func (p *Provider) mutate(ctx context.Context, c dns.Change) error {
	switch c.Type {
	case dns.ChangeCreate:
		return p.addHost(ctx, c.Record.Value, c.Record.Name)
	case dns.ChangeDelete:
		return p.removeHost(ctx, c.Record.Value, c.Record.Name)
	case dns.ChangeUpdate:
		if c.Previous == nil {
			return fmt.Errorf("update lacks previous record")
		}
		if e := p.removeHost(ctx, c.Previous.Value, c.Previous.Name); e != nil {
			return e
		}
		return p.addHost(ctx, c.Record.Value, c.Record.Name)
	}
	return fmt.Errorf("unsupported change %s", c.Type)
}

func hostLineHas(line, ip, name string) bool {
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != ip {
		return false
	}
	for _, n := range fields[1:] {
		if strings.EqualFold(strings.TrimSuffix(n, "."), strings.TrimSuffix(name, ".")) {
			return true
		}
	}
	return false
}

func (p *Provider) addHost(ctx context.Context, ip, name string) error {
	hosts, err := p.getHosts(ctx)
	if err != nil {
		return err
	}
	for _, line := range hosts {
		if hostLineHas(line, ip, name) {
			return nil
		}
	}
	hosts = append(hosts, ip+" "+name)
	if err := p.setHosts(ctx, hosts); err != nil {
		return fmt.Errorf("Pi-hole rejected add for %s: %w", name, err)
	}
	return nil
}

func (p *Provider) removeHost(ctx context.Context, ip, name string) error {
	hosts, err := p.getHosts(ctx)
	if err != nil {
		return err
	}
	out := make([]string, 0, len(hosts))
	changed := false
	for _, line := range hosts {
		if !hostLineHas(line, ip, name) {
			out = append(out, line)
			continue
		}
		changed = true
		fields := strings.Fields(line)
		keep := []string{fields[0]}
		for _, n := range fields[1:] {
			if !strings.EqualFold(strings.TrimSuffix(n, "."), strings.TrimSuffix(name, ".")) {
				keep = append(keep, n)
			}
		}
		if len(keep) >= 2 {
			out = append(out, strings.Join(keep, " "))
		}
	}
	if !changed {
		return nil
	}
	if err := p.setHosts(ctx, out); err != nil {
		return fmt.Errorf("Pi-hole rejected delete for %s: %w", name, err)
	}
	return nil
}

func (p *Provider) Verify(ctx context.Context, desired []dns.DesiredRecord) ([]dns.CheckResult, error) {
	existing, e := p.ListRecords(ctx, "")
	if e != nil {
		return nil, e
	}
	out := make([]dns.CheckResult, 0, len(desired))
	for _, d := range desired {
		status := dns.CheckFail
		evidence := "record absent"
		for _, r := range existing {
			if strings.EqualFold(r.Name, d.Name) && r.Type == d.Type && r.Value == d.Value {
				status = dns.CheckPass
				evidence = "Pi-hole provider contains expected record"
				break
			}
		}
		out = append(out, dns.CheckResult{ID: uuid.NewString(), Name: d.Name, Target: d.Value, Status: status, Severity: dns.SeverityCritical, Evidence: evidence})
	}
	return out, nil
}
func (p *Provider) Rollback(ctx context.Context, changes []dns.AppliedChange) error {
	for i := len(changes) - 1; i >= 0; i-- {
		c := changes[i].Change
		switch c.Type {
		case dns.ChangeCreate:
			if e := p.removeHost(ctx, c.Record.Value, c.Record.Name); e != nil {
				return e
			}
		case dns.ChangeDelete:
			if c.Previous != nil {
				if e := p.addHost(ctx, c.Previous.Value, c.Previous.Name); e != nil {
					return e
				}
			}
		case dns.ChangeUpdate:
			if e := p.removeHost(ctx, c.Record.Value, c.Record.Name); e != nil {
				return e
			}
			if c.Previous != nil {
				if e := p.addHost(ctx, c.Previous.Value, c.Previous.Name); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
