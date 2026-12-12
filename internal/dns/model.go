// Package dns defines the provider-neutral domain model and provider contract.
package dns

import (
	"context"
	"net/netip"
	"time"
)

type ServiceSource string

const (
	SourceDocker ServiceSource = "docker"
	SourceManual ServiceSource = "manual"
	SourceStatic ServiceSource = "static"
)

type HostSource string

const (
	HostDocker HostSource = "docker"
	HostManual HostSource = "manual"
	HostStatic HostSource = "static"
)

type RecordType string

const (
	RecordA     RecordType = "A"
	RecordAAAA  RecordType = "AAAA"
	RecordCNAME RecordType = "CNAME"
	RecordPTR   RecordType = "PTR"
	RecordSRV   RecordType = "SRV"
	RecordTXT   RecordType = "TXT"
)

type ChangeType string

const (
	ChangeCreate   ChangeType = "create"
	ChangeUpdate   ChangeType = "update"
	ChangeDelete   ChangeType = "delete"
	ChangeNoChange ChangeType = "no_change"
	ChangeConflict ChangeType = "conflict"
	ChangeBlocked  ChangeType = "blocked"
)

type CheckStatus string

const (
	CheckPass CheckStatus = "pass"
	CheckFail CheckStatus = "fail"
	CheckWarn CheckStatus = "warn"
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

type ServicePort struct {
	Port      uint16 `json:"port" yaml:"port"`
	Protocol  string `json:"protocol" yaml:"protocol"`
	Published bool   `json:"published" yaml:"published"`
}
type Service struct {
	ID              string            `json:"id" yaml:"id"`
	Name            string            `json:"name" yaml:"name"`
	Source          ServiceSource     `json:"source" yaml:"source"`
	HostID          string            `json:"host_id" yaml:"host_id"`
	IPv4Addresses   []netip.Addr      `json:"ipv4_addresses" yaml:"ipv4_addresses"`
	IPv6Addresses   []netip.Addr      `json:"ipv6_addresses" yaml:"ipv6_addresses"`
	Ports           []ServicePort     `json:"ports" yaml:"ports"`
	ContainerID     string            `json:"container_id,omitempty" yaml:"container_id"`
	ComposeProject  string            `json:"compose_project,omitempty" yaml:"compose_project"`
	ComposeService  string            `json:"compose_service,omitempty" yaml:"compose_service"`
	Labels          map[string]string `json:"labels,omitempty" yaml:"labels"`
	SuggestedNames  []string          `json:"suggested_names,omitempty" yaml:"suggested_names"`
	ExistingRecords []DNSRecord       `json:"existing_records,omitempty" yaml:"existing_records"`
	Metadata        map[string]string `json:"metadata,omitempty" yaml:"metadata"`
}
type Host struct {
	ID            string       `json:"id" yaml:"id"`
	Name          string       `json:"name" yaml:"name"`
	IPv4Addresses []netip.Addr `json:"ipv4_addresses" yaml:"ipv4_addresses"`
	IPv6Addresses []netip.Addr `json:"ipv6_addresses" yaml:"ipv6_addresses"`
	MACAddress    string       `json:"mac_address,omitempty" yaml:"mac_address"`
	Source        HostSource   `json:"source" yaml:"source"`
	LastSeen      time.Time    `json:"last_seen" yaml:"last_seen"`
}
type DNSRecord struct {
	ID         string            `json:"id" yaml:"id"`
	ProviderID string            `json:"provider_id" yaml:"provider_id"`
	Zone       string            `json:"zone" yaml:"zone"`
	Name       string            `json:"name" yaml:"name"`
	Type       RecordType        `json:"type" yaml:"type"`
	Value      string            `json:"value" yaml:"value"`
	TTL        time.Duration     `json:"ttl" yaml:"ttl"`
	Managed    bool              `json:"managed" yaml:"managed"`
	SourceID   string            `json:"source_id,omitempty" yaml:"source_id"`
	Metadata   map[string]string `json:"metadata,omitempty" yaml:"metadata"`
}
type DesiredRecord struct {
	ServiceID string        `json:"service_id" yaml:"service_id"`
	Zone      string        `json:"zone" yaml:"zone"`
	Name      string        `json:"name" yaml:"name"`
	Type      RecordType    `json:"type" yaml:"type"`
	Value     string        `json:"value" yaml:"value"`
	TTL       time.Duration `json:"ttl" yaml:"ttl"`
}
type Change struct {
	ID          string     `json:"id" yaml:"id"`
	Type        ChangeType `json:"type" yaml:"type"`
	Record      DNSRecord  `json:"record" yaml:"record"`
	Previous    *DNSRecord `json:"previous,omitempty" yaml:"previous"`
	Reason      string     `json:"reason" yaml:"reason"`
	Destructive bool       `json:"destructive" yaml:"destructive"`
}
type AppliedChange struct {
	Change            Change    `json:"change" yaml:"change"`
	ProviderReference string    `json:"provider_reference,omitempty" yaml:"provider_reference"`
	AppliedAt         time.Time `json:"applied_at" yaml:"applied_at"`
}
type CheckResult struct {
	ID             string        `json:"id" yaml:"id"`
	Name           string        `json:"name" yaml:"name"`
	Target         string        `json:"target" yaml:"target"`
	Status         CheckStatus   `json:"status" yaml:"status"`
	Severity       Severity      `json:"severity" yaml:"severity"`
	Evidence       string        `json:"evidence" yaml:"evidence"`
	Recommendation string        `json:"recommendation,omitempty" yaml:"recommendation"`
	Duration       time.Duration `json:"duration" yaml:"duration"`
}
type ProviderInstance struct {
	ID       string            `json:"id" yaml:"id"`
	BaseURL  string            `json:"base_url" yaml:"base_url"`
	Version  string            `json:"version,omitempty" yaml:"version"`
	Metadata map[string]string `json:"metadata,omitempty" yaml:"metadata"`
}
type SecretRef string
type Capabilities struct {
	SupportsA          bool
	SupportsAAAA       bool
	SupportsCNAME      bool
	SupportsPTR        bool
	SupportsSRV        bool
	SupportsTXT        bool
	SupportsZones      bool
	SupportsAtomicEdit bool
	SupportsTags       bool
	SupportsComments   bool
}
type Provider interface {
	ID() string
	DisplayName() string
	Detect(context.Context) ([]ProviderInstance, error)
	Validate(context.Context, ProviderInstance, SecretRef) error
	Capabilities(context.Context, ProviderInstance) (Capabilities, error)
	ListRecords(context.Context, string) ([]DNSRecord, error)
	Plan(context.Context, []DesiredRecord, []DNSRecord) ([]Change, error)
	Apply(context.Context, []Change) ([]AppliedChange, error)
	Verify(context.Context, []DesiredRecord) ([]CheckResult, error)
	Rollback(context.Context, []AppliedChange) error
}
