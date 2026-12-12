package naming

import (
	"bytes"
	"fmt"
	"strings"
	"text/template"
	"unicode"
)

// Engine suggests DNS names for services. ServiceTemplate and
// HostTemplate are Go text/templates rendered with a struct exposing
// Service, Host, and Zone fields (label-normalized service/host values).
// The rendered name must end with the configured zone; templates that
// produce names outside the zone are rejected.
type Engine struct {
	Zone              string
	CollisionStrategy string
	ServiceTemplate   string
	HostTemplate      string
}

func NormalizeLabel(in string) string {
	var b strings.Builder
	hyphen := false
	for _, r := range strings.ToLower(strings.TrimSpace(in)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			hyphen = false
		} else if !hyphen {
			b.WriteByte('-')
			hyphen = true
		}
	}
	return strings.Trim(b.String(), "-")
}
func (e Engine) Suggest(service, host string, used map[string]bool) (string, error) {
	zone := strings.TrimSuffix(strings.ToLower(e.Zone), ".")
	base := truncateLabel(NormalizeLabel(service))
	hostLabel := truncateLabel(NormalizeLabel(host))

	var candidate string
	var err error
	switch {
	case base != "":
		candidate, err = e.render(e.ServiceTemplate, base, hostLabel, zone)
		if err != nil {
			return "", err
		}
		if candidate == "" {
			candidate = base + "." + zone
		}
	case hostLabel != "" && e.HostTemplate != "":
		candidate, err = e.render(e.HostTemplate, base, hostLabel, zone)
		if err != nil {
			return "", err
		}
		if candidate == "" {
			candidate = hostLabel + "." + zone
		}
	default:
		return "", fmt.Errorf("service name %q normalizes to empty", service)
	}
	candidate = strings.ToLower(strings.TrimSuffix(candidate, "."))
	if !strings.HasSuffix(candidate, "."+zone) {
		return "", fmt.Errorf("rendered name %q is outside zone %q", candidate, zone)
	}
	if len(candidate) > 253 {
		return "", fmt.Errorf("resulting DNS name is too long")
	}
	if err := validateLabels(candidate); err != nil {
		return "", err
	}
	if !used[candidate] {
		return candidate, nil
	}
	prefix := strings.TrimSuffix(candidate, "."+zone)
	switch e.CollisionStrategy {
	case "suffix-host":
		if hostLabel == "" {
			return "", fmt.Errorf("name collision for %s", candidate)
		}
		candidate = prefix + "-" + hostLabel + "." + zone
		if len(candidate) <= 253 && !used[candidate] {
			if err := validateLabels(candidate); err == nil {
				return candidate, nil
			}
		}
		fallthrough
	case "numeric-suffix":
		for i := 2; i < 1000; i++ {
			n := fmt.Sprintf("%s-%d.%s", prefix, i, zone)
			if !used[n] {
				return n, nil
			}
		}
		fallthrough
	default:
		return "", fmt.Errorf("name collision for %s", candidate)
	}
}

func truncateLabel(s string) string {
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	return s
}

func (e Engine) render(tmpl, service, host, zone string) (string, error) {
	if tmpl == "" {
		return "", nil
	}
	t, err := template.New("naming").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", fmt.Errorf("invalid naming template %q: %w", tmpl, err)
	}
	data := struct {
		Service string
		Host    string
		Zone    string
	}{Service: service, Host: host, Zone: zone}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("rendering naming template %q: %w", tmpl, err)
	}
	return strings.TrimSpace(buf.String()), nil
}

func validateLabels(name string) error {
	for _, l := range strings.Split(name, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("rendered name %q has invalid label %q", name, l)
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return fmt.Errorf("rendered name %q has invalid character %q", name, r)
			}
		}
	}
	return nil
}
