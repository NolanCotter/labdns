package secrets

import (
	"fmt"
	"github.com/NolanCotter/labdns/internal/dns"
	"os"
	"strings"
)

func Resolve(ref dns.SecretRef) (string, error) {
	s := string(ref)
	if strings.HasPrefix(s, "env:") {
		v := os.Getenv(strings.TrimPrefix(s, "env:"))
		if v == "" {
			return "", fmt.Errorf("secret not found: %s", s)
		}
		return v, nil
	}
	return "", fmt.Errorf("unsupported secret reference %q; use env:NAME until keyring support is configured", s)
}
func Redact(s string) string {
	// Showing two chars at each end of anything shorter than 8 would leak
	// most of the secret.
	if len(s) < 8 {
		return "[REDACTED]"
	}
	return s[:2] + "…" + s[len(s)-2:]
}
