package secrets

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/NolanCotter/labdns/internal/dns"
)

// Resolve fetches a secret by reference. Supported schemes:
//
//	env:NAME        value of environment variable NAME
//	file:/path      contents of a private file (mode 0600 or stricter;
//	                group/world-readable files are rejected). Point this
//	                at a file on encrypted storage for at-rest protection.
//	keyring:NAME    secret-tool lookup service labdns key NAME
//	                (GNOME Keyring / KWallet via libsecret)
func Resolve(ref dns.SecretRef) (string, error) {
	s := string(ref)
	switch {
	case strings.HasPrefix(s, "env:"):
		v := os.Getenv(strings.TrimPrefix(s, "env:"))
		if v == "" {
			return "", fmt.Errorf("secret not found: %s", s)
		}
		return v, nil
	case strings.HasPrefix(s, "file:"):
		return resolveFile(strings.TrimPrefix(s, "file:"))
	case strings.HasPrefix(s, "keyring:"):
		return resolveKeyring(strings.TrimPrefix(s, "keyring:"))
	}
	return "", fmt.Errorf("unsupported secret reference %q; use env:NAME, file:/path, or keyring:NAME", s)
}

func resolveFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("secret file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("secret file %s is not a regular file", path)
	}
	// Unix permission bits are meaningless on Windows (files report
	// 0666), so the strict-mode check only applies there.
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return "", fmt.Errorf("secret file %s has insecure permissions %04o; use mode 0600 or stricter", path, perm)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("secret file: %w", err)
	}
	v := strings.TrimRight(string(b), "\r\n")
	if v == "" {
		return "", fmt.Errorf("secret file %s is empty", path)
	}
	return v, nil
}

// secretTool is indirected so tests can substitute a fake.
var secretTool = exec.LookPath

func resolveKeyring(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("keyring secret name is empty")
	}
	path, err := secretTool("secret-tool")
	if err != nil {
		return "", fmt.Errorf("keyring: secret-tool not found in PATH (install libsecret): %w", err)
	}
	out, err := exec.Command(path, "lookup", "service", "labdns", "key", name).Output()
	if err != nil {
		return "", fmt.Errorf("keyring lookup for %q failed: %w", name, err)
	}
	v := strings.TrimRight(string(out), "\r\n")
	if v == "" {
		return "", fmt.Errorf("keyring secret %q is empty", name)
	}
	return v, nil
}

func Redact(s string) string {
	// Showing two chars at each end of anything shorter than 8 would leak
	// most of the secret.
	if len(s) < 8 {
		return "[REDACTED]"
	}
	return s[:2] + "…" + s[len(s)-2:]
}
