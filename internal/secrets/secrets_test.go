package secrets

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/NolanCotter/labdns/internal/dns"
)

func TestResolveEnv(t *testing.T) {
	t.Setenv("LABDNS_TEST_TOKEN", "s3cret")
	got, e := Resolve("env:LABDNS_TEST_TOKEN")
	if e != nil || got != "s3cret" {
		t.Fatalf("got %q, %v", got, e)
	}
}
func TestResolveErrors(t *testing.T) {
	if _, e := Resolve("env:LABDNS_MISSING_TOKEN"); e == nil {
		t.Fatal("expected missing secret error")
	}
	if _, e := Resolve("bogus:foo"); e == nil || !strings.Contains(e.Error(), "unsupported secret reference") {
		t.Fatalf("got %v", e)
	}
	// keyring: with no secret-tool on PATH must fail clearly, not silently.
	t.Setenv("PATH", t.TempDir())
	if _, e := Resolve("keyring:foo"); e == nil || !strings.Contains(e.Error(), "secret-tool") {
		t.Fatalf("got %v", e)
	}
}
func TestResolveFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "token")
	if e := os.WriteFile(good, []byte("file-secret\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	got, e := Resolve(dns.SecretRef("file:" + good))
	if e != nil || got != "file-secret" {
		t.Fatalf("got %q, %v", got, e)
	}
	if runtime.GOOS != "windows" {
		loose := filepath.Join(dir, "loose")
		if e := os.WriteFile(loose, []byte("x"), 0o644); e != nil {
			t.Fatal(e)
		}
		if _, e := Resolve(dns.SecretRef("file:" + loose)); e == nil || !strings.Contains(e.Error(), "insecure permissions") {
			t.Fatalf("expected insecure-permissions error, got %v", e)
		}
	}
	if _, e := Resolve(dns.SecretRef("file:" + filepath.Join(dir, "missing"))); e == nil {
		t.Fatal("expected missing-file error")
	}
}
func TestResolveKeyringViaSecretTool(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("secret-tool is a Unix desktop tool; fake is a shell script")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\nprintf 'keyring-secret\\n'\n"
	p := filepath.Join(dir, "secret-tool")
	if e := os.WriteFile(p, []byte(script), 0o755); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", dir)
	got, e := Resolve("keyring:pihole-token")
	if e != nil || got != "keyring-secret" {
		t.Fatalf("got %q, %v", got, e)
	}
}
func TestRedact(t *testing.T) {
	if got := Redact("short"); got != "[REDACTED]" {
		t.Fatalf("short value got %q", got)
	}
	got := Redact("abcdefgh")
	if got == "abcdefgh" || !strings.HasPrefix(got, "ab") || !strings.HasSuffix(got, "gh") {
		t.Fatalf("got %q", got)
	}
	var _ dns.SecretRef = "env:X"
}
