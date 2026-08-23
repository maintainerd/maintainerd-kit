package secret

import (
	"context"
	"strings"
	"testing"
	"time"
)

// FAIL CLOSED ON AN UNKNOWN NAME. The stub this package replaced logged a warning and
// fell back to the env provider, which meant a typo — "hashicorp" instead of "vault"
// — started the service reading environment variables while the operator believed it
// was reading Vault. If stale dev values happened to be present, it booted with them.
func TestAnUnknownProviderIsAHardFailure(t *testing.T) {
	for _, name := range []string{"hashicorp", "aws", "secretsmanager", "ENV", " env"} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateProvider(name); err == nil {
				t.Fatalf("ValidateProvider(%q) must fail", name)
			}
			m, err := New(Config{Provider: name})
			if err == nil {
				t.Fatalf("New(%q) must fail, got provider %q", name, m.ProviderName())
			}
			if !strings.Contains(err.Error(), "unknown provider") {
				t.Fatalf("the error must say the name is unknown, got %v", err)
			}
		})
	}
}

// An empty name is refused rather than defaulted to env: a caller that forgot to set
// the field should be told, not guessed for. Defaulting is the caller's decision to
// make explicitly, because only the caller knows whether an unset variable in ITS
// configuration means "env" or "somebody forgot".
func TestAnEmptyProviderNameIsRefused(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("an empty provider name must be refused")
	}
}

func TestEveryKnownProviderNameValidates(t *testing.T) {
	for _, name := range KnownProviders() {
		if err := ValidateProvider(name); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// The two providers that need no external dependency are constructible through New,
// which is what a default deployment does.
func TestNewBuildsTheLocalProviders(t *testing.T) {
	env, err := New(Config{Provider: ProviderEnv})
	if err != nil {
		t.Fatalf("env: %v", err)
	}
	if env.ProviderName() != ProviderEnv {
		t.Fatalf("env provider name = %q", env.ProviderName())
	}

	file, err := New(Config{Provider: ProviderFile, FilePath: t.TempDir()})
	if err != nil {
		t.Fatalf("file: %v", err)
	}
	if file.ProviderName() != ProviderFile {
		t.Fatalf("file provider name = %q", file.ProviderName())
	}
}

// A remote store selected without the settings it needs is refused at construction,
// not on the first read. New is called at the caller's boot, so this is the difference
// between a process that will not start and one that starts, passes its health check,
// and then cannot resolve a credential.
func TestARemoteProviderWithoutItsSettingsIsRefused(t *testing.T) {
	cases := map[string]Config{
		"aws_secrets without a region": {Provider: ProviderAWSSecrets},
		"aws_ssm without a region":     {Provider: ProviderAWSSSM},
		"gcp without a project":        {Provider: ProviderGCP},
		"azure_kv without a URL":       {Provider: ProviderAzureKV},
		"vault without an address":     {Provider: ProviderVault},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(cfg); err == nil {
				t.Fatal("expected a construction error")
			}
		})
	}
}

// Every secret this manager resolves crosses the store connection. A Vault address is
// conventionally plaintext for a local dev server, so an operator who selects vault
// and points it at a remote host over http would otherwise ship credentials in the
// clear with no warning.
func TestPlaintextRemoteStoresAreRefusedOutsideDevelopment(t *testing.T) {
	t.Run("https is always accepted", func(t *testing.T) {
		if err := requireSecureTransport("vault address", "https://vault.internal:8200", "production"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("plaintext to a remote host is refused outside development", func(t *testing.T) {
		for _, appEnv := range []string{"production", "staging", "", "Development", "dev"} {
			err := requireSecureTransport("vault address", "http://vault.internal:8200", appEnv)
			if err == nil {
				t.Fatalf("APP_ENV=%q must refuse a plaintext remote address", appEnv)
			}
			if !strings.Contains(err.Error(), "https") {
				t.Fatalf("the error must name the fix, got %v", err)
			}
		}
	})

	t.Run("plaintext to a remote host only warns in development", func(t *testing.T) {
		if err := requireSecureTransport("vault address", "http://vault.internal:8200", "development"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	// A local dev Vault must keep working.
	t.Run("loopback is permitted even in production", func(t *testing.T) {
		for _, addr := range []string{"http://localhost:8200", "http://127.0.0.1:8200", "http://[::1]:8200"} {
			if err := requireSecureTransport("vault address", addr, "production"); err != nil {
				t.Fatalf("%s: %v", addr, err)
			}
		}
	})

	t.Run("an unparseable or empty address is rejected", func(t *testing.T) {
		for _, addr := range []string{"://nonsense", "", "   "} {
			if err := requireSecureTransport("vault address", addr, "development"); err == nil {
				t.Fatalf("%q must be rejected", addr)
			}
		}
	})

	// And the rule is actually wired into the factory, not merely available.
	t.Run("New refuses a plaintext vault outside development", func(t *testing.T) {
		_, err := New(Config{Provider: ProviderVault, VaultAddress: "http://vault.internal:8200", AppEnv: "production"})
		if err == nil {
			t.Fatal("expected New to refuse the address")
		}
	})
	t.Run("New refuses a plaintext Azure vault URL outside development", func(t *testing.T) {
		_, err := New(Config{Provider: ProviderAzureKV, AzureVaultURL: "http://acme.vault.azure.net/", AppEnv: "production"})
		if err == nil {
			t.Fatal("expected New to refuse the URL")
		}
	})
}

// Retry is for REMOTE stores, where a failure may be transient. Retrying a local read
// is pointless — os.Getenv and a stat are deterministic — and the backoff would add
// seconds to a misconfiguration that should be reported at once.
func TestRetriesHappenForRemoteAndNotForLocal(t *testing.T) {
	ctx := context.Background()

	t.Run("a remote outage is retried to the attempt limit", func(t *testing.T) {
		p := &scriptedProvider{name: ProviderVault, errs: map[string]error{"K": outage()}}
		m := newTestManager(t, p, Config{Attempts: 3})
		if _, err := m.Get(ctx, "K"); err == nil {
			t.Fatal("expected an error")
		}
		if p.calls != 3 {
			t.Fatalf("remote failure was tried %d times, want 3", p.calls)
		}
	})

	t.Run("a local failure is tried once", func(t *testing.T) {
		p := &scriptedProvider{name: ProviderFile, local: true, errs: map[string]error{"K": errWithMessage("permission denied")}}
		m := newTestManager(t, p, Config{Attempts: 3})
		if _, err := m.Get(ctx, "K"); err == nil {
			t.Fatal("expected an error")
		}
		if p.calls != 1 {
			t.Fatalf("local failure was tried %d times, want 1", p.calls)
		}
	})

	// A definitive absence will not change on retry, and the fallback path depends on
	// getting there quickly.
	t.Run("a not-found answer is not retried", func(t *testing.T) {
		t.Setenv("K", "from-env")
		p := &scriptedProvider{name: ProviderVault, errs: map[string]error{"K": notFound("K")}}
		m := newTestManager(t, p, Config{Attempts: 3})
		if _, err := m.GetString(ctx, "K"); err != nil {
			t.Fatalf("GetString: %v", err)
		}
		if p.calls != 1 {
			t.Fatalf("a definitive absence cost %d round trips, want 1", p.calls)
		}
	})

	t.Run("a transient failure that clears is not an error", func(t *testing.T) {
		p := &flakyProvider{failures: 2, value: "recovered"}
		m := newTestManager(t, p, Config{Attempts: 3})
		got, err := m.GetString(ctx, "K")
		if err != nil {
			t.Fatalf("GetString: %v", err)
		}
		if got != "recovered" {
			t.Fatalf("got %q", got)
		}
		if p.calls != 3 {
			t.Fatalf("calls = %d, want 3", p.calls)
		}
	})

	// A cancelled context must not be retried: the caller's deadline outranks the
	// retry budget, and sleeping through a cancellation is how a boot hangs past its
	// own timeout.
	t.Run("a cancelled context stops the retry loop", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		p := &scriptedProvider{name: ProviderVault, errs: map[string]error{"K": outage()}}
		m := newTestManager(t, p, Config{Attempts: 3, RetryDelay: time.Second})
		if _, err := m.Get(cancelled, "K"); err == nil {
			t.Fatal("expected an error")
		}
		if p.calls != 1 {
			t.Fatalf("calls = %d, want 1 for a cancelled context", p.calls)
		}
	})
}

func TestStrictAndProviderNameAreReported(t *testing.T) {
	// A boot line has to be able to say which store is authoritative and whether the
	// environment can still serve a gap.
	m := newTestManager(t, &scriptedProvider{name: ProviderVault}, Config{Strict: true})
	if m.ProviderName() != ProviderVault {
		t.Fatalf("ProviderName = %q", m.ProviderName())
	}
	if !m.Strict() {
		t.Fatal("Strict must report the configured value")
	}
}

func TestNewWithProviderRefusesANilProvider(t *testing.T) {
	if _, err := NewWithProvider(nil, Config{}); err == nil {
		t.Fatal("a nil provider must be refused")
	}
}

// flakyProvider fails a fixed number of times and then succeeds, which is what a
// throttle or a brief network fault looks like.
type flakyProvider struct {
	failures int
	value    string
	calls    int
}

func (*flakyProvider) Name() string { return ProviderVault }
func (*flakyProvider) Local() bool  { return false }

func (p *flakyProvider) Get(context.Context, string) ([]byte, error) {
	p.calls++
	if p.calls <= p.failures {
		return nil, outage()
	}
	return []byte(p.value), nil
}
