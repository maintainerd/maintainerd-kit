package secret

import (
	"context"
	"strings"
	"testing"
)

// The intended migration model: put whichever secrets you like in the store, leave
// the rest in the environment, migrate incrementally.
func TestProviderThenEnvFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("a value present in the provider wins over the environment", func(t *testing.T) {
		t.Setenv("DB_PASSWORD", "from-env")
		m := newTestManager(t, &scriptedProvider{
			name:   ProviderVault,
			values: map[string]string{"DB_PASSWORD": "from-vault"},
		}, Config{})

		got, err := m.GetString(ctx, "DB_PASSWORD")
		if err != nil {
			t.Fatalf("GetString: %v", err)
		}
		if got != "from-vault" {
			t.Fatalf("the provider must be authoritative when it has the key, got %q", got)
		}
	})

	t.Run("a key absent from the provider falls back to the environment", func(t *testing.T) {
		t.Setenv("DB_PASSWORD", "from-env")
		m := newTestManager(t, &scriptedProvider{
			name: ProviderVault,
			errs: map[string]error{"DB_PASSWORD": notFound("DB_PASSWORD")},
		}, Config{})

		got, err := m.GetString(ctx, "DB_PASSWORD")
		if err != nil {
			t.Fatalf("GetString: %v", err)
		}
		if got != "from-env" {
			t.Fatalf("got %q, want the environment value", got)
		}
	})

	// THE IMPORTANT CASE. If the store is unreachable, "no value" is not a fact —
	// falling back here would boot the service on a stale environment value while the
	// operator believes the store is authoritative.
	t.Run("a provider OUTAGE never falls back to the environment", func(t *testing.T) {
		t.Setenv("DB_PASSWORD", "stale-env-value")
		m := newTestManager(t, &scriptedProvider{
			name: ProviderVault,
			errs: map[string]error{"DB_PASSWORD": outage()},
		}, Config{})

		_, err := m.GetString(ctx, "DB_PASSWORD")
		if err == nil {
			t.Fatal("an unreachable store must fail startup, not silently use the environment")
		}
		if strings.Contains(err.Error(), "stale-env-value") {
			t.Fatalf("the error must not carry the value it refused to use: %v", err)
		}
	})

	t.Run("a permission error never falls back either", func(t *testing.T) {
		t.Setenv("DB_PASSWORD", "stale-env-value")
		m := newTestManager(t, &scriptedProvider{
			name: ProviderVault,
			errs: map[string]error{"DB_PASSWORD": errWithMessage("vault: permission denied")},
		}, Config{})

		if _, err := m.GetString(ctx, "DB_PASSWORD"); err == nil {
			t.Fatal("an unauthorized read is not an absent secret")
		}
	})

	t.Run("strict mode makes the provider authoritative", func(t *testing.T) {
		t.Setenv("DB_PASSWORD", "from-env")
		m := newTestManager(t, &scriptedProvider{
			name: ProviderVault,
			errs: map[string]error{"DB_PASSWORD": notFound("DB_PASSWORD")},
		}, Config{Strict: true})

		_, err := m.GetString(ctx, "DB_PASSWORD")
		if err == nil {
			t.Fatal("strict mode must refuse to read the environment")
		}
		if !strings.Contains(err.Error(), "strict") {
			t.Fatalf("the error must say why the environment was not consulted, got %v", err)
		}
	})

	t.Run("missing everywhere is an error naming both sources", func(t *testing.T) {
		t.Setenv("DB_PASSWORD", "")
		m := newTestManager(t, &scriptedProvider{
			name: ProviderVault,
			errs: map[string]error{"DB_PASSWORD": notFound("DB_PASSWORD")},
		}, Config{})

		_, err := m.GetString(ctx, "DB_PASSWORD")
		if err == nil {
			t.Fatal("expected an error")
		}
		for _, want := range []string{"not found", "environment"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("the error must mention %q, got %v", want, err)
			}
		}
	})

	t.Run("optional secrets fall back the same way", func(t *testing.T) {
		t.Setenv("REDIS_PASSWORD", "hunter2")
		m := newTestManager(t, &scriptedProvider{
			name: ProviderVault,
			errs: map[string]error{"REDIS_PASSWORD": notFound("REDIS_PASSWORD")},
		}, Config{})

		got, err := m.GetStringOptional(ctx, "REDIS_PASSWORD")
		if err != nil {
			t.Fatalf("GetStringOptional: %v", err)
		}
		if got != "hunter2" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("an optional secret absent from both is empty, not an error", func(t *testing.T) {
		t.Setenv("REDIS_PASSWORD", "")
		m := newTestManager(t, &scriptedProvider{
			name: ProviderVault,
			errs: map[string]error{"REDIS_PASSWORD": notFound("REDIS_PASSWORD")},
		}, Config{})

		got, err := m.GetStringOptional(ctx, "REDIS_PASSWORD")
		if err != nil {
			t.Fatalf("GetStringOptional: %v", err)
		}
		if got != "" {
			t.Fatalf("got %q, want empty", got)
		}
	})

	// An outage must not be read as "this optional credential is intentionally unset"
	// — that starts the service with no password against a store that requires one.
	t.Run("an optional secret does not swallow a provider outage", func(t *testing.T) {
		m := newTestManager(t, &scriptedProvider{
			name: ProviderVault,
			errs: map[string]error{"REDIS_PASSWORD": outage()},
		}, Config{})

		if _, err := m.GetStringOptional(ctx, "REDIS_PASSWORD"); err == nil {
			t.Fatal("an outage must not be mistaken for an unset credential")
		}
	})

	// With the env provider there is no second source to consult.
	t.Run("the env provider does not fall back to itself", func(t *testing.T) {
		t.Setenv("DB_PASSWORD", "")
		m := newTestManager(t, &envProvider{}, Config{})

		if _, err := m.GetString(ctx, "DB_PASSWORD"); err == nil {
			t.Fatal("expected an error for an unset variable")
		}
	})

	// A required secret set to the empty string is a secret nobody set.
	t.Run("an empty required value is an error", func(t *testing.T) {
		m := newTestManager(t, &scriptedProvider{
			name:   ProviderVault,
			values: map[string]string{"DB_PASSWORD": "   "},
		}, Config{})

		_, err := m.GetString(ctx, "DB_PASSWORD")
		if err == nil || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("whitespace-only must normalize to empty and fail, got %v", err)
		}
	})
}

// errWithMessage is a plain error with a chosen message, for the cases where the
// message is the thing under test.
type plainErr string

func (e plainErr) Error() string { return string(e) }

func errWithMessage(msg string) error { return plainErr(msg) }
