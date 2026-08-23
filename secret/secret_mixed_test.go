package secret

import (
	"context"
	"testing"
)

// The MIXED model is the one real deployments spend most of their life in: a few
// credentials have been moved into the store, the rest are still environment
// variables, and both must resolve correctly in the same boot. That is the whole
// reason the fallback exists, and it is a different property from either half on its
// own — a manager that got the precedence backwards would pass both single-source
// tests and still read a stale environment value for a migrated credential.
func TestSomeSecretsInTheProviderAndOthersInTheEnvironment(t *testing.T) {
	ctx := context.Background()

	// Migrated into the store, and deliberately ALSO left in the environment with a
	// different value — the state of a deployment mid-migration that has not yet
	// cleaned up. The store must win.
	t.Setenv("DB_PASSWORD", "old-env-password")
	t.Setenv("SECRET_ROOT_KEY", "old-env-root-key")
	// Not migrated: the store does not have these at all.
	t.Setenv("SETUP_BOOTSTRAP_TOKEN", "env-bootstrap-token")
	t.Setenv("SECRET_CLIENT_SECRET", "env-client-secret")

	m := newTestManager(t, &scriptedProvider{
		name: ProviderAWSSecrets,
		values: map[string]string{
			"DB_PASSWORD":     "vault-db-password",
			"SECRET_ROOT_KEY": "vault-root-key",
		},
		errs: map[string]error{
			"SETUP_BOOTSTRAP_TOKEN": notFound("SETUP_BOOTSTRAP_TOKEN"),
			"SECRET_CLIENT_SECRET":  notFound("SECRET_CLIENT_SECRET"),
		},
	}, Config{})

	want := map[string]string{
		"DB_PASSWORD":           "vault-db-password",
		"SECRET_ROOT_KEY":       "vault-root-key",
		"SETUP_BOOTSTRAP_TOKEN": "env-bootstrap-token",
		"SECRET_CLIENT_SECRET":  "env-client-secret",
	}
	for key, expected := range want {
		got, err := m.GetString(ctx, key)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if got != expected {
			t.Fatalf("%s = %q, want %q", key, got, expected)
		}
	}
}

// With the env provider selected — the default for a deployment that has adopted
// nothing — every lookup must be byte-identical to reading the variable, including
// the shared value handling. Otherwise adopting this package would change behaviour
// for deployments that did not opt into anything.
func TestTheEnvProviderIsIndistinguishableFromReadingTheVariable(t *testing.T) {
	ctx := context.Background()
	m := newTestManager(t, &envProvider{}, Config{})

	t.Run("a set variable is returned verbatim", func(t *testing.T) {
		t.Setenv("DB_PASSWORD", "s3cr3t")
		got, err := m.GetString(ctx, "DB_PASSWORD")
		if err != nil {
			t.Fatalf("GetString: %v", err)
		}
		if got != "s3cr3t" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("an unset required variable is an error", func(t *testing.T) {
		t.Setenv("DB_PASSWORD", "")
		if _, err := m.GetString(ctx, "DB_PASSWORD"); err == nil {
			t.Fatal("expected an error")
		}
	})

	// An empty password is a legitimate local setup, so an optional credential must
	// resolve to "" rather than failing the boot.
	t.Run("an unset optional variable resolves empty", func(t *testing.T) {
		t.Setenv("REDIS_PASSWORD", "")
		got, err := m.GetStringOptional(ctx, "REDIS_PASSWORD")
		if err != nil {
			t.Fatalf("GetStringOptional: %v", err)
		}
		if got != "" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("the shared base64 handling applies here too", func(t *testing.T) {
		t.Setenv("DB_PASSWORD", "base64:aHVudGVyMg==")
		got, err := m.GetString(ctx, "DB_PASSWORD")
		if err != nil {
			t.Fatalf("GetString: %v", err)
		}
		if got != "hunter2" {
			t.Fatalf("got %q, want the decoded value", got)
		}
	})
}
