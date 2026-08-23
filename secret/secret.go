// Package secret resolves a service's SECRET-VALUED CONFIGURATION from a pluggable
// store — environment, mounted file, AWS Secrets Manager, AWS SSM Parameter Store,
// HashiCorp Vault, GCP Secret Manager or Azure Key Vault — so that moving a
// credential out of the environment is a deployment change rather than a code change.
//
// IT IS A LIBRARY, WHICH IS THE ONE DESIGN CONSTRAINT EVERYTHING ELSE FOLLOWS FROM.
// The reference implementation this is ported from (maintainerd-auth
// internal/platform/config/secret_manager.go) reads its own selection out of the
// environment into package-level globals, because in a service there is exactly one
// process and exactly one configuration. Here there is not: a caller may hold two
// managers, a test may hold one per subtest, and a second consumer must not be able
// to change the first one's behaviour by exporting a variable. So:
//
//   - the selection and every per-provider setting arrive in a Config the CALLER
//     assembles and validates at its own boot;
//   - nothing in this package reads the environment for its OWN configuration. The
//     two places os.Getenv appears are the env provider (where the environment IS
//     the store) and the env fallback (where the environment IS the second source) —
//     both are the value being looked up, never a knob;
//   - there is no package-level active manager. New returns one.
//
// WHAT MUST NOT BE REDESIGNED. The behaviours below each exist because of a real
// failure, and swapping the provider is meant to be transparent to the caller, so
// they are properties of this package rather than of any one provider:
//
//  1. ErrSecretNotFound means DEFINITIVELY ABSENT and nothing else (see its doc).
//  2. Config.Strict makes the provider authoritative; off, a secret absent from the
//     provider may come from the environment, so a deployment can migrate a
//     credential at a time.
//  3. normalizeSecret is IDENTICAL for every provider — `base64:` decoding and
//     whitespace trimming (see its doc for the two bugs that produced it).
//  4. Retries happen for REMOTE providers only (Provider.Local).
//  5. An unknown provider name is a hard failure, never a silent fallback to env.
//  6. A remote store reached over plaintext is refused outside development.
//  7. The audit line records WHERE each secret came from, never its value.
//
// WHAT IS DELIBERATELY NOT HERE: a maintainerd-secret provider. The SEED SERVICES that
// would want one — core, agent, docker — are the ones that bring the fleet up, and
// maintainerd-secret does not exist yet at their first run. Their configuration can
// only come from the environment, a mounted file, or an external store, which is
// exactly the set above.
package secret

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// The accepted Config.Provider values.
//
// They are constants rather than free strings so a caller's own boot validation and
// this package's factory cannot disagree about what "aws_secrets" means — the same
// reason maintainerd-secret's crypto package exports its root-key provider names.
const (
	ProviderEnv        = "env"
	ProviderFile       = "file"
	ProviderAWSSecrets = "aws_secrets"
	ProviderAWSSSM     = "aws_ssm"
	ProviderVault      = "vault"
	ProviderGCP        = "gcp"
	ProviderAzureKV    = "azure_kv"
)

// KnownProviders is the accepted provider set, in the order an error message lists
// them.
func KnownProviders() []string {
	return []string{
		ProviderEnv, ProviderFile, ProviderAWSSecrets, ProviderAWSSSM,
		ProviderVault, ProviderGCP, ProviderAzureKV,
	}
}

// ValidateProvider reports whether name is a provider this package can build.
//
// Exported so a caller can refuse a typo during its own configuration validation,
// where it can name the variable the operator actually set, rather than discovering
// it when New fails. New performs the same check — this is the earlier, friendlier
// half of a rule that is enforced in both places on purpose (see New).
func ValidateProvider(name string) error {
	if slices.Contains(KnownProviders(), name) {
		return nil
	}
	return fmt.Errorf("secret: unknown provider %q, must be one of: %s",
		name, strings.Join(KnownProviders(), ", "))
}

// ErrSecretNotFound means the provider answered definitively that the key does not
// exist — as opposed to the provider being unreachable, unauthorized, or otherwise
// broken. Only the first justifies falling back to another source; treating an outage
// as "not configured" would silently boot the service on a stale environment value
// while the operator believes it is reading Vault.
//
// Every provider must map its store's genuine 404 onto this and nothing else.
var ErrSecretNotFound = errors.New("secret not found")

// Provider reads raw bytes for a key out of one store.
//
// A provider does NOT normalize, retry, fall back, or log. Those are one policy
// applied to every store (see Manager), and the reason they live above this interface
// rather than inside each implementation is that they used to live inside: `base64:`
// decoding existed only in the env provider, and only the string accessor trimmed
// whitespace. Both produced silent mismatches when the provider changed.
type Provider interface {
	// Get returns the stored bytes for key exactly as the store holds them.
	//
	// A key the store positively does not have MUST be reported as an error wrapping
	// ErrSecretNotFound. Everything else — unreachable, unauthorized, throttled,
	// malformed — must be an ordinary error, because the caller distinguishes the two
	// and only the first may fall back to the environment.
	Get(ctx context.Context, key string) ([]byte, error)

	// Name identifies the provider in errors and in the audit line. It is one of the
	// Provider* constants for the built-in providers.
	Name() string

	// Local reports whether Get resolves without a network call.
	//
	// It exists so a missing environment variable or a missing file fails INSTANTLY.
	// os.Getenv and a stat are deterministic — a second attempt cannot change the
	// answer — and retrying them would add seconds of backoff to a misconfiguration
	// that should be reported at once.
	Local() bool
}

// Config is the fully-resolved selection and per-provider settings. The caller owns
// reading these from wherever it keeps configuration, and owns validating that the
// settings for the SELECTED provider are present before calling New.
//
// Settings belonging to providers other than the selected one are ignored, not
// rejected: an operator migrating from one store to another legitimately has two sets
// in place at once.
type Config struct {
	// Provider is one of the Provider* constants. Empty is NOT defaulted — see New.
	Provider string

	// Strict makes the provider authoritative: a secret it does not have is an error
	// rather than a lookup in the environment.
	//
	// FALSE IS THE DEFAULT, so a deployment can adopt a secret store incrementally —
	// move the database password into Vault today, leave the rest in the environment,
	// migrate the remainder later. Turning it on once everything is migrated is what
	// makes a forgotten variable a startup failure instead of a silent fall back to
	// whatever the environment happens to still hold.
	Strict bool

	// Prefix namespaces keys within the store: a secret name prefix for AWS Secrets
	// Manager, a parameter path prefix for SSM, a path prefix within the mount for
	// Vault. GCP and Azure ignore it — their key namespaces are flat and scoped by
	// IAM instead.
	Prefix string

	// AppEnv is the caller's environment name. Its ONLY use here is the plaintext
	// transport check: outside "development" a remote store addressed over http is
	// refused (see requireSecureTransport). It is passed in rather than read from the
	// environment for the reason in the package doc.
	AppEnv string

	// Timeout bounds ONE provider call. Zero takes DefaultTimeout.
	Timeout time.Duration

	// Attempts is how many times a REMOTE provider call is tried before giving up.
	// Zero takes DefaultAttempts. Local providers are always tried exactly once.
	Attempts int

	// RetryDelay is the base backoff between remote attempts; attempt N waits N times
	// this. Zero takes DefaultRetryDelay. Exposed mainly so a test does not spend
	// seconds proving that a retry happened.
	RetryDelay time.Duration

	// FilePath is the directory the file provider reads from. Zero takes
	// DefaultFilePath.
	FilePath string

	// AWSRegion is the region for aws_secrets and aws_ssm. Credentials come from the
	// standard AWS chain (environment, instance role, web identity, shared profile) —
	// this package never reads them.
	AWSRegion string

	// Vault settings. VaultToken empty selects AppRole authentication, which needs
	// VaultRoleID and VaultSecretID. VaultMount defaults to DefaultVaultMount and
	// VaultField to DefaultVaultField.
	VaultAddress  string
	VaultToken    string
	VaultMount    string
	VaultField    string
	VaultRoleID   string
	VaultSecretID string

	// GCPProjectID is required by the gcp provider. Credentials come from Application
	// Default Credentials.
	GCPProjectID string

	// AzureVaultURL is the Key Vault endpoint required by azure_kv. Credentials come
	// from DefaultAzureCredential.
	AzureVaultURL string
}

// Defaults for the Config fields that have one. A caller may override every one; the
// values here are what an unset field means.
const (
	// DefaultTimeout caps each external provider call.
	DefaultTimeout = 10 * time.Second
	// DefaultAttempts is the remote-provider try count, matching the reference
	// implementation.
	DefaultAttempts = 3
	// DefaultRetryDelay is the base backoff between remote attempts.
	DefaultRetryDelay = time.Second
	// DefaultFilePath is where Docker mounts secrets.
	DefaultFilePath = "/run/secrets"
	// DefaultVaultMount is the conventional KV v2 mount.
	DefaultVaultMount = "secret"
	// DefaultVaultField is the field within a Vault KV entry holding the value.
	DefaultVaultField = "value"
)

// source records WHERE a value came from, for the audit line only.
type source string

const (
	sourceProvider source = "provider"
	sourceEnvFall  source = "env-fallback"
)

// Manager resolves secrets through one Provider, applying the retry, fallback,
// normalization and audit policy that must be the same whichever store is selected.
//
// It is safe for concurrent use: nothing is mutated after New, and the built-in
// providers are themselves concurrency-safe.
type Manager struct {
	provider Provider
	strict   bool

	attempts   int
	retryDelay time.Duration
}

// New builds a Manager for cfg.Provider.
//
// The provider name is validated HERE as well as (ideally) in the caller's own
// configuration validation, and the duplication is deliberate. The stub this replaced
// logged a warning for an unknown name and fell back to the env provider, which is
// the exact fail-open this rejects: a typo — "hashicorp" instead of "vault" — would
// start the service reading environment variables while the operator believed it was
// reading Vault, and if stale values happened to be present it would boot with them.
// An empty name is refused for the same reason rather than defaulting to env: a
// caller that forgot to set the field should be told, not guessed for.
func New(cfg Config) (*Manager, error) {
	if err := ValidateProvider(cfg.Provider); err != nil {
		return nil, err
	}
	provider, err := newProvider(cfg)
	if err != nil {
		return nil, err
	}
	return NewWithProvider(provider, cfg)
}

// NewWithProvider wraps a Provider the caller supplies, applying the same policy New
// does. It is the seam for a store this package does not implement and for a fake in
// a test; the provider is used as given and no name validation applies to it.
func NewWithProvider(provider Provider, cfg Config) (*Manager, error) {
	if provider == nil {
		return nil, fmt.Errorf("secret: a provider is required")
	}
	m := &Manager{
		provider:   provider,
		strict:     cfg.Strict,
		attempts:   cfg.Attempts,
		retryDelay: cfg.RetryDelay,
	}
	if m.attempts < 1 {
		m.attempts = DefaultAttempts
	}
	if m.retryDelay <= 0 {
		m.retryDelay = DefaultRetryDelay
	}
	return m, nil
}

// newProvider constructs the store named by cfg.Provider. The caller is expected to
// have already refused a selection whose required settings are absent; the errors
// here are the backstop for one that reaches this far.
func newProvider(cfg Config) (Provider, error) {
	switch cfg.Provider {
	case ProviderEnv:
		return &envProvider{}, nil

	case ProviderFile:
		basePath := cfg.FilePath
		if basePath == "" {
			basePath = DefaultFilePath
		}
		return &fileProvider{basePath: basePath}, nil

	case ProviderAWSSecrets:
		return newAWSSecretsProvider(cfg.AWSRegion, cfg.Prefix, timeoutOrDefault(cfg.Timeout))

	case ProviderAWSSSM:
		return newAWSSSMProvider(cfg.AWSRegion, cfg.Prefix, timeoutOrDefault(cfg.Timeout))

	case ProviderVault:
		// Every secret this manager resolves crosses this connection. A Vault address
		// is conventionally plaintext for a local dev server, so an operator who
		// selects vault and points it at a remote host over http would otherwise ship
		// credentials in the clear without a word.
		if err := requireSecureTransport("vault address", cfg.VaultAddress, cfg.AppEnv); err != nil {
			return nil, err
		}
		return newVaultProvider(cfg)

	case ProviderGCP:
		if cfg.GCPProjectID == "" {
			return nil, fmt.Errorf("secret: provider %s requires a GCP project id", ProviderGCP)
		}
		return newGCPProvider(cfg.GCPProjectID, timeoutOrDefault(cfg.Timeout))

	case ProviderAzureKV:
		if cfg.AzureVaultURL == "" {
			return nil, fmt.Errorf("secret: provider %s requires a Key Vault URL", ProviderAzureKV)
		}
		// Same rule as Vault: this endpoint carries an Azure token that can read every
		// secret in the vault.
		if err := requireSecureTransport("Key Vault URL", cfg.AzureVaultURL, cfg.AppEnv); err != nil {
			return nil, err
		}
		return newAzureKeyVaultProvider(cfg.AzureVaultURL, timeoutOrDefault(cfg.Timeout))

	default:
		// Unreachable: New validates the name first. Kept so a future provider added
		// to KnownProviders without a branch here fails loudly instead of returning a
		// nil provider.
		return nil, fmt.Errorf("secret: provider %q has no constructor", cfg.Provider)
	}
}

func timeoutOrDefault(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultTimeout
	}
	return d
}

// ProviderName reports which store this manager reads, for a boot log line.
func (m *Manager) ProviderName() string { return m.provider.Name() }

// Strict reports whether the provider is authoritative — that is, whether a secret it
// does not have may still be read from the environment.
func (m *Manager) Strict() bool { return m.strict }

// Get fetches a REQUIRED secret. Absent from both the provider and (when permitted)
// the environment is an error, as is an empty value: a credential configured to the
// empty string is a credential nobody set.
func (m *Manager) Get(ctx context.Context, key string) ([]byte, error) {
	raw, src, found, err := m.resolve(ctx, key)
	if err != nil {
		return nil, err
	}
	if !found {
		if m.strict {
			return nil, fmt.Errorf("secret: %q not found in provider %q (strict mode is on, so the environment is not consulted)",
				key, m.provider.Name())
		}
		return nil, fmt.Errorf("secret: %q not found in provider %q or the environment", key, m.provider.Name())
	}
	normalized, err := normalizeSecret(key, raw)
	if err != nil {
		return nil, err
	}
	if len(normalized) == 0 {
		return nil, fmt.Errorf("secret: %q is empty", key)
	}
	m.audit("loaded secret", key, src)
	return normalized, nil
}

// GetString is Get for a text value.
func (m *Manager) GetString(ctx context.Context, key string) (string, error) {
	data, err := m.Get(ctx, key)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// GetOptional fetches a secret that is allowed to be absent, returning nil when it is
// not configured anywhere.
//
// "Absent" means the provider said so and the environment does not have it either.
// Any other failure — a malformed base64 payload, an unreachable store — is still an
// error, because "the store is down" must never be read as "this credential is
// intentionally unset". That mistake starts a service with no password against a
// dependency that requires one.
func (m *Manager) GetOptional(ctx context.Context, key string) ([]byte, error) {
	raw, src, found, err := m.resolve(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("secret: failed to load optional %q: %w", key, err)
	}
	if !found {
		return nil, nil
	}
	normalized, err := normalizeSecret(key, raw)
	if err != nil {
		return nil, err
	}
	if len(normalized) == 0 {
		return nil, nil
	}
	m.audit("loaded optional secret", key, src)
	return normalized, nil
}

// GetStringOptional is GetOptional for a text value.
func (m *Manager) GetStringOptional(ctx context.Context, key string) (string, error) {
	data, err := m.GetOptional(ctx, key)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// resolve fetches a key from the provider, falling back to the environment ONLY when
// the provider positively reports it absent. Returns the raw value, where it came
// from, and whether it was found at all.
func (m *Manager) resolve(ctx context.Context, key string) ([]byte, source, bool, error) {
	raw, err := m.fetch(ctx, key)
	switch {
	case err == nil:
		return raw, sourceProvider, true, nil
	case !errors.Is(err, ErrSecretNotFound):
		// Unreachable, unauthorized, malformed — a real failure. NEVER fall back:
		// that is the difference between "not configured" and "the secret store is
		// down", and conflating them is how a service quietly starts with the wrong
		// credential while its operator believes the store is authoritative.
		return nil, "", false, err
	}

	// Definitively absent from the provider.
	if m.provider.Name() == ProviderEnv {
		// The environment WAS the provider; there is no second source to consult, and
		// pretending otherwise would report the same lookup twice.
		return nil, "", false, nil
	}
	if m.strict {
		return nil, "", false, nil
	}
	if value := os.Getenv(key); value != "" {
		return []byte(value), sourceEnvFall, true, nil
	}
	return nil, "", false, nil
}

// fetch calls the provider, retrying only for remote stores where a failure may be
// transient.
func (m *Manager) fetch(ctx context.Context, key string) ([]byte, error) {
	var lastErr error
	for attempt := 1; attempt <= m.attempts; attempt++ {
		value, err := m.provider.Get(ctx, key)
		if err == nil {
			return value, nil
		}
		lastErr = err
		// A definitive "absent" will not change on retry, and neither will a local
		// read. A cancelled context will not either, and retrying it would ignore the
		// caller's deadline.
		if errors.Is(err, ErrSecretNotFound) || m.provider.Local() || ctx.Err() != nil {
			return nil, err
		}
		if attempt < m.attempts {
			slog.Warn("secret: failed to load, retrying",
				"provider", m.provider.Name(), "key", key, "attempt", attempt, "error", err)
			select {
			case <-time.After(time.Duration(attempt) * m.retryDelay):
			case <-ctx.Done():
				return nil, err
			}
		}
	}
	return nil, fmt.Errorf("secret: failed to load %q from provider %q after %d attempts: %w",
		key, m.provider.Name(), m.attempts, lastErr)
}

// audit records WHERE a secret came from.
//
// Without it an operator cannot answer "is this credential actually being served by
// Vault?" — which is exactly what an auditor asks, and the fallback makes the answer
// non-obvious by design. The VALUE is never logged, only its key and its origin.
func (m *Manager) audit(msg, key string, src source) {
	slog.Info(msg, "key", key, "provider", m.provider.Name(), "source", string(src))
}

// normalizeSecret applies the value handling that must be IDENTICAL across every
// provider, because swapping the provider is supposed to be transparent to the
// caller.
//
// Two behaviours used to differ per provider:
//
//   - `base64:` decoding was implemented only by the env provider, so a secret stored
//     base64-encoded worked locally and silently arrived still-encoded from AWS,
//     Vault, GCP or Azure. It is also how binary key material survives a text-only
//     store, so it cannot simply be dropped.
//   - Trailing whitespace was stripped by the string accessor but NOT by the one
//     returning the raw bytes used for key material. A secret file written the obvious
//     way (`echo value > secret`) carries a trailing newline, so the encryption key
//     the app used was one byte longer than the one the operator stored — a silent
//     mismatch, not an error.
//
// NOTE FOR CALLERS WITH THEIR OWN ENCODING LAYER: a value whose own format is hex or
// base64 (a root key, say) should be stored in that format directly, NOT with a
// `base64:` prefix. The prefix is consumed here and the caller receives decoded raw
// bytes, which its own parser will then reject — loudly, at boot, which is the right
// failure, but the wrong thing to configure.
func normalizeSecret(key string, raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if encoded, ok := bytes.CutPrefix(trimmed, []byte("base64:")); ok {
		decoded, err := base64.StdEncoding.DecodeString(string(encoded))
		if err != nil {
			return nil, fmt.Errorf("secret: failed to decode base64 secret %q: %w", key, err)
		}
		return decoded, nil
	}
	return trimmed, nil
}

// requireSecureTransport refuses a cleartext secret-store endpoint outside
// development. Loopback stays permitted so a local Vault dev server still works, and
// any TLS endpoint is accepted anywhere.
//
// appEnv is the caller's environment name; anything other than the exact string
// "development" reads as production, so a typo fails CLOSED.
func requireSecureTransport(what, rawURL, appEnv string) error {
	if strings.TrimSpace(rawURL) == "" {
		return fmt.Errorf("secret: %s is required", what)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("secret: %s is not a valid URL: %w", what, err)
	}
	if strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		slog.Warn("secret: store reached over plaintext HTTP on loopback — acceptable for local development only",
			"setting", what, "address", rawURL)
		return nil
	}
	if appEnv != envDevelopment {
		return fmt.Errorf("secret: %s must use https outside %s (got %q): secrets would cross the network in cleartext",
			what, envDevelopment, rawURL)
	}
	slog.Warn("secret: store reached over plaintext HTTP — this must be https before production",
		"setting", what, "address", rawURL)
	return nil
}

// envDevelopment is the one Config.AppEnv value in which a plaintext remote store is
// tolerated. Compared exactly, so "dev" or "Development" reads as production.
const envDevelopment = "development"

// storeKeyName is the store-side name for a configuration key: lowercased with
// underscores replaced by hyphens, e.g. DB_PASSWORD → db-password.
//
// One helper for every provider because the mapping has to be the same in all of
// them: a key that resolves to two different names depending on the store is a
// migration that silently loses a secret. Hyphen-lowercase is the intersection of
// what all five remote stores accept — Azure Key Vault names in particular allow only
// lowercase letters, digits and hyphens.
func storeKeyName(key string) string {
	return strings.ToLower(strings.ReplaceAll(key, "_", "-"))
}
