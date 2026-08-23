package secret

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
)

// ─────────────────────────────────── HashiCorp Vault (KV v2) ───────────────
//
// Secret path: <mount>/data/<prefix>/<key-lowercased-hyphens>
// e.g. secret/data/maintainerd/secret/db-password
//
// Each entry must carry the configured field (Config.VaultField, default "value"):
//
//	vault kv put secret/maintainerd/secret/db-password value=@password.txt
//
// Authentication is a static token when Config.VaultToken is set, otherwise AppRole
// from Config.VaultRoleID + Config.VaultSecretID. AppRole is the production choice; a
// static token is for a dev server.

// vaultKVReader is the narrow slice of the Vault KV v2 API this provider calls, so it
// can be faked in a test that has no Vault.
type vaultKVReader interface {
	Get(ctx context.Context, secretPath string) (*vaultapi.KVSecret, error)
}

var _ vaultKVReader = (*vaultapi.KVv2)(nil)

type vaultProvider struct {
	prefix  string
	mount   string
	field   string
	timeout time.Duration

	// client and the AppRole credentials are retained so an EXPIRED TOKEN CAN BE
	// REPLACED without restarting the process. Vault tokens always have a TTL —
	// AppRole-issued ones are often minutes — and a token set once at construction
	// and never renewed means every read after it lapses returns 403. For a manager
	// that is only read at boot that would be invisible; for a caller that re-reads a
	// secret at runtime it is a slow, silent failure whose only symptom is a warning
	// line. reauth is nil for a static token, where there is nothing to
	// re-authenticate with.
	client *vaultapi.Client
	reauth func(*vaultapi.Client) error

	mu sync.Mutex
	kv vaultKVReader
}

// vaultNewClient creates the Vault API client. A package variable so a test can build
// a provider without a server.
var vaultNewClient = vaultapi.NewClient

func newVaultProvider(cfg Config) (Provider, error) {
	apiCfg := vaultapi.DefaultConfig()
	apiCfg.Address = cfg.VaultAddress

	client, err := vaultNewClient(apiCfg)
	if err != nil {
		return nil, fmt.Errorf("vault: failed to create client for %q: %w", cfg.VaultAddress, err)
	}

	mount := cfg.VaultMount
	if mount == "" {
		mount = DefaultVaultMount
	}
	field := cfg.VaultField
	if field == "" {
		field = DefaultVaultField
	}

	p := &vaultProvider{
		prefix:  cfg.Prefix,
		mount:   mount,
		field:   field,
		timeout: timeoutOrDefault(cfg.Timeout),
		client:  client,
	}

	if cfg.VaultToken != "" {
		client.SetToken(cfg.VaultToken)
	} else {
		// AppRole. The credentials are closed over rather than re-read later, because
		// re-reading configuration at renewal time would make the renewal path depend
		// on state that has changed since boot.
		roleID, secretID := cfg.VaultRoleID, cfg.VaultSecretID
		if roleID == "" || secretID == "" {
			return nil, fmt.Errorf("vault: a token or an AppRole role id and secret id are required")
		}
		login := func(c *vaultapi.Client) error { return vaultAppRoleLogin(c, roleID, secretID) }
		if err := login(client); err != nil {
			return nil, fmt.Errorf("vault: AppRole login failed: %w", err)
		}
		p.reauth = login
	}

	p.kv = client.KVv2(mount)
	return p, nil
}

// newVaultWithReader is the injectable constructor used by the tests, so the path
// classification below is exercised against a fake rather than a server.
func newVaultWithReader(kv vaultKVReader, prefix, mount, field string, timeout time.Duration) Provider {
	if mount == "" {
		mount = DefaultVaultMount
	}
	if field == "" {
		field = DefaultVaultField
	}
	return &vaultProvider{
		prefix:  prefix,
		mount:   mount,
		field:   field,
		timeout: timeoutOrDefault(timeout),
		kv:      kv,
	}
}

func (*vaultProvider) Name() string { return ProviderVault }
func (*vaultProvider) Local() bool  { return false }

// vaultAppRoleLogin exchanges AppRole credentials for a token.
func vaultAppRoleLogin(client *vaultapi.Client, roleID, secretID string) error {
	secret, err := client.Logical().Write("auth/approle/login", map[string]any{
		"role_id":   roleID,
		"secret_id": secretID,
	})
	if err != nil {
		return fmt.Errorf("AppRole login request failed: %w", err)
	}
	if secret == nil || secret.Auth == nil {
		return fmt.Errorf("AppRole login returned no auth token")
	}
	client.SetToken(secret.Auth.ClientToken)
	return nil
}

func (v *vaultProvider) secretPath(key string) string {
	name := storeKeyName(key)
	if prefix := strings.Trim(v.prefix, "/"); prefix != "" {
		return prefix + "/" + name
	}
	return name
}

func (v *vaultProvider) Get(ctx context.Context, key string) ([]byte, error) {
	path := v.secretPath(key)

	secret, err := v.read(ctx, path)
	if err != nil && v.isAuthFailure(err) {
		// Self-heal an expired or revoked token: re-authenticate once and retry.
		// Recovering here rather than on a timer means the fix covers revocation too,
		// and there is no background goroutine to supervise.
		if rerr := v.relogin(); rerr != nil {
			return nil, fmt.Errorf("vault: read %q failed and re-authentication failed: %w (original: %v)", path, rerr, err)
		}
		secret, err = v.read(ctx, path)
	}
	if err != nil {
		var respErr *vaultapi.ResponseError
		if errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("vault: secret %q: %w", path, ErrSecretNotFound)
		}
		return nil, fmt.Errorf("vault: failed to read %q at mount %q: %w", path, v.mount, err)
	}
	if secret == nil || secret.Data == nil {
		return nil, fmt.Errorf("vault: secret %q: %w", path, ErrSecretNotFound)
	}

	val, ok := secret.Data[v.field]
	if !ok {
		// The FIELD NAMES are listed and the values are not. An entry written with the
		// wrong field name is the most common Vault mistake here, and naming what is
		// actually there turns it into a one-line fix; the values would be the secrets
		// themselves.
		names := make([]string, 0, len(secret.Data))
		for name := range secret.Data {
			names = append(names, name)
		}
		return nil, fmt.Errorf("vault: secret %q is missing field %q (found: %v)", path, v.field, names)
	}
	str, ok := val.(string)
	if !ok {
		return nil, fmt.Errorf("vault: field %q in secret %q is not a string (got %T)", v.field, path, val)
	}
	return []byte(str), nil
}

func (v *vaultProvider) read(ctx context.Context, path string) (*vaultapi.KVSecret, error) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	v.mu.Lock()
	kv := v.kv
	v.mu.Unlock()
	return kv.Get(ctx, path)
}

// isAuthFailure reports whether an error is Vault rejecting our token, as opposed to
// the secret being absent or the server being unreachable. Only the former is worth
// re-authenticating for; retrying the others with a fresh token changes nothing.
func (v *vaultProvider) isAuthFailure(err error) bool {
	if err == nil || v.reauth == nil {
		return false
	}
	var respErr *vaultapi.ResponseError
	if errors.As(err, &respErr) {
		return respErr.StatusCode == http.StatusForbidden || respErr.StatusCode == http.StatusUnauthorized
	}
	// The KVv2 helper does not always surface a typed error.
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "permission denied") || strings.Contains(msg, "invalid token")
}

func (v *vaultProvider) relogin() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.reauth == nil || v.client == nil {
		return fmt.Errorf("vault: no AppRole credentials configured; a static token cannot be renewed")
	}
	if err := v.reauth(v.client); err != nil {
		return err
	}
	slog.Info("vault: re-authenticated after token expiry")
	// KVv2 borrows the client's token at call time, so the existing handle is already
	// valid; it is rebuilt here only to keep the mount binding explicit.
	v.kv = v.client.KVv2(v.mount)
	return nil
}
