package secret

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

// ──────────────────────────────────── Azure Key Vault ──────────────────────
//
// Secret naming: <key-lowercased-hyphens>, e.g. DB_PASSWORD → db-password. Key Vault
// names allow only lowercase letters, digits and hyphens, which is why storeKeyName
// uses that alphabet for every provider rather than one form per store.
//
// Authentication is DefaultAzureCredential, which tries in order: environment
// variables (AZURE_TENANT_ID + AZURE_CLIENT_ID + AZURE_CLIENT_SECRET), Workload
// Identity on AKS, Managed Identity, then the Azure CLI for local development.
//
// Config.Prefix IS NOT APPLIED — the vault's name namespace is flat, and access is
// scoped by vault and by policy.

// azureSecretsAPI is the narrow slice of the Azure Key Vault secrets SDK this
// provider calls.
type azureSecretsAPI interface {
	GetSecret(ctx context.Context, name string, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error)
}

// Compile-time check that the real SDK client satisfies the narrow interface, so the
// fake in the tests cannot drift away from the API it stands in for.
var _ azureSecretsAPI = (*azsecrets.Client)(nil)

// newAzureClient creates credential and client. A package variable so a test can
// construct the provider without credentials.
var newAzureClient = func(vaultURL string) (azureSecretsAPI, error) {
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("azure key vault: failed to obtain credentials: %w", err)
	}
	client, err := azsecrets.NewClient(vaultURL, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("azure key vault: failed to create client for %q: %w", vaultURL, err)
	}
	return client, nil
}

type azureKeyVaultProvider struct {
	api     azureSecretsAPI
	timeout time.Duration
}

func newAzureKeyVaultProvider(vaultURL string, timeout time.Duration) (Provider, error) {
	api, err := newAzureClient(vaultURL)
	if err != nil {
		return nil, err
	}
	return newAzureKeyVault(api, timeout), nil
}

// newAzureKeyVault is the injectable constructor the tests use.
func newAzureKeyVault(api azureSecretsAPI, timeout time.Duration) Provider {
	return &azureKeyVaultProvider{api: api, timeout: timeoutOrDefault(timeout)}
}

func (*azureKeyVaultProvider) Name() string { return ProviderAzureKV }
func (*azureKeyVaultProvider) Local() bool  { return false }

func (a *azureKeyVaultProvider) Get(ctx context.Context, key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()

	name := storeKeyName(key)
	// An empty version string fetches the current version.
	result, err := a.api.GetSecret(ctx, name, "", nil)
	if err != nil {
		// 404 is the vault answering "no such secret". 401, 403, 429 and 5xx are real
		// failures and must not be read as "unconfigured" — a policy that does not
		// grant `get` would otherwise look exactly like a secret nobody created, and
		// fall back to the environment.
		var respErr *azcore.ResponseError
		if errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("azure key vault: %q: %w", name, ErrSecretNotFound)
		}
		return nil, fmt.Errorf("azure key vault: failed to get secret %q: %w", name, err)
	}
	if result.Value == nil {
		return nil, fmt.Errorf("azure key vault: secret %q: %w", name, ErrSecretNotFound)
	}
	return []byte(*result.Value), nil
}
