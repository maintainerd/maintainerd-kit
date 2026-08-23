package secret

import (
	"context"
	"fmt"
	"time"

	gcpsm "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	grpccodes "google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ────────────────────────────────── GCP Secret Manager ─────────────────────
//
// Secret naming: projects/<project>/secrets/<key-lowercased-hyphens>/versions/latest
// e.g. DB_PASSWORD → projects/acme/secrets/db-password/versions/latest
//
// Authentication is Application Default Credentials; on GKE and Cloud Run that is
// Workload Identity with no configuration at all.
//
// Config.Prefix IS NOT APPLIED. GCP secret names are a flat per-project namespace and
// the supported way to scope access is IAM on the secret, so a prefix here would be
// decoration that looks like a boundary.

// gcpSecretsAPI is the narrow slice of the GCP Secret Manager SDK this provider calls.
type gcpSecretsAPI interface {
	AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest, opts ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error)
}

// Compile-time check that the real SDK client satisfies the narrow interface, so the
// fake in the tests cannot drift away from the API it stands in for.
var _ gcpSecretsAPI = (*gcpsm.Client)(nil)

// newGCPClient creates the GCP client. A package variable so a test can construct the
// provider without credentials.
var newGCPClient = func(ctx context.Context) (gcpSecretsAPI, error) {
	return gcpsm.NewClient(ctx)
}

type gcpProvider struct {
	projectID string
	api       gcpSecretsAPI
	timeout   time.Duration
}

func newGCPProvider(projectID string, timeout time.Duration) (Provider, error) {
	// Client construction resolves ADC, which can go to the network (the metadata
	// server, a token endpoint), so it gets the same deadline as a fetch.
	initCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	api, err := newGCPClient(initCtx)
	if err != nil {
		return nil, fmt.Errorf("gcp secret manager: failed to create client: %w", err)
	}
	return newGCP(api, projectID, timeout), nil
}

// newGCP is the injectable constructor the tests use.
func newGCP(api gcpSecretsAPI, projectID string, timeout time.Duration) Provider {
	return &gcpProvider{projectID: projectID, api: api, timeout: timeoutOrDefault(timeout)}
}

func (*gcpProvider) Name() string { return ProviderGCP }
func (*gcpProvider) Local() bool  { return false }

func (g *gcpProvider) secretVersion(key string) string {
	return fmt.Sprintf("projects/%s/secrets/%s/versions/latest", g.projectID, storeKeyName(key))
}

func (g *gcpProvider) Get(ctx context.Context, key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()

	version := g.secretVersion(key)
	result, err := g.api.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{Name: version})
	if err != nil {
		// NotFound is the store answering "no such secret". Every other gRPC code —
		// Unavailable, PermissionDenied, DeadlineExceeded, ResourceExhausted — is a
		// real failure and must not be read as "unconfigured", because only the former
		// may fall back to the environment.
		if status.Code(err) == grpccodes.NotFound {
			return nil, fmt.Errorf("gcp secret manager: %q: %w", version, ErrSecretNotFound)
		}
		return nil, fmt.Errorf("gcp secret manager: failed to access %q: %w", version, err)
	}
	if result == nil || result.Payload == nil || result.Payload.Data == nil {
		return nil, fmt.Errorf("gcp secret manager: secret %q: %w", version, ErrSecretNotFound)
	}
	return result.Payload.Data, nil
}
