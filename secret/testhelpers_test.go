package secret

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	awsssm "github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/googleapis/gax-go/v2"
	vaultapi "github.com/hashicorp/vault/api"

	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	grpccodes "google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
)

// The fakes below stand in for the five cloud SDKs. There is no network and no
// credential anywhere in this suite: a provider that can only be tested against a
// live account is a provider whose not-found classification reaches production
// unverified, and that classification is the one thing this package must not get
// wrong.

// ─── generic scripted provider ──────────────────────────────────────────────

// scriptedProvider is a Provider with per-key outcomes, used for the fallback and
// retry behaviour where the store's identity does not matter — only whether it
// answered "absent", "here it is", or "I am broken".
type scriptedProvider struct {
	name   string
	local  bool
	values map[string]string
	errs   map[string]error
	calls  int
}

func (p *scriptedProvider) Name() string { return p.name }
func (p *scriptedProvider) Local() bool  { return p.local }

func (p *scriptedProvider) Get(_ context.Context, key string) ([]byte, error) {
	p.calls++
	if err, ok := p.errs[key]; ok {
		return nil, err
	}
	if v, ok := p.values[key]; ok {
		return []byte(v), nil
	}
	return nil, notFound(key)
}

// notFound mimics a provider positively reporting a key as absent.
func notFound(key string) error {
	return errors.Join(errors.New("scripted: "+key), ErrSecretNotFound)
}

// outage mimics a store that is unreachable — the case that must NEVER fall back.
func outage() error { return errors.New("vault: connection refused") }

// isNotFound is the classification the fallback rule turns on, spelled out so a test
// reads as the question it is asking.
func isNotFound(err error) bool { return errors.Is(err, ErrSecretNotFound) }

// newTestManager wraps a provider with a short retry delay, so a test that proves a
// retry happened does not spend seconds doing it.
func newTestManager(t *testing.T, p Provider, cfg Config) *Manager {
	t.Helper()
	if cfg.RetryDelay == 0 {
		cfg.RetryDelay = time.Microsecond
	}
	m, err := NewWithProvider(p, cfg)
	if err != nil {
		t.Fatalf("NewWithProvider: %v", err)
	}
	return m
}

// ─── AWS Secrets Manager fake ───────────────────────────────────────────────

type fakeAWSSecrets struct {
	value   *string
	binary  []byte
	err     error
	lastID  string
	callsIn int
}

func (f *fakeAWSSecrets) GetSecretValue(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	f.callsIn++
	if in.SecretId != nil {
		f.lastID = *in.SecretId
	}
	if f.err != nil {
		return nil, f.err
	}
	return &secretsmanager.GetSecretValueOutput{SecretString: f.value, SecretBinary: f.binary}, nil
}

func awsSecretsNotFound() error { return &smtypes.ResourceNotFoundException{} }

// ─── AWS SSM fake ───────────────────────────────────────────────────────────

type fakeAWSSSM struct {
	value    *string
	err      error
	lastPath string
}

func (f *fakeAWSSSM) GetParameter(_ context.Context, in *awsssm.GetParameterInput, _ ...func(*awsssm.Options)) (*awsssm.GetParameterOutput, error) {
	if in.Name != nil {
		f.lastPath = *in.Name
	}
	if f.err != nil {
		return nil, f.err
	}
	return &awsssm.GetParameterOutput{Parameter: &ssmtypes.Parameter{Value: f.value}}, nil
}

func awsSSMNotFound() error { return &ssmtypes.ParameterNotFound{} }

// ─── Vault KV v2 fake ───────────────────────────────────────────────────────

type fakeVaultKV struct {
	data     map[string]any
	err      error
	lastPath string
}

func (f *fakeVaultKV) Get(_ context.Context, path string) (*vaultapi.KVSecret, error) {
	f.lastPath = path
	if f.err != nil {
		return nil, f.err
	}
	return &vaultapi.KVSecret{Data: f.data}, nil
}

func vaultNotFound() error { return &vaultapi.ResponseError{StatusCode: 404} }

// ─── GCP Secret Manager fake ────────────────────────────────────────────────

type fakeGCP struct {
	data     []byte
	err      error
	lastName string
}

func (f *fakeGCP) AccessSecretVersion(_ context.Context, req *secretmanagerpb.AccessSecretVersionRequest, _ ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	f.lastName = req.GetName()
	if f.err != nil {
		return nil, f.err
	}
	return &secretmanagerpb.AccessSecretVersionResponse{
		Payload: &secretmanagerpb.SecretPayload{Data: f.data},
	}, nil
}

func gcpNotFound() error { return grpcstatus.Error(grpccodes.NotFound, "secret not found") }

// ─── Azure Key Vault fake ───────────────────────────────────────────────────

type fakeAzure struct {
	value    *string
	err      error
	lastName string
}

func (f *fakeAzure) GetSecret(_ context.Context, name, _ string, _ *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	f.lastName = name
	if f.err != nil {
		return azsecrets.GetSecretResponse{}, f.err
	}
	return azsecrets.GetSecretResponse{Secret: azsecrets.Secret{Value: f.value}}, nil
}

func azureNotFound() error { return &azcore.ResponseError{StatusCode: 404} }

// ─── every provider, holding one stored value ───────────────────────────────

// allProvidersHolding builds one instance of EVERY provider, each configured so that
// key resolves to stored. It is what makes the contract test a real contract: the
// same bytes go into seven different stores and the same bytes must come out.
func allProvidersHolding(t *testing.T, key, stored string) map[string]Provider {
	t.Helper()

	t.Setenv(key, stored)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, storeKeyName(key)), []byte(stored), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}

	return map[string]Provider{
		ProviderEnv:        &envProvider{},
		ProviderFile:       &fileProvider{basePath: dir},
		ProviderAWSSecrets: newAWSSecrets(&fakeAWSSecrets{value: &stored}, "maintainerd/secret", 0),
		ProviderAWSSSM:     newAWSSSM(&fakeAWSSSM{value: &stored}, "maintainerd/secret", 0),
		ProviderVault: newVaultWithReader(
			&fakeVaultKV{data: map[string]any{DefaultVaultField: stored}},
			"maintainerd/secret", DefaultVaultMount, DefaultVaultField, 0),
		ProviderGCP:     newGCP(&fakeGCP{data: []byte(stored)}, "acme", 0),
		ProviderAzureKV: newAzureKeyVault(&fakeAzure{value: &stored}, 0),
	}
}
