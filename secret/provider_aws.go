package secret

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	awsssm "github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

// ─────────────────────────────────── AWS Secrets Manager ───────────────────
//
// Secret naming: <prefix>/<key-lowercased-hyphens>
// e.g. prefix "maintainerd/secret" + DB_PASSWORD → maintainerd/secret/db-password
//
// Credentials come from the standard AWS chain — environment, EC2/ECS instance role,
// web identity (IRSA on EKS), or a shared profile — resolved by LoadDefaultConfig.
// That is used deliberately instead of a hand-rolled lookup: this package must not be
// the thing that decides how a workload authenticates to AWS.

// awsSecretsAPI is the narrow slice of the AWS Secrets Manager SDK this provider
// calls. One method, and that is the whole surface — which both documents what this
// package can do to an operator's secrets and makes the provider testable against a
// fake, since CI has no AWS credential.
type awsSecretsAPI interface {
	GetSecretValue(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

// Compile-time check that the real SDK client satisfies the narrow interface, so the
// fake in the tests cannot drift away from the API it stands in for.
var _ awsSecretsAPI = (*secretsmanager.Client)(nil)

type awsSecretsProvider struct {
	api     awsSecretsAPI
	prefix  string
	timeout time.Duration
}

func newAWSSecretsProvider(region, prefix string, timeout time.Duration) (Provider, error) {
	if strings.TrimSpace(region) == "" {
		return nil, fmt.Errorf("secret: provider %s requires an AWS region", ProviderAWSSecrets)
	}
	// Credential resolution can itself go to the network (IMDS, STS), so it gets the
	// same deadline as a fetch rather than an unbounded one.
	loadCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cfg, err := awsconfig.LoadDefaultConfig(loadCtx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("secret: %s could not resolve AWS credentials for region %s: %w",
			ProviderAWSSecrets, region, err)
	}
	return newAWSSecrets(secretsmanager.NewFromConfig(cfg), prefix, timeout), nil
}

// newAWSSecrets is the injectable constructor: everything past the SDK client lives
// here so the tests exercise the real adapter — naming, not-found classification —
// against a fake.
func newAWSSecrets(api awsSecretsAPI, prefix string, timeout time.Duration) Provider {
	return &awsSecretsProvider{api: api, prefix: prefix, timeout: timeoutOrDefault(timeout)}
}

func (*awsSecretsProvider) Name() string { return ProviderAWSSecrets }
func (*awsSecretsProvider) Local() bool  { return false }

func (a *awsSecretsProvider) secretID(key string) string {
	name := storeKeyName(key)
	if prefix := strings.Trim(a.prefix, "/"); prefix != "" {
		return prefix + "/" + name
	}
	return name
}

func (a *awsSecretsProvider) Get(ctx context.Context, key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()

	id := a.secretID(key)
	out, err := a.api.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(id)})
	if err != nil {
		// ResourceNotFoundException is the store answering "no such secret". Anything
		// else — throttling, credentials, network — is a real failure and must not be
		// mistaken for an unconfigured key, because only the first may fall back to
		// the environment.
		var notFound *smtypes.ResourceNotFoundException
		if errors.As(err, &notFound) {
			return nil, fmt.Errorf("aws secrets manager: %q: %w", id, ErrSecretNotFound)
		}
		return nil, fmt.Errorf("aws secrets manager: failed to get %q: %w", id, err)
	}
	if out == nil {
		return nil, fmt.Errorf("aws secrets manager: no response for %q", id)
	}
	if out.SecretString != nil {
		return []byte(*out.SecretString), nil
	}
	if out.SecretBinary != nil {
		return out.SecretBinary, nil
	}
	// A secret that exists with neither field set is a malformed store entry, not an
	// absent key: falling back here would mask it.
	return nil, fmt.Errorf("aws secrets manager: secret %q has no value", id)
}

// ─────────────────────────────── AWS SSM Parameter Store ───────────────────
//
// Parameter naming: /<prefix>/<key-lowercased-hyphens>
// e.g. prefix "maintainerd/secret" + DB_PASSWORD → /maintainerd/secret/db-password
//
// SecureString parameters are decrypted by the request (WithDecryption), which needs
// kms:Decrypt on the parameter's key in addition to ssm:GetParameter.

// awsSSMAPI is the narrow slice of the AWS SSM SDK this provider calls.
type awsSSMAPI interface {
	GetParameter(ctx context.Context, params *awsssm.GetParameterInput, optFns ...func(*awsssm.Options)) (*awsssm.GetParameterOutput, error)
}

var _ awsSSMAPI = (*awsssm.Client)(nil)

type awsSSMProvider struct {
	api     awsSSMAPI
	prefix  string
	timeout time.Duration
}

func newAWSSSMProvider(region, prefix string, timeout time.Duration) (Provider, error) {
	if strings.TrimSpace(region) == "" {
		return nil, fmt.Errorf("secret: provider %s requires an AWS region", ProviderAWSSSM)
	}
	loadCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cfg, err := awsconfig.LoadDefaultConfig(loadCtx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("secret: %s could not resolve AWS credentials for region %s: %w",
			ProviderAWSSSM, region, err)
	}
	return newAWSSSM(awsssm.NewFromConfig(cfg), prefix, timeout), nil
}

func newAWSSSM(api awsSSMAPI, prefix string, timeout time.Duration) Provider {
	return &awsSSMProvider{api: api, prefix: prefix, timeout: timeoutOrDefault(timeout)}
}

func (*awsSSMProvider) Name() string { return ProviderAWSSSM }
func (*awsSSMProvider) Local() bool  { return false }

func (a *awsSSMProvider) paramPath(key string) string {
	name := storeKeyName(key)
	if prefix := strings.Trim(a.prefix, "/"); prefix != "" {
		return "/" + prefix + "/" + name
	}
	return "/" + name
}

func (a *awsSSMProvider) Get(ctx context.Context, key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()

	path := a.paramPath(key)
	out, err := a.api.GetParameter(ctx, &awsssm.GetParameterInput{
		Name:           aws.String(path),
		WithDecryption: aws.Bool(true),
	})
	if err != nil {
		var notFound *ssmtypes.ParameterNotFound
		if errors.As(err, &notFound) {
			return nil, fmt.Errorf("aws ssm: %q: %w", path, ErrSecretNotFound)
		}
		return nil, fmt.Errorf("aws ssm: failed to get parameter %q: %w", path, err)
	}
	if out == nil || out.Parameter == nil {
		return nil, fmt.Errorf("aws ssm: parameter %q: %w", path, ErrSecretNotFound)
	}
	if out.Parameter.Value == nil {
		return nil, fmt.Errorf("aws ssm: parameter %q has no value", path)
	}
	return []byte(*out.Parameter.Value), nil
}
