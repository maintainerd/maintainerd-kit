package secret

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

// THE CONTRACT: swapping the provider is transparent to the caller.
//
// The same stored value must yield the same bytes through every provider. Two
// behaviours used to break that — `base64:` decoding existed only in the env
// provider, and trailing whitespace was stripped only by the string accessor, not by
// the one returning the raw bytes used as key material — so both are asserted here
// against all seven stores rather than against normalizeSecret alone.
func TestSwappingTheProviderIsTransparentToTheCaller(t *testing.T) {
	const key = "DB_PASSWORD"
	want := []byte("s3cr3t")

	forms := map[string]string{
		"plain":            "s3cr3t",
		"trailing newline": "s3cr3t\n",
		"crlf":             "s3cr3t\r\n",
		"padded":           "  s3cr3t  ",
		"base64":           "base64:" + base64.StdEncoding.EncodeToString(want),
		"base64 newline":   "base64:" + base64.StdEncoding.EncodeToString(want) + "\n",
	}

	for form, stored := range forms {
		t.Run(form, func(t *testing.T) {
			for name, provider := range allProvidersHolding(t, key, stored) {
				m := newTestManager(t, provider, Config{})
				got, err := m.Get(context.Background(), key)
				if err != nil {
					t.Fatalf("%s: Get: %v", name, err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("%s: stored %q yielded %q, want %q", name, stored, got, want)
				}
			}
		})
	}
}

// Binary key material only survives a text-only store base64-encoded, so the decode
// must preserve it byte for byte through every provider.
func TestBinaryKeyMaterialSurvivesEveryProvider(t *testing.T) {
	const key = "SECRET_ROOT_KEY_BYTES"
	want := []byte{0x00, 0x01, 0xFE, 0xFF, 0x10}
	stored := "base64:" + base64.StdEncoding.EncodeToString(want)

	for name, provider := range allProvidersHolding(t, key, stored) {
		m := newTestManager(t, provider, Config{})
		got, err := m.Get(context.Background(), key)
		if err != nil {
			t.Fatalf("%s: Get: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: got % x, want % x", name, got, want)
		}
	}
}

func TestNormalizeSecretRejectsMalformedBase64(t *testing.T) {
	// A payload that claims to be base64 and is not must be an error, not a value:
	// silently handing the caller the literal string would produce a key that is
	// wrong in a way nothing detects.
	if _, err := normalizeSecret("K", []byte("base64:!!!not-base64!!!")); err == nil {
		t.Fatal("expected an error for a malformed base64 payload")
	} else if !strings.Contains(err.Error(), "decode base64") {
		t.Fatalf("error should name the decode failure, got %v", err)
	}
}

// Every provider must derive the SAME store-side name from a key, or a migration
// silently loses a secret.
func TestStoreNamingIsConsistentAcrossProviders(t *testing.T) {
	const key = "DB_PASSWORD"
	ctx := context.Background()
	value := "v"

	awsSM := &fakeAWSSecrets{value: &value}
	if _, err := newAWSSecrets(awsSM, "maintainerd/secret", 0).Get(ctx, key); err != nil {
		t.Fatalf("aws secrets: %v", err)
	}
	if awsSM.lastID != "maintainerd/secret/db-password" {
		t.Fatalf("aws secrets id = %q", awsSM.lastID)
	}

	ssm := &fakeAWSSSM{value: &value}
	if _, err := newAWSSSM(ssm, "maintainerd/secret", 0).Get(ctx, key); err != nil {
		t.Fatalf("aws ssm: %v", err)
	}
	if ssm.lastPath != "/maintainerd/secret/db-password" {
		t.Fatalf("aws ssm path = %q", ssm.lastPath)
	}

	kv := &fakeVaultKV{data: map[string]any{DefaultVaultField: value}}
	if _, err := newVaultWithReader(kv, "maintainerd/secret", DefaultVaultMount, DefaultVaultField, 0).Get(ctx, key); err != nil {
		t.Fatalf("vault: %v", err)
	}
	if kv.lastPath != "maintainerd/secret/db-password" {
		t.Fatalf("vault path = %q", kv.lastPath)
	}

	gcp := &fakeGCP{data: []byte(value)}
	if _, err := newGCP(gcp, "acme", 0).Get(ctx, key); err != nil {
		t.Fatalf("gcp: %v", err)
	}
	if gcp.lastName != "projects/acme/secrets/db-password/versions/latest" {
		t.Fatalf("gcp name = %q", gcp.lastName)
	}

	az := &fakeAzure{value: &value}
	if _, err := newAzureKeyVault(az, 0).Get(ctx, key); err != nil {
		t.Fatalf("azure: %v", err)
	}
	if az.lastName != "db-password" {
		t.Fatalf("azure name = %q", az.lastName)
	}
}

// A store that answers 404 must map onto ErrSecretNotFound, and a store that is
// broken must NOT — that distinction is the whole basis of the fallback rule, and it
// is implemented once per provider, which is where it can drift.
func TestEveryProviderClassifiesAbsenceApartFromFailure(t *testing.T) {
	ctx := context.Background()

	cases := map[string]struct {
		absent, broken Provider
	}{
		ProviderAWSSecrets: {
			absent: newAWSSecrets(&fakeAWSSecrets{err: awsSecretsNotFound()}, "p", 0),
			broken: newAWSSecrets(&fakeAWSSecrets{err: outage()}, "p", 0),
		},
		ProviderAWSSSM: {
			absent: newAWSSSM(&fakeAWSSSM{err: awsSSMNotFound()}, "p", 0),
			broken: newAWSSSM(&fakeAWSSSM{err: outage()}, "p", 0),
		},
		ProviderVault: {
			absent: newVaultWithReader(&fakeVaultKV{err: vaultNotFound()}, "p", "", "", 0),
			broken: newVaultWithReader(&fakeVaultKV{err: outage()}, "p", "", "", 0),
		},
		ProviderGCP: {
			absent: newGCP(&fakeGCP{err: gcpNotFound()}, "acme", 0),
			broken: newGCP(&fakeGCP{err: outage()}, "acme", 0),
		},
		ProviderAzureKV: {
			absent: newAzureKeyVault(&fakeAzure{err: azureNotFound()}, 0),
			broken: newAzureKeyVault(&fakeAzure{err: outage()}, 0),
		},
	}

	for name, tc := range cases {
		t.Run(name+" 404 is ErrSecretNotFound", func(t *testing.T) {
			_, err := tc.absent.Get(ctx, "DB_PASSWORD")
			if err == nil || !isNotFound(err) {
				t.Fatalf("a 404 must wrap ErrSecretNotFound, got %v", err)
			}
		})
		t.Run(name+" an outage is not", func(t *testing.T) {
			_, err := tc.broken.Get(ctx, "DB_PASSWORD")
			if err == nil {
				t.Fatal("expected an error")
			}
			if isNotFound(err) {
				t.Fatalf("an outage must NOT be reported as absence, got %v", err)
			}
		})
	}
}

// A store entry that exists but carries no value is malformed, not absent: reporting
// it as absent would fall back to the environment and hide a broken entry.
func TestAnEmptyStoreEntryIsMalformedNotAbsent(t *testing.T) {
	ctx := context.Background()

	if _, err := newAWSSecrets(&fakeAWSSecrets{}, "p", 0).Get(ctx, "K"); err == nil || isNotFound(err) {
		t.Fatalf("aws secrets: a valueless secret must be an error, got %v", err)
	}
	if _, err := newAWSSSM(&fakeAWSSSM{}, "p", 0).Get(ctx, "K"); err == nil || isNotFound(err) {
		t.Fatalf("aws ssm: a valueless parameter must be an error, got %v", err)
	}
	// A Vault entry written under the wrong field name is the common Vault mistake;
	// it must name the field rather than look like an absent secret.
	kv := &fakeVaultKV{data: map[string]any{"password": "stored-value"}}
	_, err := newVaultWithReader(kv, "p", "", "", 0).Get(ctx, "K")
	if err == nil || isNotFound(err) {
		t.Fatalf("vault: a wrong field name must be an error, got %v", err)
	}
	if !strings.Contains(err.Error(), DefaultVaultField) || !strings.Contains(err.Error(), "password") {
		t.Fatalf("the error must name the expected and the present field NAMES, got %v", err)
	}
	// The names are diagnostic; the values are the secrets. Only names may appear.
	if strings.Contains(err.Error(), "stored-value") {
		t.Fatalf("the error must not disclose the value: %v", err)
	}
}
