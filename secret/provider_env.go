package secret

import (
	"context"
	"fmt"
	"os"
)

// envProvider reads secrets from the process environment.
//
// This is the one provider for which os.Getenv is the STORE rather than a knob (see
// the package doc): the key being looked up is the variable name, and no part of the
// provider's own configuration comes from the environment.
//
// An empty variable is reported as ABSENT rather than as an empty value. A container
// runtime that templates an unset variable produces "" rather than omitting it, so
// treating the two differently would make "the variable is not set" indistinguishable
// from "the operator set it to nothing" for the majority of real deployments.
type envProvider struct{}

func (*envProvider) Name() string { return ProviderEnv }

// Local is true: os.Getenv is deterministic, so a second attempt cannot change the
// answer and a missing variable must fail instantly.
func (*envProvider) Local() bool { return true }

func (*envProvider) Get(_ context.Context, key string) ([]byte, error) {
	value := os.Getenv(key)
	if value == "" {
		return nil, fmt.Errorf("environment variable %q: %w", key, ErrSecretNotFound)
	}
	return []byte(value), nil
}
