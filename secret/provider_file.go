package secret

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

// fileProvider reads secrets from files under a base directory — Docker secrets
// mounted at /run/secrets, a Kubernetes projected volume, or a directory the operator
// chose.
//
// File naming: <basePath>/<key-lowercased-hyphens>, e.g. DB_PASSWORD →
// /run/secrets/db-password. The mapping is storeKeyName, shared with every remote
// provider, so a secret keeps its name across a migration.
type fileProvider struct{ basePath string }

func (*fileProvider) Name() string { return ProviderFile }

// Local is true: a stat is deterministic, and backing off three times before
// reporting a path that does not exist is three seconds of nothing.
func (*fileProvider) Local() bool { return true }

func (f *fileProvider) Get(_ context.Context, key string) ([]byte, error) {
	// filepath.Join rather than string concatenation, and the name is derived from the
	// key by storeKeyName — which lowercases and replaces underscores, so it cannot
	// produce a separator or a "..".
	path := filepath.Join(f.basePath, storeKeyName(key))
	data, err := os.ReadFile(path) // #nosec G304 -- reads only <configured dir>/<sanitized key>
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("secret file %q: %w", path, ErrSecretNotFound)
		}
		// A permission error or an I/O fault is NOT "absent" — a secret file the
		// process cannot read is a deployment mistake, and reporting it as absent
		// would fall back to the environment and hide it.
		return nil, fmt.Errorf("failed to read secret file %q: %w", path, err)
	}
	return data, nil
}
