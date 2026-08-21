package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// MountType selects how a Mount is backed.
type MountType string

const (
	// MountBind bind-mounts a host path into the workload.
	MountBind MountType = "bind"
	// MountVolume mounts a named volume managed by the engine.
	MountVolume MountType = "volume"
	// MountTmpfs mounts an in-memory filesystem (no Source).
	MountTmpfs MountType = "tmpfs"
)

// PullPolicy controls when a driver pulls the spec's image.
type PullPolicy string

const (
	// PullAlways pulls on every Ensure.
	PullAlways PullPolicy = "always"
	// PullIfNotPresent pulls only when the image is missing locally (the
	// default when the spec leaves PullPolicy empty).
	PullIfNotPresent PullPolicy = "if-not-present"
	// PullNever never pulls; Ensure fails if the image is absent.
	PullNever PullPolicy = "never"
)

// PortBinding publishes a workload port on the host.
type PortBinding struct {
	ContainerPort int    `json:"container_port"`
	HostPort      int    `json:"host_port"`
	HostIP        string `json:"host_ip,omitempty"`
	// Protocol is "tcp" or "udp"; empty defaults to tcp.
	Protocol string `json:"protocol,omitempty"`
}

// NetworkAttachment connects a workload to a named network.
type NetworkAttachment struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
}

// Mount attaches storage to a workload.
type Mount struct {
	Type     MountType `json:"type"`
	Source   string    `json:"source,omitempty"`
	Target   string    `json:"target"`
	ReadOnly bool      `json:"read_only,omitempty"`
}

// VolumeSpec is a named volume the driver ensure-creates before mounting.
type VolumeSpec struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
}

// RestartPolicy tells the engine what to do when the workload exits.
type RestartPolicy struct {
	// Name is "no", "on-failure", "always", or "unless-stopped"; empty
	// leaves the engine default.
	Name string `json:"name,omitempty"`
	// MaximumRetryCount applies to "on-failure" only.
	MaximumRetryCount int `json:"maximum_retry_count,omitempty"`
}

// HealthCheck probes a running workload.
type HealthCheck struct {
	Test        []string      `json:"test"`
	Interval    time.Duration `json:"interval,omitempty"`
	Timeout     time.Duration `json:"timeout,omitempty"`
	Retries     int           `json:"retries,omitempty"`
	StartPeriod time.Duration `json:"start_period,omitempty"`
}

// Resources caps a workload's compute footprint. Zero values mean unlimited.
type Resources struct {
	CPUShares              int64 `json:"cpu_shares,omitempty"`
	CPUQuota               int64 `json:"cpu_quota,omitempty"`
	MemoryLimitBytes       int64 `json:"memory_limit_bytes,omitempty"`
	MemoryReservationBytes int64 `json:"memory_reservation_bytes,omitempty"`
	PidsLimit              int64 `json:"pids_limit,omitempty"`
}

// Security hardens a workload. There is deliberately NO Privileged field: a
// privileged workload is host takeover, so it is unrepresentable in v1. When
// a real need appears it arrives as an explicit, policy-gated addition — not
// a bool that defaults its way into templates.
type Security struct {
	ReadOnlyRootfs  bool     `json:"read_only_rootfs,omitempty"`
	CapAdd          []string `json:"cap_add,omitempty"`
	CapDrop         []string `json:"cap_drop,omitempty"`
	SecurityOpt     []string `json:"security_opt,omitempty"`
	NoNewPrivileges bool     `json:"no_new_privileges,omitempty"`
}

// Logging selects the engine log driver for a workload.
type Logging struct {
	Driver  string            `json:"driver,omitempty"`
	Options map[string]string `json:"options,omitempty"`
}

// WorkloadSpec is the full mode-neutral desired shape of a workload — what a
// rendered template produces. Core renders it, the agent's driver executes
// it; a kubernetes driver translates the same spec later. Specs are persisted
// and shipped over the wire, so everything in here must be inert (see
// RegistryCredentialRef).
type WorkloadSpec struct {
	// Image is the image reference; it may include an @sha256 digest.
	Image      string            `json:"image"`
	Name       string            `json:"name"`
	Entrypoint []string          `json:"entrypoint,omitempty"`
	Cmd        []string          `json:"cmd,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	WorkingDir string            `json:"working_dir,omitempty"`
	User       string            `json:"user,omitempty"`

	Ports    []PortBinding       `json:"ports,omitempty"`
	Networks []NetworkAttachment `json:"networks,omitempty"`

	Mounts []Mount `json:"mounts,omitempty"`
	// Volumes are named volumes the driver ensure-creates before mounting.
	Volumes []VolumeSpec `json:"volumes,omitempty"`

	RestartPolicy RestartPolicy  `json:"restart_policy,omitempty"`
	Health        *HealthCheck   `json:"health,omitempty"`
	StopSignal    string         `json:"stop_signal,omitempty"`
	StopTimeout   *time.Duration `json:"stop_timeout,omitempty"`

	// PullPolicy defaults to PullIfNotPresent when empty.
	PullPolicy PullPolicy `json:"pull_policy,omitempty"`
	// RegistryCredentialRef is an opaque NAME referencing credentials
	// configured on the driver side. Credentials NEVER travel in a spec:
	// specs are persisted and shipped over the wire, and a name is inert
	// where a secret is a leak.
	RegistryCredentialRef string `json:"registry_credential_ref,omitempty"`

	Resources Resources `json:"resources,omitempty"`
	Security  Security  `json:"security,omitempty"`
	Logging   Logging   `json:"logging,omitempty"`

	// Platform is "os/arch"; empty means the host default.
	Platform string `json:"platform,omitempty"`

	// RemoveVolumesOnTeardown makes Remove delete the spec's named volumes
	// along with the workload.
	RemoveVolumesOnTeardown bool `json:"remove_volumes_on_teardown,omitempty"`
}

// SpecHash returns the sha256 (hex) of the spec's canonical JSON form. It is
// what drivers store on the workload (LabelSpecHash) so Ensure can answer
// "does the running thing match the desired spec" without a deep diff. The
// encoding is deterministic because encoding/json marshals map keys in sorted
// order and struct fields in declaration order — map insertion order never
// changes the hash; any field change does.
func (s WorkloadSpec) SpecHash() (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("runtime: marshal spec: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Validate checks the spec for the errors a driver cannot execute around.
// It returns the first problem found.
func (s WorkloadSpec) Validate() error {
	if s.Image == "" {
		return fmt.Errorf("runtime: spec image is required")
	}
	if s.Name == "" {
		return fmt.Errorf("runtime: spec name is required")
	}
	for _, p := range s.Ports {
		if p.ContainerPort < 1 || p.ContainerPort > 65535 {
			return fmt.Errorf("runtime: container port %d out of range 1-65535", p.ContainerPort)
		}
		if p.HostPort < 0 || p.HostPort > 65535 {
			return fmt.Errorf("runtime: host port %d out of range 0-65535", p.HostPort)
		}
		switch p.Protocol {
		case "", "tcp", "udp":
		default:
			return fmt.Errorf("runtime: port protocol %q is not tcp or udp", p.Protocol)
		}
	}
	for _, m := range s.Mounts {
		switch m.Type {
		case MountBind, MountVolume, MountTmpfs:
		default:
			return fmt.Errorf("runtime: mount type %q is not bind, volume, or tmpfs", m.Type)
		}
		if m.Target == "" {
			return fmt.Errorf("runtime: mount target is required")
		}
		if m.Source == "" && m.Type != MountTmpfs {
			return fmt.Errorf("runtime: %s mount source is required", m.Type)
		}
	}
	switch s.RestartPolicy.Name {
	case "", "no", "on-failure", "always", "unless-stopped":
	default:
		return fmt.Errorf("runtime: restart policy %q is not no, on-failure, always, or unless-stopped", s.RestartPolicy.Name)
	}
	switch s.PullPolicy {
	case "", PullAlways, PullIfNotPresent, PullNever:
	default:
		return fmt.Errorf("runtime: pull policy %q is not always, if-not-present, or never", s.PullPolicy)
	}
	if s.Health != nil && len(s.Health.Test) == 0 {
		return fmt.Errorf("runtime: health check requires a non-empty test")
	}
	for _, opt := range s.Security.SecurityOpt {
		if strings.Contains(strings.ToLower(opt), "privileged") {
			return fmt.Errorf("runtime: security opt %q rejected: privileged workloads are unrepresentable in this contract", opt)
		}
	}
	return nil
}
