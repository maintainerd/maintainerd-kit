// Package runtime defines the mode-neutral workload contract shared by every
// maintainerd runtime driver. Core renders a template into a WorkloadSpec, the
// agent hands it to its configured driver, and the driver (docker today,
// kubernetes later) translates the same spec into engine-native calls — so
// callers never depend on a specific engine. The package is deliberately
// dependency-free: types and interface only, stdlib imports only, so both
// sides of the wire (Core renders, the agent's driver executes) can share it
// without dragging an engine SDK into either.
package runtime

import (
	"context"
	"io"
	"time"
)

// Canonical label keys every driver stamps on the workloads it creates. They
// are the ownership + convergence contract: LabelResource scopes List (a
// driver must never enumerate workloads it does not own) and LabelSpecHash
// lets Ensure answer "does the running thing match the desired spec" without
// a deep diff.
const (
	// LabelResource carries the UUID of the maintainerd resource that owns
	// the workload.
	LabelResource = "maintainerd.resource"
	// LabelSpecHash carries the WorkloadSpec.SpecHash of the spec the
	// workload was created from.
	LabelSpecHash = "maintainerd.spec-hash"
)

// HealthState is the observed health of a workload.
type HealthState string

const (
	// HealthNone means the workload has no health check configured.
	HealthNone HealthState = "none"
	// HealthStarting means the health check has not yet settled.
	HealthStarting HealthState = "starting"
	// HealthHealthy means the last health check passed.
	HealthHealthy HealthState = "healthy"
	// HealthUnhealthy means the health check is failing.
	HealthUnhealthy HealthState = "unhealthy"
)

// WorkloadStatus is the observed state of a workload. Zero time values mean
// the event has not happened (e.g. FinishedAt on a running workload).
type WorkloadStatus struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Image      string      `json:"image"`
	State      string      `json:"state"`
	Running    bool        `json:"running"`
	ExitCode   int         `json:"exit_code"`
	Error      string      `json:"error,omitempty"`
	Health     HealthState `json:"health"`
	CreatedAt  time.Time   `json:"created_at"`
	StartedAt  time.Time   `json:"started_at"`
	FinishedAt time.Time   `json:"finished_at"`
}

// LogOptions controls a Logs stream.
type LogOptions struct {
	// Follow keeps the stream open, delivering new lines as they appear.
	Follow bool
	// TailLines limits output to the last N lines; 0 means everything.
	TailLines int
	// Timestamps prefixes each line with its timestamp.
	Timestamps bool
}

// Runtime is the contract every driver implements (docker now, kubernetes
// later). Drivers translate a WorkloadSpec into engine-native calls; callers
// (Core, the agent) program against this interface only.
type Runtime interface {
	// Ping verifies the underlying engine is reachable.
	Ping(ctx context.Context) error
	// Ensure converges: absent → create+start; present+hash match → no-op;
	// present+hash mismatch → replace; present but exited → restart/replace
	// per policy. Idempotent; returns the status after convergence and
	// whether anything changed.
	Ensure(ctx context.Context, spec WorkloadSpec) (WorkloadStatus, bool, error)
	// Stop gracefully stops a running workload.
	Stop(ctx context.Context, id string) error
	// Remove tears down; removeVolumes per the spec's RemoveVolumesOnTeardown.
	Remove(ctx context.Context, id string, removeVolumes bool) error
	// Status returns the observed state of a single workload.
	Status(ctx context.Context, id string) (WorkloadStatus, error)
	// List returns ONLY workloads carrying the given labels (label-scoped by
	// contract: a driver must never enumerate workloads it does not own).
	List(ctx context.Context, labels map[string]string) ([]WorkloadStatus, error)
	// Logs streams a workload's log tail; the caller owns the returned reader.
	Logs(ctx context.Context, id string, opts LogOptions) (io.ReadCloser, error)
}
