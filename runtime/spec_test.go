package runtime

import (
	"testing"
	"time"
)

// validSpec returns a spec that passes Validate; tests mutate one field at a
// time from this baseline.
func validSpec() WorkloadSpec {
	return WorkloadSpec{
		Image: "registry.example.com/svc:1.2.3",
		Name:  "svc",
	}
}

func TestSpecHashDeterministicAcrossMapOrder(t *testing.T) {
	a := validSpec()
	a.Env = map[string]string{}
	a.Env["A"] = "1"
	a.Env["B"] = "2"
	a.Env["C"] = "3"
	a.Labels = map[string]string{}
	a.Labels[LabelResource] = "uuid-1"
	a.Labels["x"] = "y"

	b := validSpec()
	b.Labels = map[string]string{}
	b.Labels["x"] = "y"
	b.Labels[LabelResource] = "uuid-1"
	b.Env = map[string]string{}
	b.Env["C"] = "3"
	b.Env["B"] = "2"
	b.Env["A"] = "1"

	ha, err := a.SpecHash()
	if err != nil {
		t.Fatalf("SpecHash: %v", err)
	}
	hb, err := b.SpecHash()
	if err != nil {
		t.Fatalf("SpecHash: %v", err)
	}
	if ha != hb {
		t.Fatalf("map insertion order changed the hash: %s vs %s", ha, hb)
	}
}

func TestSpecHashChangesWithAnyField(t *testing.T) {
	base := validSpec()
	baseHash, err := base.SpecHash()
	if err != nil {
		t.Fatalf("SpecHash: %v", err)
	}

	timeout := 5 * time.Second
	mutations := map[string]func(*WorkloadSpec){
		"image":       func(s *WorkloadSpec) { s.Image = "other:1" },
		"name":        func(s *WorkloadSpec) { s.Name = "other" },
		"entrypoint":  func(s *WorkloadSpec) { s.Entrypoint = []string{"/bin/init"} },
		"cmd":         func(s *WorkloadSpec) { s.Cmd = []string{"serve"} },
		"env":         func(s *WorkloadSpec) { s.Env = map[string]string{"K": "v"} },
		"labels":      func(s *WorkloadSpec) { s.Labels = map[string]string{"k": "v"} },
		"working_dir": func(s *WorkloadSpec) { s.WorkingDir = "/app" },
		"user":        func(s *WorkloadSpec) { s.User = "1000:1000" },
		"ports":       func(s *WorkloadSpec) { s.Ports = []PortBinding{{ContainerPort: 80, HostPort: 8080}} },
		"networks":    func(s *WorkloadSpec) { s.Networks = []NetworkAttachment{{Name: "net"}} },
		"mounts": func(s *WorkloadSpec) {
			s.Mounts = []Mount{{Type: MountVolume, Source: "data", Target: "/data"}}
		},
		"volumes":        func(s *WorkloadSpec) { s.Volumes = []VolumeSpec{{Name: "data"}} },
		"restart_policy": func(s *WorkloadSpec) { s.RestartPolicy = RestartPolicy{Name: "always"} },
		"health":         func(s *WorkloadSpec) { s.Health = &HealthCheck{Test: []string{"CMD", "true"}} },
		"stop_signal":    func(s *WorkloadSpec) { s.StopSignal = "SIGTERM" },
		"stop_timeout":   func(s *WorkloadSpec) { s.StopTimeout = &timeout },
		"pull_policy":    func(s *WorkloadSpec) { s.PullPolicy = PullAlways },
		"registry_credential_ref": func(s *WorkloadSpec) {
			s.RegistryCredentialRef = "registry-main"
		},
		"resources": func(s *WorkloadSpec) { s.Resources = Resources{MemoryLimitBytes: 1 << 20} },
		"security":  func(s *WorkloadSpec) { s.Security = Security{ReadOnlyRootfs: true} },
		"logging":   func(s *WorkloadSpec) { s.Logging = Logging{Driver: "json-file"} },
		"platform":  func(s *WorkloadSpec) { s.Platform = "linux/arm64" },
		"remove_volumes_on_teardown": func(s *WorkloadSpec) {
			s.RemoveVolumesOnTeardown = true
		},
	}

	for name, mutate := range mutations {
		spec := validSpec()
		mutate(&spec)
		h, err := spec.SpecHash()
		if err != nil {
			t.Fatalf("%s: SpecHash: %v", name, err)
		}
		if h == baseHash {
			t.Errorf("%s: field change did not change the hash", name)
		}
	}
}

func TestValidate(t *testing.T) {
	timeout := 3 * time.Second
	tests := []struct {
		name    string
		mutate  func(*WorkloadSpec)
		wantErr bool
	}{
		{"minimal valid", func(_ *WorkloadSpec) {}, false},
		{"full valid", func(s *WorkloadSpec) {
			s.Ports = []PortBinding{{ContainerPort: 80, HostPort: 0, Protocol: "udp"}}
			s.Mounts = []Mount{
				{Type: MountBind, Source: "/host", Target: "/ctr", ReadOnly: true},
				{Type: MountTmpfs, Target: "/tmp"},
			}
			s.RestartPolicy = RestartPolicy{Name: "on-failure", MaximumRetryCount: 3}
			s.PullPolicy = PullIfNotPresent
			s.Health = &HealthCheck{Test: []string{"CMD", "true"}}
			s.StopTimeout = &timeout
			s.Security = Security{SecurityOpt: []string{"no-new-privileges:true"}}
		}, false},
		{"missing image", func(s *WorkloadSpec) { s.Image = "" }, true},
		{"missing name", func(s *WorkloadSpec) { s.Name = "" }, true},
		{"container port zero", func(s *WorkloadSpec) {
			s.Ports = []PortBinding{{ContainerPort: 0}}
		}, true},
		{"container port too high", func(s *WorkloadSpec) {
			s.Ports = []PortBinding{{ContainerPort: 70000}}
		}, true},
		{"host port negative", func(s *WorkloadSpec) {
			s.Ports = []PortBinding{{ContainerPort: 80, HostPort: -1}}
		}, true},
		{"bad protocol", func(s *WorkloadSpec) {
			s.Ports = []PortBinding{{ContainerPort: 80, Protocol: "sctp"}}
		}, true},
		{"bad mount type", func(s *WorkloadSpec) {
			s.Mounts = []Mount{{Type: "nfs", Source: "srv", Target: "/data"}}
		}, true},
		{"mount missing target", func(s *WorkloadSpec) {
			s.Mounts = []Mount{{Type: MountVolume, Source: "data"}}
		}, true},
		{"bind mount missing source", func(s *WorkloadSpec) {
			s.Mounts = []Mount{{Type: MountBind, Target: "/data"}}
		}, true},
		{"tmpfs mount without source ok", func(s *WorkloadSpec) {
			s.Mounts = []Mount{{Type: MountTmpfs, Target: "/scratch"}}
		}, false},
		{"bad restart policy", func(s *WorkloadSpec) {
			s.RestartPolicy = RestartPolicy{Name: "forever"}
		}, true},
		{"bad pull policy", func(s *WorkloadSpec) { s.PullPolicy = "sometimes" }, true},
		{"health without test", func(s *WorkloadSpec) { s.Health = &HealthCheck{} }, true},
		{"privileged security opt", func(s *WorkloadSpec) {
			s.Security = Security{SecurityOpt: []string{"privileged"}}
		}, true},
		{"privileged security opt mixed case", func(s *WorkloadSpec) {
			s.Security = Security{SecurityOpt: []string{"Privileged=true"}}
		}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := validSpec()
			tt.mutate(&spec)
			err := spec.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
