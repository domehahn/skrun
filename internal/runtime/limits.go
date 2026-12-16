package runtime

import (
	"fmt"

	"github.com/domehahn/skrun/internal/policy"
)

// PrlimitArgs returns the util-linux prlimit options that enforce the resource limits of a policy on the sandboxed command, or nil when the policy sets
// none. max_memory_mb is the address-space limit (RLIMIT_AS), max_pids RLIMIT_NPROC, max_fds RLIMIT_NOFILE and max_cpu_seconds RLIMIT_CPU. (max_cpus
// is a CPU count and has no rlimit; the Linux backend does not enforce it.) Both soft and hard limit are set, so the command cannot raise them again.
func PrlimitArgs(l *policy.ResourceLimits) []string {
	if l == nil {
		return nil
	}
	var a []string
	if l.MaxMemoryMB > 0 {
		a = append(a, fmt.Sprintf("--as=%d", int64(l.MaxMemoryMB)*1024*1024))
	}
	if l.MaxPIDs > 0 {
		a = append(a, fmt.Sprintf("--nproc=%d", l.MaxPIDs))
	}
	if l.MaxFDs > 0 {
		a = append(a, fmt.Sprintf("--nofile=%d", l.MaxFDs))
	}
	if l.MaxCPUSeconds > 0 {
		a = append(a, fmt.Sprintf("--cpu=%d", l.MaxCPUSeconds))
	}
	return a
}
