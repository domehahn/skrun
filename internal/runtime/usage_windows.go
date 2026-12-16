//go:build windows

package runtime

import "os"

// Usage is not measured on Windows.
type Usage struct{ CPUMS, PeakMemoryKB, PeakPIDs int64 }

func (u *Usage) record(*os.ProcessState) {}
