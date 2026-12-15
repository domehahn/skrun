//go:build !windows

package runtime

import (
	"os"
	"syscall"
)

// Usage receives the kernel's accounting of the sandboxed process tree (evaluation mode).
type Usage struct{ CPUMS, PeakMemoryKB int64 }

func (u *Usage) record(ps *os.ProcessState) {
	if u == nil || ps == nil {
		return
	}
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok || ru == nil {
		return
	}
	u.CPUMS = int64(ru.Utime.Sec)*1000 + int64(ru.Utime.Usec)/1000 + int64(ru.Stime.Sec)*1000 + int64(ru.Stime.Usec)/1000
	u.PeakMemoryKB = peakRSSKB(int64(ru.Maxrss))
}
