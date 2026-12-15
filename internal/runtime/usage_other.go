//go:build !linux && !windows

package runtime

func peakRSSKB(maxrss int64) int64 { return maxrss / 1024 } // darwin and the BSDs report bytes
