//go:build linux

package runtime

func peakRSSKB(maxrss int64) int64 { return maxrss } // Linux reports ru_maxrss in kilobytes
