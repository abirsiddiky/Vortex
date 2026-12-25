//go:build !linux

package sysmem

// TotalRAMBytes returns 0 when physical RAM detection is not implemented for this OS.
func TotalRAMBytes() uint64 {
	return 0
}

// IsLowMemoryDevice reports false when physical RAM is unknown or >= 2 GiB.
func IsLowMemoryDevice() bool {
	return false
}
