//go:build linux

package sysmem

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// TotalRAMBytes reads MemTotal from /proc/meminfo on Linux (0 if unavailable).
func TotalRAMBytes() uint64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseUint(fields[1], 10, 64)
				if err == nil {
					return kb * 1024
				}
			}
			break
		}
	}
	return 0
}

// IsLowMemoryDevice reports true on hosts with less than 2 GiB of physical RAM.
func IsLowMemoryDevice() bool {
	total := TotalRAMBytes()
	return total > 0 && total < 2<<30
}
