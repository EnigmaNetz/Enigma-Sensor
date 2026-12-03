//go:build !linux && !darwin && !windows

package zeekruntime

import (
	"fmt"
	"runtime"
)

// Resolve errors: the sensor has no Zeek location for this platform.
func Resolve() (Runtime, error) {
	return Runtime{}, fmt.Errorf("no Zeek runtime is defined for %s", runtime.GOOS)
}
