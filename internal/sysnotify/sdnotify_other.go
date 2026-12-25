//go:build !unix

package sysnotify

// Notify is a no-op on non-Unix platforms (Windows).
func Notify(_ string) (bool, error) {
	return false, nil
}

// NotifyReady is a no-op on non-Unix platforms (Windows).
func NotifyReady() (bool, error) {
	return false, nil
}
