//go:build !linux

package caphelper

// DropPrivilegesAndLockReadOnly is a clean no-op on non-Linux platforms.
func DropPrivilegesAndLockReadOnly() error { return nil }
