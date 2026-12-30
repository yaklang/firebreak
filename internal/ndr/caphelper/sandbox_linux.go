//go:build linux

package caphelper

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	seccompSetModeFilter   = 1
	seccompFilterFlagTsync = 1
)

// DropPrivilegesAndLockReadOnly irrevocably removes capture capabilities and
// installs a thread-synchronized (SECCOMP_FILTER_FLAG_TSYNC) seccomp-bpf filter
// across all OS threads in the process, blocking packet injection, new socket
// creation, and process execution syscalls. It must be called after the pcap
// handle and BPF filter are active and before reading packets from the wire.
func DropPrivilegesAndLockReadOnly() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_DUMPABLE): %w", err)
	}

	hdr := unix.CapUserHeader{
		Version: 0x20080522, // _LINUX_CAPABILITY_VERSION_3
		Pid:     0,
	}
	var data [2]unix.CapUserData
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capset(drop all): %w", err)
	}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}

	filters := buildReadOnlySeccompFilter()
	prog := unix.SockFprog{
		Len:    uint16(len(filters)),
		Filter: &filters[0],
	}
	// SECCOMP_FILTER_FLAG_TSYNC synchronizes both NO_NEW_PRIVS and the filter
	// across all threads (including CGO threads) atomically in the kernel.
	if _, _, errno := unix.Syscall(
		unix.SYS_SECCOMP,
		seccompSetModeFilter,
		seccompFilterFlagTsync,
		uintptr(unsafe.Pointer(&prog)),
	); errno != 0 {
		if errno == unix.ENOSYS || errno == unix.EINVAL {
			if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0); err != nil {
				return fmt.Errorf("prctl(PR_SET_SECCOMP): %w", err)
			}
		} else {
			return fmt.Errorf("seccomp(TSYNC): %w", errno)
		}
	}
	runtime.KeepAlive(filters)
	runtime.KeepAlive(prog)
	return nil
}

func seccompArch() (uint32, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return unix.AUDIT_ARCH_X86_64, true
	case "arm64":
		return unix.AUDIT_ARCH_AARCH64, true
	default:
		return 0, false
	}
}

func blockedReadOnlySyscalls() []uint32 {
	return []uint32{
		unix.SYS_SENDTO,
		unix.SYS_SENDMSG,
		unix.SYS_SENDMMSG,
		unix.SYS_SOCKET,
		unix.SYS_EXECVE,
		unix.SYS_EXECVEAT,
	}
}

func buildReadOnlySeccompFilter() []unix.SockFilter {
	const (
		bpfLD  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		bpfJmp = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		bpfRet = unix.BPF_RET | unix.BPF_K
	)

	rejectErrno := uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
	arch, ok := seccompArch()
	if !ok {
		// On unsupported architectures fail closed for unknown arch.
		arch = 0
	}

	// seccomp_data layout: nr at offset 0, arch at offset 4.
	filters := make([]unix.SockFilter, 0, 16)
	filters = append(filters, unix.SockFilter{Code: bpfLD, K: 4})
	// If arch matches, skip the deny instruction; otherwise deny.
	filters = append(filters, unix.SockFilter{Code: bpfJmp, Jt: 1, Jf: 0, K: arch})
	filters = append(filters, unix.SockFilter{Code: bpfRet, K: rejectErrno})

	filters = append(filters, unix.SockFilter{Code: bpfLD, K: 0})
	for _, nr := range blockedReadOnlySyscalls() {
		// If syscall matches, fall through to the next RET deny; otherwise skip it.
		filters = append(filters, unix.SockFilter{Code: bpfJmp, Jt: 0, Jf: 1, K: nr})
		filters = append(filters, unix.SockFilter{Code: bpfRet, K: rejectErrno})
	}
	filters = append(filters, unix.SockFilter{Code: bpfRet, K: unix.SECCOMP_RET_ALLOW})
	return filters
}
