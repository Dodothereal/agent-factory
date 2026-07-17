//go:build darwin

package proctree

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The darwin backend reads the kernel process table through sysctl, which is
// the platform's answer to Linux's /proc. See proctree.go for the contract
// every backend owes its callers.
//
// Sources, and why each:
//
//   - kern.proc.all (KERN_PROC_ALL) — the whole table as []kinfo_proc, giving
//     pid, ppid, start time and comm in one call.
//   - getsid(2) — the kernel session id. kinfo_proc carries e_sess, but it is a
//     POINTER into kernel memory, not an id, so it is useless to us; getsid is
//     the only readable source. It costs one syscall per process, which is why
//     snapshot pays it once rather than callers paying it per lookup.
//   - kern.procargs2 (KERN_PROCARGS2) — argv AND envp with their NUL
//     separators intact. This is the darwin equivalent of /proc/<pid>/cmdline
//     and /proc/<pid>/environ, and preserving those separators is what makes
//     spaced-install detection work here (#1942).
//   - proc_info(PROC_PIDTASKINFO) — cumulative CPU. kinfo_proc's p_uticks /
//     p_sticks are legacy fields the modern XNU kernel does not populate, so
//     reading them would report a confident 0% for a process pegging a core.
//
// Nothing here reports a read failure as an empty result: an unreadable
// process table returns an error, and an unreadable CPU counter returns
// ErrCPUUnknown rather than zero.

// snapshot reads the whole kernel process table via sysctl.
func snapshot() (map[int]Process, error) {
	kps, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, fmt.Errorf("reading the kernel process table (kern.proc.all): %w", err)
	}
	if len(kps) == 0 {
		// Unreachable on a running system — launchd is pid 1 and always
		// present — so an empty table means the read did not work rather
		// than that nothing is running. Saying so is the whole point of
		// this package (#1939): an empty snapshot handed back as success is
		// how blindness gets rendered as health.
		return nil, errors.New("kern.proc.all returned an empty process table, which cannot happen on a running system")
	}
	procs := make(map[int]Process, len(kps))
	for i := range kps {
		p, ok := processFromKinfo(&kps[i])
		if !ok {
			continue
		}
		procs[p.PID] = p
	}
	return procs, nil
}

// readProc reads one process's kinfo_proc. Returns an error when the pid names
// no live process, which is what makes it usable as an identity check.
func readProc(pid int) (Process, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return Process{}, err
	}
	p, ok := processFromKinfo(kp)
	if !ok {
		return Process{}, fmt.Errorf("kern.proc.pid returned no usable entry for pid %d", pid)
	}
	return p, nil
}

// processFromKinfo converts one kinfo_proc into a Process.
func processFromKinfo(kp *unix.KinfoProc) (Process, bool) {
	pid := int(kp.Proc.P_pid)
	if pid <= 0 {
		return Process{}, false
	}
	// P_starttime is wall-clock (a timeval), unlike Linux's ticks-since-boot,
	// so it serves as both the identity stamp and the age basis. Nano() keeps
	// the field-width differences between arm64 and amd64 out of this file.
	startedAt := time.Unix(0, kp.Proc.P_starttime.Nano())
	return Process{
		PID:       pid,
		PPID:      int(kp.Eproc.Ppid),
		StartID:   uint64(kp.Proc.P_starttime.Nano()),
		StartedAt: startedAt,
		SID:       sessionID(pid),
		Comm:      cString(kp.Proc.P_comm[:]),
	}, true
}

// sessionID returns pid's kernel session id, or sidUnknown when the kernel
// will not say.
//
// The failure value matters more than it looks: SessionMembers selects every
// process sharing an id, so a failure that returned 0 would make every
// unreadable process look like a member of session 0 — and reap.go feeds that
// set straight into KillEscalating. sidUnknown is a value no real session
// holds, and SessionMembers refuses to match it.
func sessionID(pid int) int {
	sid, err := unix.Getsid(pid)
	if err != nil {
		return sidUnknown
	}
	return sid
}

// readUID returns the real uid owning pid, from kinfo_proc's process
// credentials.
//
// p_ruid (the REAL uid) rather than e_ucred's effective uid, to match what
// Linux's /proc/<pid> ownership reports for the processes af inspects, and to
// match os.Getuid() — which is what the caller compares against. Nothing af
// inspects is setuid, so the two coincide in practice; picking the one the
// comparison is written against keeps it correct if that ever stops being true.
func readUID(pid int) (int, bool) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, false
	}
	return int(kp.Eproc.Pcred.P_ruid), true
}

// pSUGID is P_SUGID from <sys/proc.h>: the process has had set-id privileges
// since its last exec. Not exposed by x/sys, so it is declared here.
const pSUGID = 0x00000100

// readEnviron returns pid's initial environment, or an error wrapping
// ErrEnvUnreadable when the kernel will not serve it to us.
//
// THE GATE BELOW IS LOAD-BEARING; do not remove it as redundant.
//
// darwin serves the ENV half of procargs2 only to a process's owner (or root),
// and — this is the trap — it does not necessarily SAY it refused. The buffer
// can come back carrying argv and no env at all, which is byte-for-byte
// identical to a process started with an empty environment (`env -i cmd`). So
// the bytes cannot tell us whether we were refused, and a parser looking only
// at the bytes will hand back "no variables" with a straight face. A caller
// then reads that as "AGENT_FACTORY_HOME is not set" — a definite claim built
// on a read that never happened.
//
// (`ps` gets away with reading foreign argv because it is setgid procmod; we
// are not, and must not assume its privileges.)
//
// So we do not ask the bytes. We decide from the kernel's OWN rule, up front:
// unless we own the process (or are root), and unless the process is free of
// set-id privileges, the environment is not ours to read and we say so. That
// is correct whichever way darwin behaves — if it errors we agree with it, and
// if it silently redacts we catch what the bytes would have hidden.
//
// Linux needs no such gate: /proc/<pid>/environ is 0400, so a refusal arrives
// honestly as EACCES.
func readEnviron(pid int) ([]string, error) {
	if err := envPermitted(pid); err != nil {
		return nil, err
	}
	_, env, err := procArgs(pid)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEnvUnreadable, err)
	}
	return env, nil
}

// envPermitted reports whether the kernel will serve pid's environment to us,
// mirroring the rule XNU applies in sysctl_procargsx.
func envPermitted(pid int) error {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return fmt.Errorf("%w: cannot read the credentials of pid %d: %v", ErrEnvUnreadable, pid, err)
	}
	// A set-id process's environment is withheld even from its owner: it may
	// hold secrets inherited across a privilege boundary.
	if kp.Proc.P_flag&pSUGID != 0 {
		return fmt.Errorf("%w: pid %d has set-id privileges, so darwin withholds its environment",
			ErrEnvUnreadable, pid)
	}
	self := os.Getuid()
	if self == 0 {
		return nil // root may read any environment
	}
	if owner := int(kp.Eproc.Pcred.P_ruid); owner != self {
		return fmt.Errorf("%w: pid %d is owned by uid %d, not this process's uid %d; darwin redacts a "+
			"foreign environment WITHOUT reporting that it did", ErrEnvUnreadable, pid, owner, self)
	}
	return nil
}

// readArgv returns pid's argv with boundaries intact.
func readArgv(pid int) ([]string, error) {
	argv, _, err := procArgs(pid)
	if err != nil {
		return nil, err
	}
	if len(argv) == 0 {
		return nil, fmt.Errorf("pid %d has no argv", pid)
	}
	return argv, nil
}

// procArgs reads and parses KERN_PROCARGS2 for pid.
//
// The kernel only serves this for a process running as our own uid (and
// refuses it for others regardless of privilege under SIP), so an error here
// is routine for foreign processes rather than a malfunction. It is still an
// ERROR and not an empty result: callers decide what to do about not knowing.
func procArgs(pid int) (argv []string, env []string, err error) {
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return nil, nil, fmt.Errorf("reading argv for pid %d (kern.procargs2): %w", pid, err)
	}
	return parseProcArgs2(buf)
}

// cString converts a NUL-padded fixed-size kernel char array to a string.
func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// procTaskInfo mirrors darwin's struct proc_taskinfo (sys/proc_info.h). It is
// declared here rather than pulled from x/sys because x/sys does not wrap
// proc_info. The field order and widths are load-bearing: the kernel writes
// this struct by offset, and taskInfoSize below is checked against what the
// syscall says it wrote.
type procTaskInfo struct {
	VirtualSize      uint64
	ResidentSize     uint64
	TotalUser        uint64 // nanoseconds
	TotalSystem      uint64 // nanoseconds
	ThreadsUser      uint64
	ThreadsSystem    uint64
	Policy           int32
	Faults           int32
	Pageins          int32
	CowFaults        int32
	MessagesSent     int32
	MessagesReceived int32
	SyscallsMach     int32
	SyscallsUnix     int32
	Csw              int32
	Threadnum        int32
	Numrunning       int32
	Priority         int32
}

const (
	// procInfoCallPIDInfo is PROC_INFO_CALL_PIDINFO: the proc_info callnum
	// that libproc's proc_pidinfo() wraps.
	procInfoCallPIDInfo = 2
	// procPIDTaskInfo is PROC_PIDTASKINFO, the flavor returning procTaskInfo.
	procPIDTaskInfo = 4
)

// readCPUTime returns pid's cumulative user+system CPU time.
//
// This goes through the proc_info syscall directly because the alternatives do
// not survive contact with this repo: libproc's proc_pidinfo() needs cgo, and
// darwin builds here run cgo-free (a -race build on darwin has no cgo at all).
// kinfo_proc's legacy tick counters are not an option either — the modern
// kernel leaves them at zero, which would report every runaway process as idle.
func readCPUTime(pid int) (time.Duration, error) {
	var ti procTaskInfo
	size := unsafe.Sizeof(ti)
	n, _, errno := syscall.Syscall6(
		uintptr(unix.SYS_PROC_INFO),
		uintptr(procInfoCallPIDInfo),
		uintptr(pid),
		uintptr(procPIDTaskInfo),
		0,
		uintptr(unsafe.Pointer(&ti)),
		size,
	)
	if errno != 0 {
		return 0, fmt.Errorf("proc_info(PROC_PIDTASKINFO) for pid %d: %w", pid, errno)
	}
	if n != uintptr(size) {
		// A short write means the kernel's struct is not the one declared
		// above. Report it rather than reading whatever landed in the
		// fields, which would be a plausible-looking wrong number.
		return 0, fmt.Errorf("proc_info(PROC_PIDTASKINFO) for pid %d wrote %d bytes, want %d", pid, n, size)
	}
	return time.Duration(ti.TotalUser + ti.TotalSystem), nil
}
