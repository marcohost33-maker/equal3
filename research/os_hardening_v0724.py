"""Research v0.7.24, adopted from prototypes/writer_os_policy/eq3_os_hardening.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. The text below is the prototype's docstring.

ADR-003 item 3 (prototype): self-checks of the writer process. Release decision: NO-GO.

The writer calls harden_process() first, before it opens the database or reads the key.

- Not dumpable from execve onward. The kernel treats every other process of the same UID like a
  foreign one for ptrace, /proc/<pid>/{root,fd,environ,mem} and pidfd_getfd once the target is not
  dumpable (ptrace(2), "Ptrace access mode checking"). execve() resets the flag to 1 for a program
  the process may read, so a writer that sets it itself (prctl) is open between execve and that
  call: a same-UID process can take a directory descriptor through /proc/<pid>/root in that
  window and keep it. The kernel starts a process non-dumpable when its executable is not
  readable by it (fs/exec.c, would_dump), so the writer runs from an interpreter copy that the
  service UID may execute but not read (root:root 0711). harden_process() refuses to start if the
  process was dumpable at entry, then clears the flag for good measure.
  Precondition: fs.suid_dumpable is 0 or 2. With 1 the kernel leaves such a process dumpable,
  and the entry check refuses to start.
- no_new_privs must already be set by the launcher (systemd NoNewPrivileges=yes). It bounds what
  code inside a compromised writer can gain through setuid programs; it does nothing against a
  separate process of the same UID. The check is a configuration tripwire.
- Not root, no group 0, no effective, permitted or ambient capabilities.

These are checks of the process's own state. The boundary itself is the OS policy around the
process (a 0700 root-owned directory reachable only through the writer's private mount namespace,
a root-owned activated socket; see launch_lab_v0724.py and eq3-writer.service).
"""
from __future__ import annotations

import ctypes
import os
import sys

PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4
PR_SET_NO_NEW_PRIVS = 38
PR_GET_NO_NEW_PRIVS = 39
SUID_DUMP_USER = 1     # the only value that lets a same-UID process in (include/linux/sched/coredump.h)


class HardeningError(RuntimeError):
    """The process is not in the state the OS policy requires; the writer must not start."""


def _libc():
    if sys.platform != 'linux':
        raise HardeningError('Linux prctl(2) required')
    return ctypes.CDLL(None, use_errno=True)


def _prctl(option, arg2=0):
    libc = _libc()
    libc.prctl.restype = ctypes.c_int
    libc.prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    result = libc.prctl(option, arg2, 0, 0, 0)
    if result < 0:
        err = ctypes.get_errno()
        raise HardeningError(f'prctl({option}) failed: {os.strerror(err)}')
    return result


def dumpable():
    return _prctl(PR_GET_DUMPABLE)


def no_new_privs():
    return _prctl(PR_GET_NO_NEW_PRIVS)


def proc_status(pid='self'):
    out = {}
    with open(f'/proc/{pid}/status') as fh:
        for line in fh:
            key, _, value = line.partition(':')
            out[key] = value.split()
    return out


def check_identity():
    """Not root in any UID or GID slot, no group 0, no capabilities in effect, permitted or ambient."""
    st = proc_status()
    if '0' in st['Uid']:
        raise HardeningError('writer must not run as root')
    if '0' in st['Gid'] or 0 in os.getgroups():
        raise HardeningError('writer must not run with group 0')
    for field in ('CapEff', 'CapPrm', 'CapAmb'):
        if int(st[field][0], 16):
            raise HardeningError(f'writer must not hold capabilities ({field}={st[field][0]})')


def require_non_dumpable_start():
    entry = dumpable()
    if entry == SUID_DUMP_USER:
        raise HardeningError('process was dumpable at start; run the writer from an interpreter the '
                             'service UID cannot read (root:root 0711) on a host with fs.suid_dumpable != 1')
    return entry


def make_non_dumpable():
    _prctl(PR_SET_DUMPABLE, 0)
    if dumpable() != 0:
        raise HardeningError('process is still dumpable')


def require_no_new_privs():
    if no_new_privs() != 1:
        raise HardeningError('no_new_privs is not set; launch policy (NoNewPrivileges=yes) missing')


def observe(dumpable_at_entry):
    return {'uid': os.getuid(), 'euid': os.geteuid(), 'gid': os.getgid(), 'egid': os.getegid(),
            'groups': sorted(os.getgroups()), 'dumpable_at_entry': dumpable_at_entry,
            'dumpable': dumpable(), 'no_new_privs': no_new_privs()}


def harden_process():
    """Check the launch policy, clear the dumpable flag, set umask 077. Returns the observed state."""
    check_identity()
    entry = require_non_dumpable_start()
    make_non_dumpable()
    require_no_new_privs()
    os.umask(0o077)
    return observe(entry)


def set_no_new_privs():
    """For launchers: set no_new_privs in the current process (inherited across fork and execve)."""
    _prctl(PR_SET_NO_NEW_PRIVS, 1)
    if no_new_privs() != 1:
        raise HardeningError('no_new_privs did not stick')
