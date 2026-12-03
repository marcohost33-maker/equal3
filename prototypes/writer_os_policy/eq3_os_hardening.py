"""ADR-003 item 3 (prototype): self-hardening of the writer process. Release decision: NO-GO.

The writer calls harden_process() first, before it opens the database or reads the key.

- It makes the process non-dumpable (prctl PR_SET_DUMPABLE 0). The kernel then treats every
  other process of the same UID like a foreign one for ptrace, /proc/<pid>/fd, /proc/<pid>/root,
  /proc/<pid>/mem and pidfd_getfd: all need ptrace access, which a non-dumpable target refuses to
  an unprivileged caller (proc(5), ptrace(2) "ptrace access mode checking"). execve() resets the
  flag to 1 for an ordinary binary, so a launcher cannot set it for the writer; the writer has
  to do it itself. systemd has no unit setting for it.
- It refuses to run (fail closed) unless no_new_privs is already set, by the launcher or by
  systemd's NoNewPrivileges=yes. The check catches a unit or launcher that lost the setting; it
  is a configuration tripwire, not a boundary: whoever starts the writer another way can set the
  flag too.
- It refuses to run as root.

Everything here is a check of the process's own state. The boundary itself is the OS policy
around the process (separate UID, a 0700 root-owned boundary directory reachable only through
the writer's private mount namespace, see eq3_launch_lab.py and eq3-writer.service).
"""
from __future__ import annotations

import ctypes
import os
import sys

PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4
PR_SET_NO_NEW_PRIVS = 38
PR_GET_NO_NEW_PRIVS = 39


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


def set_no_new_privs():
    """For launchers: set no_new_privs in the current process (inherited across fork and execve)."""
    _prctl(PR_SET_NO_NEW_PRIVS, 1)
    if no_new_privs() != 1:
        raise HardeningError('no_new_privs did not stick')


def harden_process(*, _lab_ablate_dumpable=False, _lab_ablate_nnp_check=False):
    """Make the writer non-dumpable and check the launch policy. Returns the observed state.

    The two _lab_ablate_* switches exist only so that the lab can show that each measure is
    necessary (an ablation run must reopen a specific attack). A deployment never passes them.
    """
    if os.geteuid() == 0 or os.getuid() == 0:
        raise HardeningError('writer must not run as root')
    if not _lab_ablate_dumpable:
        _prctl(PR_SET_DUMPABLE, 0)
        if dumpable() != 0:
            raise HardeningError('process is still dumpable')
    if not _lab_ablate_nnp_check and no_new_privs() != 1:
        raise HardeningError('no_new_privs is not set; launch policy (NoNewPrivileges=yes) missing')
    os.umask(0o077)
    return {'uid': os.getuid(), 'euid': os.geteuid(), 'gid': os.getgid(), 'egid': os.getegid(),
            'groups': sorted(os.getgroups()), 'dumpable': dumpable(), 'no_new_privs': no_new_privs()}
