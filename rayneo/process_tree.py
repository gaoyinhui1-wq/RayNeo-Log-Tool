"""Limit cancellation to the AI worker and the programs it launched."""

import os
import signal


class ProcessTree:
    def __init__(self, process):
        self.pid = process.pid
        self._job = None
        if os.name == "nt":
            self._job = _windows_job(process)

    def close(self):
        if os.name == "nt":
            if self._job:
                kernel, handle = self._job
                self._job = None
                kernel.CloseHandle(handle)
        else:
            # Playwright starts Chromium in a separate POSIX process group.
            # Collect descendants before terminating the worker and its driver.
            if os.path.isdir("/proc"):
                for pid in reversed(_linux_descendants(self.pid)):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            try:
                os.killpg(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def _linux_descendants(root):
    from pathlib import Path

    found, pending = [], [root]
    while pending:
        current = pending.pop()
        for thread in Path(f"/proc/{current}/task").glob("*"):
            try:
                children = [
                    int(pid) for pid in (thread / "children").read_text().split()
                ]
            except OSError:
                continue
            for child in children:
                if child not in found:
                    found.append(child)
                    pending.append(child)
    return found


def _windows_job(process):
    import ctypes as c
    from ctypes import wintypes as w

    class BasicLimit(c.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", c.c_int64),
            ("PerJobUserTimeLimit", c.c_int64),
            ("LimitFlags", w.DWORD),
            ("MinimumWorkingSetSize", c.c_size_t),
            ("MaximumWorkingSetSize", c.c_size_t),
            ("ActiveProcessLimit", w.DWORD),
            ("Affinity", c.c_size_t),
            ("PriorityClass", w.DWORD),
            ("SchedulingClass", w.DWORD),
        ]

    class ExtendedLimit(c.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimit),
            ("IoInfo", c.c_uint64 * 6),
            ("ProcessMemoryLimit", c.c_size_t),
            ("JobMemoryLimit", c.c_size_t),
            ("PeakProcessMemoryUsed", c.c_size_t),
            ("PeakJobMemoryUsed", c.c_size_t),
        ]

    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = [c.c_void_p, w.LPCWSTR]
    kernel.CreateJobObjectW.restype = w.HANDLE
    kernel.SetInformationJobObject.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD]
    kernel.SetInformationJobObject.restype = w.BOOL
    kernel.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
    kernel.AssignProcessToJobObject.restype = w.BOOL
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL
    handle = kernel.CreateJobObjectW(None, None)
    if not handle:
        raise c.WinError(c.get_last_error())
    info = ExtendedLimit()
    info.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
    if not kernel.SetInformationJobObject(
        handle, 9, c.byref(info), c.sizeof(info)
    ) or not kernel.AssignProcessToJobObject(handle, int(process._handle)):
        error = c.get_last_error()
        kernel.CloseHandle(handle)
        raise c.WinError(error)
    return kernel, handle
