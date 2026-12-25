#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Run pip inside hearth-sandbox, using open file descriptors for mode changes."""
import os
import runpy
import stat
import sys


def change_mode(path, mode, *, dir_fd=None, follow_symlinks=True):
    # Landlock mediates open, but not pathname-based chmod. Reject symlinks
    # and operate only on a writable regular file pinned by the kernel.
    if isinstance(path, int):
        return os.fchmod(path, mode)
    fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PermissionError("pip requires a regular file")
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


if __name__ == "__main__":
    if not sys.flags.isolated or os.getenv("PIP_NO_INDEX") != "1" or os.getenv("HOME") != os.getcwd():
        sys.exit("Use /usr/bin/python3 -I inside hearth-sandbox")
    os.chmod = change_mode
    runpy.run_module("pip", run_name="__main__")
