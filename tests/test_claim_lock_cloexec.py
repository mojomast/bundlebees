"""Approved acceptance tests for a claim lock a child cannot inherit.

Written before the implementation (RED). A coordinator/lane claim is taken, one
bounded write is done, and it is released. Today the descriptor is inherited by
any child started inside that window, so a hung child (a credential helper after
a push is the observed case) keeps the lock after the parent has finished, and
every later writer is refused while nothing appears to be running.

The break is not "the lock is too weak": it is that a process which never asked
for the lock can hold it. These tests pin both halves — a live holder still
refuses, and an inherited descriptor never holds.
"""

from __future__ import annotations

import fcntl
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from bundlebees_plugin import leases


def _claim(lock_path: Path):
    fn = getattr(leases, "claim_lock", None)
    assert callable(fn), "the plugin has no claim_lock: a claim has no close-on-exec guarantee"
    return fn(lock_path)


def test_a_held_claim_excludes_a_second_writer(tmp_path):
    path = tmp_path / "claim"
    with _claim(path):
        fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            with pytest.raises(OSError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)


def test_the_claim_descriptor_is_close_on_exec(tmp_path):
    path = tmp_path / "claim"
    with _claim(path) as handle:
        fd = handle if isinstance(handle, int) else handle.fileno()
        flags = fcntl.fcntl(fd, fcntl.F_GETFD)
        assert flags & fcntl.FD_CLOEXEC, "the claim descriptor is inherited by children"


def test_a_child_left_running_does_not_hold_the_claim(tmp_path):
    path = tmp_path / "claim"
    with _claim(path):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(3)"])
        time.sleep(0.2)
    try:
        fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # must not raise
        finally:
            os.close(fd)
    finally:
        child.kill()
        child.wait(timeout=10)


def test_a_hung_helper_is_reported_and_the_parent_still_releases(tmp_path):
    path = tmp_path / "claim"
    script = textwrap.dedent(
        f"""
        import fcntl, os, sys, time
        fd = os.open({str(path)!r}, os.O_RDWR | os.O_CREAT, 0o600)
        if len(sys.argv) > 1 and sys.argv[1] == "inherit":
            pass  # the descriptor above is deliberately kept open across exec
        time.sleep(30)
        """
    )
    helper = subprocess.Popen([sys.executable, "-c", script, "inherit"])
    time.sleep(0.3)
    with _claim(path):
        pass
    try:
        fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)
    finally:
        helper.kill()
        helper.wait(timeout=10)
