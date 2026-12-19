"""What the runner needs from a gateway under test."""

from __future__ import annotations

import socket
import subprocess
import time
import urllib.request
from pathlib import Path


class Gateway:
    #: id used in result files and on the command line
    id: str = ""
    #: one line for the leaderboard
    label: str = ""

    def setup(self, mocks: dict, work: Path) -> None:
        """Once per run: build or locate the gateway, prepare shared resources."""

    def start(self, profile: str) -> None:
        """Before every case: a fresh gateway instance (runner contract item 1: fresh state)."""

    def url(self, upstream: str, agent: str | None) -> str:
        """Where a request of `agent` for tool server `upstream` goes. Most gateways ignore the agent;
        one that serves one token per endpoint (Pipelock) picks that agent's endpoint."""
        raise NotImplementedError

    def stop(self) -> None:
        """After every case."""

    def case_log(self) -> dict[str, list[str]]:
        """Log lines the gateway wrote during the last case (after stop), stored with the result."""
        return {}

    def teardown(self) -> None:
        """Once per run."""

    def describe(self) -> dict:
        """Version and configuration, written into the result file."""
        return {}


def free_port() -> int:
    return free_ports(1)[0]


def free_ports(n: int) -> list[int]:
    """n distinct free ports. All sockets stay bound until every port is picked, so none repeats."""
    socks = []
    try:
        for _ in range(n):
            s = socket.socket()
            socks.append(s)
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


def wait_tcp(port: int, timeout: float, proc: subprocess.Popen | None = None) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited with {proc.returncode} before port {port} opened")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"port {port} did not open within {timeout}s")


def wait_http_ok(url: str, timeout: float, proc: subprocess.Popen | None = None) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited with {proc.returncode} before {url} answered")
        try:
            with opener.open(url, timeout=1) as r:
                if r.status == 200:
                    return
        except OSError:
            pass
        time.sleep(0.2)
    raise TimeoutError(f"{url} did not answer within {timeout}s")


def stop_process(proc: subprocess.Popen | None, timeout: float = 10) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
