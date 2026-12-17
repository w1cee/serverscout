import os
import subprocess
from pathlib import Path
from typing import NamedTuple

import paramiko

KNOWN_HOSTS = Path.home() / ".ssh" / "known_hosts"
# TCP connect and SSH banner. A blackholed route must not hang the scan.
CONNECT_TIMEOUT = 10


class RunResult(NamedTuple):
    stdout: str
    stderr: str
    status: int


class Connector:
    def __init__(
        self,
        host: str,
        user: str = "root",
        key_path: str | None = None,
        password: str | None = None,
        port: int = 22,
        accept_new: bool = False,
        timeout: float = CONNECT_TIMEOUT,
    ):
        self.host = host
        self.user = user
        self.key_path = key_path
        self.password = password
        self.port = port
        self.accept_new = accept_new
        self.timeout = timeout
        self.client = None

    def connect(self):
        self.client = paramiko.SSHClient()
        self.client.load_system_host_keys()
        if self.accept_new:
            # trust on first use: unknown keys are saved, changed keys still fail
            KNOWN_HOSTS.parent.mkdir(mode=0o700, exist_ok=True)
            KNOWN_HOSTS.touch(exist_ok=True)
            self.client.load_host_keys(str(KNOWN_HOSTS))
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        else:
            self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
        self.client.connect(
            hostname=self.host,
            port=self.port,
            username=self.user,
            key_filename=os.path.expanduser(self.key_path) if self.key_path else None,
            password=self.password,
            timeout=self.timeout,
            banner_timeout=self.timeout,
        )
        return self

    def run_full(self, cmd: str, timeout: float = 30) -> RunResult:
        _, stdout, stderr = self.client.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode(errors="replace").strip()
        err = stderr.read().decode(errors="replace").strip()
        return RunResult(out, err, stdout.channel.recv_exit_status())

    def run(self, cmd: str) -> str:
        return self.run_full(cmd).stdout

    def disconnect(self):
        if self.client:
            self.client.close()

    def __enter__(self):
        return self.connect()

    def __exit__(self, *_):
        self.disconnect()


class LocalConnector:
    """Run the scan commands on this machine. No SSH session is opened."""

    def __init__(self, timeout: float = 30):
        self.timeout = timeout

    def connect(self):
        return self

    def run_full(self, cmd: str, timeout: float | None = None) -> RunResult:
        """Run ``cmd`` with ``/bin/sh -c``. The command text is the scanner's, not the user's."""
        limit = self.timeout if timeout is None else timeout
        try:
            completed = subprocess.run(  # noqa: S603
                ["/bin/sh", "-c", cmd],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=limit,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or b"").decode(errors="replace").strip()
            err = (exc.stderr or b"").decode(errors="replace").strip()
            return RunResult(out, err or "timed out", 124)
        return RunResult(
            completed.stdout.decode(errors="replace").strip(),
            completed.stderr.decode(errors="replace").strip(),
            completed.returncode,
        )

    def run(self, cmd: str) -> str:
        return self.run_full(cmd).stdout

    def disconnect(self):
        return None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *_):
        return None
