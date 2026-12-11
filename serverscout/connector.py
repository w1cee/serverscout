from pathlib import Path

import paramiko

KNOWN_HOSTS = Path.home() / ".ssh" / "known_hosts"


class Connector:
    def __init__(
        self,
        host: str,
        user: str = "root",
        key_path: str | None = None,
        password: str | None = None,
        port: int = 22,
        accept_new: bool = False,
    ):
        self.host = host
        self.user = user
        self.key_path = key_path
        self.password = password
        self.port = port
        self.accept_new = accept_new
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
            key_filename=self.key_path,
            password=self.password,
        )
        return self

    def run(self, cmd: str) -> str:
        _, stdout, _ = self.client.exec_command(cmd)
        return stdout.read().decode().strip()

    def disconnect(self):
        if self.client:
            self.client.close()

    def __enter__(self):
        return self.connect()

    def __exit__(self, *_):
        self.disconnect()
