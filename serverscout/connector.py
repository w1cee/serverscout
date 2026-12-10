import paramiko


class Connector:
    def __init__(
        self,
        host: str,
        user: str = "root",
        key_path: str | None = None,
        password: str | None = None,
        port: int = 22,
    ):
        self.host = host
        self.user = user
        self.key_path = key_path
        self.password = password
        self.port = port
        self.client = None

    def connect(self):
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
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
