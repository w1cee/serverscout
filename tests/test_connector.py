import paramiko
import pytest

from serverscout import connector


class FakeClient:
    def __init__(self):
        self.policy = None
        self.loaded = []

    def load_system_host_keys(self):
        self.loaded.append("system")

    def load_host_keys(self, path):
        self.loaded.append(path)

    def set_missing_host_key_policy(self, policy):
        self.policy = policy

    def connect(self, **kwargs):
        self.kwargs = kwargs

    def close(self):
        pass


@pytest.fixture
def fake_client(monkeypatch, tmp_path):
    client = FakeClient()
    monkeypatch.setattr(connector.paramiko, "SSHClient", lambda: client)
    monkeypatch.setattr(connector, "KNOWN_HOSTS", tmp_path / ".ssh" / "known_hosts")
    return client


def test_unknown_hosts_rejected_by_default(fake_client):
    connector.Connector("1.2.3.4").connect()
    assert isinstance(fake_client.policy, paramiko.RejectPolicy)


def test_accept_new_uses_known_hosts_file(fake_client, tmp_path):
    connector.Connector("1.2.3.4", accept_new=True).connect()
    known_hosts = tmp_path / ".ssh" / "known_hosts"
    assert isinstance(fake_client.policy, paramiko.AutoAddPolicy)
    assert known_hosts.exists()
    assert str(known_hosts) in fake_client.loaded


def test_key_path_is_expanded(fake_client, monkeypatch):
    monkeypatch.setenv("HOME", "/home/me")
    monkeypatch.setenv("USERPROFILE", "/home/me")
    connector.Connector("1.2.3.4", key_path="~/.ssh/id_rsa").connect()
    assert fake_client.kwargs["key_filename"].startswith("/home/me")


def test_no_key_passes_none(fake_client):
    connector.Connector("1.2.3.4").connect()
    assert fake_client.kwargs["key_filename"] is None


def test_connect_sets_tcp_and_banner_timeout(fake_client):
    connector.Connector("1.2.3.4").connect()
    assert fake_client.kwargs["timeout"] == connector.CONNECT_TIMEOUT
    assert fake_client.kwargs["banner_timeout"] == connector.CONNECT_TIMEOUT


class FakeStream:
    def __init__(self, data: bytes, status: int = 0):
        self.data = data
        self.channel = type("Chan", (), {"recv_exit_status": lambda _: status})()

    def read(self):
        return self.data


def test_run_full_returns_stderr_and_status():
    class Client:
        def exec_command(self, cmd, timeout):
            return None, FakeStream(b" out \n", 3), FakeStream(b"oops")

    conn = connector.Connector("1.2.3.4")
    conn.client = Client()
    assert conn.run_full("false") == ("out", "oops", 3)
    assert conn.run("false") == "out"
