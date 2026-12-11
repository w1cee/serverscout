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
