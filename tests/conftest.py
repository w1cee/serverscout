import pytest


class FakeConn:
    """Stands in for Connector: maps command substrings to canned output."""

    def __init__(self, responses: dict[str, str] | None = None):
        self.responses = responses or {}
        self.calls: list[str] = []

    def run(self, cmd: str) -> str:
        self.calls.append(cmd)
        for pattern, output in self.responses.items():
            if pattern in cmd:
                return output
        return ""


@pytest.fixture
def fake_conn():
    def make(responses=None):
        return FakeConn(responses)

    return make
