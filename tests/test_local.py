from serverscout import engine, scan
from serverscout.connector import LocalConnector


def test_local_shell_returns_stdout_and_status():
    conn = LocalConnector()
    assert conn.run("echo hello") == "hello"
    assert conn.run_full("false").status != 0


def test_missing_command_is_exit_127():
    result = LocalConnector().run_full("serverscout-missing-command")
    assert result.status == 127
    assert result.stdout == ""


def test_command_timeout():
    result = LocalConnector(timeout=0.2).run_full("sleep 5")
    assert result.status == 124
    assert "timed out" in result.stderr


def test_local_scan_does_not_open_ssh(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("ssh")

    monkeypatch.setattr(engine, "Connector", boom)
    monkeypatch.setattr(
        engine,
        "CHECKS",
        (("ports", "ports", lambda conn: [("ok", conn.run("echo hi"))]),),
    )
    outcome = engine.scan_host({"local": True})
    assert outcome == {"status": "ok", "results": {"ports": [("ok", "hi")]}}


def test_local_scan_runs_every_section():
    results = scan([{"local": True}], report=False)
    outcome = results["localhost"]
    assert outcome["status"] == "ok"
    assert set(outcome["results"]) == {"ports", "firewall", "ssh_config", "persistence"}
