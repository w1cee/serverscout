from io import StringIO

from rich.console import Console

from serverscout import reporter
from serverscout.reporter import Reporter, score_findings


def test_clean_score():
    assert score_findings({"ports": [("ok", "fine")]}) == (0, "clean")


def test_warnings_stay_minor():
    findings = [("warn", "a"), ("warn", "b"), ("warn", "c")]
    assert score_findings({"ports": findings}) == (3, "minor")


def test_one_critical_is_not_minor():
    assert score_findings({"ports": [("critical", "bad")]}) == (3, "attention")


def test_three_criticals_are_critical():
    findings = [("critical", "x")] * 3
    assert score_findings({"ports": findings}) == (9, "critical")


def test_render_prints_attention_for_one_critical(monkeypatch):
    buf = StringIO()
    monkeypatch.setattr(reporter, "console", Console(file=buf, force_terminal=False, width=80))
    Reporter("10.0.0.1:22", {"ports": [("critical", "bad")]}).render()
    text = buf.getvalue()
    assert "Needs attention" in text
    assert "Total score: 3" in text
    assert "Minor issues" not in text
