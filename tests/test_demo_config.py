import re
from pathlib import Path

from core.rules import assess

DEMO_DIR = Path(__file__).resolve().parents[1] / "demo"


def config_headers(name):
    text = (DEMO_DIR / name).read_text()
    return [
        [header, value]
        for header, value in re.findall(
            r'add_header\s+(\S+)\s+"([^"]*)"\s+always;', text
        )
    ]


def test_weak_demo_config_scores_weak():
    result = assess(config_headers("weak.conf"))
    assert result["score"] == 0
    assert result["class"] == "weak"
    assert len(result["findings"]) == 6


def test_strong_demo_config_scores_good():
    result = assess(config_headers("strong.conf"))
    assert result["score"] == 100
    assert result["class"] == "good"
    assert result["findings"] == []
