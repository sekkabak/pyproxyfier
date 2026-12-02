"""Unit tests for the YAML rules engine."""

from pathlib import Path

import pytest
import yaml

from pyproxyfier.rules import (
    Action,
    Rule,
    RuleEngine,
    RuleValidationError,
    listen_port_from_data,
    load_rules,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_RULES = REPO_ROOT / "config" / "rules.example.yaml"


def _engine_from_yaml(text: str) -> RuleEngine:
    return load_rules(yaml.safe_load(text))


def test_listen_port_defaults_and_validation():
    assert listen_port_from_data({"rules": []}) is None
    assert listen_port_from_data({"listen_port": 8443, "rules": []}) == 8443
    with pytest.raises(RuleValidationError):
        listen_port_from_data({"listen_port": 9081})
    with pytest.raises(RuleValidationError):
        listen_port_from_data({"listen_port": "443"})
    doc = yaml.safe_load(EXAMPLE_RULES.read_text(encoding="utf-8"))
    assert listen_port_from_data(doc) == 9080


def test_load_example_rules_yaml():
    engine = RuleEngine.from_yaml_file(EXAMPLE_RULES)
    assert engine.rules == ()


_SAMPLE = """
listen_port: 9080
rules:
  - name: offline-jquery
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    path: "/ajax/libs/jquery/4.1.0/jquery.min.js"
    action: MOCK
    mock:
      file: assets/jquery.min.js
      content_type: application/javascript
  - name: direct-other-cdnjs
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    action: DIRECT
"""


def test_first_match_wins_path_then_direct():
    engine = _engine_from_yaml(_SAMPLE)

    mock = engine.match(
        "curl.exe",
        "cdnjs.cloudflare.com",
        443,
        path="/ajax/libs/jquery/4.1.0/jquery.min.js",
    )
    assert mock is not None
    assert mock.name == "offline-jquery"
    assert mock.action == Action.MOCK

    direct = engine.match(
        "curl.exe",
        "cdnjs.cloudflare.com",
        443,
        path="/ajax/libs/jquery/3.0.0/jquery.min.js",
    )
    assert direct is not None
    assert direct.name == "direct-other-cdnjs"
    assert direct.action == Action.DIRECT


def test_no_match_returns_none():
    engine = _engine_from_yaml(_SAMPLE)
    assert engine.match("curl.exe", "example.com", 443) is None
    assert engine.match("curl.exe", "cdnjs.cloudflare.com", 80) is None


def test_process_glob_exact_and_wildcard():
    engine = _engine_from_yaml(
        """
rules:
  - name: curl-only
    process: "curl.exe"
    hosts: ["example.com"]
    ports: [443]
    action: MOCK
    mock:
      file: assets/jquery.min.js
      content_type: application/javascript
  - name: any-process
    process: "*"
    hosts: ["example.com"]
    ports: [443]
    action: BLOCK
"""
    )
    assert engine.match("curl.exe", "example.com", 443).name == "curl-only"
    assert engine.match("chrome.exe", "example.com", 443).name == "any-process"


def test_process_glob_case_insensitive_on_windows():
    engine = _engine_from_yaml(
        """
rules:
  - name: curl-case
    process: "CURL.EXE"
    hosts: ["example.com"]
    ports: [80]
    action: DIRECT
"""
    )
    assert engine.match("curl.exe", "example.com", 80).name == "curl-case"
    assert engine.match("CuRl.ExE", "example.com", 80).name == "curl-case"


def test_host_match_is_case_insensitive():
    engine = _engine_from_yaml(
        """
rules:
  - name: host-case
    process: "*"
    hosts: ["Example.COM"]
    ports: [443]
    action: BLOCK
"""
    )
    assert engine.match("a.exe", "example.com", 443).name == "host-case"


def test_path_required_when_rule_has_path():
    engine = _engine_from_yaml(
        """
rules:
  - name: with-path
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    path: "/ajax/libs/jquery/4.1.0/jquery.min.js"
    action: MOCK
    mock:
      file: assets/jquery.min.js
      content_type: application/javascript
  - name: no-path
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    action: BLOCK
"""
    )
    # Without path, first rule does not match; falls through to no-path rule.
    assert engine.match("curl.exe", "cdnjs.cloudflare.com", 443).name == "no-path"
    assert engine.match("curl.exe", "cdnjs.cloudflare.com", 443, path=None).name == "no-path"


def test_blank_star_and_any_match_every_path():
    for written in ('""', '"*"', '"any"', '"ANY"'):
        engine = _engine_from_yaml(
            f"""
rules:
  - name: all
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    path: {written}
    action: DIRECT
"""
        )
        assert engine.match(
            "curl.exe",
            "cdnjs.cloudflare.com",
            443,
            path="/ajax/libs/jquery/4.1.0/jquery.min.js",
        ).name == "all"


def test_path_without_leading_slash_matches():
    engine = _engine_from_yaml(
        """
rules:
  - name: jquery
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    path: ajax/libs/jquery/4.1.0/jquery.min.js
    action: DIRECT
"""
    )
    hit = engine.match(
        "curl.exe",
        "cdnjs.cloudflare.com",
        443,
        path="/ajax/libs/jquery/4.1.0/jquery.min.js",
    )
    assert hit is not None and hit.name == "jquery"


def test_path_exact_match():
    engine = _engine_from_yaml(
        """
rules:
  - name: jquery
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    path: "/ajax/libs/jquery/4.1.0/jquery.min.js"
    action: MOCK
    mock:
      file: assets/jquery.min.js
      content_type: application/javascript
"""
    )
    hit = engine.match(
        "curl.exe",
        "cdnjs.cloudflare.com",
        443,
        path="/ajax/libs/jquery/4.1.0/jquery.min.js",
    )
    assert hit is not None
    assert hit.name == "jquery"
    assert (
        engine.match(
            "curl.exe",
            "cdnjs.cloudflare.com",
            443,
            path="/ajax/libs/jquery/4.1.0/jquery.min.js/",
        )
        is None
    )


def test_validation_rejects_bad_action():
    with pytest.raises(RuleValidationError, match="action"):
        _engine_from_yaml(
            """
rules:
  - name: bad
    process: "*"
    hosts: ["example.com"]
    ports: [80]
    action: PROXY
"""
        )


def test_validation_rejects_mock_without_mock_block():
    with pytest.raises(RuleValidationError, match="mock"):
        _engine_from_yaml(
            """
rules:
  - name: bad-mock
    process: "*"
    hosts: ["example.com"]
    ports: [80]
    action: MOCK
"""
        )


def test_validation_rejects_mock_missing_file():
    with pytest.raises(RuleValidationError, match="file"):
        _engine_from_yaml(
            """
rules:
  - name: bad-mock
    process: "*"
    hosts: ["example.com"]
    ports: [80]
    action: MOCK
    mock:
      content_type: text/plain
"""
        )


def test_validation_rejects_mock_missing_content_type():
    with pytest.raises(RuleValidationError, match="content_type"):
        _engine_from_yaml(
            """
rules:
  - name: bad-mock
    process: "*"
    hosts: ["example.com"]
    ports: [80]
    action: MOCK
    mock:
      file: assets/jquery.min.js
"""
        )


def test_validation_rejects_missing_required_fields():
    with pytest.raises(RuleValidationError):
        _engine_from_yaml(
            """
rules:
  - name: incomplete
    process: "*"
    action: BLOCK
"""
        )


def test_validation_rejects_non_list_hosts_and_ports():
    with pytest.raises(RuleValidationError, match="hosts"):
        _engine_from_yaml(
            """
rules:
  - name: bad-hosts
    process: "*"
    hosts: example.com
    ports: [80]
    action: BLOCK
"""
        )
    with pytest.raises(RuleValidationError, match="ports"):
        _engine_from_yaml(
            """
rules:
  - name: bad-ports
    process: "*"
    hosts: ["example.com"]
    ports: 80
    action: BLOCK
"""
        )


def test_validation_rejects_invalid_yaml_root():
    with pytest.raises(RuleValidationError):
        load_rules(None)
    with pytest.raises(RuleValidationError):
        load_rules({"rules": "not-a-list"})
    with pytest.raises(RuleValidationError):
        load_rules({})


def test_from_yaml_file_missing_raises():
    with pytest.raises(FileNotFoundError):
        RuleEngine.from_yaml_file(REPO_ROOT / "config" / "does-not-exist.yaml")


def test_rule_dataclass_fields():
    rule = Rule(
        name="r",
        process="*",
        hosts=["h"],
        ports=[443],
        action=Action.DIRECT,
        path=None,
        mock=None,
    )
    assert rule.action == Action.DIRECT
    assert rule.path is None
