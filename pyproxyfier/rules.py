"""YAML rules engine: load, validate, and first-match evaluation.

v1 schema fields per rule: name, process (glob), hosts, ports, optional path,
action (MOCK | BLOCK | DIRECT), and optional mock {file, content_type}.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml


class Action(str, Enum):
    MOCK = "MOCK"
    BLOCK = "BLOCK"
    DIRECT = "DIRECT"


class RuleValidationError(ValueError):
    """Raised when rules YAML is missing required fields or has invalid values."""


@dataclass(frozen=True)
class MockSpec:
    file: str
    content_type: str


@dataclass(frozen=True)
class Rule:
    name: str
    process: str
    hosts: tuple[str, ...]
    ports: tuple[int, ...]
    action: Action
    path: str | None = None
    mock: MockSpec | None = None


class RuleEngine:
    """First-match-wins rules evaluator."""

    def __init__(
        self,
        rules: Sequence[Rule],
        origins: Mapping[str, Mapping[int, str]] | None = None,
    ) -> None:
        self._rules: tuple[Rule, ...] = tuple(rules)
        self._origins: dict[str, dict[int, str]] = {
            host.strip().casefold(): dict(ports) for host, ports in (origins or {}).items()
        }

    @property
    def rules(self) -> tuple[Rule, ...]:
        return self._rules

    @property
    def origins(self) -> dict[str, dict[int, str]]:
        return {host: dict(ports) for host, ports in self._origins.items()}

    def origin_for(self, host: str, port: int = 443) -> str | None:
        return self._origins.get(host.strip().casefold(), {}).get(port)

    @classmethod
    def from_yaml_file(cls, path: str | Path) -> RuleEngine:
        path = Path(path)
        if not path.is_file():
            raise FileNotFoundError(f"Rules file not found: {path}")
        with path.open(encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        return load_rules(data, source=str(path))

    def match(
        self,
        process_name: str,
        host: str,
        port: int,
        path: str | None = None,
    ) -> Rule | None:
        for rule in self._rules:
            if self._rule_matches(rule, process_name, host, port, path):
                return rule
        return None

    @staticmethod
    def _rule_matches(
        rule: Rule,
        process_name: str,
        host: str,
        port: int,
        path: str | None,
    ) -> bool:
        if not _process_matches(rule.process, process_name):
            return False
        if host.casefold() not in {h.casefold() for h in rule.hosts}:
            return False
        if int(port) not in rule.ports:
            return False
        if not _path_matches_any(rule.path):
            wanted = _normalize_path(rule.path)
            got = _normalize_path(path)
            if got is None or got != wanted:
                return False
        return True


def listen_port_from_data(data: Any, *, source: str | None = None) -> int | None:
    """Return ``listen_port`` from a rules document, or None when omitted."""
    where = f" in {source}" if source else ""
    if not isinstance(data, Mapping):
        return None
    if "listen_port" not in data or data.get("listen_port") is None:
        return None
    raw = data.get("listen_port")
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise RuleValidationError(f"'listen_port' must be an integer{where}")
    if raw < 1 or raw > 65535:
        raise RuleValidationError(f"'listen_port' out of range (1-65535): {raw}{where}")
    if raw != 443:
        raise RuleValidationError(
            f"'listen_port' must be 443; only ports 80 and 443 are served{where}"
        )
    return raw


def redirect_ip_from_data(data: Any, *, source: str | None = None) -> str | None:
    """Return ``redirect_ip`` when Windows should send ruled names to another host."""
    where = f" in {source}" if source else ""
    if not isinstance(data, Mapping):
        return None
    if "redirect_ip" not in data or data.get("redirect_ip") is None:
        return None
    raw = data.get("redirect_ip")
    if not isinstance(raw, str) or not raw.strip():
        raise RuleValidationError(f"'redirect_ip' must be an IPv4 address{where}")
    try:
        ip = ipaddress.IPv4Address(raw.strip())
    except ValueError as exc:
        raise RuleValidationError(f"'redirect_ip' must be an IPv4 address{where}") from exc
    return str(ip)


def load_rules(data: Any, *, source: str | None = None) -> RuleEngine:
    """Validate and load a rules document (parsed YAML mapping)."""
    where = f" in {source}" if source else ""
    if not isinstance(data, Mapping):
        raise RuleValidationError(
            f"Rules document must be a mapping with a 'rules' list{where}"
        )
    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list):
        raise RuleValidationError(
            f"'rules' must be a list{where}; got {type(raw_rules).__name__}"
        )
    rules: list[Rule] = []
    for index, item in enumerate(raw_rules):
        rules.append(_parse_rule(item, index=index, source=source))
    return RuleEngine(rules, origins=_parse_origins(data.get("origins"), source=source))


def _parse_origins(raw: Any, *, source: str | None) -> dict[str, dict[int, str]]:
    """Accept ``host: address`` (port 443) or ``host: {443: address, 80: address}``."""
    where = f" in {source}" if source else ""
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise RuleValidationError(f"'origins' must be a host to address mapping{where}")
    origins: dict[str, dict[int, str]] = {}
    for host, value in raw.items():
        if not isinstance(host, str) or not host.strip():
            raise RuleValidationError(f"'origins' keys must be hostnames{where}")
        ports: dict[int, str] = {}
        if isinstance(value, str):
            ports[443] = _ipv4(value, host, where)
        elif isinstance(value, Mapping):
            for port_raw, ip in value.items():
                port = int(port_raw)
                if port not in (80, 443):
                    raise RuleValidationError(
                        f"'origins' port for {host} must be 80 or 443{where}"
                    )
                if not isinstance(ip, str):
                    raise RuleValidationError(
                        f"'origins' value for {host} must be an IPv4 address{where}"
                    )
                ports[port] = _ipv4(ip, host, where)
        else:
            raise RuleValidationError(f"'origins' value for {host} must be an address{where}")
        origins[host.strip()] = ports
    return origins


def _ipv4(ip: str, host: str, where: str) -> str:
    try:
        return str(ipaddress.IPv4Address(ip.strip()))
    except ValueError as exc:
        raise RuleValidationError(
            f"'origins' value for {host} must be an IPv4 address{where}"
        ) from exc


def _parse_rule(item: Any, *, index: int, source: str | None) -> Rule:
    where = f" (rule index {index}"
    if source:
        where += f" in {source}"
    where += ")"

    if not isinstance(item, Mapping):
        raise RuleValidationError(f"Each rule must be a mapping{where}")

    name = item.get("name")
    process = item.get("process")
    hosts = item.get("hosts")
    ports = item.get("ports")
    action_raw = item.get("action")
    path = item.get("path")
    mock_raw = item.get("mock")

    missing = [
        field
        for field, value in (
            ("name", name),
            ("process", process),
            ("hosts", hosts),
            ("ports", ports),
            ("action", action_raw),
        )
        if value is None
    ]
    if missing:
        raise RuleValidationError(
            f"Rule missing required field(s): {', '.join(missing)}{where}"
        )

    if not isinstance(name, str) or not name.strip():
        raise RuleValidationError(f"'name' must be a non-empty string{where}")
    if not isinstance(process, str) or not process.strip():
        raise RuleValidationError(f"'process' must be a non-empty string{where}")

    if not isinstance(hosts, list) or not hosts:
        raise RuleValidationError(
            f"'hosts' must be a non-empty list of strings{where}"
        )
    if not all(isinstance(h, str) and h.strip() for h in hosts):
        raise RuleValidationError(
            f"'hosts' must be a non-empty list of strings{where}"
        )

    if not isinstance(ports, list) or not ports:
        raise RuleValidationError(
            f"'ports' must be a non-empty list of integers{where}"
        )
    parsed_ports: list[int] = []
    for p in ports:
        if isinstance(p, bool) or not isinstance(p, int):
            raise RuleValidationError(
                f"'ports' must be a non-empty list of integers{where}"
            )
        if p < 1 or p > 65535:
            raise RuleValidationError(
                f"Port out of range (1-65535): {p}{where}"
            )
        parsed_ports.append(p)

    if not isinstance(action_raw, str):
        raise RuleValidationError(f"'action' must be a string{where}")
    try:
        action = Action(action_raw.upper())
    except ValueError as exc:
        raise RuleValidationError(
            f"Invalid action {action_raw!r}; expected MOCK, BLOCK, or DIRECT{where}"
        ) from exc

    if path is not None and not isinstance(path, str):
        raise RuleValidationError(f"'path' must be a string when present{where}")

    mock: MockSpec | None = None
    if action is Action.MOCK:
        if not isinstance(mock_raw, Mapping):
            raise RuleValidationError(
                f"MOCK action requires a 'mock' mapping with 'file' and "
                f"'content_type'{where}"
            )
        mock_file = mock_raw.get("file")
        content_type = mock_raw.get("content_type")
        if not isinstance(mock_file, str) or not mock_file.strip():
            raise RuleValidationError(
                f"MOCK rule missing required mock.file string{where}"
            )
        if not isinstance(content_type, str) or not content_type.strip():
            raise RuleValidationError(
                f"MOCK rule missing required mock.content_type string{where}"
            )
        mock = MockSpec(file=mock_file, content_type=content_type)
    elif mock_raw is not None:
        raise RuleValidationError(
            f"'mock' is only valid when action is MOCK{where}"
        )

    return Rule(
        name=name,
        process=process,
        hosts=tuple(hosts),
        ports=tuple(parsed_ports),
        action=action,
        path=path,
        mock=mock,
    )


def _normalize_path(path: str | None) -> str | None:
    """Request paths and rule paths both start with a slash."""
    if path is None:
        return None
    text = path.strip()
    if not text.startswith("/"):
        text = "/" + text
    return text


def _path_matches_any(path: str | None) -> bool:
    """Blank, ``*``, and ``any`` mean every path."""
    if path is None:
        return True
    return path.strip().casefold() in {"", "*", "any"}


def _process_matches(pattern: str, process_name: str) -> bool:
    """Case-insensitive glob match for Windows exe names."""
    return fnmatch.fnmatchcase(process_name.casefold(), pattern.casefold())
