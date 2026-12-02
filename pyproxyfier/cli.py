"""CLI for pyproxyfier.

Subcommands:
  run           Start DNS MITM + TCP divert + TLS MITM (requires elevation)
  install-ca    Install local CA into Local Machine Trusted Root
  uninstall-ca  Remove local CA from Local Machine Trusted Root
  doctor        Check elevation, WinDivert, CA, rules
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _fail(message: str, *, code: int = 1) -> int:
    print(message, file=sys.stderr)
    return code


def cmd_run(args: argparse.Namespace) -> int:
    """Start the elevated divert/MITM service."""
    if getattr(args, "server", None):
        return _cmd_run_from_server(args)
    from pyproxyfier.dns_mitm import DnsMitm, FakeIpMap, is_admin
    from pyproxyfier.rules import RuleEngine, RuleValidationError
    from pyproxyfier.tcp_divert import TcpDivert, ports_from_rules
    from pyproxyfier.tls_mitm import start_mock_server

    if sys.platform != "win32":
        return _fail("pyproxyfier run is only supported on Windows")

    if not is_admin():
        return _fail(
            "pyproxyfier run requires Administrator elevation (WinDivert).",
            code=1,
        )

    rules_path = Path(args.rules)
    try:
        import yaml

        from pyproxyfier.rules import listen_port_from_data, load_rules, redirect_ip_from_data

        if not rules_path.is_file():
            return _fail(f"Rules file not found: {rules_path}")
        with rules_path.open(encoding="utf-8") as fh:
            rules_doc = yaml.safe_load(fh)
        engine = load_rules(rules_doc, source=str(rules_path))
        configured_port = listen_port_from_data(rules_doc, source=str(rules_path))
        redirect_ip = redirect_ip_from_data(rules_doc, source=str(rules_path))
    except FileNotFoundError:
        return _fail(f"Rules file not found: {rules_path}")
    except RuleValidationError as exc:
        return _fail(f"Invalid rules YAML: {exc}")

    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )

    fake_map = FakeIpMap()
    dns = DnsMitm.from_rule_engine(engine, fake_ip_map=fake_map)
    for hostname in dns.hosts:
        fake_map.allocate(hostname)

    if redirect_ip:
        return _cmd_run_redirect(args, rules_path, engine, dns, redirect_ip)

    hosts_fb_applied = False
    if args.hosts_fallback:
        from pyproxyfier.hosts_fallback import apply_hosts_fallback, remove_hosts_fallback

        try:
            rows = apply_hosts_fallback(fake_map, dns.hosts)
            hosts_fb_applied = True
            for host, ip in rows:
                logging.getLogger(__name__).info(
                    "hosts fallback: %s -> %s", host, ip
                )
        except OSError as exc:
            return _fail(
                f"Failed to update hosts file for ruled names ({exc}). "
                "Ensure this shell is elevated, or pass --no-hosts-fallback "
                "if your resolver only uses UDP/TCP port 53."
            )
    tcp = TcpDivert(
        fake_ip_map=fake_map,
        mitm_port=0,
        ruled_ports=ports_from_rules(engine),
    )
    from pyproxyfier.certs import start_crl_http_server

    try:
        crl_thread = start_crl_http_server()
    except OSError as exc:
        return _fail(f"Failed to start CRL server on 127.0.0.1:9081 ({exc})")

    # Listen on 9080. Ruled names use a fake IP, so IIS can keep TCP 443.
    if configured_port is None:
        listen_port = 9080 if args.hosts_fallback else 0
    else:
        listen_port = configured_port
    route_added = False
    if args.hosts_fallback and dns.hosts:
        from pyproxyfier.fake_route import add_fake_route

        try:
            add_fake_route()
            route_added = True
        except OSError as exc:
            getattr(crl_thread, "httpd").shutdown()
            return _fail(f"Failed to add route for fake addresses ({exc})")
    try:
        mock = start_mock_server(
            "127.0.0.1",
            listen_port,
            engine,
            repo_root=rules_path.parent,
            match_port=443,
            process_name_provider=tcp.resolve_process_name,
            rules_path=rules_path,
            http_port=80,
        )
    except OSError as exc:
        getattr(crl_thread, "httpd").shutdown()
        if route_added:
            from pyproxyfier.fake_route import remove_fake_route

            remove_fake_route()
        return _fail(f"Failed to listen on 127.0.0.1:{listen_port} ({exc})")
    tcp.mitm_port = mock.port
    tcp.http_port = 80

    try:
        dns.start()
        tcp.start()
    except Exception as exc:  # noqa: BLE001
        mock.stop()
        getattr(crl_thread, "httpd").shutdown()
        if route_added:
            from pyproxyfier.fake_route import remove_fake_route

            remove_fake_route()
        if hosts_fb_applied:
            from pyproxyfier.hosts_fallback import remove_hosts_fallback

            try:
                remove_hosts_fallback()
            except OSError:
                pass
        return _fail(f"Failed to start WinDivert loops: {exc}")

    from pyproxyfier.admin_ui import ensure_admin_password

    password_path, password, created = ensure_admin_password()
    password_text = password if created else f"stored in {password_path}"
    print(
        f"pyproxyfier running (rules={rules_path}, MITM 127.0.0.1:{mock.port}). "
        f"Admin https://127.0.0.1:{mock.port}/pyproxyfier/admin user admin password {password_text}. "
        "Press Ctrl+C to stop."
    )

    stop = False

    def _sig(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _sig)

    try:
        while not stop:
            time.sleep(0.5)
    finally:
        tcp.stop()
        dns.stop()
        mock.stop()
        getattr(crl_thread, "httpd").shutdown()
        if route_added:
            from pyproxyfier.fake_route import remove_fake_route

            remove_fake_route()
        if hosts_fb_applied:
            from pyproxyfier.hosts_fallback import remove_hosts_fallback

            try:
                remove_hosts_fallback()
            except OSError as exc:
                logging.getLogger(__name__).warning(
                    "Could not restore hosts file: %s", exc
                )
    return 0


def _download_server(server: str):
    """Return ``(ca_path, rules_document)`` from the Linux server.

    Certificates are fetched over plain HTTP. The rules file is fetched over HTTPS
    after the CA is trusted.
    """
    import ssl
    from urllib.request import urlopen

    import yaml

    from pyproxyfier.certs import CRL_HTTP_PORT, LEAVES_DIRNAME, get_data_dir, install_shared_ca

    http = f"http://{server}:{CRL_HTTP_PORT}"
    with urlopen(f"{http}/pyproxyfier/ca.crt", timeout=15) as resp:
        ca_pem = resp.read()
    ca_path = install_shared_ca(ca_pem)
    with urlopen(f"{http}/pyproxyfier/leaves.txt", timeout=15) as resp:
        names = [line.strip() for line in resp.read().decode("utf-8").splitlines() if line.strip()]
    leaves = get_data_dir() / LEAVES_DIRNAME
    for name in names:
        if Path(name).name != name:
            continue
        dest = leaves / name / "cert.pem"
        if dest.is_file():
            continue
        with urlopen(f"{http}/pyproxyfier/leaves/{name}/cert.pem", timeout=15) as resp:
            body = resp.read()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
    trusted = ssl.create_default_context(cafile=str(ca_path))
    with urlopen(f"https://{server}/pyproxyfier/rules.yaml", context=trusted, timeout=15) as resp:
        text = resp.read().decode("utf-8")
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict):
        raise RuntimeError("remote rules.yaml is not a mapping")
    doc["redirect_ip"] = server
    return ca_path, doc


def _cmd_run_from_server(args: argparse.Namespace) -> int:
    """Trust the Linux CA, mirror its rules, and point those names at it."""
    from pyproxyfier.dns_mitm import DnsMitm, FakeIpMap, is_admin
    from pyproxyfier.rules import RuleValidationError, load_rules, redirect_ip_from_data

    if sys.platform != "win32":
        return _fail("pyproxyfier run is only supported on Windows")
    if not is_admin():
        return _fail("pyproxyfier run requires Administrator elevation (WinDivert).")

    server = str(args.server).strip()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        _ca_path, rules_doc = _download_server(server)
        engine = load_rules(rules_doc, source=f"https://{server}/pyproxyfier/rules.yaml")
        redirect_ip = redirect_ip_from_data(rules_doc)
    except RuleValidationError as exc:
        return _fail(f"Invalid remote rules: {exc}")
    except Exception as exc:  # noqa: BLE001
        return _fail(f"Failed to download CA or rules from {server} ({exc})")
    if not redirect_ip:
        return _fail(f"Remote rules did not yield an address for {server}")

    fake_map = FakeIpMap()
    dns = DnsMitm.from_rule_engine(engine, fake_ip_map=fake_map)
    return _cmd_run_redirect(args, Path(f"https://{server}/pyproxyfier/rules.yaml"), engine, dns, redirect_ip, server=server)


def _print_status(host_count: int) -> None:
    """One line: when rules were last fetched, how many names, and machine CA trust."""
    from datetime import datetime

    from pyproxyfier.certs import is_ca_installed

    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    trusted = "yes" if is_ca_installed() else "no"
    print(
        f"status: rules downloaded {stamp}, {host_count} host(s) redirected, "
        f"CA in machine trust store: {trusted}",
        flush=True,
    )


def _refresh_mirror(server: str, dns, redirect_ip: str, hosts_fallback: bool) -> None:
    from pyproxyfier.dns_mitm import hosts_from_rules
    from pyproxyfier.rules import load_rules

    _ca_path, rules_doc = _download_server(server)
    engine = load_rules(rules_doc, source=f"https://{server}/pyproxyfier/rules.yaml")
    hosts = hosts_from_rules(engine)
    if hosts != dns.hosts:
        dns.replace_hosts(hosts)
        if hosts_fallback:
            from pyproxyfier.hosts_fallback import apply_hosts_fallback

            apply_hosts_fallback(dns.fake_ip_map, hosts, ip_override=redirect_ip)
        logging.getLogger(__name__).info("mirrored rules now cover %s", ", ".join(sorted(hosts)) or "(no hosts)")
    _print_status(len(hosts))


def _cmd_run_redirect(args, rules_path: Path, engine, dns, redirect_ip: str, server: str | None = None) -> int:
    """Answer ruled names with another machine's address. That machine serves HTTPS."""
    hosts_fb_applied = False
    if args.hosts_fallback:
        from pyproxyfier.hosts_fallback import apply_hosts_fallback

        try:
            rows = apply_hosts_fallback(dns.fake_ip_map, dns.hosts, ip_override=redirect_ip)
            hosts_fb_applied = True
            for host, ip in rows:
                logging.getLogger(__name__).info("hosts fallback: %s -> %s", host, ip)
        except OSError as exc:
            return _fail(f"Failed to update hosts file for ruled names ({exc})")
    dns.answer_ip = redirect_ip
    try:
        dns.start()
    except Exception as exc:  # noqa: BLE001
        if hosts_fb_applied:
            from pyproxyfier.hosts_fallback import remove_hosts_fallback

            remove_hosts_fallback()
        return _fail(f"Failed to start DNS redirect: {exc}")

    print(
        f"pyproxyfier DNS redirect (rules={rules_path}, {redirect_ip}:443). "
        "Press Ctrl+C to stop."
    )
    _print_status(len(dns.hosts))
    stop = False

    def _sig(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _sig)
    try:
        ticks = 0
        while not stop:
            time.sleep(0.5)
            if not server:
                continue
            ticks += 1
            if ticks < 40:
                continue
            ticks = 0
            try:
                _refresh_mirror(server, dns, redirect_ip, args.hosts_fallback)
            except Exception as exc:  # noqa: BLE001
                logging.getLogger(__name__).warning("rules mirror refresh failed: %s", exc)
    finally:
        dns.stop()
        if hosts_fb_applied:
            from pyproxyfier.hosts_fallback import remove_hosts_fallback

            try:
                remove_hosts_fallback()
            except OSError as exc:
                logging.getLogger(__name__).warning("Could not restore hosts file: %s", exc)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    """Serve MOCK/BLOCK/DIRECT HTTPS. Intended for a Linux host that can bind 443."""
    import yaml

    from pyproxyfier.certs import configure_crl, start_crl_http_server
    from pyproxyfier.rules import RuleValidationError, load_rules
    from pyproxyfier.tls_mitm import start_mock_server

    rules_path = Path(args.rules)
    try:
        if not rules_path.is_file():
            return _fail(f"Rules file not found: {rules_path}")
        with rules_path.open(encoding="utf-8") as fh:
            rules_doc = yaml.safe_load(fh)
        engine = load_rules(rules_doc, source=str(rules_path))
    except RuleValidationError as exc:
        return _fail(f"Invalid rules YAML: {exc}")

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    crl_url = configure_crl(advertise_host=args.advertise, bind_host=args.bind)
    try:
        crl_thread = start_crl_http_server()
    except OSError as exc:
        return _fail(f"Failed to start CRL server ({exc})")
    try:
        mock = start_mock_server(
            args.bind,
            args.port,
            engine,
            repo_root=REPO_ROOT,
            match_port=443,
            process_name="*",
            rules_path=rules_path,
            default_host=args.advertise,
            http_port=80,
        )
    except OSError as exc:
        getattr(crl_thread, "httpd").shutdown()
        return _fail(f"Failed to listen on {args.bind}:{args.port} ({exc})")

    from pyproxyfier.admin_ui import ensure_admin_password

    password_path, password, created = ensure_admin_password()
    password_text = password if created else f"stored in {password_path}"
    published = args.advertise if mock.port == 443 else f"{args.advertise}:{mock.port}"
    print(
        f"pyproxyfier serve {args.bind}:{mock.port} (rules={rules_path}). "
        f"Windows: pyproxyfier.bat run --server {args.advertise}. "
        f"Publishing https://{published}/pyproxyfier/ca.crt and rules.yaml. "
        f"Admin https://{published}/pyproxyfier/admin user admin password {password_text}. "
        f"CRL {crl_url}. Press Ctrl+C to stop."
    )
    stop = False

    def _sig(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    try:
        while not stop:
            time.sleep(0.5)
    finally:
        mock.stop()
        getattr(crl_thread, "httpd").shutdown()
    return 0


def _check_pydivert() -> tuple[bool, str]:
    try:
        import pydivert  # noqa: F401
    except ImportError:
        return False, "pydivert not installed (pip install -e '.[dev]')"
    try:
        d = pydivert.WinDivert("false")
        d.open()
        d.close()
        return True, "WinDivert driver ok"
    except Exception as exc:  # noqa: BLE001
        return False, f"WinDivert open failed: {exc}"


def _validate_mock_assets(engine) -> list[str]:
    issues: list[str] = []
    from pyproxyfier.rules import Action

    for rule in engine.rules:
        if rule.action is Action.MOCK and rule.mock is not None:
            path = Path(rule.mock.file)
            if not path.is_absolute():
                path = REPO_ROOT / path
            if not path.is_file():
                issues.append(f"MOCK asset missing for rule {rule.name!r}: {path}")
    return issues


def cmd_install_ca(_args: argparse.Namespace) -> int:
    """Install the local CA into Local Machine Trusted Root."""
    from pyproxyfier import certs

    try:
        certs.ensure_ca()
        certs.install_ca()
    except Exception as exc:  # noqa: BLE001 — surface to CLI
        print(f"install-ca failed: {exc}", file=sys.stderr)
        return 1
    cert_path, _ = certs.get_ca_paths()
    print(f"CA installed into Local Machine Trusted Root: {cert_path}")
    return 0


def cmd_uninstall_ca(_args: argparse.Namespace) -> int:
    """Remove the local CA from Local Machine Trusted Root."""
    from pyproxyfier import certs

    try:
        certs.uninstall_ca()
    except Exception as exc:  # noqa: BLE001 — surface to CLI
        print(f"uninstall-ca failed: {exc}", file=sys.stderr)
        return 1
    print("CA removed from Local Machine Trusted Root (if it was present).")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """Diagnose elevation, WinDivert driver, CA trust, and rules file."""
    from pyproxyfier import certs
    from pyproxyfier.dns_mitm import is_admin
    from pyproxyfier.rules import RuleEngine, RuleValidationError

    ok = True
    if sys.platform != "win32":
        print("Platform: not Windows (doctor checks are Windows-oriented)")
        ok = False
    else:
        print(f"Administrator: {'yes' if is_admin() else 'no (required for run)'}")
        if not is_admin():
            ok = False

    wd_ok, wd_msg = _check_pydivert()
    print(f"WinDivert: {'ok' if wd_ok else 'FAIL'} ({wd_msg})")
    if not wd_ok:
        ok = False

    cert_path, key_path = certs.get_ca_paths()
    ca_on_disk = cert_path.is_file() and key_path.is_file()
    print(f"CA files: {'ok' if ca_on_disk else 'missing'} ({cert_path})")
    if not ca_on_disk:
        ok = False

    if sys.platform == "win32":
        installed = certs.is_ca_installed()
        print(f"CA in Local Machine Root: {'yes' if installed else 'no'}")
        if ca_on_disk and not installed:
            print(
                "Hint: run `python -m pyproxyfier install-ca` and click Yes on the "
                "Windows Root CA trust dialog if it appears."
            )
            ok = False
    else:
        print("CA in Local Machine Root: n/a (non-Windows)")

    rules_path = Path(args.rules)
    try:
        engine = RuleEngine.from_yaml_file(rules_path)
        print(f"Rules: ok ({rules_path}, {len(engine.rules)} rule(s))")
        assets = _validate_mock_assets(engine)
        for msg in assets:
            print(f"  WARN {msg}")
            ok = False
    except FileNotFoundError:
        print(f"Rules: missing ({rules_path})")
        ok = False
    except RuleValidationError as exc:
        print(f"Rules: invalid — {exc}")
        ok = False

    if sys.platform == "win32":
        doh_active = _windows_doh_may_bypass_udp_dns()
        if doh_active:
            print(
                "DNS-over-HTTPS: likely enabled — raw UDP/53 MITM may not see "
                "queries; keep --hosts-fallback on for `run` (default)."
            )

    return 0 if ok else 1


def _windows_doh_may_bypass_udp_dns() -> bool:
    """Best-effort: True when Windows encrypted DNS templates are configured."""
    import subprocess

    try:
        ps = (
            "(Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue | "
            "Measure-Object).Count -gt 0"
        )
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return r.returncode == 0 and r.stdout.strip().lower() == "true"
    except Exception:  # noqa: BLE001
        return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyproxyfier",
        description="Windows Proxifier-lite (WinDivert DNS/TCP MITM, local MOCK/BLOCK/DIRECT)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Start divert/MITM service (admin required)")
    p_run.add_argument(
        "--rules",
        default="config/rules.yaml",
        help="Path to rules YAML (default: config/rules.yaml)",
    )
    p_run.add_argument(
        "--server",
        default=None,
        help="Linux serve address. Download the CA and rules.yaml from it over HTTPS.",
    )
    p_run.add_argument(
        "--hosts-fallback",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Map ruled hosts in the system hosts file (default: on). Needed when "
            "Windows uses DNS-over-HTTPS, which bypasses WinDivert UDP/53."
        ),
    )
    p_run.set_defaults(func=cmd_run)

    p_serve = sub.add_parser(
        "serve",
        help="Serve HTTPS for the rules file (Linux host with a free port 443)",
    )
    p_serve.add_argument("--rules", default="config/rules.yaml")
    p_serve.add_argument("--bind", default="0.0.0.0", help="Listen address (default 0.0.0.0)")
    p_serve.add_argument("--port", type=int, default=443, help="Listen port (default 443)")
    p_serve.add_argument(
        "--advertise",
        required=True,
        help="LAN address Windows clients use to reach this host (written into the CRL URL)",
    )
    p_serve.set_defaults(func=cmd_serve)

    p_install = sub.add_parser("install-ca", help="Install local CA into Local Machine Root")
    p_install.set_defaults(func=cmd_install_ca)

    p_uninstall = sub.add_parser(
        "uninstall-ca", help="Remove local CA from Local Machine Root"
    )
    p_uninstall.set_defaults(func=cmd_uninstall_ca)

    p_doctor = sub.add_parser("doctor", help="Check deps, elevation, CA, rules")
    p_doctor.add_argument(
        "--rules",
        default="config/rules.yaml",
        help="Path to rules YAML to validate (default: config/rules.yaml)",
    )
    p_doctor.set_defaults(func=cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())