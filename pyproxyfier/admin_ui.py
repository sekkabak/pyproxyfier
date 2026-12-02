"""Login-protected editor for the rules file, on the same HTTPS port as the files."""

from __future__ import annotations

import hmac
import secrets
from pathlib import Path
from urllib.parse import parse_qs

import yaml

from pyproxyfier.certs import get_data_dir
from pyproxyfier.rules import RuleValidationError, load_rules
from pyproxyfier.tls_mitm import HttpResponse

_PREFIX = "/pyproxyfier/admin"
_sessions: set[str] = set()

_CSS = """
:root {
  --bar: #1f4e79;
  --bar-2: #2d6aa3;
  --line: #d0d7e2;
  --bg: #eef2f6;
  --ink: #1c2834;
  --muted: #5c6b7a;
  --ok: #1f7a3a;
  --bad: #a12626;
  --mock: #1f4e79;
}
* { box-sizing: border-box; }
html, body { margin: 0; height: 100%; }
body {
  font: 13px/1.4 "Segoe UI", Tahoma, sans-serif;
  color: var(--ink);
  background: var(--bg);
}
.app { min-height: 100%; display: flex; flex-direction: column; }
.titlebar {
  background: linear-gradient(180deg, var(--bar-2), var(--bar));
  color: white;
  padding: 10px 16px;
  display: flex;
  align-items: center;
  gap: 10px;
  letter-spacing: 0.2px;
}
.mark {
  width: 18px; height: 18px; border-radius: 50%;
  border: 2px solid #d6e8ff;
  box-shadow: inset 0 0 0 4px rgba(255,255,255,.25);
}
.titlebar b { font-size: 15px; font-weight: 600; }
.titlebar span { opacity: .85; }
.toolbar {
  background: #f7f9fb;
  border-bottom: 1px solid var(--line);
  padding: 8px 16px;
  display: flex;
  justify-content: flex-end;
}
.main { padding: 16px; display: grid; gap: 16px; }
.card {
  background: white;
  border: 1px solid var(--line);
  border-radius: 4px;
  box-shadow: 0 1px 2px rgba(20, 40, 70, .05);
}
.card h2 {
  margin: 0;
  padding: 8px 12px;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: .04em;
  text-transform: uppercase;
  color: var(--muted);
  background: #f4f7fb;
  border-bottom: 1px solid var(--line);
}
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid #e6ebf1; vertical-align: middle; }
th { font-size: 11px; color: var(--muted); font-weight: 600; background: #fbfcfe; }
tr:last-child td { border-bottom: 0; }
.badge {
  display: inline-block; min-width: 64px; text-align: center;
  padding: 2px 8px; border-radius: 2px; color: white; font-size: 11px; font-weight: 600;
}
.MOCK { background: var(--mock); }
.DIRECT { background: var(--ok); }
.BLOCK { background: var(--bad); }
form.row, .fields { display: flex; flex-wrap: wrap; gap: 8px; align-items: end; padding: 12px; }
label { display: flex; flex-direction: column; gap: 4px; color: var(--muted); font-size: 11px; }
input, select {
  font: inherit; color: var(--ink);
  border: 1px solid #b7c3d0; border-radius: 2px;
  padding: 6px 8px; background: white; min-width: 140px;
}
input:focus, select:focus { outline: 2px solid #8eb4db; border-color: var(--bar-2); }
button, .btn {
  font: inherit; cursor: pointer;
  background: linear-gradient(180deg, #3b7eb8, var(--bar));
  color: white; border: 1px solid #163a5c; border-radius: 2px;
  padding: 6px 12px; min-width: 88px;
}
button.ghost { background: white; color: var(--ink); border-color: #b7c3d0; }
button.link { background: none; border: 0; color: var(--bad); min-width: 0; padding: 0; }
tr.example, tr.example .badge { color: #9aa7b5; background: transparent; }
tr.example td { color: #9aa7b5; }
.status {
  margin-top: auto; background: #f7f9fb; border-top: 1px solid var(--line);
  color: var(--muted); padding: 6px 16px; font-size: 12px;
}
.login-wrap { min-height: 100%; display: grid; place-items: center; }
.login { width: 360px; }
.login .fields { display: grid; }
.login button { width: 100%; }
.err { color: var(--bad); margin: 0 12px 8px; }
.empty { color: var(--muted); padding: 12px; }
"""


def _shell(inner: str, *, status: str) -> str:
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>pyproxyfier</title><style>{_CSS}</style></head>
<body><div class="app">
<div class="titlebar"><div class="mark"></div><b>pyproxyfier</b><span>Profile: rules</span></div>
{inner}
<div class="status">{status}</div>
</div></body></html>"""


def ensure_admin_password() -> tuple[Path, str, bool]:
    """Return ``(path, password, created)``. Creates a random password once."""
    path = get_data_dir() / "admin.password"
    if path.is_file():
        password = path.read_text(encoding="utf-8").strip()
        if password:
            return path, password, False
    path.parent.mkdir(parents=True, exist_ok=True)
    password = secrets.token_urlsafe(12)
    path.write_text(password + "\n", encoding="utf-8")
    return path, password, True


def handle_admin(
    method: str,
    path: str,
    headers: dict[str, str],
    raw: bytes,
    *,
    rules_path: Path | None,
) -> HttpResponse | None:
    if path != _PREFIX and not path.startswith(_PREFIX + "/"):
        return None
    if rules_path is None:
        return _page(503, "Rules file is not configured on this server.")
    if not _logged_in(headers):
        return _login(method, headers, raw)
    if method.upper() == "POST":
        return _post(path, headers, raw, rules_path)
    return _editor(rules_path)


def _same(left: str, right: str) -> bool:
    if len(left) != len(right):
        return False
    return hmac.compare_digest(left, right)


def _logged_in(headers: dict[str, str]) -> bool:
    cookie = headers.get("cookie", "")
    for part in cookie.split(";"):
        name, _, value = part.strip().partition("=")
        if name == "pyproxyfier_session" and value in _sessions:
            return True
    return False


def _login(method: str, headers: dict[str, str], raw: bytes) -> HttpResponse:
    error = ""
    if method.upper() == "POST":
        form = _form(headers, raw)
        user = form.get("username", "")
        password = form.get("password", "")
        _path, expected, _created = ensure_admin_password()
        if _same(user, "admin") and _same(password, expected):
            token = secrets.token_hex(16)
            _sessions.add(token)
            return HttpResponse(
                303,
                "See Other",
                b"",
                extra_headers=[
                    ("Location", _PREFIX),
                    ("Set-Cookie", f"pyproxyfier_session={token}; HttpOnly; SameSite=Strict; Path=/"),
                ],
            )
        error = "Login failed."
    err = f"<p class='err'>{_esc(error)}</p>" if error else ""
    body = _shell(
        f"""<div class="login-wrap"><div class="card login">
<form method="post" action="{_PREFIX}/login"><div class="fields">
{err}
<label>User name<input name="username" value="admin" autocomplete="username"></label>
<label>Password<input name="password" type="password" autocomplete="current-password"></label>
<button type="submit">OK</button>
</div></form></div></div>""",
        status="Sign in to edit rules",
    )
    return _html(body)


def _post(path: str, headers: dict[str, str], raw: bytes, rules_path: Path) -> HttpResponse:
    if path.endswith("/logout"):
        return HttpResponse(
            303,
            "See Other",
            b"",
            extra_headers=[
                ("Location", _PREFIX),
                ("Set-Cookie", "pyproxyfier_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
            ],
        )
    form = _form(headers, raw)
    doc = _load_doc(rules_path)
    action = form.get("form", "")
    if action == "origin":
        host = form.get("host", "").strip()
        ip = form.get("ip", "").strip()
        origins = doc.setdefault("origins", {})
        if isinstance(origins, dict) and host and (ip or form.get("ip80", "").strip()):
            current = origins.get(host)
            ports: dict[str, str] = {}
            if isinstance(current, str) and current.strip():
                ports["443"] = current.strip()
            elif isinstance(current, dict):
                ports = {str(key): str(value) for key, value in current.items()}
            if ip:
                ports["443"] = ip
            ip80 = form.get("ip80", "").strip()
            if ip80:
                ports["80"] = ip80
            origins[host] = ports
    elif action == "origin-remove":
        host = form.get("host", "").strip()
        origins = doc.get("origins")
        if form.get("confirm") == "yes" and isinstance(origins, dict):
            origins.pop(host, None)
    elif action == "priority":
        rules = doc.get("rules")
        try:
            wanted = int(form.get("priority", ""))
        except ValueError:
            wanted = 0
        if isinstance(rules, list) and wanted > 0:
            index = _form_index(form, len(rules))
            if index is not None:
                item = rules.pop(index)
                rules.insert(min(wanted - 1, len(rules)), item)
    elif action == "delete":
        rules = doc.get("rules")
        if isinstance(rules, list):
            index = _form_index(form, len(rules))
            if index is not None:
                rules.pop(index)
    elif action == "rule":
        host = form.get("host", "").strip()
        rule_action = form.get("action", "DIRECT").strip().upper()
        path_value = form.get("path", "").strip()
        name = form.get("name", "").strip() or f"{host}-{rule_action.lower()}"
        rule: dict = {
            "name": name,
            "process": form.get("process", "*").strip() or "*",
            "hosts": [host],
            "ports": [443, 80],
            "action": rule_action,
        }
        if path_value and path_value.casefold() not in {"*", "any"}:
            if not path_value.startswith("/"):
                path_value = "/" + path_value
            rule["path"] = path_value
        if rule_action == "MOCK":
            saved = _save_upload(headers, raw, rules_path)
            filename = saved or form.get("existing_file", "").strip()
            if not filename:
                return _page(400, "Choose a file to serve for this path.")
            rule["mock"] = {
                "file": filename,
                "content_type": form.get("content_type", "application/octet-stream").strip()
                or "application/octet-stream",
            }
        rules = doc.setdefault("rules", [])
        if not isinstance(rules, list):
            rules = []
            doc["rules"] = rules
        # New rules start last. Raise the priority number to check them sooner.
        rules.append(rule)
    try:
        load_rules(doc, source=str(rules_path))
    except RuleValidationError as exc:
        return _page(400, str(exc))
    rules_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return HttpResponse(303, "See Other", b"", extra_headers=[("Location", _PREFIX)])


def _editor(rules_path: Path) -> HttpResponse:
    doc = _load_doc(rules_path)
    origins = doc.get("origins") if isinstance(doc.get("origins"), dict) else {}
    rules = doc.get("rules") if isinstance(doc.get("rules"), list) else []
    origin_rows = []
    for host, value in origins.items():
        https_ip, http_ip = _origin_pair(value)
        origin_rows.append(
            "<tr>"
            f"<td>{_esc(str(host))}</td>"
            f"<td>{_esc(https_ip)}</td><td>{_esc(http_ip)}</td>"
            "<td><form method='post' action='"
            f"{_PREFIX}/origin-remove' onsubmit=\"return confirm('Remove {_esc(str(host))}?')\">"
            "<input type='hidden' name='form' value='origin-remove'>"
            "<input type='hidden' name='confirm' value='yes'>"
            f"<input type='hidden' name='host' value='{_esc(str(host))}'>"
            "<button class='link' type='submit'>Remove</button></form></td>"
            "</tr>"
        )
    origin_html = "".join(origin_rows) or "<tr><td colspan='4' class='empty'>No addresses yet</td></tr>"
    rule_rows = []
    for index, item in enumerate(rules):
        if not isinstance(item, dict):
            continue
        action = str(item.get("action") or "")
        hosts = item.get("hosts")
        host = ", ".join(hosts) if isinstance(hosts, list) else str(hosts or "")
        priority = len(rule_rows) + 1
        rule_rows.append(
            "<tr>"
            "<td><form method='post' action='"
            f"{_PREFIX}/priority'>"
            "<input type='hidden' name='form' value='priority'>"
            f"<input type='hidden' name='index' value='{index}'>"
            f"<input name='priority' type='number' min='1' value='{priority}' onchange='this.form.submit()' "
            "title='The first matching rule wins. A smaller number is checked first.' "
            "style='min-width:4em;width:4em'>"
            "</form></td>"
            f"<td>{_esc(str(item.get('name') or ''))}</td>"
            f"<td>{_esc(str(item.get('process') or '*'))}</td>"
            f"<td>{_esc(host)}</td>"
            f"<td>{_esc(_shown_path(item.get('path')))}</td>"
            f"<td><span class='badge { _esc(action) }'>{_esc(action)}</span></td>"
            "<td><form method='post' action='"
            f"{_PREFIX}/delete'>"
            "<input type='hidden' name='form' value='delete'>"
            f"<input type='hidden' name='index' value='{index}'>"
            "<button class='link' type='submit'>Remove</button></form></td>"
            "</tr>"
        )
    rules_html = "".join(rule_rows) or "<tr><td colspan='7' class='empty'>No rules yet</td></tr>"
    example_origin = (
        "<tr class='example'><td>cdnjs.cloudflare.com</td><td>104.16.0.10</td>"
        "<td>104.16.0.10</td><td>example</td></tr>"
    )
    example_rules = (
        "<tr class='example'><td>1</td><td>jquery</td><td>*</td><td>cdnjs.cloudflare.com</td>"
        "<td>/ajax/libs/jquery/4.1.0/jquery.min.js</td><td><span class='badge'>MOCK</span></td><td>example</td></tr>"
        "<tr class='example'><td>2</td><td>other paths</td><td>*</td><td>cdnjs.cloudflare.com</td>"
        "<td>any</td><td><span class='badge'>DIRECT</span></td><td>example</td></tr>"
    )
    body = _shell(
        f"""<div class="toolbar">
<form method="post" action="{_PREFIX}/logout"><button class="ghost" type="submit">Log out</button></form>
</div>
<div class="main">
<section class="card">
<h2>Name resolution</h2>
<table><thead><tr><th>Target host</th><th>HTTPS 443</th><th>HTTP 80</th><th></th></tr></thead><tbody>{origin_html}{example_origin}</tbody></table>
<form class="row" method="post" action="{_PREFIX}/origin">
<input type="hidden" name="form" value="origin">
<label>Host<input name="host" required></label>
<label>HTTPS 443<input name="ip" placeholder="203.0.113.10"></label>
<label>HTTP 80<input name="ip80" placeholder="203.0.113.10"></label>
<button type="submit">Save</button>
</form>
</section>
<section class="card">
<h2>Proxification rules</h2>
<table><thead><tr><th title="The first matching rule wins. A smaller number is checked first.">Priority</th><th>Name</th><th>Applications</th><th>Target hosts</th><th>Path</th><th>Action</th><th></th></tr></thead>
<tbody>{rules_html}{example_rules}</tbody></table>
<form class="row" method="post" action="{_PREFIX}/rule" enctype="multipart/form-data">
<input type="hidden" name="form" value="rule">
<label>Name<input name="name"></label>
<label>Applications<input name="process" value="*"></label>
<label>Target host<input name="host" required></label>
<label>Path<input name="path" placeholder="/lib/app.js"></label>
<label>Action<select name="action"><option>MOCK</option><option>BLOCK</option><option>DIRECT</option></select></label>
<label>File<input type="file" name="upload"></label>
<label>Content type<input name="content_type" value="application/octet-stream"></label>
<button type="submit">Add</button>
</form>
</section>
</div>""",
        status="MOCK serves an uploaded file. DIRECT connects to the original A record. BLOCK refuses the request.",
    )
    return _html(body)


def _form_index(form: dict[str, str], length: int) -> int | None:
    try:
        index = int(form.get("index", ""))
    except ValueError:
        return None
    if index < 0 or index >= length:
        return None
    return index


def _shown_path(value: object) -> str:
    if value is None or str(value).strip().casefold() in {"", "*", "any"}:
        return "any"
    return str(value)


def _origin_pair(value: object) -> tuple[str, str]:
    if isinstance(value, str):
        return value, ""
    if isinstance(value, dict):
        return str(value.get(443) or value.get("443") or ""), str(value.get(80) or value.get("80") or "")
    return "", ""


def _load_doc(rules_path: Path) -> dict:
    if not rules_path.is_file():
        return {"rules": []}
    loaded = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else {"rules": []}


def _save_upload(headers: dict[str, str], raw: bytes, rules_path: Path) -> str | None:
    content_type = headers.get("content-type", "")
    if "multipart/form-data" not in content_type:
        return None
    marker = content_type.split("boundary=", 1)
    if len(marker) != 2:
        return None
    boundary = marker[1].strip().strip('"').encode("ascii", errors="ignore")
    parts = raw.split(b"--" + boundary)
    for part in parts:
        if b'name="upload"' not in part and b"name='upload'" not in part:
            continue
        header_blob, sep, data = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        filename = "upload.bin"
        text = header_blob.decode("iso-8859-1", errors="replace")
        if "filename=" in text:
            filename = text.split("filename=", 1)[1].split("\r\n", 1)[0].strip().strip('"')
        filename = Path(filename).name
        if not filename or data in (b"", b"--\r\n", b"--"):
            return None
        body = data[:-2] if data.endswith(b"\r\n") else data
        if body.endswith(b"--"):
            body = body[:-2].rstrip(b"\r\n")
        folder = rules_path.parent / "uploads"
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / filename
        target.write_bytes(body)
        return f"uploads/{filename}"
    return None


def _form(headers: dict[str, str], raw: bytes) -> dict[str, str]:
    content_type = headers.get("content-type", "")
    body = raw.split(b"\r\n\r\n", 1)[-1]
    if "multipart/form-data" in content_type:
        values: dict[str, str] = {}
        marker = content_type.split("boundary=", 1)[1].strip().strip('"').encode("ascii", errors="ignore")
        for part in raw.split(b"--" + marker):
            header_blob, sep, data = part.partition(b"\r\n\r\n")
            if not sep or b'name="upload"' in header_blob:
                continue
            text = header_blob.decode("iso-8859-1", errors="replace")
            if 'name="' not in text:
                continue
            name = text.split('name="', 1)[1].split('"', 1)[0]
            payload = data[:-2] if data.endswith(b"\r\n") else data
            values[name] = payload.decode("utf-8", errors="replace").strip("\r\n")
        return values
    parsed = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    return {key: values[-1] for key, values in parsed.items() if values}


def _html(body: str, status: int = 200) -> HttpResponse:
    return HttpResponse(status, "OK" if status == 200 else "Error", body.encode("utf-8"), "text/html; charset=utf-8")


def _page(status: int, message: str) -> HttpResponse:
    return _html(f"<p>{_esc(message)}</p><p><a href='{_PREFIX}'>Back</a></p>", status)


def _esc(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
