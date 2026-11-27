# Windows Proxifier-lite — Design Spec

**Date:** 2026-11-25  
**Status:** Locked for v1  
**Platform:** Windows only

## Overview

Build a Windows-only Proxifier-lite Python service using WinDivert for DNS MITM and process-aware TCP divert, with local-only MOCK/BLOCK/DIRECT rules and TLS MITM so an offline machine can serve a hardcoded cdnjs jQuery URL.

## Locked decisions

- **Platform:** Windows only; elevated process required for `run`
- **Interception:** WinDivert process-aware redirect (Proxifier-like), not hosts-file-only
- **Scope v1:** Proxifier-lite rules engine — process + host + port + optional path
- **Actions:** local-only `MOCK` | `BLOCK` | `DIRECT` (no upstream SOCKS/HTTP proxy in v1)
- **DNS:** WinDivert intercept UDP/53 (TCP/53 if needed); forge A records for ruled hosts into `240.0.0.0/4`; maintain fake-IP ↔ hostname map
- **TLS:** Auto-generate local CA; `install-ca` / `uninstall-ca` into Current User Trusted Root; per-SNI leaf certs
- **Primary test case (offline):**  
  `https://cdnjs.cloudflare.com/ajax/libs/jquery/4.1.0/jquery.min.js`  
  served from bundled `assets/jquery.min.js` via a `MOCK` rule while the NIC has no internet

## Architecture

```mermaid
flowchart LR
  app[App_chrome_curl] -->|DNS_UDP_53| dnsMitm[DnsMitm_WinDivert]
  dnsMitm -->|Fake_A_240_x| app
  app -->|TCP_443_to_fake_IP| divert[TcpDivert_WinDivert]
  divert -->|Rewrite_to_local| mitm[LocalTlsMitm]
  mitm --> rules[RuleEngine]
  rules -->|MOCK| assets[Bundled_jquery]
  rules -->|BLOCK| rst[Reset_close]
  rules -->|DIRECT| stack[Real_TCP_connect]
```

**Single elevated Python process** owns DNS MITM, TCP divert, rule matching, TLS terminate, and MOCK responses.

**Connection path for the offline test:**

1. App resolves `cdnjs.cloudflare.com` → DNS MITM returns fake A (e.g. `240.0.0.1`)
2. App connects TCP `240.0.0.1:443` → WinDivert rewrites to local MITM listener; conn table stores host + PID
3. TLS handshake uses SNI `cdnjs.cloudflare.com` + CA-signed leaf
4. First matching rule: process glob + host + port + path → `MOCK` → file bytes + `Content-Type: application/javascript`

## Components

| Area | Path | Responsibility |
|------|------|----------------|
| CLI | `pyproxyfier/cli.py` | `run`, `install-ca`, `uninstall-ca`, `doctor` |
| Rules | `pyproxyfier/rules.py` | YAML load/validate; first-match wins |
| DNS | `pyproxyfier/dns_mitm.py` | Capture/forge DNS; IP↔host map |
| Divert | `pyproxyfier/tcp_divert.py` | Divert fake-IP TCP; conn table |
| Process | `pyproxyfier/process_info.py` | Local tuple → PID → exe name/path |
| TLS/HTTP | `pyproxyfier/tls_mitm.py` | TLS terminate; MOCK/BLOCK/DIRECT HTTP |
| Certs | `pyproxyfier/certs.py` | CA + leaf certs; store under `%LOCALAPPDATA%/pyproxyfier/` |
| Config | `config/rules.example.yaml` | Sample jquery MOCK + block-other |
| Asset | `assets/jquery.min.js` | Offline payload (bundle real bytes) |
| Tests | `tests/` | Unit tests without WinDivert driver |
| Docs | `README.md` | Admin, WinDivert, CA, offline DoD steps |

**Tech stack:** Python 3.11+, `pydivert`, `cryptography`, PyYAML, stdlib `asyncio` / `ssl`.

## Rule schema (v1)

```yaml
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
  - name: block-other-cdnjs
    process: "*"
    hosts: ["cdnjs.cloudflare.com"]
    ports: [443]
    action: BLOCK
```

- `process`: exe name or glob (`curl.exe`, `chrome.exe`, `*`)
- First match wins; unmatched DNS reinjected; unmatched TCP reinjected / DIRECT

## Error handling

- Non-admin `run` → fail fast, nonzero exit
- Missing WinDivert → clear message from `run`/`doctor`
- Invalid rules YAML → fail at startup with context
- Missing MOCK asset → log + HTTP 404 for that path; service stays up
- CA not installed → `doctor` warns; clients will show TLS trust errors

## Definition of Done

1. Elevated `install-ca` then `run --rules config/rules.yaml` starts cleanly on Windows
2. With no internet:  
   `curl.exe` to  
   `https://cdnjs.cloudflare.com/ajax/libs/jquery/4.1.0/jquery.min.js`  
   returns **200** and body **byte-identical** to `assets/jquery.min.js`
3. Other path on that host hits sample `BLOCK` → connection fail / non-200
4. Process matcher can limit MOCK to `curl.exe` (unit + documented manual check)
5. `uninstall-ca` removes CA from Current User Root
6. Unit tests pass without WinDivert; README documents admin, driver, CA, offline test
7. Docs do not claim upstream proxy support

## Explicit non-goals (v1)

- Upstream SOCKS/HTTP proxies
- GUI / system service installer
- Full IPv6 support (ignore/reject AAAA in DNS MITM)
- Non-DNS UDP interception
- Browser extension or per-app proxy settings
