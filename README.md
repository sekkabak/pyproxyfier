# pyproxyfier

Version 1.0.

Windows-only Proxifier-lite: process-aware DNS/TCP divert (WinDivert) with local **MOCK** / **BLOCK** / **DIRECT** rules and TLS MITM.

**Not an upstream proxy.** v1 does not support SOCKS/HTTP upstream proxies, GUI installers, or full IPv6.

## Requirements

- **Windows** only
- **Python 3.11+**
- **Administrator** elevation for `run` (WinDivert)
- [WinDivert](https://reqrypt.org/windivert.html) driver available to `pydivert`
- Local CA installed via `install-ca` for clients to trust MITM leaf certs

## Install

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
# or: pip install -r requirements.txt
```

## CLI

```powershell
python -m pyproxyfier doctor --rules config/rules.yaml
python -m pyproxyfier install-ca
python -m pyproxyfier uninstall-ca
python -m pyproxyfier run --rules config/rules.yaml
```

`doctor` checks elevation, WinDivert, CA files/trust store, rules YAML, and bundled assets.  
`run` requires admin, starts DNS MITM + TCP divert + local HTTPS mock server on loopback.

## Sample rules

`config/rules.yaml` ships with **no mocked URLs**. Add a `MOCK` rule for each path and point `mock.file` at a file you provide.

## Offline Definition of Done (manual)

Requires **Administrator** shell for `run`, plus CA installed (`install-ca`).

1. Elevate a shell; install CA (click **Yes** on the Windows trust dialog if it appears):

   ```powershell
   python -m pyproxyfier install-ca
   ```

2. Start the service (stays in foreground):

   ```powershell
   python -m pyproxyfier run --rules config/rules.yaml
   ```

3. Disconnect / disable internet on the NIC (optional but matches offline scenario).

4. In another shell:

   ```powershell
   curl.exe -sS -o out.bin -w "%{http_code}" https://your.host/your/path
   fc /b out.bin assets\your-file
   ```

   Expect HTTP **200** and a body that matches the file in your `MOCK` rule.

5. With **internet enabled**, a path with no `MOCK` rule is **DIRECT** (sent to the real host). Offline, that path returns **502**.

   Expect a normal CDN **200** when online. With NIC offline and only MOCK paths in rules, DIRECT paths return **502** (upstream unreachable).

6. Cleanup:

   ```powershell
   python -m pyproxyfier uninstall-ca
   ```

### Process-specific rules

To limit MOCK to `curl.exe`, set `process: curl.exe` on the MOCK rule (see rules engine tests). Confirm with `curl.exe` vs another client.

## Tests

Unit tests pass **without** the WinDivert driver (capture loops are mocked / not started):

```powershell
pytest -v
```

## Non-goals (v1)

- Upstream SOCKS/HTTP proxies
- GUI / system service installer
- Full IPv6 (AAAA ignored/rejected in DNS MITM)
- Non-DNS UDP interception
- Browser extension or per-app proxy settings

## Design / plan

- Spec: `docs/superpowers/specs/2026-11-25-windows-pyproxyfier-lite-design.md`
- Plan: `docs/superpowers/plans/2026-11-25-windows-pyproxyfier-lite.md`