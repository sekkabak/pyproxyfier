# Quick start

## Setup (once)

```powershell
cd C:\projects\python-proxyfier
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

WinDivert ships with `pydivert`; `run` needs an **Administrator** shell.

```powershell
copy config\rules.example.yaml config\rules.yaml
python -m proxyfier install-ca
python -m proxyfier doctor --rules config/rules.yaml
```

## Run

**Administrator** PowerShell:

```powershell
cd C:\projects\python-proxyfier
.\.venv\Scripts\Activate.ps1
python -m proxyfier run --rules config/rules.yaml
```

## Troubleshooting

- **`curl: (6) Could not resolve host` while `run` is up:** Start `run` in an **Administrator** shell (not only the test shell). Windows **DNS-over-HTTPS** skips UDP/53; leave default `--hosts-fallback` on so ruled names are in the hosts file.
- **`run` exits immediately:** Run `python -m proxyfier doctor --rules config/rules.yaml` — you need **Administrator** and a working WinDivert driver.

## Test a mocked URL

Add a `MOCK` rule in `config/rules.yaml` for your host, path, and file. Restart `run`. Then:

```powershell
curl.exe -sS -o out.bin -w "%{http_code}" https://your.host/your/path
fc /b out.bin assets\your-file
```

## Rules

Edit `config/rules.yaml`, then stop and restart `run`.

`listen_port` defaults to **9080**. Ruled names resolve to a fake address in `198.18.0.0/15`. The app completes those TCP connections and relays them to `127.0.0.1:9080`. It does not bind or forward TCP 443, so IIS can keep `0.0.0.0:443`. `9081` is the certificate revocation port.

## Linux file server

Use this when a Linux machine on the LAN can bind TCP 443 and Windows cannot.

On Linux, from this directory:

```bash
python3 -m proxyfier serve --advertise 10.0.0.5 --rules config/rules.yaml
```

`--advertise` is that machine's LAN address. Copy the printed CA file to each Windows client and run `install-ca` there.

On Windows, add the same address to `config/rules.yaml` and run as Administrator:

```yaml
redirect_ip: 10.0.0.5
```

```powershell
python -m proxyfier run --rules config\rules.yaml
```

Windows then answers those names with `10.0.0.5`. Clients open `https://name/` and talk to the Linux host on port 443. IIS keeps 443 on Windows. Process-specific rules are not applied on this path.

## Cleanup

`Ctrl+C` in the admin shell, then:

```powershell
python -m proxyfier uninstall-ca
```

## Tests

```powershell
.\.venv\Scripts\Activate.ps1
pytest -q
```