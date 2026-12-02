# Quick start

## Setup (once)

```powershell
cd C:\projects\pyproxyfier
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

WinDivert ships with `pydivert`; `run` needs an **Administrator** shell.

```powershell
copy config\rules.example.yaml config\rules.yaml
python -m pyproxyfier install-ca
python -m pyproxyfier doctor --rules config/rules.yaml
```

## Run

**Administrator** PowerShell:

```powershell
cd C:\projects\pyproxyfier
.\.venv\Scripts\Activate.ps1
python -m pyproxyfier run --rules config/rules.yaml
```

## Troubleshooting

- **`curl: (6) Could not resolve host` while `run` is up:** Start `run` in an **Administrator** shell (not only the test shell). Windows **DNS-over-HTTPS** skips UDP/53; leave default `--hosts-fallback` on so ruled names are in the hosts file.
- **`run` exits immediately:** Run `python -m pyproxyfier doctor --rules config/rules.yaml` — you need **Administrator** and a working WinDivert driver.

## Test a mocked URL

Add a `MOCK` rule in `config/rules.yaml` for your host, path, and file. Restart `run`. Then:

```powershell
curl.exe -sS -o out.bin -w "%{http_code}" https://your.host/your/path
fc /b out.bin assets\your-file
```

## Rules

Edit `config/rules.yaml`, then stop and restart `run`.

HTTPS is served on **443** and plain HTTP on **80**. Those are the only listening ports. Ruled names resolve to a fake address in `198.18.0.0/15`. The app completes those TCP connections and relays them to `127.0.0.1:443` (HTTPS) or port 80. The certificate revocation list is `http://127.0.0.1/ca.crl`.

## Linux file server

Use this when a Linux machine on the LAN can bind TCP 443 and Windows cannot.

On Linux, from the portable directory (the one that contains `app/`):

```bash
cd /opt/pyproxyfier/app
sudo python3 -m pip install cryptography PyYAML
sudo python3 -m pyproxyfier serve --advertise 10.0.0.5 --rules config/rules.yaml
```

`sudo` is required because the server binds port 443. Do not install `pydivert` on Linux. The CA and site certificates are stored in the `certs` folder next to the `pyproxyfier` package (`/opt/pyproxyfier/app/certs` on Linux, `app\certs` in the Windows portable folder).

`--advertise` is that machine's LAN address. The first start prints the admin password. Open `https://10.0.0.5/pyproxyfier/admin` and sign in as `admin`. The password file is `certs/admin.password`. Edit hosts, original A records, and file uploads there. A DIRECT rule connects to the stored A record and does not look up DNS.

`run.sh` on Linux prints both commands. Pass the LAN address:

```bash
sh run.sh 10.0.0.5
```

Windows does not need a copy of the rules or the CA. Administrator command prompt:

```bat
pyproxyfier.bat run --server 10.0.0.5
```

`pyproxyfier.bat` downloads the CA and site certificates from `http://10.0.0.5/pyproxyfier/ca.crt` and replaces any copies already on disk. It installs the CA for every Windows account, then keeps reading `http://10.0.0.5/pyproxyfier/rules.yaml`. If the Linux host is down, the launcher waits and tries again. `config\rules.yaml` on Windows is not used. Edit only the admin page on Linux. Clients open `https://name/` and talk to `10.0.0.5` on port 443.

## Cleanup

`Ctrl+C` in the admin shell, then:

```powershell
python -m pyproxyfier uninstall-ca
```

## Tests

```powershell
.\.venv\Scripts\Activate.ps1
pytest -q
```