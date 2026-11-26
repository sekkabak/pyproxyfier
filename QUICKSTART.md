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

## Test jQuery offline

Second shell (proxy still running):

```powershell
curl.exe -sS -o jquery.out -w "%{http_code}" https://cdnjs.cloudflare.com/ajax/libs/jquery/4.1.0/jquery.min.js
fc /b jquery.out assets\jquery.min.js
```

## Test DIRECT (needs internet)

Non-mocked paths go to the real host. Offline MOCK paths still work without internet.

```powershell
curl.exe -sS -o NUL -w "%{http_code}" https://cdnjs.cloudflare.com/ajax/libs/jquery/3.0.0/jquery.min.js
```

## Rules

Edit `config/rules.yaml`, then stop and restart `run`.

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