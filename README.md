# pyproxyfier

Serves chosen HTTPS URLs from your own files. Other paths on those hosts can be sent to a fixed IP address. Windows does not need a free port 443.

## What it does

- **MOCK** returns a file you uploaded.
- **BLOCK** refuses a path.
- **DIRECT** connects to the original A record you typed in. It does not resolve DNS.
- Windows points the ruled names at the Linux host. IIS can keep port 443.
- The same program can serve the files on Windows itself when port 443 is free for it.

## Linux (the files and the admin page)

```bash
cd /opt/pyproxyfier/app
python3 -m pip install cryptography PyYAML
sudo python3 -m pyproxyfier serve --advertise 10.0.0.5 --rules config/rules.yaml
```

Open `https://10.0.0.5/pyproxyfier/admin` and sign in as `admin`. The password is printed on first start and stored in `certs/admin.password`. Add hosts, A records, and files there.

## Windows

Run as Administrator, from the portable folder:

```bat
pyproxyfier.bat run --server 10.0.0.5
```

Windows downloads the CA and the rules from the Linux host and installs the CA for every account. Then `https://the.host/your/path` is answered by Linux.

## Install the Windows service

From an Administrator command prompt in the portable folder, install it so it starts about 30 seconds after every boot and starts now:

```bat
install-service.bat 10.0.0.5
```

Remove it with:

```bat
install-service.bat remove
```

Output is written to `service.log` in that folder.
