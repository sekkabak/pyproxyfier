#!/bin/sh
# Print the Linux and Windows commands. Pass this machine's LAN address to fill them in.
ip="${1:-THIS_LAN_IP}"
cat <<EOF
Linux (only place you edit rules). From the directory that contains app/ or pyproxyfier/:

  cd /opt/pyproxyfier/app
  sudo python3 -m pip install cryptography PyYAML
  sudo python3 -m pyproxyfier serve --advertise ${ip} --rules config/rules.yaml

Parameters:
  --advertise   this machine's LAN address (required)
  --rules       rules file to serve and to publish (default config/rules.yaml)
  --bind        listen address (default 0.0.0.0)
  --port        listen port (default 443)

The server publishes:
  https://${ip}/pyproxyfier/ca.crt
  https://${ip}/pyproxyfier/rules.yaml

Admin (user admin, password printed on first start, also certs/admin.password):
  https://${ip}/pyproxyfier/admin

Set an original A record for every host that uses DIRECT. The server does not resolve DNS.

Windows, Administrator command prompt. Do not copy the CA or the rules file by hand:

  cd C:\\path\\to\\pyproxyfier-1.0.0-portable
  pyproxyfier.bat run --server ${ip}

Parameters:
  --server          Linux --advertise address (required for this mode)
  --hosts-fallback  write ruled names into the Windows hosts file (default on)

listen_port in the yaml is not used in this mode. Clients use https on port 443 to ${ip}.
Edit config/rules.yaml on Linux only. Windows re-reads it about every 20 seconds.
EOF
