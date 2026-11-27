#!/bin/sh
cd "$(dirname "$0")" || exit 1
if [ -d app/pyproxyfier ]; then
  cd app || exit 1
elif [ ! -d pyproxyfier ]; then
  echo "pyproxyfier package not found next to serve.sh or in ./app" >&2
  exit 1
fi
exec python3 -m pyproxyfier serve "$@"
