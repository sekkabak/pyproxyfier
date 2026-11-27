#!/bin/sh
cd "$(dirname "$0")" || exit 1
if [ -d app/proxyfier ]; then
  cd app || exit 1
elif [ ! -d proxyfier ]; then
  echo "proxyfier package not found next to serve.sh or in ./app" >&2
  exit 1
fi
exec python3 -m proxyfier serve "$@"
