#!/bin/sh
# serve  -> run the API (the model trains in the background on first start)
# other  -> run the given command, e.g. `python -m safetriage scan /scan`
set -e
case "$1" in
  serve)
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers
    ;;
  *)
    exec "$@"
    ;;
esac
