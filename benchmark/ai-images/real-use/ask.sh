#!/bin/sh
# ask.sh HOST PORT PATH MODEL [KEY]: ask.py from a separate container on the study's network
docker run --rm --platform linux/arm64 --network s29 -v "$(cd "$(dirname "$0")" && pwd)/ask.py:/ask.py:ro" python:3.12.11-slim python3 -B /ask.py "$@"
