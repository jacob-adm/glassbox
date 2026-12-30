#!/bin/sh
# model.sh CONTAINER: downloads the small model and limits it to four processor cores, under the name "small"
docker exec "$1" ollama pull qwen2.5:0.5b >/dev/null 2>&1 && docker exec "$1" sh -c 'printf "FROM qwen2.5:0.5b\nPARAMETER num_thread 4\nPARAMETER num_ctx 2048\n" > /tmp/m && ollama create small -f /tmp/m' >/dev/null 2>&1; echo "$1 model exit $?"
