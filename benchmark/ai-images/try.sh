#!/bin/sh
# try.sh DATASET NAME WAIT: runs the printed command as it is and does the image's task
row() { python3 -I -c "import json,sys;print(next(r[sys.argv[3]] for r in map(json.loads,open(sys.argv[1]+'/data/images.jsonl')) if r['name']==sys.argv[2]))" "$1" "$2" "$3"; }
KEY=$(openssl rand -hex 16); export KEY; id=$(eval "$(row "$1" "$2" command)") || exit 1; sleep "$3"
if [ "$2" = pgvector ]; then docker exec "$id" psql -U postgres -tAc "CREATE EXTENSION vector; SELECT '[1,0]'::vector <-> '[0,1]'" | tail -1 | sed 's/^/pgvector ok, distance: /'; else
docker run --rm --network "container:$id" -e TASK_KEY="$KEY" -v "$PWD/tasks.py:/tasks.py:ro" python:3.12.11-slim python3 -B /tasks.py "$2" "$(row "$1" "$2" port)" 2>&1 | sed "s/^/$2 /"; fi
docker rm -fv "$id" >/dev/null
