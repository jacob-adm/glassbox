#!/bin/sh
# marimo.sh MODE PORT SHOT: puts a notebook in the started container, changes it in the browser, then reads the file itself
c=s29-marimo-$1; docker exec -i "$c" sh -c 'cat > /app/data/n.py' < notebook.py; before=$(docker exec "$c" grep -c 'product' /app/data/n.py)
r=$(uv run --no-project --with playwright==1.49.1 python browser.py marimo "$2" none "$3" 2>&1 | grep -E '^(ok|failed)' | head -1); after=$(docker exec "$c" grep -c "print('product', 6 \* 7)\|print(\"product\", 6 \* 7)" /app/data/n.py)
case "$r:$before:$after" in ok*:0:1) echo "marimo $1 $r, and in the file";; *) echo "marimo $1 failed: $r, lines before $before after $after";; esac
