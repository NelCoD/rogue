#!/bin/sh
# Run inside the gateway. Keep stdout exclusively for the gzip stream.
set -eu
cd /var/log/rogue
set --
for file in gateway.3.jsonl gateway.2.jsonl gateway.1.jsonl gateway.jsonl; do
    if [ -f "$file" ] && [ ! -L "$file" ]; then
        set -- "$@" "$file"
    fi
done
if [ "$#" -eq 0 ]; then
    echo "No gateway journals available" >&2
    exit 1
fi
exec tar -czf - "$@"
