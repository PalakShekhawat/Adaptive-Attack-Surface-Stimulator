#!/bin/bash

# Usage: ./sqlmap_test.sh PORT [BASE_PATH]
# Example: ./sqlmap_test.sh 8625

PORT=${1}
BASE_PATH=${2:-/search?query=test}

if [ -z "$PORT" ]; then
	echo "Usage: $0 PORT [BASE_PATH]"
	echo "Example: $0 8625 /search?query=test"
	exit 1
fi

TARGET_URL="http://localhost:${PORT}${BASE_PATH}"

echo "[*] Starting sqlmap scan on $TARGET_URL ..."

sqlmap -u "$TARGET_URL" --batch --level=3 --risk=2 --random-agent --threads=5 --output-dir=./sqlmap_output

echo "[*] sqlmap scan finished. Check ./sqlmap_output for results."