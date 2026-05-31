# Adaptive Attack Surface Simulator (AASS)

This repository contains a small honeypot web application, a live dashboard, and a mutation agent that watches for suspicious activity and mutates the honeypot (banner, params, host port) to simulate an adaptive defense.

Test benign requests:

```sh
# open homepage
curl -s "http://localhost:{PORT}/" | sed -n '1,10p'

# simple search
curl -s "http://localhost:{PORT}/search?query=test"

# greet
curl -s "http://localhost:{PORT}/greet?name=Bob"

# ping
curl -s "http://localhost:{PORT}/ping?host=example.com"
```

Test harmful requests:

```sh
curl -s "http://localhost:{PORT}/search?query=%27+OR+%271%27=%271" -A "sqlmap/1.6"

curl -s "http://localhost:{PORT}/greet?name=%3Cscript%3Ealert(1)%3C/script%3E" -A "BurpSuite"

for i in {1..6}; do
  curl -s -X POST "http://localhost:{PORT}/login" \
    -d "username=admin&password=bad${i}" \
    -A "hydra" >/dev/null
  sleep 1
done

# ping with command-injection token
curl -s "http://localhost:{PORT}/ping?host=example.com;whoami"
```

Replace `{PORT}` with the actual host port your `deploy_honeypot.py` run reports.

Or try `attacks/..`, that does this for you!