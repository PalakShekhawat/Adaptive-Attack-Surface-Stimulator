# web_mutation.py
import docker
import re
import time
import random
import string
import socket
import json
from collections import defaultdict
from datetime import datetime
import requests
import secrets
import hashlib
import hmac
import base64
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import logging

client = docker.from_env()
CONTAINER_NAME = "aass_web_honeypot"
# The honeypot application listens on port 5010 inside the container.
# Ensure INTERNAL_PORT matches the container's internal listening port so
# port remapping during mutation points at the correct internal port.
INTERNAL_PORT = 5010
# If dashboard runs on different host/port, change this
DASHBOARD_URL = "http://localhost:5000"
MUTATION_LOG = "web_mutations.log"
FALLBACK_LOCAL_LOG = "web_events_fallback.log"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("web_mutation")

def now_ts():
    return datetime.utcnow().isoformat() + "Z"

def rand_token(n=6):
    return ''.join(random.choice(string.ascii_lowercase) for _ in range(n))

def is_port_free(port, host="0.0.0.0"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, port))
        s.close()
        return True
    except OSError:
        return False

def choose_free_port(start=8000, end=9000, max_attempts=200):
    for _ in range(max_attempts):
        p = random.randint(start, end)
        if is_port_free(p):
            return p
    raise RuntimeError("No free port found")

# ------------------ Diffie-Hellman & crypto (client side) ------------------
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08"
    "8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431"
    "B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42"
    "E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    16,
)
G = 2

def generate_private_key(bits=256):
    return secrets.randbits(bits)

def public_from_private(priv, p=P, g=G):
    return pow(g, priv, p)

def shared_secret_from_peer(pub_peer, priv, p=P):
    return pow(pub_peer, priv, p)

def int_to_bytes(n: int) -> bytes:
    length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, "big")

def derive_aes_key(shared_int: int, length=16) -> bytes:
    sbytes = int_to_bytes(shared_int)
    digest = hashlib.sha256(sbytes).digest()
    return digest[:length]

# global DH state
_dh_priv = None
_dh_pub = None
_shared_key = None

def init_dh_with_dashboard():
    """
    Perform DH handshake with dashboard:
    1) GET /dh/public to obtain dashboard public (hex)
    2) generate own keypair
    3) compute shared key
    4) POST own pub to /dh/submit (hex string)
    """
    global _dh_priv, _dh_pub, _shared_key
    try:
        r = requests.get(f"{DASHBOARD_URL}/dh/public", timeout=5)
        r.raise_for_status()
        body = r.json()
        dash_pub_hex = body.get("pub")
        if not dash_pub_hex:
            raise RuntimeError("dashboard returned no pub")
        dash_pub = int(dash_pub_hex, 16)

        _dh_priv = generate_private_key()
        _dh_pub = public_from_private(_dh_priv)
        shared_int = shared_secret_from_peer(dash_pub, _dh_priv)
        _shared_key = derive_aes_key(shared_int, length=16)

        # submit our public key to dashboard (hex string)
        res = requests.post(f"{DASHBOARD_URL}/dh/submit", json={"pub": hex(_dh_pub)[2:]}, timeout=5)
        res.raise_for_status()
        logger.info("DH handshake complete; derived key (base64): %s", base64.b64encode(_shared_key).decode())
        return True
    except Exception as e:
        logger.warning("DH init failed: %s", e)
        _shared_key = None
        return False

def ensure_shared_key():
    global _shared_key
    if _shared_key is None:
        return init_dh_with_dashboard()
    return True

def encrypt_and_sign_obj(obj: dict):
    """
    Returns payload dict: {"iv": base64, "data": base64, "hmac": hexdigest}
    Raises RuntimeError if no shared key.
    """
    if not ensure_shared_key():
        raise RuntimeError("No shared key (DH handshake failed)")

    key = _shared_key
    plaintext = json.dumps(obj).encode('utf-8')
    iv = secrets.token_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))

    b64_iv = base64.b64encode(iv).decode()
    b64_data = base64.b64encode(ciphertext).decode()

    msg = (b64_iv + b64_data).encode()
    mac = hmac.new(key, msg, hashlib.sha256).hexdigest()

    return {"iv": b64_iv, "data": b64_data, "hmac": mac}

def send_encrypted_attack_log(event_obj, max_retries=2):
    """
    Send encrypted event_obj to dashboard /add_attack_log.
    Falls back to local file if sending fails.
    """
    try:
        payload = encrypt_and_sign_obj(event_obj)
    except Exception as e:
        logger.warning("Encrypt/sign failed: %s. Falling back to local log.", e)
        _fallback_log(event_obj, reason=str(e))
        return False

    url = f"{DASHBOARD_URL}/add_attack_log"
    headers = {"Content-Type": "application/json"}
    for attempt in range(1, max_retries+1):
        try:
            r = requests.post(url, json=payload, headers=headers, timeout=5)
            if r.status_code == 200:
                logger.info("Successfully sent encrypted attack log to dashboard.")
                return True
            else:
                # try to parse JSON reason if provided
                text = r.text
                reason = None
                try:
                    j = r.json()
                    reason = j.get('reason')
                except Exception:
                    pass

                logger.warning("Dashboard rejected payload (status=%s): %s", r.status_code, text)

                # If dashboard specifically reports HMAC verification failure, try re-doing DH and resend once
                if isinstance(reason, str) and 'hmac' in reason.lower():
                    logger.info("HMAC verification failed on dashboard; attempting DH re-handshake and retry (attempt %d)", attempt)
                    # re-init DH and compute a fresh payload/key
                    if init_dh_with_dashboard():
                        try:
                            payload = encrypt_and_sign_obj(event_obj)
                        except Exception as e:
                            logger.warning("Failed to re-encrypt after DH re-init: %s", e)
                            # fall through to retry loop
                    else:
                        logger.warning("DH re-handshake failed; will not retry HMAC-sensitive delivery")

        except Exception as e:
            logger.warning("Send attempt %d failed: %s", attempt, e)
        time.sleep(0.5)
    # final fallback
    logger.warning("All send attempts failed; writing to local fallback log.")
    _fallback_log(event_obj, reason="send_failed")
    return False

def _fallback_log(event_obj, reason=None):
    # append original event plus reason and timestamp
    out = {
        "ts": now_ts(),
        "delivery": "local_fallback",
        "reason": reason,
        "event": event_obj
    }
    try:
        with open(FALLBACK_LOCAL_LOG, "a") as f:
            f.write(json.dumps(out) + "\n")
    except Exception as e:
        logger.error("Failed to write fallback log: %s", e)

# replace previous file-write log with network delivery
def log_mutation(event_obj):
    """
    Try to send event_obj encrypted to dashboard; if fails, write to local fallback file.
    """
    # add a timestamp if not present
    if 'ts' not in event_obj:
        event_obj['ts'] = now_ts()

    # Build a standardized attack-log payload so the dashboard UI gets defined fields
    # Allow callers to override service via event_obj['service'] or parsed['service'] when available
    svc = event_obj.get('service') or (event_obj.get('parsed') or {}).get('service') or "web_mutation"
    attack_payload = {
        "service": svc,
        "attack_type": event_obj.get("type") or event_obj.get("action") or "mutation",
        # Prefer a concise message when available, fall back to JSON dump of event
        "message": event_obj.get("raw") or event_obj.get("parsed") or json.dumps(event_obj)
    }

    # Send encrypted attack log (so it appears in attack logs UI)
    sent = send_encrypted_attack_log(attack_payload)

    # NOTE: Do NOT send mutation_event here — mutation events should only be emitted
    # when an actual mutation action occurs (e.g. recreate_web, mutate_port).
    # This function only sends attack logs (encrypted) so the dashboard's attack
    # log table is not polluted with mutation timeline entries.

    # always also write to MUTATION_LOG for audit (optional)
    try:
        with open(MUTATION_LOG, "a") as f:
            f.write(json.dumps({"ts": now_ts(), "sent": sent, "event": event_obj}) + "\n")
    except Exception as e:
        logger.warning("Could not write MUTATION_LOG: %s", e)


def send_mutation_event(event_obj):
    """
    Send a mutation event to the dashboard (unencrypted) so it appears in the mutation timeline.
    This is used for actual mutation actions (recreate, port shuffle, etc.).
    """
    # Build a human-readable details string so the dashboard UI shows the important bits (host port, overrides)
    details = event_obj.get("details")
    if not details:
        hp = event_obj.get("host_port")
        env_overrides = event_obj.get("env_overrides")
        if hp is not None and env_overrides:
            try:
                details = f"host_port={hp}, env_overrides={json.dumps(env_overrides)}"
            except Exception:
                details = f"host_port={hp}, env_overrides={str(env_overrides)}"
        elif hp is not None:
            details = f"host_port={hp}"
        elif env_overrides:
            try:
                details = f"env_overrides={json.dumps(env_overrides)}"
            except Exception:
                details = f"env_overrides={str(env_overrides)}"
        else:
            try:
                details = json.dumps(event_obj)
            except Exception:
                details = str(event_obj)

    payload = {
        "timestamp": event_obj.get("ts") or now_ts(),
        "service": "web_mutation",
        "mutation_type": event_obj.get("action") or event_obj.get("type") or "mutation",
        "details": details
    }
    try:
        r = requests.post(f"{DASHBOARD_URL}/mutation_event", json=payload, timeout=3)
        if r.status_code == 200:
            logger.info("Sent mutation_event to dashboard (mutation)")
        else:
            logger.warning("Dashboard rejected mutation_event (status=%s): %s", r.status_code, r.text)
    except Exception as e:
        logger.warning("Failed to send mutation_event to dashboard (mutation): %s", e)

    # Also append to local MUTATION_LOG for audit
    try:
        with open(MUTATION_LOG, "a") as f:
            f.write(json.dumps({"ts": now_ts(), "mutation_sent": True, "event": event_obj}) + "\n")
    except Exception as e:
        logger.warning("Could not write MUTATION_LOG: %s", e)

# ------------------ end crypto ------------------

def inspect_container(container_name=CONTAINER_NAME):
    c = client.containers.get(container_name)
    attrs = c.attrs
    image = c.image.tags[0] if c.image.tags else c.image.id
    cmd = attrs['Config'].get('Cmd') or None
    entrypoint = attrs['Config'].get('Entrypoint') or None
    env_list = attrs['Config'].get('Env') or []
    env = {}
    for e in env_list:
        if "=" in e:
            k,v = e.split("=",1)
            env[k]=v
    mounts = attrs.get('Mounts') or []
    volumes = {}
    for m in mounts:
        src = m.get('Source'); dst = m.get('Destination'); mode = m.get('Mode') or 'rw'
        if src and dst:
            volumes[src] = {'bind': dst, 'mode': mode}
    ports_mapping = attrs.get('NetworkSettings', {}).get('Ports') or {}
    # get networks and network names
    networks = list(attrs.get('NetworkSettings', {}).get('Networks', {}).keys())
    return {
        'container_obj': c,
        'image': image,
        'cmd': cmd,
        'entrypoint': entrypoint,
        'env': env,
        'volumes': volumes,
        'ports_mapping': ports_mapping,
        'networks': networks
    }

def recreate_web_container(env_overrides=None, new_host_port=None):
    """
    Stop & remove existing web container, recreate it with modified env and optionally mapped to new_host_port.
    """
    info = inspect_container(CONTAINER_NAME)
    c = info['container_obj']
    image = info['image']
    cmd = info['cmd']
    entrypoint = info['entrypoint']
    env = dict(info['env'] or {})
    volumes = info['volumes'] or {}
    networks = info['networks'] or []

    # apply overrides
    if env_overrides:
        env.update(env_overrides)

    # determine host port
    internal_key = f"{INTERNAL_PORT}/tcp"
    current = info['ports_mapping'].get(internal_key)
    host_port = None
    if new_host_port:
        host_port = new_host_port
    elif current and isinstance(current, list) and len(current) > 0:
        host_port = int(current[0].get('HostPort'))

    # stop & remove
    logger.info(f"[mutate] Stopping and removing container {CONTAINER_NAME}...")
    try:
        c.stop(timeout=3)
    except Exception as e:
        logger.warning("[mutate] stop error: %s", e)
    try:
        c.remove()
    except Exception as e:
        logger.warning("[mutate] remove error: %s", e)

    # run new cont
    run_kwargs = {
        'image': image,
        'environment': env,
        'volumes': volumes if volumes else None,
        'ports': {f"{INTERNAL_PORT}/tcp": host_port} if host_port else None,
        'detach': True,
        'name': CONTAINER_NAME,
        'restart_policy': {"Name":"unless-stopped"}
    }
    if cmd:
        run_kwargs['command'] = cmd
    if entrypoint:
        run_kwargs['entrypoint'] = entrypoint

    # filter out None
    run_kwargs = {k:v for k,v in run_kwargs.items() if v is not None}
    # If there was a docker network that existed before, connect after create
    container = client.containers.run(**run_kwargs)
    for net_name in networks:
        try:
            net = client.networks.get(net_name)
            net.connect(container)
        except Exception:
            pass

    logger.info(f"[mutate] Recreated {CONTAINER_NAME} -> host_port={host_port}, env_overrides={env_overrides}")
    event = {
        "ts": now_ts(),
        "action": "recreate_web",
        "host_port": host_port,
        "env_overrides": env_overrides
    }
    # Send a mutation_event (separate from attack logs) so the dashboard's mutation timeline is updated
    try:
        send_mutation_event(event)
    except Exception as e:
        logger.warning("Failed to send mutation_event after recreate: %s", e)
    return container

def mutate_banner(suffix=None):
    suffix = suffix or rand_token(5)
    new_banner = f"AASS Web [{suffix}]"
    recreate_web_container(env_overrides={"BANNER": new_banner})
    logger.info(f"[mutate] Banner changed to: {new_banner}")

def mutate_params():
    new_search = "q_" + rand_token(6)
    new_greet = "g_" + rand_token(6)
    recreate_web_container(env_overrides={"SEARCH_PARAM": new_search, "GREET_PARAM": new_greet})
    logger.info(f"[mutate] Param names changed: SEARCH_PARAM={new_search}, GREET_PARAM={new_greet}")

def mutate_port():
    new_port = choose_free_port()
    recreate_web_container(new_host_port=new_port)
    logger.info(f"[mutate] Host port shuffled to: {new_port}")

def mutate_all():
    new_search = "q_" + rand_token(6)
    new_greet = "g_" + rand_token(6)
    new_banner = f"AASS Web [{rand_token(4)}]"
    new_port = choose_free_port()
    recreate_web_container(env_overrides={"SEARCH_PARAM": new_search, "GREET_PARAM": new_greet, "BANNER": new_banner},
                            new_host_port=new_port)
    logger.info(f"[mutate] ALL -> search={new_search}, greet={new_greet}, banner={new_banner}, port={new_port}")

def mutate_rate_limit(limit=None):
    """
    Simple mutation that sets a RATE_LIMIT environment variable on the web container.
    This demonstrates adding a new mutation type; it re-creates the container with
    an env override so the existing mutation_event flow will record the action.
    """
    if limit is None:
        limit = random.randint(1, 30)
    recreate_web_container(env_overrides={"RATE_LIMIT": str(limit)})
    logger.info(f"[mutate] Rate limit set to: {limit}")

SQL_PATTERNS = [
    re.compile(r"\bUNION\b", re.I),
    re.compile(r"\bSELECT\b", re.I),
    re.compile(r"('|\"|\bOR\b).*(=|LIKE)", re.I),
    re.compile(r"--\s*$"),  # comment at end
    re.compile(r"(?i)information_schema|pg_catalog")
]

XSS_PATTERNS = [
    re.compile(r"<script", re.I),
    re.compile(r"javascript:", re.I),
    re.compile(r"on\w+\s*=" , re.I),
    re.compile(r"<img", re.I)
]

PING_RE = re.compile(
    r".*HONEYPOT_PING\s+src=(?P<src>\S+)\s+host=(?P<host>.*?)\s+ua=(?P<ua>.*)$"
)

LOGIN_FAILS = defaultdict(list)  # ip -> [timestamps]

def check_sql_payload(s):
    for p in SQL_PATTERNS:
        if p.search(s):
            return True
    return False

def check_xss_payload(s):
    for p in XSS_PATTERNS:
        if p.search(s):
            return True
    return False

def handle_search_event(parsed):
    q = parsed.get('query','')
    src = parsed.get('src','unknown')
    ua = parsed.get('ua','')
    # annotate service and a default attack_type
    parsed['service'] = 'search'
    parsed.setdefault('attack_type', 'Search Query')
    # Returns (suspicious, mutated)
    if ua and ("sqlmap" in ua.lower() or "sqlmap" in q.lower()):
        logger.info("[detect] SQLMap UA or signature detected -> mutate_all")
        # mark as SQL injection style attempt
        parsed['attack_type'] = 'SQL Injection'
        mutate_all()
        return (True, True)
    # check payloads
    if check_sql_payload(q):
        logger.info("[detect] SQL-like payload detected -> mutate_params + mutate_banner")
        parsed['attack_type'] = 'SQL Injection'
        mutate_params()
        mutate_banner()
        return (True, True)
    # not suspicious
    return (False, False)

def handle_greet_event(parsed):
    name = parsed.get('name','')
    src = parsed.get('src','unknown')
    ua = parsed.get('ua','')
    # annotate service and a default attack_type
    parsed['service'] = 'greet'
    parsed.setdefault('attack_type', 'Greet Request')
    # Returns (suspicious, mutated)
    if check_xss_payload(name) or ("burp" in ua.lower()):
        logger.info("[detect] XSS-like or Burp detected -> mutate_params")
        parsed['attack_type'] = 'Reflected XSS'
        mutate_params()
        return (True, True)
    return (False, False)

def handle_login_event(parsed):
    src = parsed.get('src','unknown')
    ts = time.time()
    # annotate service and default attack type for login attempts
    parsed['service'] = 'login'
    parsed.setdefault('attack_type', 'Credential Attempt')
    LOGIN_FAILS[src].append(ts)
    window = 120
    LOGIN_FAILS[src] = [t for t in LOGIN_FAILS[src] if t > ts - window]
    mutated = False
    if len(LOGIN_FAILS[src]) >= 5:
        logger.info(f"[detect] Brute force activity from {src} ({len(LOGIN_FAILS[src])} failures) -> mutate_banner + mutate_port")
        # mark this as brute-force style activity
        parsed['attack_type'] = 'Brute Force'
        # apply several mitigations: change banner, shuffle port and enable a rate limit
        mutate_banner()
        mutate_port()
        try:
            # set a conservative rate limit (requests per minute) when brute force is detected
            mutate_rate_limit(limit=5)
        except Exception as _e:
            logger.warning("[detect] mutate_rate_limit failed: %s", _e)
        LOGIN_FAILS[src].clear()
        mutated = True
    # For login attempts we consider them suspicious (we want to capture credential attempts)
    return (True, mutated)


def handle_ping_event(parsed):
    """
    Handle ping events. Detect command-injection-like host values and trigger mutations.
    Returns (suspicious: bool, mutated: bool)
    Also annotates `parsed` with 'attack_type' (either 'Ping' or 'Command Injection').
    """
    host = parsed.get('host','')
    src = parsed.get('src','unknown')
    ua = parsed.get('ua','')

    inj_tokens = [';', '&', '|', '`', '$(', '||', '&&', '>', '<']
    suspicious = any(tok in host for tok in inj_tokens)
    mutated = False

    if suspicious:
        logger.info(f"[detect] Command-injection-like ping from {src} -> mutate_banner + mutate_port")
        # Trigger banner change and port shuffle to react to active exploitation attempts
        try:
            mutate_banner()
            mutate_port()
            mutated = True
        except Exception as e:
            logger.warning("[detect] Mutation on ping failed: %s", e)

    # annotate parsed for downstream use (so attack_type is set properly)
    parsed['attack_type'] = "Command Injection" if suspicious else "Ping"
    parsed['service'] = 'ping'
    return (suspicious, mutated)

'''
Expected log formats (from honeypot_web/app.py):
HONEYPOT_SEARCH src=1.2.3.4 param=query query=... ua=...
HONEYPOT_GREET src=1.2.3.4 param=name name=... ua=...
HONEYPOT_LOGIN src=1.2.3.4 user='x' pass='y' ts=... ua=...
'''

SEARCH_RE = re.compile(
    r".*HONEYPOT_SEARCH\s+src=(?P<src>\S+)"
    r"(?:\s+param=(?P<param>\S+))?"
    r"\s+query=(?P<query>.*?)\s+ua=(?P<ua>.*)$"
)

GREET_RE = re.compile(
    r".*HONEYPOT_GREET\s+src=(?P<src>\S+)"
    r"(?:\s+param=(?P<param>\S+))?"
    r"\s+name=(?P<name>.*?)\s+ua=(?P<ua>.*)$"
)

LOGIN_RE = re.compile(
    r".*HONEYPOT_LOGIN\s+src=(?P<src>\S+)\s+user=(?P<user>'.*?'|[^ ]+)\s+pass=(?P<pass>'.*?'|[^ ]+)"
    r"(?:\s+ts=(?P<ts>\S+))?\s+ua=(?P<ua>.*)$"
)

def parse_log_line(line):
    line = line.strip()
    for name, pattern in [("SEARCH", SEARCH_RE), ("GREET", GREET_RE), ("LOGIN", LOGIN_RE), ("PING", PING_RE)]:
        m = pattern.search(line)
        if m:
            if name == "LOGIN":
                d = m.groupdict()
                d["user"] = d["user"].strip("'\"")
                d["pass"] = d["pass"].strip("'\"")
                return ("login", d)
            return (name.lower(), m.groupdict())
    return (None, None)

def tail_and_detect():
    logger.info(f"[detector] Attaching to container logs: {CONTAINER_NAME}")
    while True:
        try:
            c = client.containers.get(CONTAINER_NAME)
            log_stream = c.logs(stream=True, follow=True, tail=0)
            for raw in log_stream:
                try:
                    line = raw.decode("utf-8", errors="ignore").strip()
                    if not line:
                        continue
                    kind, parsed = parse_log_line(line)
                    logger.debug(parsed)
                    if kind:
                        try:
                            suspicious = False
                            mutated = False
                            if kind == "search":
                                suspicious, mutated = handle_search_event(parsed)
                            elif kind == "greet":
                                suspicious, mutated = handle_greet_event(parsed)
                            elif kind == "login":
                                suspicious, mutated = handle_login_event(parsed)
                            elif kind == "ping":
                                suspicious, mutated = handle_ping_event(parsed)
                        except Exception as e:
                            logger.warning(f"[detector] Handler error: {e}")

                        event = {
                            "ts": now_ts(),
                            "type": kind,
                            "parsed": parsed,
                            "raw": line
                        }
                        # Only send attack logs for suspicious events as determined by handlers.
                        # Mutations that actually occur will separately send mutation_event via recreate_web_container().
                        if suspicious:
                            # Allow handlers to specify a precise attack_type in parsed (e.g., Command Injection)
                            if parsed and isinstance(parsed, dict) and parsed.get('attack_type'):
                                event['type'] = parsed.get('attack_type')
                            log_mutation(event)

                except Exception as e:
                    logger.warning(f"[detector] Decode error: {e}")
        except docker.errors.NotFound:
            logger.info("[detector] Container not found. Retrying in 5s.")
            time.sleep(5)
        except docker.errors.APIError as e:
            logger.warning(f"[detector] Docker API error: {e}. Reconnecting in 5s.")
            time.sleep(5)
        except KeyboardInterrupt:
            logger.info("[detector] Exiting cleanly.")
            break

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Web honeypot detector + mutation agent")
    parser.add_argument("--monitor", action="store_true", help="Monitor logs & react (default)")
    parser.add_argument("--mutate", choices=["banner","params","port","all","ratelimit"], help="Manual trigger")
    args = parser.parse_args()

    # Attempt a DH handshake early so first event can be delivered quickly.
    # If dashboard isn't available, init_dh_with_dashboard will fail and we'll fallback per-event.
    try:
        init_dh_with_dashboard()
    except Exception:
        logger.debug("Initial DH handshake failed (will retry on-demand).")

    if args.mutate:
        if args.mutate == "banner":
            mutate_banner()
        elif args.mutate == "params":
            mutate_params()
        elif args.mutate == "port":
            mutate_port()
        elif args.mutate == "all":
            mutate_all()
        elif args.mutate == "ratelimit":
            mutate_rate_limit()
    else:
        logger.info("[main] Starting log monitor (reactive mode).")
        tail_and_detect()