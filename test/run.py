"""Asks a running Traefik that has the plugin loaded. The application behind it is traefik/whoami, which prints what reached it."""
import hashlib
import hmac
import sys
import time
import urllib.error
import urllib.request

KEY, OTHER, TOKEN = b"0123456789abcdef0123456789abcdef", b"another key", "a-token-you-choose"
failed = 0


def ask(path, body=None, headers=None, method=None):
    request = urllib.request.Request("http://127.0.0.1:8000" + path, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status, answer.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def sign(key, content):
    return "sha256=" + hmac.new(key, content, hashlib.sha256).hexdigest()


def expect(name, answer, status, *texts, absent=()):
    global failed
    good = answer[0] == status and all(t in answer[1] for t in texts) and not any(t in answer[1] for t in absent)
    print(("ok   " if good else "FAIL ") + name, "" if good else answer)
    failed += not good


for _ in range(60):
    try:
        if ask("/ready")[0] == 200:
            break
    except OSError:
        pass
    time.sleep(1)
else:
    sys.exit("Traefik did not start")

body = '{"object":"whatsapp_business_account","entry":[{"id":"1","text":"مرحبا"}]}'.encode()
json = {"Content-Type": "application/json"}

expect("meta: right signature", ask("/meta", body, {**json, "X-Hub-Signature-256": sign(KEY, body)}), 200, "X-Webhook-Verified: meta", f"Content-Length: {len(body)}")
expect("meta: other key", ask("/meta", body, {**json, "X-Hub-Signature-256": sign(OTHER, body)}), 401, "the signature is wrong")
expect("meta: body changed", ask("/meta", body + b" ", {**json, "X-Hub-Signature-256": sign(KEY, body)}), 401)
expect("meta: no signature", ask("/meta", body, {**json, "X-Webhook-Verified": "meta"}), 401)
expect("meta: subscription", ask(f"/meta?hub.mode=subscribe&hub.verify_token={TOKEN}&hub.challenge=1158201444"), 200, "1158201444", absent=("Hostname",))
expect("meta: subscription with a wrong token", ask("/meta?hub.mode=subscribe&hub.verify_token=x&hub.challenge=1158201444"), 403)
expect("meta: other method", ask("/meta", body, json, "PUT"), 405)
expect("meta: body over the limit", ask("/meta", b"x" * 5000, {**json, "X-Hub-Signature-256": sign(KEY, b"x" * 5000)}), 413)

expect("key from a file", ask("/file", body, {**json, "X-Hub-Signature-256": sign(b"key-in-a-file", body)}), 200, "X-Webhook-Verified: meta")

now, old = str(int(time.time())), str(int(time.time()) - 900)
expect("arabybot: right signature", ask("/store", body, {**json, "X-ArabyBot-Timestamp": now, "X-ArabyBot-Signature": sign(KEY, now.encode() + b"." + body)}), 200, "X-Webhook-Verified: arabybot")
expect("arabybot: sent again later", ask("/store", body, {**json, "X-ArabyBot-Timestamp": old, "X-ArabyBot-Signature": sign(KEY, old.encode() + b"." + body)}), 401, "too old")

expect("report only: passes without the mark", ask("/report", body, {**json, "X-Webhook-Verified": "meta"}), 200, "Hostname", absent=("X-Webhook-Verified",))
expect("a mistake in the settings closes the route", ask("/broken", body, json), 404)
sys.exit(1 if failed else 0)
