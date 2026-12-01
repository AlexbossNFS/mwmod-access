#!/usr/bin/env python3
"""MW-Mod access control. Runs on GitHub Actions on a schedule - no server to host.

Each run:
  1. reads who has the access role (bot token = GitHub secret, never in the mod);
  2. reads the new launch lines the mod posted to the log channel through the webhook
     ("acct=<hash> dev=<hash> ... | name");
  3. applies the one-device rule: a second device is on probation; if the first device
     stops launching the game it was a PC change (the new device takes over); if both
     devices launch the game, the second one is banned (for that account);
  4. writes allow.json (ECDSA-signed; the mod has only the public key) and state.enc (encrypted history,
     the repo is public);
  5. posts first launches / new devices / bans to the log channel and keeps one pinned
     stats message up to date.
Owner controls: overrides.json (allow_devices, block_accounts, reset_accounts).
"""
import os, sys, json, hmac, hashlib, time, base64, urllib.request, urllib.error

DAY_MS = 86400000


# ---------------------------------------------------------------- helpers
def snowflake_ms(sid):
    return (int(sid) >> 22) + 1420070400000


def hm(salt, msg, n=16):
    return hmac.new(salt, msg.encode(), hashlib.sha256).hexdigest()[:n]


def acct_hash(salt, discord_id):
    return hm(salt, str(discord_id))


def clean(name):
    return "".join(ch for ch in str(name) if ch not in "`*_~|\n\r").strip()[:32] or "?"


def allow_body(ids, banned):
    # the mod rebuilds exactly this string to check the signature
    return "ids:" + ",".join(ids) + "\nbanned:" + ",".join(banned)


# ---------------------------------------------------------------- encrypted state
def _keys(salt):
    return (hmac.new(salt, b"mwmod-state-key", hashlib.sha256).digest(),
            hmac.new(salt, b"mwmod-state-mac", hashlib.sha256).digest())


def _stream(key, nonce, n):
    out, ctr = bytearray(), 0
    while len(out) < n:
        out += hmac.new(key, nonce + ctr.to_bytes(8, "little"), hashlib.sha256).digest()
        ctr += 1
    return bytes(out[:n])


def encrypt_state(salt, obj):
    key, mkey = _keys(salt)
    pt = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()
    nonce = os.urandom(16)
    ct = bytes(a ^ b for a, b in zip(pt, _stream(key, nonce, len(pt))))
    mac = hmac.new(mkey, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(nonce + mac + ct).decode()


def decrypt_state(salt, text):
    key, mkey = _keys(salt)
    raw = base64.b64decode(text)
    nonce, mac, ct = raw[:16], raw[16:48], raw[48:]
    if not hmac.compare_digest(mac, hmac.new(mkey, nonce + ct, hashlib.sha256).digest()):
        raise ValueError("state.enc: wrong ACCESS_SALT or damaged file")
    return json.loads(bytes(a ^ b for a, b in zip(ct, _stream(key, nonce, len(ct)))))


def empty_state():
    return {"last_msg": "0", "stats_msg": None, "accounts": {}, "devices": {}, "applied_resets": []}


# ---------------------------------------------------------------- the device rule
def process_events(state, events, webhook_id, role_names, allowed_pairs, idle_ms):
    """Apply launch events (Discord messages, any order) to state. Returns report lines."""
    accounts = state.setdefault("accounts", {})
    reports = []

    def nm(a):
        return clean(role_names.get(a) or accounts.get(a, {}).get("name") or a)

    def promote(a, A, d, t):
        old = A["primary"]
        if old in A["devices"] and A["devices"][old]["status"] == "primary":
            A["devices"][old]["status"] = "retired"
        A["devices"][d]["status"] = "primary"
        A["devices"][d].pop("pending_since", None)
        A["primary"] = d
        reports.append(f"🔁 PC change: **{nm(a)}** now plays on device `{d}` "
                       f"(old device `{old}` stopped launching the game)")

    for m in sorted(events, key=lambda x: int(x["id"])):
        if str(m.get("webhook_id")) != str(webhook_id):
            continue
        first_line = m.get("content", "").split("\n", 1)[0]
        head, _, disp = first_line.partition("|")
        tok = dict(t.split("=", 1) for t in head.split() if "=" in t)
        a, d = tok.get("acct"), tok.get("dev")
        if not a or not d:
            continue
        disp = disp.strip()
        uid = tok.get("uid", "")
        who = f" (<@{uid}>)" if uid.isdigit() else ""
        t = snowflake_ms(m["id"])

        # one device, several Discord accounts (account swapping on one PC)
        DV = state.setdefault("devices", {}).setdefault(d, {"accounts": {}})
        if a not in DV["accounts"] and DV["accounts"]:
            names = [f"**{nm(x)}**" for x in DV["accounts"]] + [f"**{clean(disp) if disp else nm(a)}**"]
            reports.append(f"⚠️ One device, several accounts: device `{d}` is now used by " + ", ".join(names))
        DV["accounts"][a] = t

        A = accounts.get(a)
        if A is None:
            A = accounts[a] = {"first": t, "last": t, "launches": 0, "name": disp, "primary": d,
                               "devices": {d: {"first": t, "last": t, "launches": 0, "status": "primary"}}}
            reports.append(f"🆕 First launch: **{clean(disp) if disp else nm(a)}**{who} · account `{a}` · device `{d}`"
                           + ("" if a in role_names else " · ⚠️ no access role"))
        if disp:
            A["name"] = disp
        if uid.isdigit():
            A["uid"] = uid
        A["last"] = max(A["last"], t)
        A["launches"] += 1
        devs = A["devices"]
        D = devs.get(d)

        if D is not None and D["status"] == "banned":
            D["tries"] = D.get("tries", 0) + 1
            if D["tries"] in (1, 5, 25, 100):
                reports.append(f"⛔ Banned device tried to launch: **{nm(a)}** · device `{d}` · tries {D['tries']}")
            continue
        if D is None:
            D = devs[d] = {"first": t, "last": t, "launches": 0, "status": "new"}
        D["last"] = max(D["last"], t)
        D["launches"] += 1
        if f"{a}:{d}" in allowed_pairs and D["status"] != "primary":
            D["status"] = "allowed"

        if D["status"] in ("primary", "allowed"):
            # an established device launched: any device on probation since before now = sharing
            for od, OD in devs.items():
                if od != d and OD["status"] == "pending" and OD.get("pending_since", t) < t:
                    OD["status"] = "banned"
                    OD["banned_at"] = t
                    reports.append(f"🚫 Account sharing: **{nm(a)}** · both devices launched the game · "
                                   f"banned 2nd device `{od}` (kept `{d}`)")
            continue

        P = devs.get(A["primary"])
        idle = P is None or t - P["last"] >= idle_ms
        if D["status"] in ("new", "retired"):
            D["status"] = "pending"
            D["pending_since"] = t
            if idle:
                promote(a, A, d, t)
            else:
                reports.append(f"🟡 New device: **{nm(a)}** · device `{d}` · on probation "
                               f"(banned if device `{A['primary']}` launches the game again)")
            continue
        if D["status"] == "pending" and idle:
            promote(a, A, d, t)
    return reports


# ---------------------------------------------------------------- outputs
def sign_body(sign_key_pem, body):
    """ECDSA P-256 / SHA-256 signature as hex r||s (64 bytes). The private key is a GitHub
    secret; the mod only holds the public key, so a list cannot be forged from the DLL."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    key = serialization.load_pem_private_key(sign_key_pem.encode(), password=None)
    r, s = decode_dss_signature(key.sign(body.encode(), ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex()


def build_allow(sign_key_pem, role_names, accounts, blocked):
    ids = sorted(a for a in role_names if a not in blocked)
    banned = sorted(f"{a}:{d}" for a, A in accounts.items() for d, D in A["devices"].items()
                    if D["status"] == "banned")
    return {"v": 3, "ids": ids, "banned": banned, "sig": sign_body(sign_key_pem, allow_body(ids, banned))}


def build_stats(accounts, role_names, allow, now_ms):
    def ago(ms):
        s = max(0, (now_ms - ms) // 1000)
        return f"{s // 86400}d" if s >= 86400 else f"{s // 3600}h" if s >= 3600 else f"{s // 60}m"

    act24 = sum(1 for A in accounts.values() if now_ms - A["last"] < DAY_MS)
    act7 = sum(1 for A in accounts.values() if now_ms - A["last"] < 7 * DAY_MS)
    runs = sum(A["launches"] for A in accounts.values())
    ndev = sum(len(A["devices"]) for A in accounts.values())
    npend = sum(1 for A in accounts.values() for D in A["devices"].values() if D["status"] == "pending")
    never = sum(1 for a in role_names if a not in accounts)
    rows = []
    for a, A in sorted(accounts.items(), key=lambda kv: -kv[1]["last"])[:25]:
        devs = A["devices"].values()
        name = clean(role_names.get(a) or A.get("name") or a)[:16]
        rows.append(f"{name:<16} {a[:6]} dev {len(A['devices'])} ban {sum(D['status'] == 'banned' for D in devs)} "
                    f"prob {sum(D['status'] == 'pending' for D in devs)} runs {A['launches']:>4} "
                    f"last {ago(A['last']):>4}{'' if a in role_names else '  no role'}")
    text = (f"📊 **MW-Mod stats** · updated <t:{now_ms // 1000}:R>\n"
            f"Players {len(accounts)} · active 24h {act24} · active 7d {act7} · launches {runs}\n"
            f"Access role {len(role_names)} (never launched {never}) · devices {ndev} · "
            f"on probation {npend} · banned {len(allow['banned'])}\n"
            "```\n" + ("\n".join(rows) if rows else "no launches yet") + "\n```")
    return text[:2000]


# ---------------------------------------------------------------- Discord API
class Discord:
    API = "https://discord.com/api/v10"

    def __init__(self, token):
        self.token = token

    def call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": "Bot " + self.token, "User-Agent": "mwmod-access (github actions, 2.0)"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        for _ in range(8):
            req = urllib.request.Request(self.API + path, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    raw = r.read()
                    return json.loads(raw) if raw else None
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    time.sleep(float(e.headers.get("Retry-After", "1")) + 0.3)
                    continue
                hint = {401: " -> BOT_TOKEN is not a valid bot token (Developer Portal -> Bot -> Reset Token)",
                        403: " -> the bot lacks access: check intents / channel permissions"}.get(e.code, "")
                raise RuntimeError(f"{method} {path}: HTTP {e.code} {e.read().decode(errors='replace')[:300]}{hint}")
        raise RuntimeError(f"{method} {path}: rate limited")


def main():
    need = lambda k: os.environ.get(k) or sys.exit(f"missing setting {k}")
    salt = need("ACCESS_SALT").encode()
    sign_key = need("SIGN_KEY").strip().replace("\\n", "\n")
    token = need("BOT_TOKEN").strip().strip('"').strip()
    if token.lower().startswith("bot "):
        token = token[4:].strip()
    dc = Discord(token)
    guild, role, logch, webhook_id = need("GUILD_ID"), need("ROLE_ID"), need("LOG_CHANNEL_ID"), need("WEBHOOK_ID")
    idle_ms = int(float(os.environ.get("SWITCH_IDLE_DAYS", "7")) * DAY_MS)

    try:
        with open("state.enc") as f:
            state = decrypt_state(salt, f.read().strip())
    except FileNotFoundError:
        state = empty_state()
    before = json.dumps(state, sort_keys=True)
    accounts = state.setdefault("accounts", {})

    # who is this bot, and is it on the server? (clear message instead of a bare 404)
    me = dc.call("GET", "/users/@me")
    guilds = dc.call("GET", "/users/@me/guilds") or []
    print(f"bot: {me.get('username')} (id {me.get('id')}); on servers: "
          + ", ".join(f"{g.get('name')} [{g.get('id')}]" for g in guilds) or "none")
    if not any(str(g.get("id")) == str(guild) for g in guilds):
        sys.exit(f"the bot {me.get('username')} (app id {me.get('id')}) is NOT on server {guild}: invite it "
                 f"with https://discord.com/oauth2/authorize?client_id={me.get('id')}&scope=bot&permissions=0")

    # 1) role holders
    role_names, after, fetched = {}, "0", 0
    while True:
        page = dc.call("GET", f"/guilds/{guild}/members?limit=1000&after={after}")
        if not page:
            break
        fetched += len(page)
        for mem in page:
            if role in mem.get("roles", []):
                u = mem["user"]
                role_names[acct_hash(salt, u["id"])] = mem.get("nick") or u.get("global_name") or u["username"]
        if len(page) < 1000:
            break
        after = page[-1]["user"]["id"]

    roles = dc.call("GET", f"/guilds/{guild}/roles") or []
    rname = next((r.get("name") for r in roles if str(r.get("id")) == str(role)), None)
    print(f"members read: {fetched} | access role {role}: "
          f"{repr(rname) if rname else 'NOT FOUND on the server'} | holders: {len(role_names)}")
    recent = dc.call("GET", f"/channels/{logch}/messages?limit=30") or []
    hooked = [m for m in recent if str(m.get("webhook_id")) == str(webhook_id)]
    print(f"log channel, last 30 msgs: from the mod webhook {len(hooked)}, with readable text "
          f"{sum(1 for m in hooked if m.get('content'))}"
          + ("  -> turn ON Message Content Intent for the bot" if hooked and not any(m.get('content') for m in hooked) else ""))

    # 2) owner overrides
    try:
        with open("overrides.json") as f:
            ov = json.load(f)
    except FileNotFoundError:
        ov = {}
    reports = []
    for a in ov.get("reset_accounts", []):
        if a not in state.setdefault("applied_resets", []):
            accounts.pop(a, None)
            state["applied_resets"].append(a)
            reports.append(f"♻️ Owner reset account `{a}`")
    allowed_pairs = set(ov.get("allow_devices", []))
    for pair in allowed_pairs:
        a, _, d = pair.partition(":")
        D = accounts.get(a, {}).get("devices", {}).get(d)
        if D and D["status"] in ("banned", "pending", "retired"):
            D["status"] = "allowed"
            reports.append(f"✅ Owner allowed device `{d}` for **{clean(role_names.get(a) or accounts[a].get('name') or a)}**")
    blocked = set(ov.get("block_accounts", []))

    # 3) new launch lines from the log channel
    events, cursor = [], state.get("last_msg") or "0"
    for _ in range(50):
        page = dc.call("GET", f"/channels/{logch}/messages?limit=100&after={cursor}")
        if not page:
            break
        events += page
        cursor = max(page, key=lambda m: int(m["id"]))["id"]
        if len(page) < 100:
            break
    if events:
        state["last_msg"] = max(events, key=lambda m: int(m["id"]))["id"]
    reports += process_events(state, events, webhook_id, role_names, allowed_pairs, idle_ms)

    # 4) outputs
    allow = build_allow(sign_key, role_names, accounts, blocked)
    try:
        with open("allow.json") as f:
            old_allow = json.load(f)
    except (FileNotFoundError, ValueError):
        old_allow = None
    # ECDSA signatures differ on every signing: rewrite only when the content changed
    if not old_allow or old_allow.get("v") != 3 or old_allow.get("ids") != allow["ids"] \
            or old_allow.get("banned") != allow["banned"]:
        with open("allow.json", "w") as f:
            json.dump(allow, f, separators=(",", ":"))

    chunk = ""
    for r in reports:
        if len(chunk) + len(r) + 1 > 1900:
            dc.call("POST", f"/channels/{logch}/messages", {"content": chunk, "allowed_mentions": {"parse": []}})
            chunk = ""
        chunk += r + "\n"
    if chunk:
        dc.call("POST", f"/channels/{logch}/messages", {"content": chunk, "allowed_mentions": {"parse": []}})

    stats = build_stats(accounts, role_names, allow, int(time.time() * 1000))
    sid = state.get("stats_msg")
    try:
        if not sid:
            raise LookupError
        dc.call("PATCH", f"/channels/{logch}/messages/{sid}", {"content": stats})
    except Exception:
        msg = dc.call("POST", f"/channels/{logch}/messages", {"content": stats, "allowed_mentions": {"parse": []}})
        state["stats_msg"] = msg["id"]
        try:
            dc.call("PUT", f"/channels/{logch}/pins/{msg['id']}")
        except Exception as e:
            print("could not pin the stats message (give the bot Manage Messages):", e)

    if json.dumps(state, sort_keys=True) != before or not os.path.exists("state.enc"):
        with open("state.enc", "w") as f:
            f.write(encrypt_state(salt, state))
    print(f"role {len(role_names)} | players {len(accounts)} | events {len(events)} | "
          f"banned {len(allow['banned'])} | reports {len(reports)}")


if __name__ == "__main__":
    main()
