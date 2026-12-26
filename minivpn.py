#!/usr/bin/env python3
"""MiniVPN: a small learning VPN for Linux (one server, many clients, UDP + TUN).
Not audited. Use it for study and for your own machines."""
import argparse, base64, fcntl, json, os, select, socket, struct, subprocess, sys, time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as Priv, X25519PublicKey as Pub
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as AEAD
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INIT, RESP, DATA = b"\x01", b"\x02", b"\x03"
ZERO = bytes(12)          # safe only for keys that encrypt exactly one message
REKEY, DEAD, KEEPALIVE, MTU = 120, 45, 15, 1380

def raw(pub): return pub.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
def b64(b): return base64.b64encode(b).decode()
def kdf(secret, info, n=32):
    return HKDF(hashes.SHA256(), n, b"minivpn-v1", info).derive(secret)

class Session:
    def __init__(self, send_key, recv_key):
        self.tx, self.rx = AEAD(send_key), AEAD(recv_key)
        self.n, self.top, self.seen = 0, -1, set()

    def seal(self, data):
        hdr = DATA + struct.pack("!Q", self.n)
        nonce = bytes(4) + hdr[1:]
        self.n += 1
        return hdr + self.tx.encrypt(nonce, data, hdr)

    def open(self, pkt):
        hdr = pkt[:9]
        n = struct.unpack("!Q", hdr[1:])[0]
        if n in self.seen or n <= self.top - 1024:      # replay protection
            raise InvalidTag
        data = self.rx.decrypt(bytes(4) + hdr[1:], pkt[9:], hdr)
        self.seen.add(n)
        self.top = max(self.top, n)
        if len(self.seen) > 2048:
            self.seen = {i for i in self.seen if i > self.top - 1024}
        return data

def client_init(me, server_pub):
    e = Priv.generate()
    s = e.exchange(server_pub) + me.exchange(server_pub)
    head = INIT + raw(e.public_key())
    pkt = head + AEAD(kdf(s, b"init")).encrypt(ZERO, struct.pack("!Q", time.time_ns()), head)
    return pkt, (e, s)

def server_reply(me, client_pub, pkt, last_ts):
    head, ec = pkt[:33], Pub.from_public_bytes(pkt[1:33])
    s = me.exchange(ec) + me.exchange(client_pub)
    ts = struct.unpack("!Q", AEAD(kdf(s, b"init")).decrypt(ZERO, pkt[33:], head))[0]
    if ts <= last_ts:
        raise InvalidTag
    e = Priv.generate()
    s += e.exchange(ec) + e.exchange(client_pub)
    k = kdf(s, b"session", 96)
    head = RESP + raw(e.public_key())
    reply = head + AEAD(k[:32]).encrypt(ZERO, b"", head)
    return reply, Session(k[64:], k[32:64]), ts

def client_finish(me, state, pkt):
    e, s = state
    es = Pub.from_public_bytes(pkt[1:33])
    s += e.exchange(es) + me.exchange(es)
    k = kdf(s, b"session", 96)
    AEAD(k[:32]).decrypt(ZERO, pkt[33:], pkt[:33])
    return Session(k[32:64], k[64:])

def run(tun, sock, me, peer_pub, server_addr):
    """Client loop."""
    peer, sess, state = server_addr, None, None
    last_rx = last_tx = last_init = born = 0
    while True:
        now = time.monotonic()
        if now - last_init > 3 and (
                sess is None or now - born > REKEY or now - last_rx > DEAD):
            pkt, state = client_init(me, peer_pub)
            sock.sendto(pkt, peer)
            last_init = now
        if sess and now - last_tx > KEEPALIVE:
            sock.sendto(sess.seal(b""), peer)
            last_tx = now
        for r in select.select([tun, sock], [], [], 1)[0]:
            try:
                if r == tun:
                    data = os.read(tun, 65535)
                    if sess:
                        sock.sendto(sess.seal(data), peer)
                        last_tx = now
                    continue
                pkt, addr = sock.recvfrom(65535)
                kind = pkt[:1]
                if kind == RESP and state:
                    sess, state = client_finish(me, state, pkt), None
                    born = last_rx = last_tx = now
                    sock.sendto(sess.seal(b""), peer)
                    print("connected", flush=True)
                elif kind == DATA:
                    if not sess: continue
                    data = sess.open(pkt)
                    peer, last_rx = addr, now
                    if data:
                        os.write(tun, data)
            except (InvalidTag, ValueError, struct.error):
                pass                            # drop forged or broken packets silently
            except OSError as err:
                print("network:", err, file=sys.stderr)

# ---- subscriptions (server side) ----
DB = "users.json"

def load_users():
    try:
        with open(DB) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}

def save_users(users):
    with open(DB + ".tmp", "w") as f:
        json.dump(users, f, indent=2)
    os.replace(DB + ".tmp", DB)

def manage(a):
    users = load_users()
    if a.mode == "list":
        for name, u in users.items():
            state = "active" if u["expires"] > time.time() else "EXPIRED"
            print(name, u["ip"], time.strftime("%Y-%m-%d", time.localtime(u["expires"])), state)
        return
    if a.mode == "add":
        if not a.name or not a.peer or a.name in users:
            sys.exit("add needs a new --name and --peer")
        Pub.from_public_bytes(base64.b64decode(a.peer))          # rejects a bad key
        if any(u["key"] == a.peer for u in users.values()):
            sys.exit("that key is already registered")
        used = {u["ip"] for u in users.values()}
        ip = next((f"10.8.0.{i}" for i in range(2, 255) if f"10.8.0.{i}" not in used), None)
        if not ip:
            sys.exit("no free addresses")
        users[a.name] = {"key": a.peer, "ip": ip, "expires": time.time() + a.days * 86400}
        print("tunnel IP for this customer:", ip)
    elif a.name not in users:
        sys.exit("unknown customer")
    elif a.mode == "renew":
        u = users[a.name]
        u["expires"] = max(u["expires"], time.time()) + a.days * 86400
    else:
        del users[a.name]
    save_users(users)

def serve(tun, sock, me):
    users, peers, mtime, checked = {}, {}, None, 0   # peers: name -> live state
    while True:
        now = time.monotonic()
        if now - checked > 2:                        # pick up changes and expiry
            checked = now
            try:
                m = os.stat(DB).st_mtime_ns
                if m != mtime:
                    users, mtime = load_users(), m
            except (OSError, ValueError) as err:
                print("users file:", err, file=sys.stderr)
            for name in list(peers):
                u = users.get(name)
                if not u or u["expires"] <= time.time() or u["key"] != peers[name]["key"]:
                    del peers[name]
                    print("disconnected", name, flush=True)
        for p in peers.values():
            if p["sess"] and now - p["tx"] > KEEPALIVE:
                sock.sendto(p["sess"].seal(b""), p["addr"])
                p["tx"] = now
        for r in select.select([tun, sock], [], [], 1)[0]:
            try:
                if r == tun:
                    data = os.read(tun, 65535)
                    if len(data) < 20 or data[0] >> 4 != 4:
                        continue
                    dst = socket.inet_ntoa(data[16:20])
                    for name, p in peers.items():
                        if users[name]["ip"] == dst and p["sess"]:
                            sock.sendto(p["sess"].seal(data), p["addr"])
                            p["tx"] = now
                    continue
                pkt, addr = sock.recvfrom(65535)
                if pkt[:1] == INIT:
                    for name, u in users.items():
                        if u["expires"] <= time.time():
                            continue
                        p = peers.get(name) or {"key": u["key"], "sess": None, "ts": 0, "tx": 0, "addr": addr}
                        try:
                            pub = Pub.from_public_bytes(base64.b64decode(u["key"]))
                            reply, p["pending"], p["ts"] = server_reply(me, pub, pkt, p["ts"])
                        except InvalidTag:
                            continue
                        peers[name] = p
                        sock.sendto(reply, addr)
                        break
                elif pkt[:1] == DATA:
                    for name, p in peers.items():
                        data = None
                        for slot in ("pending", "sess"):
                            if p.get(slot):
                                try:
                                    data = p[slot].open(pkt)
                                except InvalidTag:
                                    continue
                                if slot == "pending":
                                    p["sess"], p["pending"] = p["pending"], None
                                    print("connected", name, flush=True)
                                break
                        if data is None:
                            continue
                        p["addr"] = addr
                        # a customer may only send from their own tunnel address
                        if len(data) >= 20 and socket.inet_ntoa(data[12:16]) == users[name]["ip"]:
                            os.write(tun, data)
                        break
            except (InvalidTag, ValueError, struct.error):
                pass
            except OSError as err:
                print("network:", err, file=sys.stderr)

def sh(cmd):
    subprocess.run(cmd.split(), check=True)

def open_tun(ip):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH", b"mvpn0", 0x0001 | 0x1000))  # TUN, no header
    sh(f"ip addr add {ip}/24 dev mvpn0")
    sh(f"ip link set mvpn0 mtu {MTU} up")
    return fd

def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["genkey", "server", "client", "add", "renew", "remove", "list"])
    p.add_argument("--name", help="customer name")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--ip", default="10.8.0.2", help="client tunnel IP given by the server")
    p.add_argument("--key", help="your private key file")
    p.add_argument("--peer", help="the other side's public key (base64)")
    p.add_argument("--host", help="server IP (client only)")
    p.add_argument("--port", type=int, default=51900)
    p.add_argument("--full-tunnel", action="store_true", help="send all IPv4 traffic through the VPN")
    a = p.parse_args()

    if a.mode == "genkey":
        k = Priv.generate()
        data = k.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
        with os.fdopen(os.open(a.key or "private.key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(b64(data))
        print("public key:", b64(raw(k.public_key())))
        return

    if a.mode in ("add", "renew", "remove", "list"):
        return manage(a)
    if not a.key or (a.mode == "client" and not (a.peer and a.host)):
        p.error("server needs --key; client needs --key, --peer and --host")
    me = Priv.from_private_bytes(base64.b64decode(open(a.key).read()))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    if a.mode == "server":
        sock.bind(("0.0.0.0", a.port))
        tun = open_tun("10.8.0.1")
        print(f"listening on UDP {a.port}", flush=True)
        serve(tun, sock, me)
    else:
        peer_pub = Pub.from_public_bytes(base64.b64decode(a.peer))
        host = socket.gethostbyname(a.host)
        tun = open_tun(a.ip)
        added = False
        try:
            if a.full_tunnel:
                route = subprocess.check_output(["ip", "route", "get", host], text=True).split()
                via = f"via {route[route.index('via') + 1]} " if "via" in route else ""
                dev = route[route.index("dev") + 1]
                sh(f"ip route add {host}/32 {via}dev {dev}")
                added = True
                sh("ip route add 0.0.0.0/1 dev mvpn0")
                sh("ip route add 128.0.0.0/1 dev mvpn0")
            run(tun, sock, me, peer_pub, (host, a.port))
        finally:
            if added:
                sh(f"ip route del {host}/32")     # mvpn0 routes vanish with the device

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
