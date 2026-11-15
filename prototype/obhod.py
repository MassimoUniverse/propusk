#!/usr/bin/env python3
"""
obhod — zapret-style DPI bypass for macOS.

Local HTTP/SOCKS5 proxy (127.0.0.1:1080) that opens the upstream TCP
connection itself and, before the real TLS ClientHello / HTTP request goes
out, injects fake packets through a raw socket (TTL-limited, bad checksum,
bad seq or TCP-MD5 option) so the ISP's DPI sees a harmless request first.
The real seq/ack numbers come from the kernel's TCP_INFO (0x200) on the
connected socket, so no packet capture is needed.

Needs root for the raw socket. Python 3.9 stdlib only.

Strategy string (tokens joined by "_"), e.g.  fake_ttl4_rep2_splitmid
  none          no desync, plain relay
  fake          inject fake ClientHello (SNI www.google.com) before real data
  fakerand      fake = copy of the real ClientHello with a random SNI
  ttlN          fake packets get IP TTL N (die before the server)
  badsum        fake packets get a broken TCP checksum
  badseq        fake packets get seq-10000 / ack-66000
  md5           fake packets carry a TCP-MD5 option (servers drop them)
  repN          send each fake N times
  splitN        cut real data at byte N
  splitsni      cut real data at start of the SNI / Host value
  splitmid      cut real data in the middle of the SNI / Host value
  fsplit        around every real segment inject a fake segment with the
                same seq and garbage-SNI bytes (zapret "fakedsplit")
  disorder      send later real segments first via raw socket
  tlsrec        split the ClientHello into two TLS records at the SNI
  delayN        sleep N ms between steps
"""
import argparse
import base64
import errno
import json
import logging
import logging.handlers
import os
import random
import resource
import select
import socket
import ssl
import string
import struct
import sys
import threading
import time
import urllib.request

VERSION = "0.1"
log = logging.getLogger("obhod")

DEFAULT_HOSTS = """
youtube.com youtu.be googlevideo.com ytimg.com ggpht.com youtube-nocookie.com
youtubei.googleapis.com youtubeembeddedplayer.googleapis.com yt.be
wide-youtube.l.google.com youtube-ui.l.google.com jnn-pa.googleapis.com
instagram.com cdninstagram.com fbcdn.net facebook.com fb.com messenger.com
whatsapp.com whatsapp.net x.com twitter.com twimg.com t.co
discord.com discord.gg discordapp.com discordapp.net discord.media
rutracker.org rutracker.cc linkedin.com licdn.com
""".split()

# --------------------------------------------------------------------------
# kernel helpers
# --------------------------------------------------------------------------
TCP_INFO_DARWIN = 0x200          # struct tcp_info (xnu, PRIVATE)
_TI_SND_NXT = 52                 # u32 tcpi_snd_nxt
_TI_RCV_NXT = 56                 # u32 tcpi_rcv_nxt


def tcp_seq(sock):
    b = sock.getsockopt(socket.IPPROTO_TCP, TCP_INFO_DARWIN, 424)
    if len(b) < 64:
        raise OSError("TCP_INFO unsupported")
    return struct.unpack_from("=II", b, _TI_SND_NXT)


def csum16(data):
    if len(data) & 1:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


class Injector:
    """Sends hand-made IPv4/TCP packets through a raw socket."""

    MAX_PAYLOAD = 1380

    def __init__(self):
        self.lock = threading.Lock()
        self.host_order = True   # BSD raw sockets want ip_len/ip_off in host order
        self.sock = None
        self.error = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            self.sock = s
        except OSError as e:
            self.error = e

    @property
    def ok(self):
        return self.sock is not None

    def _packet(self, src, sport, dst, dport, seq, ack, payload, ttl, flags,
                badsum, md5, win):
        opts = b""
        if md5:
            opts = bytes([19, 18]) + os.urandom(16) + b"\x01\x01"
        doff = (20 + len(opts)) // 4
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF,
                          ack & 0xFFFFFFFF, doff << 4, flags, win, 0, 0)
        tcp += opts + payload
        pseudo = (socket.inet_aton(src) + socket.inet_aton(dst) +
                  struct.pack("!BBH", 0, 6, len(tcp)))
        c = csum16(pseudo + tcp)
        if badsum:
            c = (c + 0x1F) & 0xFFFF or 0x1F
        tcp = tcp[:16] + struct.pack("!H", c) + tcp[18:]
        total = 20 + len(tcp)
        fmt = "=H" if self.host_order else "!H"
        ip = (bytes([0x45, 0]) + struct.pack(fmt, total) +
              struct.pack("!H", random.randint(1, 0xFFFF)) +
              struct.pack(fmt, 0x4000) + bytes([ttl, socket.IPPROTO_TCP]) +
              b"\0\0" + socket.inet_aton(src) + socket.inet_aton(dst))
        return ip + tcp

    def send(self, src, sport, dst, dport, seq, ack, payload, ttl=64,
             flags=0x18, badsum=False, md5=False, win=2052):
        for off in range(0, max(len(payload), 1), self.MAX_PAYLOAD):
            chunk = payload[off:off + self.MAX_PAYLOAD]
            for attempt in (0, 1):
                pkt = self._packet(src, sport, dst, dport, seq + off, ack, chunk,
                                   ttl, flags, badsum, md5, win)
                try:
                    with self.lock:
                        self.sock.sendto(pkt, (dst, 0))
                    break
                except OSError as e:
                    if e.errno == errno.EINVAL and attempt == 0:
                        self.host_order = not self.host_order
                        log.warning("raw socket: switching ip_len byte order (host_order=%s)",
                                    self.host_order)
                        continue
                    raise


# --------------------------------------------------------------------------
# protocol parsing
# --------------------------------------------------------------------------
def parse_sni(data):
    """Return (sni, offset, length) for a TLS ClientHello, else None."""
    try:
        if len(data) < 44 or data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 5 + 4 + 2 + 32
        p += 1 + data[p]                                  # session id
        p += 2 + int.from_bytes(data[p:p + 2], "big")      # cipher suites
        p += 1 + data[p]                                  # compression
        end = p + 2 + int.from_bytes(data[p:p + 2], "big")
        p += 2
        end = min(end, len(data))
        while p + 4 <= end:
            et = int.from_bytes(data[p:p + 2], "big")
            el = int.from_bytes(data[p + 2:p + 4], "big")
            p += 4
            if et == 0 and el >= 5:
                nl = int.from_bytes(data[p + 3:p + 5], "big")
                if p + 5 + nl <= len(data):
                    return data[p + 5:p + 5 + nl].decode("ascii", "replace"), p + 5, nl
                return None
            p += el
    except (IndexError, ValueError):
        pass
    return None


HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ", b"DELETE ", b"PATCH ")


def parse_http_host(data):
    if not data.startswith(HTTP_METHODS):
        return None
    i = data.lower().find(b"\r\nhost:")
    if i < 0:
        return None
    j = i + 7
    while j < len(data) and data[j:j + 1] == b" ":
        j += 1
    k = data.find(b"\r\n", j)
    if k < 0:
        return None
    return data[j:k].decode("ascii", "replace"), j, k - j


def target_info(data):
    t = parse_sni(data)
    if t:
        return "tls", t
    t = parse_http_host(data)
    if t:
        return "http", t
    return None, None


def randomize_span(data, off, ln):
    out = bytearray(data)
    letters = string.ascii_lowercase
    for i in range(off, off + ln):
        if out[i] != ord("."):
            out[i] = ord(random.choice(letters))
    return bytes(out)


_fake_cache = {}


def fake_clienthello(host="www.google.com"):
    if host in _fake_cache:
        return _fake_cache[host]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_hostname=host)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    data = out.read()
    _fake_cache[host] = data
    return data


FAKE_HTTP = b"GET / HTTP/1.1\r\nHost: www.iana.org\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n"


def tls_record_split(data, cuts):
    """Split the first TLS record of data into several records at absolute offsets."""
    reclen = int.from_bytes(data[3:5], "big")
    body = data[5:5 + reclen]
    rest = data[5 + reclen:]
    ks = sorted(set(c - 5 for c in cuts if 0 < c - 5 < len(body)))
    if not ks:
        return data
    h = data[:3]
    out = b""
    for x, y in zip([0] + ks, ks + [len(body)]):
        out += h + (y - x).to_bytes(2, "big") + body[x:y]
    return out + rest


# --------------------------------------------------------------------------
# strategy
# --------------------------------------------------------------------------
MARKERS = ("sni", "mid", "sld", "end", "rec", "kw", "labels")

# substrings the DPI looks for; "kw" cuts inside the first one found in the hostname
KEYWORDS = ("googlevideo", "youtube", "ytimg", "ggpht", "youtu", "instagram", "facebook",
            "fbcdn", "whatsapp", "discord", "twitter", "twimg", "rutracker", "linkedin",
            "licdn", "patreon", "medium", "soundcloud", "signal", "proton", "tiktok", "x.com")


def valid_marker(m):
    return m.isdigit() or m in MARKERS or (m.startswith("sni") and m[3:].isdigit())


def _sld(name, off, ln):
    labels = name.rstrip(".").split(".")
    if len(labels) >= 2:
        start = len(".".join(labels[:-2])) + (1 if len(labels) > 2 else 0)
        return [off + start + max(1, len(labels[-2]) // 2)]
    return [off + max(1, ln // 2)]


def marker_pos(m, info):
    """Absolute offsets in the payload for a split marker.
    N: byte N; sni: start of hostname; sniN: hostname+N; mid: middle of hostname;
    sld: middle of the second-level label (goo|gle in www.google.com); end: after hostname;
    kw: middle of the first blocked keyword (you|tube in youtubei.googleapis.com), else sld;
    labels: middle of every hostname label longer than 3 chars."""
    if m.isdigit():
        return [int(m)]
    if not info:
        return []
    name, off, ln = info
    low = name.lower()
    if m == "sni":
        return [off]
    if m.startswith("sni") and m[3:].isdigit():
        return [off + min(ln, int(m[3:]))]
    if m == "mid":
        return [off + max(1, ln // 2)]
    if m == "end":
        return [off + ln]
    if m == "sld":
        return _sld(name, off, ln)
    if m == "kw":
        for kw in KEYWORDS:
            i = low.find(kw)
            if i >= 0:
                return [off + i + max(1, len(kw) // 2)]
        return _sld(name, off, ln)
    if m == "labels":
        out, pos = [], 0
        for lab in name.split("."):
            if len(lab) > 3:
                out.append(off + pos + len(lab) // 2)
            pos += len(lab) + 1
        return out or [off + max(1, ln // 2)]
    return []


class Strategy:
    def __init__(self, spec):
        self.spec = spec or "none"
        self.none = False
        self.fake = False
        self.fakerand = False
        self.ttl = None
        self.badsum = self.badseq = self.md5 = False
        self.rep = 1
        self.splits = []
        self.fsplit = False
        self.disorder = False
        self.tlsrec = []
        self.delay = 0.0
        for tok in self.spec.lower().replace("-", "_").replace(",", "_").split("_"):
            if not tok:
                continue
            if tok == "none":
                self.none = True
            elif tok == "fake":
                self.fake = True
            elif tok == "fakerand":
                self.fake = self.fakerand = True
            elif tok.startswith("ttl") and tok[3:].isdigit():
                self.ttl = int(tok[3:])
            elif tok in ("badsum", "badseq", "md5"):
                setattr(self, tok, True)
            elif tok.startswith("rep") and tok[3:].isdigit():
                self.rep = max(1, int(tok[3:]))
            elif tok.startswith("split"):
                v = tok[5:]
                if not valid_marker(v):
                    raise ValueError("bad split: " + tok)
                self.splits.append(v)
            elif tok == "fsplit":
                self.fsplit = True
            elif tok == "disorder":
                self.disorder = True
            elif tok.startswith("tlsrec"):
                v = tok[6:] or "mid"
                if not valid_marker(v):
                    raise ValueError("bad tlsrec: " + tok)
                self.tlsrec.append(v)
            elif tok.startswith("delay") and tok[5:].isdigit():
                self.delay = int(tok[5:]) / 1000.0
            else:
                raise ValueError("unknown strategy token: " + tok)
        if (self.fsplit or self.disorder) and not self.splits:
            self.splits = ["mid"]

    def needs_raw(self):
        return not self.none and (self.fake or self.fsplit or self.disorder)

    def __str__(self):
        return self.spec


def desync_send(up, data, st, inj, dst, dport):
    """Send the first client payload upstream according to strategy."""
    if st.none:
        up.sendall(data)
        return "plain"
    kind, info = target_info(data)
    cuts = [c for m in st.splits if m != "rec" for c in marker_pos(m, info)]
    garbage = randomize_span(data, info[1], info[2]) if info else os.urandom(len(data))

    if st.tlsrec and kind == "tls":
        reclen = int.from_bytes(data[3:5], "big")
        rcs = sorted(set(c for m in st.tlsrec for c in marker_pos(m, info) if 5 < c < 5 + reclen))
        if rcs:
            data = tls_record_split(data, rcs)
            garbage = tls_record_split(garbage, rcs)
            # every inserted 5-byte record header shifts later offsets; a TCP cut at a
            # record cut lands right after the new header. "splitrec" cuts before it.
            shifted = [c + 5 * sum(1 for r in rcs if c >= r) for c in cuts]
            if "rec" in st.splits:
                shifted += [r + 5 * i for i, r in enumerate(rcs)]
            cuts = shifted

    cuts = sorted(set(c for c in cuts if 0 < c < len(data)))
    bounds = [0] + cuts + [len(data)]
    segs = [(bounds[i], data[bounds[i]:bounds[i + 1]]) for i in range(len(bounds) - 1)]

    if not st.needs_raw() or not inj.ok:
        for i, (_, seg) in enumerate(segs):
            up.sendall(seg)
            if st.delay and i + 1 < len(segs):
                time.sleep(st.delay)
        return "split%d%s" % (len(segs), "+rec" if st.tlsrec else "")

    src, sport = up.getsockname()[:2]
    seq0, ack = tcp_seq(up)
    fttl = st.ttl if st.ttl else 64
    fseq_off = -10000 if st.badseq else 0
    fack = (ack - 66000) if st.badseq else ack

    def fake_pkt(seq, payload):
        for _ in range(st.rep):
            inj.send(src, sport, dst, dport, seq + fseq_off, fack, payload,
                     ttl=fttl, badsum=st.badsum, md5=st.md5)

    if st.fake:
        if kind == "tls":
            fk = garbage if st.fakerand else fake_clienthello()
        elif kind == "http":
            fk = FAKE_HTTP
        else:
            fk = fake_clienthello()
        fake_pkt(seq0, fk)
        if st.delay:
            time.sleep(st.delay)

    if st.disorder and len(segs) > 1:
        for off, seg in reversed(segs[1:]):
            inj.send(src, sport, dst, dport, seq0 + off, ack, seg, ttl=64)

    for i, (off, seg) in enumerate(segs):
        if st.fsplit:
            fake_pkt(seq0 + off, garbage[off:off + len(seg)])
        up.sendall(seg)
        if st.fsplit:
            fake_pkt(seq0 + off, garbage[off:off + len(seg)])
        if st.delay and i + 1 < len(segs):
            time.sleep(st.delay)
    return "desync"


# --------------------------------------------------------------------------
# DNS over HTTPS
# --------------------------------------------------------------------------
class Resolver:
    URLS = (
        "https://8.8.8.8/resolve?name={}&type=A",
        "https://1.1.1.1/dns-query?name={}&type=A",
        "https://8.8.4.4/resolve?name={}&type=A",
        "https://1.0.0.1/dns-query?name={}&type=A",
    )

    def __init__(self):
        self.cache = {}
        self.lock = threading.Lock()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def resolve(self, host, allow_system=True):
        """DoH lookup (A records). The ISP/router resolver lies about blocked domains,
        so it is only used as a last resort, and never for hostlist domains."""
        try:
            socket.inet_aton(host)
            if host.count(".") == 3:
                return [host]
        except OSError:
            pass
        now = time.time()
        with self.lock:
            hit = self.cache.get(host)
            if hit and hit[0] > now:
                return list(hit[1])
        for attempt in range(2):
            for url in self.URLS:
                try:
                    req = urllib.request.Request(url.format(host),
                                                 headers={"accept": "application/dns-json"})
                    with self.opener.open(req, timeout=3 + 2 * attempt) as r:
                        js = json.load(r)
                    ans = [a for a in js.get("Answer", []) if a.get("type") == 1]
                    if not ans:
                        if js.get("Status") == 3:
                            return []
                        continue
                    ips = [a["data"] for a in ans]
                    ttl = max(60, min(int(a.get("TTL", 300)) for a in ans))
                    with self.lock:
                        self.cache[host] = (now + ttl, ips)
                    return ips
                except Exception as e:  # noqa: BLE001
                    log.debug("doh %s failed for %s: %s", url.split('/')[2], host, e)
        if hit:
            return list(hit[1])  # stale cache beats a lying resolver
        if not allow_system:
            log.warning("DoH failed for %s", host)
            return []
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
            return list(dict.fromkeys(i[4][0] for i in infos))
        except OSError:
            return []


# --------------------------------------------------------------------------
# proxy server
# --------------------------------------------------------------------------
class Hostlist:
    """Domains to desync. File lines:  domain [strategy] [ip=a.b.c.d,...]   (# comments)
    A domain matches itself and all subdomains. ip= IPs are tried before DNS (for
    services whose own IPs are blocked but which answer on sibling IPs).
    Reloaded when the file changes."""

    def __init__(self, path=None):
        self.path = path
        self.mtime = None
        self.hosts = {h: (None, []) for h in DEFAULT_HOSTS}
        self.lock = threading.Lock()
        self.reload()

    def reload(self):
        if not self.path or not os.path.exists(self.path):
            return
        try:
            m = os.path.getmtime(self.path)
        except OSError:
            return
        if m == self.mtime:
            return
        hosts = {}
        try:
            f = open(self.path, encoding="utf-8")
        except OSError as e:
            log.warning("hostlist: %s", e)
            return
        with f:
            for n, line in enumerate(f, 1):
                parts = line.split("#", 1)[0].split()
                if not parts:
                    continue
                dom = parts[0].lower().lstrip("*.").rstrip(".")
                strat, ips = None, []
                for opt in parts[1:]:
                    if opt.startswith("ip="):
                        for ip in opt[3:].split(","):
                            try:
                                socket.inet_aton(ip)
                                ips.append(ip)
                            except OSError:
                                log.warning("%s:%d: bad ip %s", self.path, n, ip)
                        continue
                    try:
                        strat = Strategy(opt)
                    except ValueError as e:
                        log.warning("%s:%d: %s", self.path, n, e)
                hosts[dom] = (strat, ips)
        with self.lock:
            self.hosts = hosts
            self.mtime = m
        log.info("hostlist: %d domains from %s", len(hosts), self.path)

    def match(self, host):
        """Return (matched, strategy-or-None, pinned_ips)."""
        host = host.lower().rstrip(".")
        hosts = self.hosts
        while host:
            if host in hosts:
                return (True,) + hosts[host]
            if "." not in host:
                break
            host = host.split(".", 1)[1]
        return False, None, []


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise ConnectionError("eof")
        buf += d
    return buf


def read_first(c, wait):
    """Read the client's first payload (a full TLS record if it is TLS)."""
    c.settimeout(wait)
    try:
        data = c.recv(65536)
    except socket.timeout:
        return b""
    if not data:
        return data
    deadline = time.time() + 1.0
    if data[0] == 0x16 and len(data) >= 5:
        need = 5 + int.from_bytes(data[3:5], "big")
        while len(data) < need and time.time() < deadline:
            c.settimeout(max(0.05, deadline - time.time()))
            try:
                d = c.recv(65536)
            except socket.timeout:
                break
            if not d:
                break
            data += d
    elif data.startswith(HTTP_METHODS):
        while b"\r\n\r\n" not in data and time.time() < deadline and len(data) < 65536:
            c.settimeout(max(0.05, deadline - time.time()))
            try:
                d = c.recv(65536)
            except socket.timeout:
                break
            if not d:
                break
            data += d
    return data


def relay(a, b, idle=900):
    a.settimeout(None)
    b.settimeout(None)
    peer = {a.fileno(): (a, b), b.fileno(): (b, a)}
    count = {a.fileno(): 0, b.fileno(): 0}
    p = select.poll()
    for fd in peer:
        p.register(fd, select.POLLIN)
    open_fds = set(peer)
    while open_fds:
        ev = p.poll((idle if len(open_fds) == 2 else 30) * 1000)
        if not ev:
            break
        for fd, _ in ev:
            src, dst = peer[fd]
            try:
                d = src.recv(262144)
            except OSError:
                return count, ("reset" if len(open_fds) == 2 else "")
            if not d:
                open_fds.discard(fd)
                p.unregister(fd)
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                continue
            try:
                dst.sendall(d)
            except OSError:
                return count, "reset"
            count[fd] += len(d)
    return count, ""


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.started = time.time()
        self.conns = 0
        self.active = 0
        self.desync = 0
        self.errors = 0
        self.recent = []

    def add(self, rec):
        with self.lock:
            self.recent.append(rec)
            del self.recent[:-200]


class Server:
    def __init__(self, args):
        self.args = args
        self.inj = Injector()
        self.resolver = Resolver()
        self.hostlist = Hostlist(args.hostlist)
        self.default = Strategy(args.strategy)
        self.stats = Stats()
        self.all_hosts = args.all
        self.dead = {}

    # ---- SOCKS5 ----
    def socks5(self, c):
        ver, n = recv_exact(c, 2)
        methods = recv_exact(c, n)
        user = None
        if 2 in methods:
            c.sendall(b"\x05\x02")
            v = recv_exact(c, 1)[0]
            ul = recv_exact(c, 1)[0]
            user = recv_exact(c, ul).decode("utf-8", "replace")
            pl = recv_exact(c, 1)[0]
            recv_exact(c, pl)
            c.sendall(bytes([v, 0]))
        elif 0 in methods:
            c.sendall(b"\x05\x00")
        else:
            c.sendall(b"\x05\xff")
            raise ConnectionError("no socks auth method")
        ver, cmd, _, atyp = recv_exact(c, 4)
        if atyp == 1:
            host = socket.inet_ntoa(recv_exact(c, 4))
        elif atyp == 3:
            host = recv_exact(c, recv_exact(c, 1)[0]).decode("ascii", "replace")
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(c, 16))
        else:
            raise ConnectionError("bad atyp")
        port = struct.unpack("!H", recv_exact(c, 2))[0]
        if cmd != 1:
            c.sendall(b"\x05\x07\x00\x01" + b"\0" * 6)
            raise ConnectionError("socks cmd %d unsupported" % cmd)

        def reply(ok, up=None):
            if ok:
                ip, pt = up.getsockname()[:2]
                c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", pt))
            else:
                c.sendall(b"\x05\x04\x00\x01" + b"\0" * 6)
        return host, port, user, reply, b""

    # ---- HTTP (CONNECT, plain proxy, PAC, status) ----
    def http(self, c):
        c.settimeout(15)
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = c.recv(65536)
            if not d:
                raise ConnectionError("eof in headers")
            buf += d
            if len(buf) > 65536:
                raise ConnectionError("headers too long")
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        method, target, proto = (lines[0].split(" ") + ["", ""])[:3]
        hdrs = {}
        for ln in lines[1:]:
            k, _, v = ln.partition(":")
            hdrs[k.strip().lower()] = v.strip()
        user = None
        auth = hdrs.get("proxy-authorization", "")
        if auth.lower().startswith("basic "):
            try:
                user = base64.b64decode(auth[6:]).decode().split(":", 1)[0]
            except Exception:  # noqa: BLE001
                pass

        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            host = host.strip("[]")

            def reply(ok, up=None):
                if ok:
                    c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                else:
                    c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return host, int(port or 443), user, reply, rest

        if target.startswith("http://"):
            hp, _, path = target[7:].partition("/")
            host, _, port = hp.partition(":")
            new_lines = ["%s /%s %s" % (method, path, proto)]
            for ln in lines[1:]:
                k = ln.split(":", 1)[0].strip().lower()
                if k in ("proxy-connection", "connection", "keep-alive", "proxy-authorization"):
                    continue
                new_lines.append(ln)
            new_lines.append("Connection: close")
            first = ("\r\n".join(new_lines) + "\r\n\r\n").encode("latin-1") + rest

            def reply(ok, up=None):
                if not ok:
                    c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return host, int(port or 80), user, reply, first

        self.local_page(c, target)
        return None

    def local_page(self, c, path):
        if path.startswith("/proxy.pac"):
            body = self.pac().encode()
            ctype = "application/x-ns-proxy-autoconfig"
        elif path.startswith("/status"):
            s = self.stats
            body = json.dumps({
                "version": VERSION, "uptime": int(time.time() - s.started),
                "raw_socket": self.inj.ok, "strategy": str(self.default),
                "connections": s.conns, "active": s.active, "desync": s.desync,
                "errors": s.errors, "recent": s.recent[-40:],
            }, indent=1).encode()
            ctype = "application/json"
        else:
            body = b"obhod %s\n" % VERSION.encode()
            ctype = "text/plain"
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n"
                  b"Connection: close\r\n\r\n" % (ctype.encode(), len(body)) + body)

    def pac(self):
        self.hostlist.reload()
        hosts = sorted(self.hostlist.hosts)
        proxy = "PROXY %s:%d" % (self.args.listen, self.args.port)
        if self.all_hosts:
            cond = "true"
        else:
            cond = " ||\n    ".join('dnsDomainIs(h, ".%s") || h == "%s"' % (d, d) for d in hosts)
        return ("function FindProxyForURL(url, host) {\n"
                "  var h = host.toLowerCase();\n"
                "  if (url.substring(0, 6) != \"https:\" && url.substring(0, 5) != \"wss:/\") return \"DIRECT\";\n"
                "  if (%s)\n    return \"%s\";\n"
                "  return \"DIRECT\";\n}\n") % (cond, proxy)

    # ---- connection handling ----
    def connect_upstream(self, host, port, pinned=(), listed=False):
        """Connect to pinned IPs first, then DNS ones; skip IPs that timed out recently."""
        dns = []
        if not pinned:
            dns = self.resolver.resolve(host, allow_system=not listed)
        ips = list(pinned) + [ip for ip in random.sample(dns, len(dns)) if ip not in pinned]
        if not ips:
            raise OSError("cannot resolve %s" % host)
        now = time.time()
        alive = [ip for ip in ips if self.dead.get((ip, port), 0) < now]
        ips = (alive or ips)[:3]
        last = None
        for ip in ips:
            try:
                up = socket.create_connection((ip, port), timeout=self.args.connect_timeout)
                up.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.dead.pop((ip, port), None)
                return up, ip
            except OSError as e:
                last = e
                if isinstance(e, socket.timeout):
                    self.dead[(ip, port)] = time.time() + 600
                log.debug("connect %s (%s):%d failed: %s", host, ip, port, e)
        if pinned:
            # pinned IPs all failed: fall back to DNS
            return self.connect_upstream(host, port, (), listed)
        raise last

    def handle(self, c, addr):
        st = self.stats
        with st.lock:
            st.conns += 1
            st.active += 1
        t0 = time.time()
        rec = {"t": int(t0)}
        up = None
        try:
            first = c.recv(1, socket.MSG_PEEK)
            if not first:
                return
            if first == b"\x05":
                r = self.socks5(c)
            else:
                r = self.http(c)
            if r is None:
                return
            host, port, user, reply, early = r
            rec.update(host=host, port=port)
            try:
                strat = Strategy(user) if user else None
            except ValueError as e:
                log.warning("%s", e)
                reply(False)
                return
            if strat is None:
                self.hostlist.reload()
                hit, hs, pinned = self.hostlist.match(host)
                listed = hit
                if hit or self.all_hosts:
                    strat = hs or self.default
                else:
                    strat = Strategy("none")
            else:
                listed, _, pinned = self.hostlist.match(host)
            rec["strategy"] = str(strat)
            try:
                tc = time.time()
                up, ip = self.connect_upstream(host, port, pinned, listed)
                rec["cms"] = int((time.time() - tc) * 1000)
                st.add(rec)
            except OSError as e:
                rec["error"] = "connect: %s" % e
                with st.lock:
                    st.errors += 1
                reply(False)
                return
            rec["ip"] = ip
            reply(True, up)
            data = early or read_first(c, self.args.first_wait)
            if data:
                mode = desync_send(up, data, strat, self.inj, ip, port)
                rec["mode"] = mode
                if mode == "desync":
                    with st.lock:
                        st.desync += 1
            count, err = relay(c, up)
            rec["up"] = count.get(c.fileno(), 0) + len(data)
            rec["down"] = count.get(up.fileno(), 0)
            if err:
                rec["error"] = err
        except Exception as e:  # noqa: BLE001
            rec["error"] = "%s: %s" % (type(e).__name__, e)
        finally:
            rec["ms"] = int((time.time() - t0) * 1000)
            for s in (c, up):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            with st.lock:
                st.active -= 1
            if "host" not in rec and rec.get("error"):
                log.warning("client %s: %s", addr, rec["error"])
            if "host" in rec and "cms" not in rec:
                st.add(rec)
            if "host" in rec:
                lvl = logging.INFO if rec.get("strategy", "none") != "none" or rec.get("error") else logging.DEBUG
                log.log(lvl, "%s:%s ip=%s connect=%sms strat=%s mode=%s up=%s down=%s %sms%s",
                        rec.get("host"), rec.get("port"), rec.get("ip"), rec.get("cms"), rec.get("strategy"),
                        rec.get("mode"), rec.get("up"), rec.get("down"), rec["ms"],
                        (" ERR " + rec["error"]) if rec.get("error") else "")

    def serve(self):
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((self.args.listen, self.args.port))
        ls.listen(512)
        log.info("obhod %s listening on %s:%d (HTTP+SOCKS5), raw socket: %s, default strategy: %s, %s",
                 VERSION, self.args.listen, self.args.port,
                 "ok" if self.inj.ok else "UNAVAILABLE (%s) - run as root" % self.inj.error,
                 self.default, "all hosts" if self.all_hosts else "%d hostlist domains" % len(self.hostlist.hosts))
        while True:
            c, a = ls.accept()
            threading.Thread(target=self.handle, args=(c, a), daemon=True).start()


def main():
    ap = argparse.ArgumentParser(description="zapret-style DPI bypass proxy for macOS")
    ap.add_argument("-l", "--listen", default="127.0.0.1")
    ap.add_argument("-p", "--port", type=int, default=1080)
    ap.add_argument("-s", "--strategy", default="fake_badseq_md5_splitkw_tlsreckw",
                    help="default strategy for hostlist domains")
    ap.add_argument("--hostlist", help="file with domains (one per line); default: built-in list")
    ap.add_argument("--all", action="store_true", help="apply strategy to every host, not just the hostlist")
    ap.add_argument("--first-wait", type=float, default=2.0)
    ap.add_argument("--connect-timeout", type=float, default=4.0)
    ap.add_argument("--logfile", help="write log here (rotated at 2 MB) instead of stderr")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    fmt = logging.Formatter("%(asctime)s %(levelname).1s %(message)s", "%m-%d %H:%M:%S")
    if args.logfile:
        h = logging.handlers.RotatingFileHandler(args.logfile, maxBytes=2 << 20, backupCount=1)
    else:
        h = logging.StreamHandler()
    h.setFormatter(fmt)
    logging.getLogger().addHandler(h)
    logging.getLogger().setLevel(logging.DEBUG if args.verbose else logging.INFO)
    Strategy(args.strategy)  # validate
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 65536), hard))
    except (ValueError, OSError):
        pass
    threading.stack_size(512 * 1024)
    Server(args).serve()


if __name__ == "__main__":
    main()
