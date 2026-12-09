#!/usr/bin/env python3
# Synthetic trace for the nemesiis package tests. Stdlib only. Separators on dummy paths: no working exploit code.
# Server 10.0.0.10:80 (local in the tests: Site::local_nets = 10.0.0.0/8); clients 198.51.100.x
# (remote; the tests set Site::private_address_space_is_local = F). Each connection = own client address, so per-(src,dst) notice
# suppression cannot hide a case. A connection may carry several keep-alive requests.
# Usage: make-trace.py OUT.pcap [case-prefix-filter]
#   make-trace.py nemesiis-synthetic.pcap        all cases
#   make-trace.py benign-only.pcap c06           the benign case only
import struct, sys
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b)//2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16; return ~s & 0xffff
def ip(a): return bytes(int(x) for x in a.split("."))
def pkt(src, dst, sp, dp, seq, ack, flags, data=b""):
    tcp = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 65535, 0, 0) + data
    c = csum(ip(src) + ip(dst) + struct.pack("!BBH", 0, 6, len(tcp)) + tcp); tcp = tcp[:16] + struct.pack("!H", c) + tcp[18:]
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, ip(src), ip(dst))
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + iph[:10] + struct.pack("!H", csum(iph)) + iph[12:] + tcp
S = "10.0.0.10"
# Exploit shape on dummy paths (no exploit code): a dot directory, a curly quote and a separator in the path.
Q, DOTS = b"%E2%80%9D", b"/.../dummy/"
RAW_QUOTE_U2028 = "\u201d\u2028".encode()  # raw (not %-encoded) curly quote + U+2028
# (case, client, server, [(uri, status | (interim status, final status) | None for no reply), ...])
CASES = [
  # flagged: separator + quote + dot directory in the path
  ("c01_enc2028_404",    "198.51.100.1",  S, [(b"/(X(A))/a" + Q + b"%E2%80%A8x" + DOTS + b"default.aspx", 404)]),
  ("c02_raw2028_200",    "198.51.100.2",  S, [(b"/(X(A))/a" + RAW_QUOTE_U2028 + b"x" + DOTS + b"default.aspx", 200)]),
  ("c03_enc200A_400",    "198.51.100.3",  S, [(b"/(X(A))/a" + Q + b"%E2%80%8Ax" + DOTS + b"default.aspx", 400)]),
  ("c04_pctu2028_404",   "198.51.100.4",  S, [(b"/a%u201Dx%u2028y" + DOTS + b"default.aspx", 404)]),
  ("c05_double_enc_404", "198.51.100.5",  S, [(b"/a%25E2%2580%259Dx%25E2%2580%25A8y" + DOTS + b"WinSxS/x/default.aspx", 404)]),
  ("c08_ka_benign_then_sep200", "198.51.100.8", S, [(b"/index.html", 200), (b"/b" + Q + b"%E2%80%A8c" + DOTS + b"x.aspx", 200)]),
  ("c09_ka_sep404_then_benign200", "198.51.100.9", S, [(b"/b" + Q + b"%E2%80%A8c" + DOTS + b"x.aspx", 404), (b"/index.html", 200)]),
  ("c10_noreply",        "198.51.100.10", S, [(b"/d" + Q + b"%E2%80%A8e" + DOTS + b"x.aspx", None)]),
  ("c12_nel0085_404",    "198.51.100.12", S, [(b"/f%EF%BC%82%C2%85g" + DOTS + b"x.aspx", 404)]),
  ("c13_two_seps_404",   "198.51.100.13", S, [(b"/h" + Q + b"%E2%80%8Ai%E2%80%A8j" + DOTS + b"x.aspx", 404)]),
  ("c14_100_then_200",   "198.51.100.14", S, [(b"/k" + Q + b"%E2%80%A8l" + DOTS + b"x.aspx", (100, 200))]),
  ("c20_dotdot_space_404", "198.51.100.20", S, [(b"/m" + Q + b"%E2%80%A8n/..%20/x.aspx", 404)]),
  # Cases Corelight's CVE-2026-142748 package (default settings) does not report at its Code_Injection_Path
  # level or at all; checked by running it on this trace.
  # c21: a POST with U+200A (hair space) wherever the public exploit uses U+2028,
  # with inert VB structure (empty Sub). Corelight: Suspicious_Path only (its line separator is U+2028 only).
  ("c21_hairspace_vb_post_400", "198.51.100.21", S, [(b"/(X(A))/:" + Q + b",1)%E2%80%8A%23If%20P=0%E2%80%8AEnd%20Sub%E2%80%8AShared%20Sub%20New%E2%80%8AEnd%20Sub%E2%80%8A%23End%20ExternalSource%E2%80%8ARem%20z'" + DOTS + b"default.aspx/ssss", 400, b"POST")]),
  # c24: control for c21, the same request with U+2028. Corelight reports this one as Code_Injection_Path,
  # so c21's lower level comes from U+200A alone.
  ("c24_u2028_vb_post_400", "198.51.100.24", S, [(b"/(X(A))/:" + Q + b",1)%E2%80%A8%23If%20P=0%E2%80%A8End%20Sub%E2%80%A8Shared%20Sub%20New%E2%80%A8End%20Sub%E2%80%A8%23End%20ExternalSource%E2%80%A8Rem%20z'" + DOTS + b"default.aspx/ssss", 400, b"POST")]),
  # c22: the exploit shape as the 4th request on a keep-alive connection. Corelight inspects the first 3.
  ("c22_shape_fourth_request_404", "198.51.100.22", S, [(b"/a.html", 404), (b"/b.html", 404), (b"/c.html", 404), (b"/d" + Q + b"%E2%80%A8e" + DOTS + b"x.aspx", 404)]),
  # c23: every other separator-class character in the line-separator position, one keep-alive request each
  # (U+2000-U+2009, U+2029). Corelight: Suspicious_Path at most. Separator_URI is suppressed per
  # client/server, so expect 1 notice and 11 nemesiis.log lines.
  ("c23_each_separator_404", "198.51.100.23", S, [(b"/s" + Q + sep + b"t" + DOTS + b"x.aspx", 404)
      for sep in [b"%E2%80%8" + bytes([c]) for c in b"0123456789"] + [b"%E2%80%A9"]]),
  # silent
  ("c06_benign_200",     "198.51.100.6",  S, [(b"/products/index.aspx?q=caf%C3%A9", 200)]),
  ("c07_outbound_200",   "10.0.0.20", "203.0.113.50", [(b"/a" + Q + b"%E2%80%A8b" + DOTS + b"x.aspx", 200)]),
  ("c11_exempt",         "198.51.100.11", S, [(b"/a" + Q + b"%E2%80%A8x" + DOTS + b"x.aspx", 200)]),
  ("c15_typographic_space_200", "198.51.100.15", S, [(b"/img/photo_1600%E2%80%8A%C3%97%E2%80%8A1200.png", 200)]),
  ("c16_traversal_fuzz_404", "198.51.100.16", S, [(b"/.../.../ab%e2%80%80cd/.../etc/passwd", 404)]),
  ("c17_sep_in_query_only_404", "198.51.100.17", S, [(b"/a" + Q + DOTS + b"x.aspx?q=%E2%80%A8", 404)]),
  ("c18_no_dot_dir_404", "198.51.100.18", S, [(b"/(X(A))/a" + Q + b"%E2%80%A8x/default.aspx", 404)]),
  ("c19_no_quote_404",   "198.51.100.19", S, [(b"/a%E2%80%A8x" + DOTS + b"default.aspx", 404)]),
]
REASON = {100: b"Continue", 200: b"OK", 400: b"Bad Request", 404: b"Not Found"}
flt = sys.argv[2] if len(sys.argv) > 2 else ""
out = open(sys.argv[1], "wb"); out.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)); t = 1796800000.0
def w(p):
    global t; t += 0.001; out.write(struct.pack("<IIII", int(t), int(round((t % 1) * 1e6)) % 1000000, len(p), len(p)) + p)
n = 0
for i, (name, C, Sv, reqs) in enumerate(CASES):
    if not name.startswith(flt): continue
    n += 1; sp = 41000 + i; cs, ss = 1000, 5000
    w(pkt(C,Sv,sp,80,cs,0,0x02)); w(pkt(Sv,C,80,sp,ss,cs+1,0x12)); cs += 1; ss += 1; w(pkt(C,Sv,sp,80,cs,ss,0x10))
    for r in reqs:
        uri, st = r[0], r[1]; method = r[2] if len(r) > 2 else b"GET"
        extra = b"Content-Length: 0\r\n" if method == b"POST" else b""
        req = method + b" " + uri + b" HTTP/1.1\r\nHost: www.example.org\r\n" + extra + b"X-Case: " + name.encode() + b"\r\n\r\n"
        w(pkt(C,Sv,sp,80,cs,ss,0x18,req)); cs += len(req)
        if st is None: continue
        for code in (st if isinstance(st, tuple) else (st,)):
            body = b"x" * 7
            if code < 200: rsp = b"HTTP/1.1 %d %s\r\n\r\n" % (code, REASON[code])   # interim reply: no body
            else: rsp = b"HTTP/1.1 %d %s\r\nContent-Length: %d\r\n\r\n" % (code, REASON[code], len(body)) + body
            w(pkt(Sv,C,80,sp,ss,cs,0x18,rsp)); ss += len(rsp)
    w(pkt(C,Sv,sp,80,cs,ss,0x11)); w(pkt(Sv,C,80,sp,ss,cs+1,0x11)); w(pkt(C,Sv,sp,80,cs+1,ss+1,0x10))
# Tail: a benign connection whose packets are 10 s of trace time apart, so Zeek's timers close and expire
# every connection above (tcp_close_delay) while the trace is still being read. Without it, the no-reply
# connection is only removed at end of trace, and a cluster worker does not deliver its log line.
C, sp = "198.51.100.99", 49999
for p in (pkt(C,S,sp,80,1000,0,0x02), pkt(S,C,80,sp,5000,1001,0x12), pkt(C,S,sp,80,1001,5001,0x10),
          pkt(C,S,sp,80,1001,5001,0x11), pkt(S,C,80,sp,5001,1002,0x11), pkt(C,S,sp,80,1002,5002,0x10)):
    t += 10.0; w(p)
print("wrote", sys.argv[1], n, "connections + tail")
