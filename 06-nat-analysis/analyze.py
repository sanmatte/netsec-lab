import re
import sys

import dpkt

XTRACE_RE = re.compile(rb"X-Trace:\s*([1-8])-([0-9a-fA-F]{6})", re.IGNORECASE)
OPT_NAMES = {dpkt.tcp.TCP_OPT_EOL: "eol", dpkt.tcp.TCP_OPT_NOP: "nop",
             dpkt.tcp.TCP_OPT_MSS: "mss", dpkt.tcp.TCP_OPT_WSCALE: "ws",
             dpkt.tcp.TCP_OPT_SACKOK: "sackok", dpkt.tcp.TCP_OPT_TIMESTAMP: "ts"}


def syn_signature(ip, tcp):
    """p0f-style signature of a client SYN: TTL, window, MSS, wscale, option order."""
    order, mss, ws = [], None, None
    for kind, data in dpkt.tcp.parse_opts(tcp.opts):
        order.append(OPT_NAMES.get(kind, f"x{kind:02x}"))
        if kind == dpkt.tcp.TCP_OPT_MSS and len(data) == 2:
            mss = int.from_bytes(data, "big")
        elif kind == dpkt.tcp.TCP_OPT_WSCALE and len(data) >= 1:
            ws = data[0]
    return (ip.ttl, tcp.win, mss, ws, "+".join(order))


def collect(path):
    streams = {}
    with open(path, "rb") as f:
        rdr = dpkt.pcap.Reader(f)
        dlt = rdr.datalink()
        for _, buf in rdr:
            if dlt == dpkt.pcap.DLT_EN10MB:
                ip = dpkt.ethernet.Ethernet(buf).data
            elif dlt == dpkt.pcap.DLT_LINUX_SLL:
                ip = dpkt.sll.SLL(buf).data
            elif dlt == dpkt.pcap.DLT_RAW:
                ip = dpkt.ip.IP(buf)
            else:
                sys.exit(f"unsupported link type {dlt}")
            if not isinstance(ip, dpkt.ip.IP):
                continue
            tcp = ip.data
            if not isinstance(tcp, dpkt.tcp.TCP):
                continue

            a, b = (ip.src, tcp.sport), (ip.dst, tcp.dport)
            key = (a, b) if a <= b else (b, a)
            s = streams.setdefault(key, {"sig": None, "client": None, "buf": b""})
            if tcp.flags & dpkt.tcp.TH_SYN and not tcp.flags & dpkt.tcp.TH_ACK:
                s["client"] = a
                s["sig"] = syn_signature(ip, tcp)
            if a == s["client"] and tcp.data:
                s["buf"] += tcp.data
    return streams


def main(path):
    streams = collect(path)

    anchors = [s for s in streams.values() if b"POST /admin/login" in s["buf"]]
    if len(anchors) != 1:
        sys.exit(f"expected exactly one POST /admin/login, found {len(anchors)}")
    anchor = anchors[0]
    print(f"anchor: POST /admin/login, SYN signature {anchor['sig']}")

    # Same full signature => same OS and network configuration => same PC.
    cluster = [s for s in streams.values()
               if s["sig"] is not None and s["sig"] == anchor["sig"]]
    print(f"admin cluster: {len(cluster)} connections with the anchor's signature")

    pieces = {}
    for s in cluster:
        for n, piece in XTRACE_RE.findall(s["buf"]):
            n, piece = int(n), piece.decode().lower()
            print(f"  X-Trace {n}:{piece}")
            if pieces.setdefault(n, piece) != piece:
                sys.exit(f"conflicting pieces for n={n}")

    missing = [n for n in range(1, 9) if n not in pieces]
    if missing:
        sys.exit(f"could not recover pieces for n={missing}")
    token = "".join(pieces[n] for n in range(1, 9))
    print(f"\npieces: " + " ".join(f"{n}:{pieces[n]}" for n in range(1, 9)))
    print(f"flag: netsec{{{token}}}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} <capture.pcap>")
    main(sys.argv[1])
