import argparse
import os
import shutil
import subprocess
import sys
from collections import defaultdict
from zlib import crc32

COUNTER_HANDLE = 0x0048
CHALLENGE_HANDLE = 0x0040
COMMAND_HANDLE = 0x0043
STATUS_HANDLE = 0x0045
UNLOCK, LOCK, STATUS_OK = 0x01, 0x02, 0x00


def find_tshark():
    for path in (shutil.which("tshark"),
                 "/Applications/Wireshark.app/Contents/MacOS/tshark"):
        if path and os.path.exists(path):
            return path
    sys.exit("tshark not found")


def load_sessions(tshark, cap):
    cmd = [tshark, "-r", cap, "-Y", "btatt", "-T", "fields",
           "-e", "btle.access_address", "-e", "btatt.opcode",
           "-e", "btatt.handle", "-e", "btatt.value"]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"tshark failed: {out.stderr.strip()[:300]}")
    conns = defaultdict(dict)
    for line in out.stdout.splitlines():
        aa, op, handle, value = (line.split("\t") + [""])[:4]
        if not op or not handle:
            continue          # MTU exchange and reply-only PDUs carry no handle
        op, handle = int(op, 16), int(handle, 16)
        if op == 0x0B and handle == COUNTER_HANDLE:
            conns[aa]["counter"] = int.from_bytes(bytes.fromhex(value), "little")
        elif op == 0x1B and handle == CHALLENGE_HANDLE:
            conns[aa]["challenge"] = bytes.fromhex(value)
        elif op == 0x12 and handle == COMMAND_HANDLE:
            conns[aa]["cmd"] = bytes.fromhex(value)
        elif op == 0x1B and handle == STATUS_HANDLE:
            conns[aa]["status"] = bytes.fromhex(value)
    sessions = [d for d in conns.values()
                if {"counter", "challenge", "cmd", "status"} <= d.keys()]
    return sorted(sessions, key=lambda d: d["counter"])


def recover_key(session):
    """Key = frame XOR plaintext, one byte range at a time.

    The command frame leaks key[1:7] directly (counter and challenge are
    known); key[0] and key[7:11] come from the status frame, which is
    op 0x00 over the same counter and challenge.
    """
    cmd, status = session["cmd"], session["status"]
    key = bytearray(11)
    key[0] = status[0] ^ STATUS_OK
    key[1:3] = [a ^ b for a, b in
                zip(cmd[1:3], session["counter"].to_bytes(2, "little"))]
    key[3:7] = [a ^ b for a, b in zip(cmd[3:7], session["challenge"])]
    head = bytes([STATUS_OK]) + session["counter"].to_bytes(2, "little") \
        + session["challenge"]
    key[7:11] = [a ^ b for a, b in
                 zip(status[7:11], (crc32(head) & 0xFFFFFFFF).to_bytes(4, "little"))]
    return bytes(key)


def decrypt(frame, key):
    return bytes(a ^ b for a, b in zip(frame, key))


def check(frame, key):
    """(op, counter, challenge, crc) with the CRC verified."""
    pt = decrypt(frame, key)
    crc = int.from_bytes(pt[7:11], "little")
    return (pt[0], int.from_bytes(pt[1:3], "little"), pt[3:7],
            crc == crc32(pt[:7]) & 0xFFFFFFFF)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture")
    args = ap.parse_args()
    tshark = find_tshark()

    sessions = load_sessions(tshark, args.capture)
    print(f"[*] {len(sessions)} sessions with a complete command exchange")
    key = recover_key(sessions[0])
    print(f"[*] key: {key.hex()}")

    for d in sessions:
        op, ctr, chal, crc_ok = check(d["cmd"], key)
        sop, sctr, schal, scrc_ok = check(d["status"], key)
        what = {UNLOCK: "unlock", LOCK: "lock"}.get(op, f"op 0x{op:02x}")
        ok = (crc_ok and scrc_ok and chal == d["challenge"]
              and schal == d["challenge"] and sop == STATUS_OK)
        print(f"    {what:<7} counter={ctr:<4} challenge={chal.hex()} "
              f"status={'ok' if sop == STATUS_OK else f'0x{sop:02x}'} "
              f"crc={'ok' if crc_ok and scrc_ok else 'BAD'} -> "
              f"{'consistent' if ok else 'MISMATCH'}")
        if not ok:
            sys.exit("frame does not verify: layout assumption is wrong")

    print("[+] layout verified on every frame; use the key in server.py")


if __name__ == "__main__":
    main()
