"""
  1. finds ENV-MeetingRoom's address in its advertising packets (ADV_IND),
  2. follows the CONNECT_IND to that address and reads the new 32-bit
     access address of the connection,
  3. maps the Log Data characteristic (UUID 6e400001-b5a3-f393-e0a9-
     e50e24dc4179) to its value handle by parsing the Read By Type
     responses of that connection,
  4. collects its Handle Value Notifications (opcode 0x1b), each carrying
     seq (2 bytes, little-endian) | text, drops duplicates, sorts by seq and
     joins the pieces back into the log.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys

LOG_DATA_UUID = "6e400001b5a3f393e0a9e50e24dc4179"   # without dashes


def find_tshark():
    for path in (shutil.which("tshark"),
                 "/Applications/Wireshark.app/Contents/MacOS/tshark"):
        if path and os.path.exists(path):
            return path
    sys.exit("tshark not found")


def run_fields(tshark, cap, filt, fields):
    cmd = [tshark, "-r", cap, "-Y", filt, "-T", "fields",
           *sum((["-e", f] for f in fields), [])]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"tshark failed: {out.stderr.strip()[:300]}")
    return [line.split("\t") for line in out.stdout.splitlines()]


def run_json(tshark, cap, filt):
    cmd = [tshark, "-r", cap, "-Y", filt, "-T", "json", "-x"]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"tshark failed: {out.stderr.strip()[:300]}")
    return [p["_source"]["layers"] for p in json.loads(out.stdout)]


def _one(v):
    return v[0] if isinstance(v, list) else v


def sensor_address(tshark, cap, name):
    """The advertising address of the sensor advertising the given name."""
    for _, adva, dev_name in run_fields(
            tshark, cap, "btle.advertising_header.pdu_type == 0",
            ("frame.number", "btle.advertising_address",
             "btcommon.eir_ad.entry.device_name")):
        if dev_name == name:
            return adva
    sys.exit(f"no ADV_IND advertising the name {name!r}")


def connection_access_address(tshark, cap, adva):
    """The access address chosen by the CONNECT_IND to that address."""
    for _, to, aa in run_fields(
            tshark, cap, "btle.advertising_header.pdu_type == 5",
            ("frame.number", "btle.advertising_address",
             "btle.link_layer_data.access_address")):
        if to == adva:
            return int(aa, 16)
    sys.exit(f"no CONNECT_IND to {adva}")


def characteristic_value_handle(tshark, cap, aa, uuid):
    """Parse the Read By Type responses of one connection.

    Each response is opcode 0x09 | record length | records of
    handle(2) | properties(1) | value handle(2) | UUID(2 or 16 bytes),
    everything little-endian on the air, UUIDs included.
    """
    for L in run_json(tshark, cap, "btatt.opcode == 0x09"):
        if int(_one(L["btle"]["btle.access_address"]), 16) != aa:
            continue
        pdu = bytes.fromhex(_one(L["btatt_raw"]))
        reclen = pdu[1]
        for off in range(2, len(pdu) - reclen + 1, reclen):
            rec = pdu[off:off + reclen]
            if reclen == 21:                       # 128-bit UUID
                value_handle = int.from_bytes(rec[3:5], "little")
                uuid_be = rec[5:21][::-1].hex()
                if uuid_be == uuid:
                    return value_handle
    sys.exit(f"characteristic {uuid} not found in the discovery")


def reassemble(tshark, cap, aa, handle):
    """seq(2 LE) | text pieces of the Log Data characteristic -> the log."""
    pieces = {}
    dupes = 0
    for h, value in run_fields(
            tshark, cap,
            f"btle.access_address == 0x{aa:08x} && btatt.opcode == 0x1b",
            ("btatt.handle", "btatt.value")):
        if int(h, 16) != handle:
            continue
        value = bytes.fromhex(value)
        seq = int.from_bytes(value[:2], "little")
        if seq in pieces:
            dupes += 1
            if pieces[seq] != value[2:]:
                sys.exit(f"inconsistent duplicate of piece {seq}")
        pieces[seq] = value[2:]
    print(f"[*] {len(pieces)} unique pieces ({dupes} duplicates dropped), "
          f"seq {min(pieces)}..{max(pieces)}")
    return "".join(pieces[s].decode("latin-1") for s in sorted(pieces))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture")
    ap.add_argument("--sensor", default="ENV-MeetingRoom")
    args = ap.parse_args()
    tshark = find_tshark()

    adva = sensor_address(tshark, args.capture, args.sensor)
    print(f"[*] {args.sensor} advertises as {adva}")
    aa = connection_access_address(tshark, args.capture, adva)
    print(f"[*] connection access address: 0x{aa:08x}")
    handle = characteristic_value_handle(tshark, args.capture, aa, LOG_DATA_UUID)
    print(f"[*] Log Data characteristic value handle: 0x{handle:04x}")

    log = reassemble(tshark, args.capture, aa, handle)
    print("[*] reassembled log:")
    for line in log.splitlines():
        print("    " + line)
    for flag in re.findall(r"netsec\{[^}]*\}", log):
        print(f"[+] FLAG: {flag}")


if __name__ == "__main__":
    main()
