"""
A WPA2 client that receives a replayed message 3 reinstalls its pairwise
key and restarts the CCMP packet number. The frames it sends afterwards
are then encrypted with keystreams it has already used, and for two frames
with the same keystream C1 ^ C2 = P1 ^ P2: if one plaintext is known, the
other is recovered by XOR.

The known plaintext is the expense-form upload captured before the replay:
its frame carries exactly the header block and the file. The frame that
reuses its packet number is the login request sent after the replay, which
contains the flag.

The script:

  1. finds the station that received message 3 twice, the victim of the
     key reinstallation;
  2. loads that station's data frames with their packet numbers and
     encrypted bodies;
  3. identifies the upload by its body length (headers plus the file) and
     the later frame that reuses its packet number;
  4. XORs the two bodies: the first eight bytes must cancel (identical
     LLC/SNAP headers in both plaintexts), and from offset 48 the file's
     bytes cancel the keystream and expose the login.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict

HEADERS = 8 + 20 + 20   # LLC/SNAP + IPv4 + TCP, in front of every payload
MIC_LEN = 8             # CCMP MIC at the end of the body; not keystream


def find_tshark():
    for path in (shutil.which("tshark"),
                 "/Applications/Wireshark.app/Contents/MacOS/tshark"):
        if path and os.path.exists(path):
            return path
    sys.exit("tshark not found")


def _one(v):
    return v[0] if isinstance(v, list) else v


def run(tshark, cap, filt, *extra):
    cmd = [tshark, "-r", cap, "-Y", filt, *extra]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"tshark failed: {out.stderr.strip()[:300]}")
    return out.stdout


def json_layers(tshark, cap, filt):
    """Raw packet bytes are only exposed in -T json -x mode."""
    return [p["_source"]["layers"]
            for p in json.loads(run(tshark, cap, filt, "-T", "json", "-x"))]


def find_victim(tshark, cap):
    """Step 1: the station that received message 3 twice.

    Message 3 is the AP's EAPOL-Key with a MIC in it; message 1 carries
    none, and the key-info flag bits are not reliable in this capture, so
    the MIC is used to tell the two apart. A second message 3 for the
    same station is the replay: the client reinstalls the key and its
    packet number starts over.
    """
    m3 = defaultdict(list)
    for L in json_layers(tshark, cap, "eapol"):
        raw = bytes.fromhex(_one(L["eapol_raw"]))
        if _one(L["wlan"]["wlan.sa"]) != _one(L["wlan"]["wlan.bssid"]):
            continue                       # messages 1 and 3 come from the AP
        if raw[81:97] == bytes(16):
            continue                       # no MIC: message 1, not message 3
        m3[_one(L["wlan"]["wlan.da"])].append(
            int(_one(L["frame"]["frame.number"])))
    for sta, nos in m3.items():
        if len(nos) > 1:
            return sta, nos
    sys.exit("no station received message 3 twice: nobody was attacked")


def victim_frames(tshark, cap, sta):
    """Step 2: the victim's data frames as {frame number: (PN, ciphertext)}.

    The frame on the air is a radiotap header (its length sits at bytes
    2:4), the 24-byte Wi-Fi data header, the 8-byte CCMP header holding
    the PN, then the encrypted body and the MIC. Only the body is kept,
    without the MIC, and the PN as tshark decodes it.
    """
    pns = {}
    for line in run(tshark, cap, f"wlan.ta == {sta} && wlan.ccmp.extiv",
                    "-T", "fields", "-e", "frame.number",
                    "-e", "wlan.ccmp.extiv").splitlines():
        no, pn = line.split("\t")
        pns[int(no)] = int(pn, 16)
    frames = {}
    for L in json_layers(tshark, cap, f"wlan.ta == {sta} && wlan.ccmp.extiv"):
        no = int(_one(L["frame"]["frame.number"]))
        raw = bytes.fromhex(_one(L["frame_raw"]))
        body = raw[int.from_bytes(raw[2:4], "little") + 32:]
        frames[no] = (pns[no], body[:-MIC_LEN])
    return frames


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture")
    ap.add_argument("known", help="the known plaintext (the expense form)")
    args = ap.parse_args()
    tshark = find_tshark()

    sta, m3s = find_victim(tshark, args.capture)
    print(f"[*] victim {sta}: message 3 in frames {m3s}")

    frames = victim_frames(tshark, args.capture, sta)
    form = open(args.known, "rb").read()

    # Step 3a: the upload is the frame whose body is exactly headers + file.
    uploads = [no for no, (_, ct) in frames.items()
               if len(ct) == HEADERS + len(form)]
    if len(uploads) != 1:
        sys.exit(f"expected one frame sized HEADERS+file, got {uploads}")
    upload = uploads[0]
    print(f"[*] upload is frame {upload}, body of {HEADERS + len(form)} bytes")

    # Step 3b: the later frame with the same PN shares the keystream.
    pn = frames[upload][0]
    partners = [no for no, (p, _) in frames.items()
                if p == pn and no > upload]
    if len(partners) != 1:
        sys.exit(f"expected one later frame with PN {pn}, got {partners}")
    later = partners[0]
    print(f"[*] frame {later} reuses PN {pn}: same keystream as the upload")

    # Step 4: C1 ^ C2 = P1 ^ P2.
    x = bytes(a ^ b for a, b in zip(frames[upload][1], frames[later][1]))
    if x[:8] != bytes(8):
        sys.exit("the LLC/SNAP headers did not cancel: not the same keystream")
    login = bytes(x[i] ^ form[i - HEADERS]
                  for i in range(HEADERS, len(frames[later][1])))

    print(f"[*] recovered plaintext of frame {later}:")
    print("    " + login.decode("latin-1").replace("\r\n", "\r\n    "))
    for flag in re.findall(rb"netsec\{[^}]*\}", login):
        print(f"[+] FLAG: {flag.decode()}")


if __name__ == "__main__":
    main()
