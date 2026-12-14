import os
import socket
from zlib import crc32

KEY = bytes.fromhex("077587662556ba962ac217")
COMMAND_HANDLE = 0x0043
UNLOCK = 0x01


def frame(op, counter, challenge):
    head = bytes([op]) + counter.to_bytes(2, "little") + challenge
    pt = head + (crc32(head) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(a ^ b for a, b in zip(pt, KEY))


def one_round(sock, challenge, last_counter):
    sock.sendall(f"NOTIFY 0x0040 {challenge.hex()}\n".encode())
    line = sock.recv(1024).decode().strip().split()
    assert line[0] == "WRITE", f"expected WRITE, got {line}"
    assert int(line[1], 16) == COMMAND_HANDLE, f"wrong handle: {line[1]}"
    f = bytes(a ^ b for a, b in zip(bytes.fromhex(line[2]), KEY))
    op, counter = f[0], int.from_bytes(f[1:3], "little")
    echo, crc = f[3:7], int.from_bytes(f[7:11], "little")
    assert op == UNLOCK, f"not an unlock: op 0x{op:02x}"
    assert counter > last_counter, f"counter {counter} not greater than {last_counter}"
    assert echo == challenge, f"challenge not echoed: {echo.hex()}"
    assert crc == crc32(f[:7]) & 0xFFFFFFFF, "CRC does not verify"
    status = frame(0x00, counter, challenge)
    sock.sendall(f"NOTIFY 0x0045 {status.hex()}\n".encode())
    return counter


with socket.socket() as s:
    s.connect(("127.0.0.1", int(os.environ.get("LOCK_PORT", "9101"))))
    last = one_round(s, os.urandom(4), -1)
with socket.socket() as s:
    s.connect(("127.0.0.1", int(os.environ.get("LOCK_PORT", "9101"))))
    one_round(s, os.urandom(4), last)
print("PASS: both unlock frames accepted (counter, challenge, CRC, op, handle)")
