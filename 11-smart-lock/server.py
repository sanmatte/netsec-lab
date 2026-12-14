import socketserver
import sys
from zlib import crc32

HOST, PORT = "0.0.0.0", 9101
KEY = bytes.fromhex("077587662556ba962ac217")     # recovered from the capture
COMMAND_HANDLE = 0x0043
UNLOCK = 0x01
COUNTER = 40000


def build_frame(op, counter, challenge):
    head = bytes([op]) + counter.to_bytes(2, "little") + challenge
    plaintext = head + (crc32(head) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(a ^ b for a, b in zip(plaintext, KEY))


def parse_line(line):
    """'NOTIFY 0x40 26017af0' -> (handle, value bytes)."""
    kind, handle, value = line.split()
    return int(handle, 16), bytes.fromhex(value)


class AppHandler(socketserver.StreamRequestHandler):
    def handle(self):
        peer = self.client_address[0]
        counter = AppHandler.next_counter()
        challenge = self.read_notify("challenge")
        frame = build_frame(UNLOCK, counter, challenge)
        print(f"[{peer}] challenge {challenge.hex()}, "
              f"unlock with counter {counter}", flush=True)
        self.wfile.write(
            f"WRITE 0x{COMMAND_HANDLE:04x} {frame.hex()}\n".encode())

        op, *_ = self.decrypt_status(self.read_notify("status"))
        if op == 0x00:
            print(f"[{peer}] status 0x00: the door is open", flush=True)
        else:
            print(f"[{peer}] status 0x{op:02x}: rejected", flush=True)

    def read_notify(self, what):
        line = self.rfile.readline().decode().strip()
        if not line:
            sys.exit(f"connection closed before the {what} notification")
        kind, handle, value = line.split()
        print(f"[{self.client_address[0]}] <- {line}", flush=True)
        return bytes.fromhex(value)

    def decrypt_status(self, frame):
        pt = bytes(a ^ b for a, b in zip(frame, KEY))
        return pt[0], int.from_bytes(pt[1:3], "little"), pt[3:7]

    @staticmethod
    def next_counter():
        global COUNTER
        COUNTER += 1
        return COUNTER


class App(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    print(f"listening on {HOST}:{PORT}, Ctrl-C to stop", flush=True)
    with App((HOST, PORT), AppHandler) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("stopped", flush=True)
