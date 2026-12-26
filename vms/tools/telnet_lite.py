"""The few parts of telnetlib that vaxrun.py uses (telnetlib left the standard library in Python 3.13).

All telnet options are refused, which is what telnetlib did by default.
"""
import re
import socket
import time

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


class Telnet:
    def __init__(self, host, port=23, timeout=30):
        self.sock = socket.create_connection((host, port), timeout)
        self.raw = b""          # bytes not yet interpreted (may end inside an IAC sequence)
        self.data = b""         # interpreted bytes not yet returned
        self.eof = False

    def write(self, data):
        self.sock.settimeout(30)
        self.sock.sendall(data.replace(bytes([IAC]), bytes([IAC, IAC])))

    def _interpret(self):
        out, raw, i = bytearray(), self.raw, 0
        while i < len(raw):
            c = raw[i]
            if c != IAC:
                if c not in (0, 0x11):
                    out.append(c)
                i += 1
                continue
            if i + 1 >= len(raw):
                break
            cmd = raw[i + 1]
            if cmd == IAC:
                out.append(IAC)
                i += 2
            elif cmd in (DO, DONT, WILL, WONT):
                if i + 2 >= len(raw):
                    break
                if cmd in (DO, WILL):
                    self.sock.sendall(bytes([IAC, WONT if cmd == DO else DONT, raw[i + 2]]))
                i += 3
            elif cmd == SB:
                end = raw.find(bytes([IAC, SE]), i + 2)
                if end < 0:
                    break
                i = end + 2
            else:
                i += 2
        self.raw = raw[i:]
        self.data += bytes(out)

    def _fill(self, deadline):
        """Read once, waiting no later than deadline. False when nothing more can arrive in time."""
        left = deadline - time.monotonic()
        if self.eof or left <= 0:
            return False
        self.sock.settimeout(left)
        try:
            chunk = self.sock.recv(4096)
        except socket.timeout:
            return False
        except ConnectionError:
            chunk = b""
        if not chunk:
            self.eof = True
            return False
        self.raw += chunk
        self._interpret()
        return True

    def expect(self, patterns, timeout):
        """(index, match, data up to the end of the match); (-1, None, what arrived) on timeout."""
        deadline = time.monotonic() + timeout
        compiled = [p if hasattr(p, "search") else re.compile(p) for p in patterns]
        while True:
            for i, p in enumerate(compiled):
                m = p.search(self.data)
                if m:
                    head, self.data = self.data[:m.end()], self.data[m.end():]
                    return i, m, head
            if not self._fill(deadline):
                head, self.data = self.data, b""
                if self.eof and not head:
                    raise EOFError("telnet connection closed")
                return -1, None, head

    def read_until(self, expected, timeout):
        return self.expect([re.compile(re.escape(expected))], timeout)[2]

    def close(self):
        self.sock.close()
