"""Latency and throughput of the anonymous PTD/DCL session, for comparing
the select() and event-flag session loops.

Run with the test virtualenv (vms/tools/testenv.py) against the one-connection
anonymous listener (@TEST_ANON_PTY.COM or @TEST_ANON_PTY_SEL.COM):
  vms/test/.venv/bin/python3 \
      vms/test/sshd_vax_anon_perf.py vax.example 2223 event [retry-seconds]

No password is needed.  The label only tags the output lines.  Measurements:
  echo     one typed character to its echo, 30 samples (CTRL-U between)
  paste    200 characters sent at once until all are echoed (the inbound
           window is at most 64 bytes, so this exercises credit return)
  command  64/96/160-byte DCL command to its response, 3 samples each
  bulk     DIRECTORY SYS$LIBRARY:*.*;* until its "Total of" line
"""
import logging
import statistics
import sys
import time

sys.dont_write_bytecode = True
from sshd_vax_loginout_paramiko import load_oracle, open_transport, receive_until


def drain(channel, quiet=0.4, limit=6):
    end = time.monotonic() + limit
    quiet_at = time.monotonic() + quiet
    total = 0
    while time.monotonic() < end and time.monotonic() < quiet_at:
        if channel.recv_ready():
            total += len(channel.recv(4096))
            quiet_at = time.monotonic() + quiet
        else:
            time.sleep(0.005)
    return total


def timed_until(channel, send, marker, timeout=60, count=1):
    """Send bytes, return (seconds, bytes received) until `marker` has
    appeared `count` times."""
    data = bytearray()
    start = time.perf_counter()
    channel.sendall(send)
    deadline = time.monotonic() + timeout
    while data.count(marker) < count:
        if time.monotonic() > deadline:
            raise AssertionError(("timeout", marker, bytes(data[-200:])))
        if channel.recv_ready():
            data.extend(channel.recv(4096))
        elif channel.closed:
            raise AssertionError(("closed", bytes(data[-200:])))
        else:
            time.sleep(0.002)
    return time.perf_counter() - start, len(data)


def summary(values):
    values = sorted(values)
    p90 = values[min(len(values) - 1, int(len(values) * 0.9))]
    return "median %.1f ms  p90 %.1f ms  max %.1f ms" % (
        statistics.median(values), p90, values[-1])


def phase(label, name, func):
    """Run one measurement; report its result or its exact failure and
    carry on, so one broken phase does not hide the others."""
    try:
        func()
    except Exception as exc:
        print("PERF %s %s FAILED: %r" % (label, name, exc), flush=True)
        return False
    return True


def main():
    if len(sys.argv) not in (4, 5):
        raise SystemExit("usage: sshd_vax_anon_perf.py host port label [retry-seconds]")
    host, port, label = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    retry = int(sys.argv[4]) if len(sys.argv) == 5 else 60
    logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)
    oracle = load_oracle()
    deadline = time.monotonic() + retry
    while True:
        try:
            transport = open_transport(host, port, oracle)
            break
        except Exception as exc:
            if time.monotonic() > deadline:
                raise
            time.sleep(10)
    print("PERF %s connected" % label, flush=True)
    try:
        channel = transport.open_session(timeout=15)
        channel.get_pty("vt100", 80, 24)
        channel.invoke_shell()
        receive_until(channel, b"$ ", time.monotonic() + 60)
        channel.sendall(b"SET TERMINAL/WIDTH=132/NOPAGE\r")
        receive_until(channel, b"$ ", time.monotonic() + 20)
        drain(channel)
        print("PERF %s at prompt" % label, flush=True)

        def reset():
            # Submit the leftover characters and wait for the next prompt:
            # CTRL-U does not reliably clear a DCL line that was pasted.
            channel.sendall(b"\r")
            receive_until(channel, b"$ ", time.monotonic() + 30)
            drain(channel, 0.2)

        def echo():
            samples = []
            for _ in range(20):
                dt, _ = timed_until(channel, b"x", b"x", timeout=15)
                samples.append(dt * 1000)
                reset()
            print("PERF %s echo %s" % (label, summary(samples)), flush=True)

        def paste():
            samples = []
            for _ in range(3):
                dt, _ = timed_until(channel, b"A" * 200, b"A", timeout=90, count=200)
                samples.append(dt * 1000)
                reset()
            print("PERF %s paste200 %s  (%.0f bytes/s at median)" %
                  (label, summary(samples), 200 / (statistics.median(samples) / 1000)),
                  flush=True)

        def commands():
            command = b'WRITE SYS$OUTPUT F$FAO("!AS!AS","PERF_","PASS")'
            for length in (64, 96, 160):
                samples = []
                for _ in range(3):
                    drain(channel, 0.3)
                    line = command + b" " * (length - len(command) - 1) + b"\r"
                    dt, _ = timed_until(channel, line, b"PERF_PASS", timeout=60)
                    samples.append(dt * 1000)
                print("PERF %s command%d %s" % (label, length, summary(samples)),
                      flush=True)

        def bulk():
            drain(channel, 0.5)
            dt, got = timed_until(channel, b"DIRECTORY SYS$LIBRARY:*.*;*\r",
                                  b"Total of", timeout=240)
            print("PERF %s bulk %d bytes in %.2f s = %.0f bytes/s" %
                  (label, got, dt, got / dt), flush=True)

        for name, func in (("echo", echo), ("paste200", paste),
                           ("commands", commands), ("bulk", bulk)):
            if not phase(label, name, func):
                try:
                    channel.sendall(b"\x03\x15")
                    drain(channel, 1.0)
                except Exception:
                    break

        try:
            channel.sendall(b"LOGOUT\r")
            end = time.monotonic() + 30
            while not channel.closed and time.monotonic() < end:
                if channel.recv_ready():
                    channel.recv(4096)
                else:
                    time.sleep(0.05)
        except Exception as exc:
            print("PERF %s logout FAILED: %r" % (label, exc), flush=True)
        print("ANON PERF DONE %s" % label, flush=True)
    finally:
        transport.close()


if __name__ == "__main__":
    main()
