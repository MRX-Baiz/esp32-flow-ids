#!/usr/bin/env python3
"""Send known test traffic from the Mac to the TTGO, one test per board window.

Run:  python3 parity_traffic.py <board-ip>
For each test: a sync packet (UDP port 9999) restarts the board's 5-s windows; wait 1 s;
run the test (always under 3.5 s); wait until 6 s after the sync. So each test sits alone
inside the board's window 0, and the Mac capture can be cut on the same sync packets.
6 tests x 3 repeats = 18 windows, about 2 minutes. Only talks to the board's own IP.
"""
import socket
import subprocess
import sys
import time

IP = sys.argv[1]
REPEATS = 3


def sync(name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(name.encode(), (IP, 9999))
    s.close()
    return time.time()


def ping():          # ICMP echo, 10 requests
    subprocess.run(["ping", "-c", "10", "-i", "0.2", "-q", IP], stdout=subprocess.DEVNULL)


def udp_echo():      # UDP to the board's echo port, 10 sizes, board answers each
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.2)
    for k in range(10):
        s.sendto(b"x" * (10 + 10 * k), (IP, 5683))
        try:
            s.recvfrom(512)
        except socket.timeout:
            pass
        time.sleep(0.05)
    s.close()


def udp_closed():    # UDP to a closed port (board may answer with ICMP "port unreachable")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(10):
        s.sendto(b"hello", (IP, 7777))
        time.sleep(0.1)
    s.close()


def tcp_closed():    # TCP knock on a closed port: SYN, then the board's RST
    s = socket.socket()
    s.settimeout(1)
    s.connect_ex((IP, 23))
    s.close()


def http():          # full TCP session with data: handshake, GET, reply, FIN
    s = socket.create_connection((IP, 80), timeout=2)
    s.sendall(b"GET / HTTP/1.0\r\nHost: ttgo\r\n\r\n")
    while s.recv(512):
        pass
    s.close()


def udp_burst():     # 200 UDP packets to the echo port, as fast as possible
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(200):
        s.sendto(b"b" * 32, (IP, 5683))
    time.sleep(0.5)
    s.close()


TESTS = [("ping", ping), ("udp_echo", udp_echo), ("udp_closed", udp_closed),
         ("tcp_closed", tcp_closed), ("http", http), ("udp_burst", udp_burst)]

print("test traffic to", IP, "| start", time.strftime("%H:%M:%S"))
n = 0
for r in range(REPEATS):
    for name, fn in TESTS:
        n += 1
        t0 = sync(f"{n}-{name}")
        time.sleep(1)
        try:
            fn()
            status = "ok"
        except Exception as e:
            status = f"error: {e}"
        print(f"{n:2d} {name:<11} repeat {r + 1}: {time.time() - t0:.1f} s, {status}")
        time.sleep(max(0, 6 - (time.time() - t0)))
print("done", time.strftime("%H:%M:%S"))
