#!/usr/bin/env python3
"""Saves everything the TTGO prints to board_log_<date>.txt in this folder. Each line starts with the Mac's
clock (Unix seconds, same clock as attack_log_*.csv). Standard library only. Close the Arduino Serial
Monitor (and better, the Arduino IDE) first: only one program can read the port. Stop with Ctrl+C."""
import glob, os, select, sys, termios, time
os.chdir(os.path.dirname(os.path.abspath(__file__)))
ports = [p for pat in ('usbserial*', 'wchusbserial*', 'SLAB_USBtoUART*', 'usbmodem*') for p in glob.glob('/dev/cu.' + pat)]
if not ports:
    sys.exit('Board not found: is the USB cable in?')
port = ports[0]
try:
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
except OSError as e:
    sys.exit(f'Cannot open {port}: {e}\n-> close the Arduino Serial Monitor / Arduino IDE and try again.')
a = termios.tcgetattr(fd)
a[0] = 0                                                    # iflag: raw
a[1] = 0                                                    # oflag: raw
a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL        # 8N1, ignore modem lines
a[3] = 0                                                    # lflag: raw
BAUD = int(sys.argv[1]) if len(sys.argv) > 1 else 115200      # serial speed of the sketch
a[4] = a[5] = {115200: termios.B115200, 230400: termios.B230400}[BAUD]
a[6][termios.VMIN], a[6][termios.VTIME] = 0, 0
termios.tcsetattr(fd, termios.TCSANOW, a)
name = time.strftime('board_log_%Y-%m-%d_%H%M.txt')
print(f'reading {port} at {BAUD} -> saving to {name}   (stop with Ctrl+C)', flush=True)
out = open(name, 'w')
buf, lines, last = b'', 0, time.time()
try:
    while True:
        r, _, _ = select.select([fd], [], [], 1.0)
        if r:
            data = os.read(fd, 4096)
            buf += data
            while b'\n' in buf:
                line, buf = buf.split(b'\n', 1)
                text = line.decode('utf-8', 'replace').rstrip('\r')
                out.write(f'{time.time():.3f} {text}\n'); out.flush()
                print(text, flush=True)
                lines += 1; last = time.time()
        elif time.time() - last > 15:
            print(f'(nothing from the board for {time.time() - last:.0f} s; {lines} lines saved so far)', flush=True)
            last = time.time()
except KeyboardInterrupt:
    pass
out.close()
print(f'\nstopped: {lines} lines saved in {name}')
