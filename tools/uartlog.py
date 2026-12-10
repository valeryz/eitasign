#!/usr/bin/env python3
"""uartlog.py — read the board's log over UART2. No dependencies.

    python3 tools/uartlog.py                  # autodetect, print everything
    python3 tools/uartlog.py --only eita      # just this app's lines
    python3 tools/uartlog.py --save run.log   # and keep a copy

Why not tio: the log has stalled mid-session and resumed only on reconnect.
That is what a serial port does when the driver is waiting on the modem
control lines — carrier or CTS — rather than anything the board did. This
opens the port with **CLOCAL set and every form of flow control disabled**,
so the kernel ignores those lines entirely and the board is never asked to
stop transmitting.

A log that stops is worse than no log: it looks exactly like the board hung.

macOS will not accept 1,000,000 baud through `stty` or the standard termios
speed constants, so the rate is set with the `IOSSIOSPEED` ioctl — which is
what pyserial does internally, done here directly to avoid the dependency.

Wiring, from the e-paper notes: the adapter's RX on pin 15 (PB14, the Dabao's
TX), GND on pin 13. **3.3 V only** — a 5 V adapter damages the chip.
"""

import argparse
import array
import fcntl
import glob
import os
import sys
import termios
import time

BAUD = 1_000_000
# <IOKit/serial/ioss.h>: _IOW('T', 2, speed_t)
IOSSIOSPEED = 0x80045402


def find_port():
    """The USB-serial adapter.

    Deliberately not `usbmodem*`: that is the board's own USB CDC interface,
    which is a different thing from the UART the log goes to, and connecting
    to it would show nothing while looking like it had worked.
    """
    ports = sorted(glob.glob("/dev/cu.usbserial*")) + sorted(glob.glob("/dev/ttyUSB*"))
    return ports[0] if ports else None


def open_raw(port, baud):
    """Open for reading, 8N1, raw, no flow control, modem lines ignored."""
    fd = os.open(port, os.O_RDONLY | os.O_NOCTTY)
    try:
        a = termios.tcgetattr(fd)
        iflag, oflag, cflag, lflag, ispeed, ospeed, cc = a

        # No software flow control, and no newline mangling.
        iflag &= ~(termios.IXON | termios.IXOFF | termios.IXANY)
        iflag &= ~(termios.ICRNL | termios.INLCR | termios.IGNCR | termios.BRKINT)
        oflag &= ~termios.OPOST

        # CLOCAL is the one that matters here: ignore modem control lines, so
        # a deasserted CTS or absent carrier cannot stall the port. CREAD
        # enables the receiver; 8 bits, no parity, one stop bit.
        cflag |= termios.CLOCAL | termios.CREAD | termios.CS8
        cflag &= ~(termios.PARENB | termios.CSTOPB | termios.CSIZE)
        cflag |= termios.CS8
        if hasattr(termios, "CRTSCTS"):
            cflag &= ~termios.CRTSCTS

        # Raw: no line discipline, no echo, no signal characters.
        lflag &= ~(termios.ICANON | termios.ECHO | termios.ECHOE | termios.ISIG)

        cc = list(cc)
        cc[termios.VMIN] = 0
        cc[termios.VTIME] = 1          # 0.1 s read timeout

        # A STANDARD speed here, not the one we want. Whenever something else
        # has the port at 1,000,000 -- tio, or an earlier run of this -- that
        # is the rate tcgetattr hands back, and passing it to tcsetattr fails
        # with EINVAL. Writing a speed termios accepts keeps that from turning
        # into a crash; the real rate is set by the ioctl below, which is the
        # only way macOS takes a non-standard one.
        ispeed = ospeed = termios.B9600
        termios.tcsetattr(fd, termios.TCSANOW, [iflag, oflag, cflag, lflag,
                                                ispeed, ospeed, cc])
        # The non-standard rate, after tcsetattr: a later tcsetattr would
        # overwrite it.
        fcntl.ioctl(fd, IOSSIOSPEED, array.array("i", [baud]), True)
        return fd
    except Exception:
        os.close(fd)
        raise


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("port", nargs="?", help="serial device (default: autodetect)")
    ap.add_argument("--baud", type=int, default=BAUD)
    ap.add_argument("--only", help="print only lines containing this")
    ap.add_argument("--save", help="also append to this file")
    args = ap.parse_args()

    out = open(args.save, "a", buffering=1) if args.save else None

    while True:
        port = args.port or find_port()
        if not port:
            print("--- waiting for a USB-serial adapter ---", file=sys.stderr)
            time.sleep(1)
            continue
        try:
            fd = open_raw(port, args.baud)
        except (OSError, termios.error) as e:
            print(f"--- {port}: {e}; retrying ---", file=sys.stderr)
            time.sleep(1)
            continue

        print(f"--- {port} at {args.baud} baud, CLOCAL, no flow control ---",
              file=sys.stderr)
        buf = bytearray()
        try:
            while True:
                chunk = os.read(fd, 4096)
                if not chunk:
                    continue
                buf.extend(chunk)
                while b"\n" in buf:
                    line, _, rest = buf.partition(b"\n")
                    buf = bytearray(rest)
                    text = line.decode("utf-8", "replace").rstrip("\r")
                    if args.only and args.only not in text:
                        continue
                    print(text, flush=True)
                    if out:
                        out.write(text + "\n")
        except OSError as e:
            # Usually the board being re-flashed. Reconnect rather than exit.
            print(f"--- {e}; reconnecting ---", file=sys.stderr)
        except KeyboardInterrupt:
            os.close(fd)
            return
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        time.sleep(0.5)


if __name__ == "__main__":
    main()
