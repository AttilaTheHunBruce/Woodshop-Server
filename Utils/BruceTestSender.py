#!/usr/bin/env python3
"""
BruceTestSender.py  -  OTOW WoodShop Kiosk Message Test Sender
===============================================================
Simulates kiosk login/logout TCP messages so Bruce Raymond can
test his Machine Access server receiver without the live kiosk.

USAGE:
  python BruceTestSender.py <server_ip> [port]
  python BruceTestSender.py 192.168.0.5          # send to MA Pi4
  python BruceTestSender.py 127.0.0.1            # test locally

MESSAGE FORMAT (52 bytes, big-endian multi-byte fields):
  Offset  Size  Type               Field
  ------  ----  -----------------  ----------------------------
    0      1    uint8              messageType  0=login  1=logout
    1     15    ASCII, no term.    timestamp    "YYYYMMDD HHMMSS",
                                                 kiosk's LOCAL time
                                                 (US Eastern, follows DST)
   16      4    uint32 big-endian  memberID
   20     16    ASCII null-padded  firstName
   36     16    ASCII null-padded  lastName
   --     --
   52 bytes total

Per KioskMA_MessageSpec_v2.docx (Lee Robertshaw + Bruce Raymond, revised
November 30, 2026). Supersedes the original 45-byte binary-timestamp
spec of August 19, 2026 -- the kiosk has actually sent this 52-byte
ASCII-timestamp format since Aug 2026.
"""

import socket
import struct
import time
import sys

# ── Configuration ─────────────────────────────────────────────────────────────
MA_HOST = sys.argv[1] if len(sys.argv) > 1 else '192.168.0.5'
MA_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 45432

MSG_LOGIN  = 0
MSG_LOGOUT = 1


# =============================================================================
# MESSAGE PACKING
# =============================================================================

def pack_msg(msg_type, member_id, firstname, lastname):
    """
    Pack a 52-byte kiosk message.

    msg_type  : 0=login  1=logout
    member_id : integer  e.g. 403
    firstname : string   e.g. 'Ray'    (truncated/padded to 16 bytes)
    lastname  : string   e.g. 'Baker'  (truncated/padded to 16 bytes)
    """
    ts_str = time.strftime("%Y%m%d %H%M%S")   # kiosk's own local time, 15 chars, no terminator
    assert len(ts_str) == 15, f"timestamp length error: {len(ts_str)} != 15"

    buf  = struct.pack('B', msg_type)          # 1 byte   uint8
    buf += ts_str.encode('ascii')              # 15 bytes ASCII "YYYYMMDD HHMMSS"
    buf += struct.pack('>I', member_id)        # 4 bytes  uint32 big-endian

    fname = firstname.encode('ascii')[:16].ljust(16, b'\x00')  # 16 bytes
    lname = lastname.encode('ascii')[:16].ljust(16, b'\x00')   # 16 bytes
    buf  += fname
    buf  += lname

    assert len(buf) == 52, f"Message size error: {len(buf)} != 52"
    return buf, ts_str


def send_msg(msg_type, member_id, firstname, lastname):
    """Send one 52-byte message and print result."""
    label = 'LOGIN ' if msg_type == MSG_LOGIN else 'LOGOUT'
    buf, ts_str = pack_msg(msg_type, member_id, firstname, lastname)

    print(f'[{label}]  ID={member_id:4d}  {firstname} {lastname}')
    print(f'  Timestamp : "{ts_str}"  (kiosk local time)')
    print(f'  Hex dump  : {buf.hex().upper()}')
    print(f'  Annotated : type={buf[0]:02X} | ts={buf[1:16].hex().upper()} | '
          f'id={buf[16:20].hex().upper()} | '
          f'fn={buf[20:36].rstrip(b"\\x00").hex().upper()} | '
          f'ln={buf[36:52].rstrip(b"\\x00").hex().upper()}')

    try:
        with socket.create_connection((MA_HOST, MA_PORT), timeout=5) as s:
            s.sendall(buf)
        print(f'  Result    : SENT OK ({len(buf)} bytes -> {MA_HOST}:{MA_PORT})')
    except ConnectionRefusedError:
        print(f'  Result    : CONNECTION REFUSED — is the MA server listening on {MA_HOST}:{MA_PORT}?')
    except socket.timeout:
        print(f'  Result    : TIMEOUT — no response from {MA_HOST}:{MA_PORT}')
    except Exception as e:
        print(f'  Result    : ERROR — {e}')
    print()


# =============================================================================
# TEST SEQUENCE
# =============================================================================

def main():
    print()
    print('=' * 62)
    print('  OTOW WoodShop  -  Kiosk Message Test Sender')
    print(f'  Target: {MA_HOST}:{MA_PORT}')
    print('  Message size: 52 bytes  |  ASCII local-time timestamp, big-endian memberID')
    print('=' * 62)
    print()

    # ── Test 1: Ray Baker login (replacement card member)
    send_msg(MSG_LOGIN,  403,  'Ray',    'Baker')
    time.sleep(1)

    # ── Test 2: Thomas Chambers login (new member)
    send_msg(MSG_LOGIN,  497,  'Thomas', 'Chambers')
    time.sleep(1)

    # ── Test 3: Bruce Raymond login (developer test card, ID 9999)
    send_msg(MSG_LOGIN,  9999, 'Bruce',  'Raymond')
    time.sleep(1)

    # ── Test 4: Ray Baker logout
    send_msg(MSG_LOGOUT, 403,  'Ray',    'Baker')
    time.sleep(1)

    # ── Test 5: Thomas Chambers logout
    send_msg(MSG_LOGOUT, 497,  'Thomas', 'Chambers')
    time.sleep(1)

    # ── Test 6: Long name (tests 16-byte truncation)
    send_msg(MSG_LOGIN,  100,  'Christopher', 'Wojciechowski')
    time.sleep(1)

    # ── Test 7: Long name logout
    send_msg(MSG_LOGOUT, 100,  'Christopher', 'Wojciechowski')
    time.sleep(1)

    # ── Test 8: Bruce Raymond logout
    send_msg(MSG_LOGOUT, 9999, 'Bruce',  'Raymond')

    print('=' * 62)
    print('  Test sequence complete.')
    print('  8 messages sent: 4 logins + 4 logouts')
    print('  Check MA server log to confirm all received and parsed correctly.')
    print('=' * 62)
    print()


if __name__ == '__main__':
    main()
