logout = False

"""
BruceTestSender_esp32.py - MicroPython (ESP32-C3) port of BruceTestSender.py
OTOW WoodShop Kiosk Message Test Sender

Run in Thonny with the ESP32-C3 interpreter. Edit WIFI_* below first.

MESSAGE FORMAT (52 bytes, big-endian multi-byte fields):
  0      1  uint8              messageType  0=login  1=logout
  1     15  ASCII, no term.    timestamp    "YYYYMMDD HHMMSS", kiosk's
                                             LOCAL time (US Eastern)
  16     4  uint32 big-endian  memberID
  20    16  ASCII null-padded  firstName
  36    16  ASCII null-padded  lastName

Per KioskMA_MessageSpec_v2.docx (revised November 30, 2026). Supersedes
the original 45-byte binary-epoch-timestamp format.

Differences from the CPython version (MicroPython lacks these):
  - bytes.ljust            -> manual null padding
  - socket.create_connection -> getaddrinfo + connect
  - time.strftime          -> manual formatting (see local_timestamp_str())
  - needs WiFi + NTP (UTC) before sending, then a fixed UTC_OFFSET_HOURS is
    applied to approximate the kiosk's US Eastern local time -- this test
    tool does NOT auto-detect daylight saving, unlike the real kiosk
    (ma_client.c uses localtime()); set UTC_OFFSET_HOURS to -4 while DST
    is in effect (second Sun in Mar - first Sun in Nov), -5 otherwise
"""

import network
import socket
import struct
import time
import ntptime
import binascii

# ---------------- CONFIG ----------------
WIFI_SSID = "woodshop"
WIFI_PASSWORD = "woodshop"
MA_HOST = "192.168.0.5"
MA_PORT = 45432
UTC_OFFSET_HOURS = -5   # US Eastern Standard Time; -4 during daylight saving
# ----------------------------------------

MSG_LOGIN = 0
MSG_LOGOUT = 1


def connect_wifi(timeout_s=15):
    wlan = network.WLAN(network.STA_IF)
    wlan.active(True)
    if not wlan.isconnected():
        print("Connecting to", WIFI_SSID, "...")
        wlan.connect(WIFI_SSID, WIFI_PASSWORD)
        t0 = time.ticks_ms()
        while not wlan.isconnected():
            if time.ticks_diff(time.ticks_ms(), t0) > timeout_s * 1000:
                print("WiFi connect timed out")
                return False
            time.sleep_ms(200)
    print("WiFi:", wlan.ifconfig())
    return True


def sync_time():
    try:
        ntptime.settime()  # sets RTC to UTC
        print("NTP synced (UTC):", time.gmtime())
        return True
    except Exception as e:
        print("NTP sync failed:", e)
        return False


def local_timestamp_str():
    """
    "YYYYMMDD HHMMSS" (15 chars, no terminator) approximating the kiosk's
    local Eastern time: NTP-synced UTC (time.time(), whatever epoch this
    port uses) shifted by UTC_OFFSET_HOURS and broken into fields with
    gmtime() -- gmtime() just decodes a seconds count into calendar fields,
    so offsetting first and decoding with it gives local fields without
    needing to know or convert the port's epoch base.
    """
    tm = time.gmtime(int(time.time()) + UTC_OFFSET_HOURS * 3600)
    return "{:04d}{:02d}{:02d} {:02d}{:02d}{:02d}".format(
        tm[0], tm[1], tm[2], tm[3], tm[4], tm[5])


def _pad16(s):
    b = s.encode("ascii")[:16]
    return b + b"\x00" * (16 - len(b))


def _hex(b):
    return binascii.hexlify(b).decode().upper()


def pack_msg(msg_type, member_id, firstname, lastname):
    ts_str = local_timestamp_str()                 # 15 ASCII chars, no terminator
    buf = struct.pack(">B", msg_type)
    buf += ts_str.encode("ascii")                   # 15 bytes
    buf += struct.pack(">I", member_id)             # 4 bytes big-endian
    buf += _pad16(firstname)
    buf += _pad16(lastname)
    assert len(buf) == 52, "Message size error: {} != 52".format(len(buf))
    return buf, ts_str


def send_msg(msg_type, member_id, firstname, lastname):
    label = "LOGIN " if msg_type == MSG_LOGIN else "LOGOUT"
    buf, ts_str = pack_msg(msg_type, member_id, firstname, lastname)

    print("[{}]  ID={:4d}  {} {}".format(label, member_id, firstname, lastname))
    print("  Timestamp : \"{}\"".format(ts_str))
    print("  Hex dump  : {}".format(_hex(buf)))

    s = None
    try:
        addr = socket.getaddrinfo(MA_HOST, MA_PORT)[0][-1]
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(addr)
        s.send(buf)
        print("  Result    : SENT OK ({} bytes -> {}:{})".format(len(buf), MA_HOST, MA_PORT))
    except OSError as e:
        print("  Result    : ERROR - {} (is the MA server listening on {}:{}?)".format(e, MA_HOST, MA_PORT))
    except Exception as e:
        print("  Result    : ERROR - {}".format(e))
    finally:
        if s:
            s.close()
    print()


def main():
    if not connect_wifi():
        return
    sync_time()

    print()
    print("=" * 62)
    print("  OTOW WoodShop  -  Kiosk Message Test Sender (ESP32)")
    print("  Target: {}:{}".format(MA_HOST, MA_PORT))
    print("=" * 62)
    print()

    send_msg(MSG_LOGIN, 1403, "Ray", "Baker")
    time.sleep(1)
    send_msg(MSG_LOGIN, 1497, "Thomas", "Chambers")
    time.sleep(1)
    send_msg(MSG_LOGIN, 9999, "Bruce", "Raymond")
    time.sleep(1)

    if( logout ):
        send_msg(MSG_LOGOUT, 1403, "Ray", "Baker")
        time.sleep(1)
        send_msg(MSG_LOGOUT, 1497, "Thomas", "Chambers")
        time.sleep(1)
    send_msg(MSG_LOGIN, 100, "Christopher", "Wojciechowski")  # 16-byte truncation
    time.sleep(1)
    if( logout ):
        send_msg(MSG_LOGOUT, 1100, "Christopher", "Wojciechowski")
        time.sleep(1)
        send_msg(MSG_LOGOUT, 9999, "Bruce", "Raymond")

    print("Test sequence complete: 8 messages (4 login + 4 logout).")


main()
