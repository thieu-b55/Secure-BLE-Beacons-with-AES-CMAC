#!/usr/bin/env python3
"""Genereert AES-128-sleutels voor de beacons en de ontvanger.

Gebruik:  python3 sleutels.py        (5 sleutels)
          python3 sleutels.py 3      (3 sleutels)
"""
import secrets
import sys

MAX_BEACONS = 5
MAC_VOORBEELD = "aa:bb:cc:dd:ee:{:02x}"   # vervang later door de echte MAC-adressen


def hexlijst(data):
    return ", ".join("0x%02X" % b for b in data)


def main():
    aantal = int(sys.argv[1]) if len(sys.argv) > 1 else MAX_BEACONS
    if not 1 <= aantal <= MAX_BEACONS:
        sys.exit("Aantal moet tussen 1 en %d liggen" % MAX_BEACONS)

    sleutels = [secrets.token_bytes(16) for _ in range(aantal)]

    print("=" * 72)
    print("DEEL 1 - BEACONS: plak per beacon dit blok bovenin main.cpp")
    print("=" * 72)
    for i, k in enumerate(sleutels):
        print("\n// ---- Beacon %d ----" % i)
        print("#define BEACON_ID %d" % i)
        print("const uint8_t AES_KEY[16] = {")
        print("  " + hexlijst(k))
        print("};")

    print("\n" + "=" * 72)
    print("DEEL 2 - ONTVANGER: vervang de tabel beacons[] in main.cpp")
    print("=" * 72)
    print("\nBeacon beacons[] = {")
    for i, k in enumerate(sleutels):
        mac = MAC_VOORBEELD.format(i + 1)
        print('  {"%s", %d,' % (mac, i))
        print("   {" + hexlijst(k) + "}, 0, 0, 0},")
    print("};")

    print("\nBewaar deze uitvoer veilig: wie de sleutels heeft, kan pakketten namaken.")


if __name__ == "__main__":
    main()
