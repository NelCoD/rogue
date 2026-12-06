"""Build the embedded IPv4 ranges from a reviewed DB-IP Lite CSV, offline."""
import csv
import hashlib
import ipaddress
from pathlib import Path
import struct
import sys

SOURCE_SHA256 = '939069c666b51088e3dcc5d5859cf553bd3066d6ef425c1fa36b96abb14eaa62'


def generate(source):
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != SOURCE_SHA256:
        raise ValueError('Unexpected DB-IP Lite snapshot')
    ranges = []
    for first, last, country in csv.reader(data.decode('ascii').splitlines()):
        if country != 'RU':
            continue
        start, end = ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)
        if start > end or not start.is_global or not end.is_global or end.is_multicast:
            raise ValueError((start, end))
        if ranges and int(start) <= ranges[-1][1]:
            raise ValueError('Unsorted or overlapping country ranges')
        if ranges and int(start) == ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], int(end))
        else:
            ranges.append((int(start), int(end)))
    output = b''.join(struct.pack('>II', a, b) for a, b in ranges)
    Path(__file__).with_name('ru-v4.bin').write_bytes(output)
    print(len(ranges), 'ranges, SHA-256:', hashlib.sha256(output).hexdigest())


if __name__ == '__main__':
    generate(Path(sys.argv[1]))
