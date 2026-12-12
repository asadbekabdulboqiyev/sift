#!/usr/bin/env bash
#
# gen-qr-certificate.sh — regenerate the multi-part QR fixtures for one whole
# certificate.
#
# The in-repo QR encoders stop at version 10 (268 bytes), so a 101 KB
# certificate needs fifty version-30 codes. They are generated once with
# python-qrcode and committed; the browser smoke drops all fifty through the
# portal's file input and asserts the reassembled certificate is VERIFIED.
#
# Requires: python3 -m pip install qrcode
# Usage:    bash scripts/gen-qr-certificate.sh

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

python3 - <<'PY'
import base64
import glob
import hashlib
import os
import struct
import zlib

import qrcode

path = 'web/trust-portal/sample/certificates/genuine.json'
out_dir = os.path.dirname(path)
payload = open(path, 'rb').read()
group = hashlib.sha256(payload).hexdigest()[:8]
chunk = 2048  # base64 + the part prefix fits a version-40-L code
total = (len(payload) + chunk - 1) // chunk

for old in glob.glob(os.path.join(out_dir, 'qr-cert-*.png')):
    os.remove(old)

for i in range(total):
    text = f'#vpmp-part={group}.{i}.{total}.' + base64.urlsafe_b64encode(payload[i * chunk:(i + 1) * chunk]).decode().rstrip('=')
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=1, border=0)
    qr.add_data(text)
    qr.make(fit=True)
    matrix = qr.modules
    size = len(matrix)
    border, scale = 4, 3
    n = (size + 2 * border) * scale
    rows = []
    for y in range(n):
        row = bytearray([0])  # filter type 0 (None)
        for x in range(n):
            r, c = y // scale - border, x // scale - border
            row.append(0 if (0 <= r < size and 0 <= c < size and matrix[r][c]) else 255)
        rows.append(bytes(row))

    def chunk_png(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xFFFFFFFF)

    png = (
        b'\x89PNG\r\n\x1a\n'
        + chunk_png(b'IHDR', struct.pack('>IIBBBBB', n, n, 8, 0, 0, 0, 0))
        + chunk_png(b'IDAT', zlib.compress(b''.join(rows), 9))
        + chunk_png(b'IEND', b'')
    )
    open(os.path.join(out_dir, f'qr-cert-{i:02d}.png'), 'wb').write(png)

print(f'{total} parts for {len(payload)} bytes (group {group}, version {qr.version})')
PY
