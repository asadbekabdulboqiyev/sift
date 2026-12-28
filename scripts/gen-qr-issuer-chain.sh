#!/usr/bin/env bash
#
# gen-qr-issuer-chain.sh — regenerate the one QR fixture that needs more than
# version 10.
#
# The in-repo QR encoders (internal/sealqr and the dashboard library) stop at
# version 10, whose 268-byte byte-mode capacity cannot hold a signed issuer
# statement. The browser smoke still has to prove the portal decodes a real
# large code, so this fixture is generated once with python-qrcode and committed
# (a PNG, decoded by jsQR in the smoke, which also asserts the payload matches
# issuer-chain-fresh.json byte for byte).
#
# Requires: python3 -m pip install qrcode
# Usage:    bash scripts/gen-qr-issuer-chain.sh

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

PYTHONPATH="${PYTHONPATH:-}" python3 - <<'PY'
import struct
import zlib

import qrcode

payload = open('web/trust-portal/sample/certificates/issuer-chain-fresh.json').read()
qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=1, border=0)
qr.add_data(payload)
qr.make(fit=True)

matrix = qr.modules
size = len(matrix)
border, scale = 4, 4
n = (size + 2 * border) * scale

# A minimal 8-bit grayscale PNG: no Pillow, so the fixture is reproducible from
# python-qrcode alone.
rows = []
for y in range(n):
    row = bytearray([0])  # filter type 0 (None)
    for x in range(n):
        r, c = y // scale - border, x // scale - border
        dark = 0 <= r < size and 0 <= c < size and matrix[r][c]
        row.append(0 if dark else 255)
    rows.append(bytes(row))


def chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xFFFFFFFF)


png = (
    b'\x89PNG\r\n\x1a\n'
    + chunk(b'IHDR', struct.pack('>IIBBBBB', n, n, 8, 0, 0, 0, 0))
    + chunk(b'IDAT', zlib.compress(b''.join(rows), 9))
    + chunk(b'IEND', b'')
)
path = 'web/trust-portal/sample/certificates/qr-issuer-chain.png'
open(path, 'wb').write(png)
print(f'wrote {path} (version {qr.version}, {n}x{n}, {len(png)} bytes)')
PY
