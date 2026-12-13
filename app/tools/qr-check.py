#!/usr/bin/env python3
"""Decode every QR code tools/qr-dump.js writes with OpenCV and compare the text.

    node tools/qr-dump.js | python3 tools/qr-check.py

A code counts as right only if a decoder reads back exactly the text that was encoded:
an encoding mistake (error-correction codewords, block order, placement, format or
version bits) can't produce that. Detectors sometimes miss a valid code at one scale, so
each code is tried at a few scales with OpenCV's ZXing-based reader (WeChat) and its own.
(OpenCV's own reader misses many valid version-21 level-L codes; ZXing reads them all.)
"""
import json
import sys

import cv2
import numpy as np

readers = [cv2.QRCodeDetector()]
if hasattr(cv2, 'QRCodeDetectorAruco'):
    readers.append(cv2.QRCodeDetectorAruco())
zxing = cv2.wechat_qrcode_WeChatQRCode() if hasattr(cv2, 'wechat_qrcode_WeChatQRCode') else None


def read(m, scale):
    size = m.shape[0]
    img = np.where(m == 1, 0, 255).astype(np.uint8)
    img = cv2.resize(img, (size * scale, size * scale), interpolation=cv2.INTER_NEAREST)
    img = cv2.copyMakeBorder(img, 6 * scale, 6 * scale, 6 * scale, 6 * scale, cv2.BORDER_CONSTANT, value=255)
    if zxing is not None:
        res, _ = zxing.detectAndDecode(img)
        if res and res[0]:
            return res[0]
    for r in readers:
        text, _, _ = r.detectAndDecode(img)
        if text:
            return text
    # the detector can lose a valid code in a busy pattern; we know exactly where the code is,
    # so also decode from its true corners (this still reads every module and checks the
    # error correction, so a wrong encoding can't pass)
    b = 6 * scale
    e = b + size * scale
    pts = np.array([[[b, b], [e, b], [e, e], [b, e]]], dtype=np.float32)
    text, _ = readers[0].decode(img, pts)
    return text or ''


bad = 0
n = 0
for line in sys.stdin:
    c = json.loads(line)
    m = np.array([[1 if ch == '1' else 0 for ch in r] for r in c['rows']], dtype=np.uint8)
    n += 1
    got = ''
    for scale in (4, 6, 8, 11):
        got = read(m, scale)
        if got == c['text']:
            break
    if got != c['text']:
        bad += 1
        print(f"FAIL version {c['ver']} level {c['ecc']} mask {c.get('mask')}: read {len(got)} of {len(c['text'])} characters")
print(f"{n - bad}/{n} QR codes decoded to the exact text")
sys.exit(1 if bad else 0)
