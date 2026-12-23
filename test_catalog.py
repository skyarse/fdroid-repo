import hashlib
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import catalog

APP = "io.github.skyarse.planlet"
APK_SHA = "a" * 64
SUM_SHA = "b" * 64


def make_release(tag="v5.3.2", apk_sha=APK_SHA, sum_sha=SUM_SHA, draft=False, prerelease=False):
    ver = tag[1:]
    apk_name = f"Planlet-{ver}-android.apk"
    base = f"https://github.com/skyarse/Planlet/releases/download/{tag}/"
    return {
        "tag_name": tag,
        "draft": draft,
        "prerelease": prerelease,
        "assets": [
            {
                "name": apk_name,
                "browser_download_url": base + apk_name,
                "digest": f"sha256:{apk_sha}",
            },
            {
                "name": "SHA256SUMS",
                "browser_download_url": base + "SHA256SUMS",
                "digest": f"sha256:{sum_sha}",
            },
        ],
    }


def make_synthetic_v2_apk(path: Path, cert_der: bytes):
    # Create valid minimal ZIP first
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"dummy")
    raw = path.read_bytes()
    eocd = raw.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", raw, eocd + 16)[0]
    before_cd = raw[:cd_offset]
    cd_and_eocd = bytearray(raw[cd_offset:])

    # Build APK Signing Block v2 carrying cert_der
    digests = struct.pack("<I", 0)
    cert_item = struct.pack("<I", len(cert_der)) + cert_der
    certs = struct.pack("<I", len(cert_item)) + cert_item
    signed_data = digests + certs
    signer = struct.pack("<I", len(signed_data)) + signed_data
    signers = struct.pack("<I", len(signer)) + signer
    v2_val = struct.pack("<I", len(signers)) + signers
    pair = struct.pack("<QI", 4 + len(v2_val), catalog.APK_SIG_V2_ID) + v2_val
    block_size = len(pair) + 8 + 16
    sig_block = struct.pack("<Q", block_size) + pair + struct.pack("<Q", block_size) + b"APK Sig Block 42"

    new_cd_offset = cd_offset + len(sig_block)
    eocd_rel = eocd - cd_offset
    struct.pack_into("<I", cd_and_eocd, eocd_rel + 16, new_cd_offset)
    path.write_bytes(before_cd + sig_block + bytes(cd_and_eocd))


class CatalogTests(unittest.TestCase):
    def test_resolve_accepts_stable_release(self):
        result = catalog.resolve(APP, make_release())
        self.assertEqual(result, {"tag": "v5.3.2", "apk": APK_SHA, "checksums": SUM_SHA})

    def test_resolve_rejects_prerelease_and_bad_url(self):
        with self.assertRaises(ValueError):
            catalog.resolve(APP, make_release(prerelease=True))
        bad = make_release()
        bad["assets"][0]["browser_download_url"] = "https://evil.example/a.apk"
        with self.assertRaises(ValueError):
            catalog.resolve(APP, bad)

    def test_compare_blocks_drop_rollback_and_silent_replace(self):
        prev = {APP: {"tag": "v5.3.2", "apk": APK_SHA, "checksums": SUM_SHA}}
        catalog.compare(prev, prev)
        catalog.compare(prev, {APP: {"tag": "v5.3.3", "apk": "c" * 64, "checksums": SUM_SHA}})
        with self.assertRaises(ValueError):
            catalog.compare(prev, {})
        with self.assertRaises(ValueError):
            catalog.compare(prev, {APP: {"tag": "v5.3.1", "apk": APK_SHA, "checksums": SUM_SHA}})
        with self.assertRaises(ValueError):
            catalog.compare(prev, {APP: {"tag": "v5.3.2", "apk": "c" * 64, "checksums": SUM_SHA}})

    def test_cert_fingerprint_matches_committed_cert(self):
        fpr = catalog.cert_fingerprint()
        self.assertEqual(len(fpr), 64)
        self.assertEqual(len(catalog.format_fingerprint(fpr).split()), 16)

    def test_extract_apk_signers_v2(self):
        fake_cert = b"synthetic-x509-der-certificate-bytes"
        expected = hashlib.sha256(fake_cert).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "sample.apk"
            make_synthetic_v2_apk(apk, fake_cert)
            self.assertEqual(catalog.extract_apk_signers_sha256(apk), {expected})

    def test_safe_extract_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "evil.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("../escape.txt", b"nope")
            with self.assertRaises(ValueError):
                catalog.safe_extract_apk(apk, Path(tmp) / "out")


if __name__ == "__main__":
    unittest.main()
