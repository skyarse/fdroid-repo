"""Resolve public stable Android APK releases, prepare F-Droid metadata, and verify signed indexes."""
import base64
import hashlib
import html
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile

BASE = "https://skyarse.github.io/fdroid-repo/"
REPO_URL = BASE + "repo"
APPS = json.loads(Path("apps.json").read_text(encoding="utf-8"))
OUT = Path("site")
WORK = Path("work")
FDROID = WORK / "fdroid"
CERT_PATH = Path("repo-signing-cert.pem")
MAX_BYTES = 950_000_000
APK_SIG_V2_ID = 0x7109871A
APK_SIG_V3_ID = 0xF05368C0


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, data=None, cwd=None):
    return subprocess.check_output(args, input=data, cwd=cwd)


def cert_fingerprint(cert_path=CERT_PATH):
    out = run(
        "openssl",
        "x509",
        "-in",
        str(cert_path),
        "-noout",
        "-fingerprint",
        "-sha256",
    ).decode()
    fpr = out.split("=", 1)[1].strip().replace(":", "").upper()
    require(re.fullmatch(r"[0-9A-F]{64}", fpr), "Invalid certificate SHA-256 fingerprint")
    return fpr


def format_fingerprint(fpr):
    return " ".join(fpr[i : i + 4] for i in range(0, len(fpr), 4))


def download(url, limit, digest=None):
    require(url.startswith("https://"), "Only HTTPS URLs are allowed")
    headers = {"User-Agent": "Skyarse-Android-Publisher"}
    token = os.environ.get("GH_TOKEN", "")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=90) as response:
        require(response.url.startswith("https://"), "Insecure redirect")
        data = response.read(limit + 1)
    require(0 < len(data) <= limit, "Unexpected download size")
    if digest:
        require(hashlib.sha256(data).hexdigest() == digest, f"SHA-256 mismatch for {url}")
    return data


def resolve(app, release):
    config = APPS[app]
    tag = release["tag_name"]
    require(not release["draft"] and not release["prerelease"], "Stable releases only")
    require(re.fullmatch(r"v\d+\.\d+\.\d+", tag), "Unexpected release tag")
    name = config["asset"].format(version=tag[1:])
    assets = {asset["name"]: asset for asset in release["assets"]}
    result = {"tag": tag}
    for asset, field in [(name, "apk"), ("SHA256SUMS", "checksums")]:
        require(asset in assets, f"Missing release asset {asset} for {app}")
        expected = f"https://github.com/skyarse/{config['project']}/releases/download/{tag}/{asset}"
        require(assets[asset]["browser_download_url"] == expected, "Unexpected download URL")
        digest = assets[asset].get("digest")
        require(digest and re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "Missing asset digest")
        result[field] = digest[7:]
    return result


def compare(previous, current):
    for app, old in previous.items():
        require(app in current, f"Refusing to drop {app}")
        new = current[app]
        version = lambda item: tuple(map(int, item["tag"][1:].split(".")))
        require(version(new) >= version(old), f"Rollback for {app}")
        if old["tag"] == new["tag"]:
            require(old["apk"] == new["apk"], f"Replaced release for {app}")


def plan():
    require(APPS, "Empty catalog")
    current = {}
    for app, config in APPS.items():
        api = f"https://api.github.com/repos/skyarse/{config['project']}/releases/latest"
        current[app] = resolve(app, json.loads(download(api, 4_000_000)))
    try:
        previous = json.loads(download(BASE + "versions.json", 1_000_000))
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        previous = {}
    compare(previous, current)
    print(json.dumps(current, sort_keys=True, separators=(",", ":")))
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print(f"changed={str(current != previous).lower()}", file=output)


def extract_apk_signers_sha256(apk_path):
    """Extract lowercase SHA-256 signer certificate digests from APK Sig Block v2/v3 or v1 META-INF."""
    signers = set()
    raw = Path(apk_path).read_bytes()
    eocd = raw.rfind(b"PK\x05\x06")
    require(eocd != -1 and eocd + 20 <= len(raw), f"Invalid APK ZIP structure: {apk_path}")
    cd_offset = struct.unpack_from("<I", raw, eocd + 16)[0]
    magic_pos = cd_offset - 16
    if magic_pos >= 8 and raw[magic_pos:cd_offset] == b"APK Sig Block 42":
        block_size = struct.unpack_from("<Q", raw, magic_pos - 8)[0]
        block_start = cd_offset - block_size
        require(block_start >= 8, "Invalid APK Signing Block offset")
        pos = block_start
        end = magic_pos - 8
        while pos + 12 <= end:
            pair_len = struct.unpack_from("<Q", raw, pos)[0]
            pair_id = struct.unpack_from("<I", raw, pos + 8)[0]
            val = raw[pos + 12 : pos + 8 + pair_len]
            pos += 8 + pair_len
            if pair_id in (APK_SIG_V2_ID, APK_SIG_V3_ID):
                signers_len = struct.unpack_from("<I", val, 0)[0]
                s_pos = 4
                s_end = 4 + signers_len
                while s_pos + 4 <= s_end:
                    signer_len = struct.unpack_from("<I", val, s_pos)[0]
                    signer = val[s_pos + 4 : s_pos + 4 + signer_len]
                    s_pos += 4 + signer_len
                    sd_len = struct.unpack_from("<I", signer, 0)[0]
                    sd = signer[4 : 4 + sd_len]
                    digests_len = struct.unpack_from("<I", sd, 0)[0]
                    certs_off = 4 + digests_len
                    certs_len = struct.unpack_from("<I", sd, certs_off)[0]
                    c_pos = certs_off + 4
                    c_end = c_pos + certs_len
                    if c_pos + 4 <= c_end:
                        cert_len = struct.unpack_from("<I", sd, c_pos)[0]
                        cert_der = sd[c_pos + 4 : c_pos + 4 + cert_len]
                        signers.add(hashlib.sha256(cert_der).hexdigest())
    if not signers:
        with zipfile.ZipFile(apk_path) as zf:
            for name in zf.namelist():
                if name.startswith("META-INF/") and name.endswith((".RSA", ".DSA", ".EC")):
                    pem = run("openssl", "pkcs7", "-inform", "DER", "-print_certs", data=zf.read(name))
                    der = run("openssl", "x509", "-outform", "DER", data=pem)
                    signers.add(hashlib.sha256(der).hexdigest())
    require(bool(signers), f"No signing certificate found in {apk_path}")
    return signers


def safe_extract_apk(apk_path, dest):
    dest_root = dest.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(apk_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            mode = (info.external_attr >> 16) & 0o170000
            require(mode != 0o120000, f"Unexpected symlink in APK: {info.filename}")
            target = (dest_root / info.filename).resolve()
            require(target.is_relative_to(dest_root), f"Path traversal in APK: {info.filename}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)


def fetch(app, release):
    config = APPS[app]
    version = release["tag"][1:]
    require(re.fullmatch(r"\d+\.\d+\.\d+", version), "Invalid version")
    name = config["asset"].format(version=version)
    root = f"https://github.com/skyarse/{config['project']}/releases/download/v{version}/"
    sums = download(root + "SHA256SUMS", 262144, release["checksums"]).decode()
    matches = [
        line.split()[0]
        for line in sums.splitlines()
        if len(line.split()) == 2 and line.split()[1] in (name, "*" + name)
    ]
    require(matches == [release["apk"]], f"Invalid checksum file for {app}")
    apk = FDROID / "repo" / name
    apk.parent.mkdir(parents=True, exist_ok=True)
    apk.write_bytes(download(root + name, MAX_BYTES, release["apk"]))
    expected_signer = config["signer_sha256"].lower()
    require(re.fullmatch(r"[0-9a-f]{64}", expected_signer), f"Invalid signer_sha256 for {app}")
    signers = extract_apk_signers_sha256(apk)
    require(signers == {expected_signer}, f"APK signer mismatch for {app}: {sorted(signers)}")
    return apk


def write_metadata(app, config):
    meta_dir = FDROID / "metadata"
    meta_dir.mkdir(parents=True, exist_ok=True)
    project_url = f"https://github.com/skyarse/{config['project']}"
    lines = ["Categories:"]
    for cat in config["categories"]:
        lines.append(f"  - {json.dumps(cat, ensure_ascii=False)}")
    lines.extend([
        f"License: {json.dumps(config['license'], ensure_ascii=False)}",
        'AuthorName: "skyarse"',
        f"WebSite: {json.dumps(project_url, ensure_ascii=False)}",
        f"SourceCode: {json.dumps(project_url, ensure_ascii=False)}",
        f"IssueTracker: {json.dumps(project_url + '/issues', ensure_ascii=False)}",
        f"Name: {json.dumps(config['name'], ensure_ascii=False)}",
        f"Summary: {json.dumps(config['summary'], ensure_ascii=False)}",
        f"Description: {json.dumps(config['description'], ensure_ascii=False)}",
    ])
    (meta_dir / f"{app}.yml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    en_dir = meta_dir / app / "en-US"
    ru_dir = meta_dir / app / "ru-RU"
    (en_dir / "images").mkdir(parents=True, exist_ok=True)
    ru_dir.mkdir(parents=True, exist_ok=True)
    (en_dir / "title.txt").write_text(config["name"] + "\n", encoding="utf-8")
    (en_dir / "short_description.txt").write_text(config["summary"] + "\n", encoding="utf-8")
    (en_dir / "full_description.txt").write_text(config["description"] + "\n", encoding="utf-8")
    (ru_dir / "title.txt").write_text(config["name"] + "\n", encoding="utf-8")
    (ru_dir / "short_description.txt").write_text(
        config.get("summary_ru", config["summary"]) + "\n", encoding="utf-8"
    )
    (ru_dir / "full_description.txt").write_text(
        config.get("description_ru", config["description"]) + "\n", encoding="utf-8"
    )
    svg = Path("icons") / f"{app}.svg"
    if svg.is_file():
        png = run("rsvg-convert", "-w", "512", "-h", "512", str(svg))
        (en_dir / "images" / "icon.png").write_bytes(png)


def prepare(releases):
    require(set(releases) == set(APPS) and releases, "Incomplete release set")
    if WORK.exists():
        shutil.rmtree(WORK)
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir()
    (FDROID / "repo" / "icons").mkdir(parents=True)
    (FDROID / "archive").mkdir(parents=True)
    (WORK / "unpacked").mkdir(parents=True)

    repo_icon = run("rsvg-convert", "-w", "192", "-h", "192", "icon.svg")
    (FDROID / "icon.png").write_bytes(repo_icon)
    (FDROID / "repo" / "icons" / "icon.png").write_bytes(repo_icon)

    for app, release in releases.items():
        apk = fetch(app, release)
        safe_extract_apk(apk, WORK / "unpacked" / app)
        write_metadata(app, APPS[app])
        print(app, release["tag"], release["apk"])

    (WORK / "releases.json").write_text(
        json.dumps(releases, sort_keys=True) + "\n", encoding="utf-8"
    )


def render_site(releases, fpr, cert_path=CERT_PATH):
    uri = f"fdroidrepos://skyarse.github.io/fdroid-repo/repo?fingerprint={fpr}"
    qr_svg = run(
        "qrencode",
        "-t",
        "SVG",
        "-m",
        "2",
        "--foreground=182f2e",
        "--background=ffffff",
        uri,
    )
    (OUT / "qr.svg").write_bytes(qr_svg)
    shutil.copyfile("icon.svg", OUT / "icon.svg")
    shutil.copyfile(cert_path, OUT / "repo-signing-cert.pem")
    (OUT / "versions.json").write_text(
        json.dumps(releases, sort_keys=True) + "\n", encoding="utf-8"
    )
    (OUT / ".nojekyll").write_text("", encoding="utf-8")

    cards = []
    for app, config in APPS.items():
        name = html.escape(config["name"], quote=True)
        tag = html.escape(releases[app]["tag"], quote=True)
        summary = html.escape(config.get("summary_ru", config["summary"]), quote=True)
        project = html.escape(config["project"], quote=True)
        apk_name = html.escape(config["asset"].format(version=releases[app]["tag"][1:]), quote=True)
        svg = Path("icons") / f"{app}.svg"
        if svg.is_file():
            png = run("rsvg-convert", "-w", "128", "-h", "128", str(svg))
            (OUT / f"{app}.png").write_bytes(png)
            icon_href = f"{html.escape(app, quote=True)}.png"
        else:
            icon_href = "icon.svg"
        cards.append(
            f'<article><img alt="" src="{icon_href}"><div>'
            f"<strong>{name}</strong> <small>{tag}</small><p>{summary}</p>"
            f'<div class="links">'
            f'<a href="repo/{apk_name}" download>Скачать APK</a>'
            f'<a href="https://github.com/skyarse/{project}">GitHub ↗</a>'
            f"</div></div></article>"
        )

    page = Path("index.html").read_text(encoding="utf-8")
    page = page.replace("<!-- fdroid-uri -->", html.escape(uri, quote=True))
    page = page.replace("<!-- repo-url -->", html.escape(REPO_URL, quote=True))
    page = page.replace("<!-- fingerprint -->", html.escape(format_fingerprint(fpr), quote=True))
    page = page.replace("<!-- apps -->", "\n".join(cards))
    (OUT / "index.html").write_text(page, encoding="utf-8")


def size_check():
    files = list(OUT.rglob("*"))
    require(not any(f.is_symlink() for f in files), "Unexpected symlink in Pages output")
    total = sum(f.stat().st_size for f in files if f.is_file())
    print(f"Pages size: {total} bytes")
    if total >= 800_000_000:
        print("::warning::GitHub Pages site exceeds 800 MB")
    require(total < MAX_BYTES, "Pages safety limit of 950 MB reached")


def finalize(cert_path=CERT_PATH):
    releases = json.loads((WORK / "releases.json").read_text(encoding="utf-8"))
    target_repo = OUT / "repo"
    if target_repo.exists():
        shutil.rmtree(target_repo)
    shutil.copytree(FDROID / "repo", target_repo, symlinks=False)
    for stray in ("status", "diff"):
        p = target_repo / stray
        if p.exists():
            shutil.rmtree(p)
    fpr = cert_fingerprint(cert_path)
    render_site(releases, fpr, cert_path)
    size_check()


def _parse_jar_headers(text):
    headers = {}
    current = None
    for raw_line in text.replace("\r\n", "\n").splitlines():
        if raw_line.startswith(" ") and current is not None:
            headers[current] += raw_line[1:]
        elif ":" in raw_line:
            k, v = raw_line.split(":", 1)
            current = k.strip()
            headers[current] = v.strip()
        else:
            current = None
    return headers


def _check_digest_headers(headers, suffix, payload_bytes, label):
    checked = False
    for algo, fn in (("SHA-256", hashlib.sha256), ("SHA1", hashlib.sha1), ("SHA-1", hashlib.sha1)):
        key = f"{algo}-Digest{suffix}"
        if key in headers:
            expected = base64.b64encode(fn(payload_bytes).digest()).decode("ascii")
            require(headers[key] == expected, f"{key} mismatch for {label}")
            checked = True
    require(checked, f"No recognized digest header (*-Digest{suffix}) for {label}")


def verify_jar_signature(jar_path, expected_fpr, payload_name, run_jarsigner=False):
    if run_jarsigner:
        out = run("jarsigner", "-verify", "-verbose", str(jar_path)).decode(errors="replace")
        require("jar verified." in out, f"jarsigner verification failed for {jar_path}")
    with zipfile.ZipFile(jar_path) as zf:
        names = set(zf.namelist())
        require("META-INF/MANIFEST.MF" in names, f"Missing MANIFEST.MF in {jar_path}")
        require(payload_name in names, f"Missing {payload_name} in {jar_path}")
        sig_blocks = [
            n for n in sorted(names)
            if n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC"))
        ]
        require(len(sig_blocks) == 1, f"Expected 1 signature block in {jar_path}: {sig_blocks}")
        sig_block = sig_blocks[0]
        sf_name = sig_block.rsplit(".", 1)[0] + ".SF"
        require(sf_name in names, f"Missing {sf_name} in {jar_path}")

        manifest_bytes = zf.read("META-INF/MANIFEST.MF")
        sf_bytes = zf.read(sf_name)
        sig_bytes = zf.read(sig_block)
        payload_bytes = zf.read(payload_name)

    with tempfile.TemporaryDirectory() as tmp:
        sig_file = Path(tmp) / "sig.der"
        sf_file = Path(tmp) / "sig.sf"
        sig_file.write_bytes(sig_bytes)
        sf_file.write_bytes(sf_bytes)
        run(
            "openssl",
            "cms",
            "-verify",
            "-inform",
            "DER",
            "-in",
            str(sig_file),
            "-content",
            str(sf_file),
            "-noverify",
            "-out",
            os.devnull,
        )

    pem = run("openssl", "pkcs7", "-inform", "DER", "-print_certs", data=sig_bytes)
    der = run("openssl", "x509", "-outform", "DER", data=pem)
    actual_fpr = hashlib.sha256(der).hexdigest().upper()
    require(actual_fpr == expected_fpr, f"JAR signer mismatch for {jar_path}: {actual_fpr}")

    sf_main = _parse_jar_headers(re.split(r"\r?\n\r?\n", sf_bytes.decode("utf-8"), maxsplit=1)[0])
    _check_digest_headers(sf_main, "-Manifest", manifest_bytes, f"{jar_path}:MANIFEST.MF")

    sections = re.split(r"\r?\n\r?\n", manifest_bytes.decode("utf-8"))
    payload_section = None
    for sec in sections[1:]:
        hdrs = _parse_jar_headers(sec)
        if hdrs.get("Name") == payload_name:
            payload_section = hdrs
            break
    require(payload_section is not None, f"Missing MANIFEST.MF entry for {payload_name} in {jar_path}")
    _check_digest_headers(payload_section, "", payload_bytes, f"{jar_path}:{payload_name}")


def verify(cert_path=CERT_PATH):
    expected_fpr = cert_fingerprint(cert_path)
    releases = json.loads((OUT / "versions.json").read_text(encoding="utf-8"))
    require(set(releases) == set(APPS), "versions.json app set mismatch")

    repo_dir = OUT / "repo"
    index_v1_jar = repo_dir / "index-v1.jar"
    entry_jar = repo_dir / "entry.jar"
    index_v2 = repo_dir / "index-v2.json"

    require((OUT / ".nojekyll").is_file(), "Missing output file: site/.nojekyll")
    for required in (
        OUT / "index.html",
        OUT / "qr.svg",
        OUT / "icon.svg",
        OUT / "repo-signing-cert.pem",
        index_v1_jar,
        entry_jar,
        index_v2,
    ):
        require(required.is_file() and required.stat().st_size > 0, f"Missing output file: {required}")

    verify_jar_signature(index_v1_jar, expected_fpr, "index-v1.json", run_jarsigner=False)
    verify_jar_signature(entry_jar, expected_fpr, "entry.json", run_jarsigner=True)

    with zipfile.ZipFile(entry_jar) as zf:
        entry = json.loads(zf.read("entry.json"))
    v2_bytes = index_v2.read_bytes()
    v2_sha = hashlib.sha256(v2_bytes).hexdigest()
    require(entry["index"]["sha256"] == v2_sha, "entry.json index-v2.json SHA-256 mismatch")

    v2 = json.loads(v2_bytes)
    require(set(v2["packages"]) == set(APPS), f"Unexpected packages in index-v2: {sorted(v2['packages'])}")
    for app, config in APPS.items():
        release = releases[app]
        expected_ver = release["tag"][1:]
        expected_apk_sha = release["apk"]
        expected_signer = config["signer_sha256"].lower()
        versions = v2["packages"][app]["versions"]
        require(expected_apk_sha in versions, f"Missing APK hash {expected_apk_sha} for {app} in index-v2")
        ver_obj = versions[expected_apk_sha]
        require(ver_obj["file"]["sha256"] == expected_apk_sha, f"APK hash mismatch for {app}")
        require(ver_obj["manifest"]["versionName"] == expected_ver, f"versionName mismatch for {app}")
        v2_signers = [s.lower() for s in ver_obj["manifest"]["signer"]["sha256"]]
        require(v2_signers == [expected_signer], f"index-v2 signer mismatch for {app}: {v2_signers}")
        apk_rel = ver_obj["file"]["name"].lstrip("/")
        apk_file = repo_dir / apk_rel
        require(apk_file.is_file(), f"Missing APK file {apk_file}")
        require(hashlib.sha256(apk_file.read_bytes()).hexdigest() == expected_apk_sha, "On-disk APK hash mismatch")

    with zipfile.ZipFile(index_v1_jar) as zf:
        v1 = json.loads(zf.read("index-v1.json"))
    require(set(v1["packages"]) == set(APPS), "Unexpected packages in index-v1")
    for app, config in APPS.items():
        pkgs = v1["packages"][app]
        require(len(pkgs) == 1, f"Expected 1 version in index-v1 for {app}")
        require(pkgs[0]["hash"] == releases[app]["apk"], f"index-v1 hash mismatch for {app}")
        require(pkgs[0]["versionName"] == releases[app]["tag"][1:], f"index-v1 versionName mismatch for {app}")

    size_check()
    print(f"Verified Skyarse Android F-Droid repository ({expected_fpr})")


if __name__ == "__main__":
    action = sys.argv[1]
    if action == "plan":
        plan()
    elif action == "prepare":
        prepare(json.load(sys.stdin))
    elif action == "finalize":
        cert = Path(sys.argv[2]) if len(sys.argv) > 2 else CERT_PATH
        finalize(cert)
    elif action == "verify":
        cert = Path(sys.argv[2]) if len(sys.argv) > 2 else CERT_PATH
        verify(cert)
    else:
        raise SystemExit(f"Unknown command: {action}")
