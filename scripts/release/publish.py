"""Assemble the CE release, then mirror the same bytes to GitHub and OSS."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

DIST = Path("dist")
PREFIX = "firebreak-ce/"
PUBLIC = "https://aliyun-oss.yaklang.com/" + PREFIX
STABLE = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
VERSION = STABLE + r"(?:-(?:alpha|beta|rc)\.[0-9]+)?"


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def prepare(version):
    archives = [DIST / f"firebreak-ce-{version}-linux-{arch}.tar.gz"
                for arch in ("amd64", "arm64")]
    for archive in archives:
        if not archive.is_file() or not archive.stat().st_size:
            raise ValueError(f"Missing package: {archive}")
    shutil.copyfile("install.sh", DIST / "install.sh")
    (DIST / "VERSION").write_text(version + "\n")
    files = [*archives, DIST / "install.sh", DIST / "VERSION"]
    sums = DIST / "SHA256SUMS"
    sums.write_text("".join(f"{sha(p)}  {p.name}\n" for p in files))
    return [*files, sums]


def gh(*args):
    return subprocess.check_output(["gh", "release", *args], text=True)


def github(version, files):
    tag = "v" + version
    preview = "-" in version
    releases = json.loads(gh("list", "--limit", "100", "--json", "tagName,isLatest"))
    if not any(r["tagName"] == tag for r in releases):
        notes = (
            f"FireBreak CE {tag} · Linux amd64 / arm64\n\n"
            f"[AGPL-3.0-only](https://github.com/yaklang/firebreak/blob/{tag}/LICENSE) · "
            f"[本版源码 / Source code](https://github.com/yaklang/firebreak/tree/{tag})\n\n"
            "下载 install.sh 后执行\n\n"
            f"```bash\nsudo bash install.sh --github --version {tag}\n```\n\n"
            "离线安装请把 install.sh、VERSION、SHA256SUMS 与对应架构压缩包放在同一目录，"
            "执行 `sudo bash install.sh --offline .`。"
        )
        gh("create", tag, "--verify-tag", "--draft", "--title", f"FireBreak CE {tag}",
           "--notes", notes, *(["--prerelease"] if preview else []))
    release = json.loads(gh("view", tag, "--json", "isDraft,assets"))
    existing = {a["name"]: a for a in release["assets"]}
    for path in files:
        asset = existing.get(path.name)
        if asset is None:
            if not release["isDraft"]:
                raise RuntimeError(f"Published release missing {path.name}")
            gh("upload", tag, str(path))
        elif asset.get("digest") != "sha256:" + sha(path):
            # Older gh versions may omit the digest. Never replace an existing asset.
            with tempfile.TemporaryDirectory() as folder:
                gh("download", tag, "--pattern", path.name, "--dir", folder)
                if sha(Path(folder) / path.name) != sha(path):
                    raise RuntimeError(f"GitHub release conflict: {path.name}")
    if release["isDraft"]:
        latest = next((r["tagName"].removeprefix("v") for r in releases if r["isLatest"]), None)
        promote = not preview and is_current(version, latest)
        gh("edit", tag, "--draft=false", f"--latest={str(promote).lower()}")


def is_current(version, latest):
    if latest is None:
        return True
    if not re.fullmatch(STABLE, latest):
        raise ValueError("Invalid latest version, refusing to overwrite")
    return tuple(map(int, version.split("."))) >= tuple(map(int, latest.split(".")))


def verify_public(key, path):
    expected = sha(path)
    with tempfile.TemporaryDirectory() as folder:
        target = Path(folder) / "download"
        for attempt in range(5):
            url = f"{PUBLIC}{key}?check={time.time_ns()}"
            result = subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https",
                                     "--compressed", "--connect-timeout", "15",
                                     "--max-time", "300", "-o", str(target), url])
            if result.returncode == 0 and sha(target) == expected:
                return
            if attempt < 4:
                time.sleep(2 ** attempt)
    raise RuntimeError(f"Public download failed SHA-256 verification: {key}")


def mirror(bucket, version, files):
    import oss2

    # Forbid overwrite on the origin, even if an intermediate cache returned 404.
    fixed = {"Content-Type": "application/octet-stream",
             "Cache-Control": "public,max-age=31536000,immutable,no-transform",
             "x-oss-forbid-overwrite": "true"}
    for path in files:
        key = version + "/" + path.name
        try:
            with path.open("rb") as f:
                bucket.put_object(PREFIX + key, f, headers=fixed)
        except oss2.exceptions.ServerError as err:
            if err.status != 409 or err.code != "FileAlreadyExists":
                raise
        verify_public(key, path)
    if "-" in version:
        return
    try:
        latest = bucket.get_object(PREFIX + "latest.txt").read(128).decode().strip()
    except oss2.exceptions.NoSuchKey:
        latest = None
    if not is_current(version, latest):
        print("A newer version is already available. Skipping stable pointers.")
        return
    # Move the default version last, after both architectures and the installer
    # have been verified through the same domain users download from.
    mutable = {"Content-Type": "application/octet-stream",
               "Cache-Control": "no-cache,no-transform"}
    for key, path in [("install.sh", DIST / "install.sh"), ("latest.txt", DIST / "VERSION")]:
        bucket.put_object(PREFIX + key, path.read_bytes(), headers=mutable)
        verify_public(key, path)


def main(target, tag):
    if not re.fullmatch("v" + VERSION, tag):
        raise ValueError("Expected a CE release tag")
    version = tag[1:]
    files = prepare(version)
    if target == "github":
        github(version, files)
    elif target == "oss":
        import oss2
        if not all(os.getenv(k) for k in ("OSS_KEY_ID", "OSS_KEY_SECRET")):
            raise RuntimeError("Grant this repository OSS_KEY_ID and OSS_KEY_SECRET")
        auth = oss2.Auth(os.environ["OSS_KEY_ID"], os.environ["OSS_KEY_SECRET"])
        bucket = oss2.Bucket(auth, "https://oss-accelerate.aliyuncs.com", "yaklang")
        mirror(bucket, version, files)
    elif target != "prepare":
        raise ValueError("Unknown release destination")


if __name__ == "__main__":
    main(*sys.argv[1:])
