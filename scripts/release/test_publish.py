import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import oss2
import publish as release


class FakeBucket:
    def __init__(self):
        self.objects = {}

    def put_object(self, key, body, headers):
        if key in self.objects and headers.get("x-oss-forbid-overwrite") == "true":
            raise oss2.exceptions.ServerError(409, {}, "", {"Code": "FileAlreadyExists"})
        self.objects[key] = body if isinstance(body, bytes) else body.read()

    def get_object(self, key):
        if key not in self.objects:
            raise oss2.exceptions.NoSuchKey(404, {}, "", {})
        return io.BytesIO(self.objects[key])


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        Path("install.sh").write_text("test installer")
        release.DIST.mkdir()
        self.bucket = FakeBucket()
        self.objects = self.bucket.objects
        check = patch.object(release, "verify_public", side_effect=self.verify)
        check.start()
        self.addCleanup(check.stop)

    def verify(self, key, path):
        if self.objects[release.PREFIX + key] != path.read_bytes():
            raise RuntimeError("checksum conflict")

    def files(self, version):
        for arch in ("arm64", "amd64"):
            (release.DIST / f"firebreak-ce-{version}-linux-{arch}.tar.gz").write_text(arch)
        return release.prepare(version)

    def mirror(self, version):
        release.mirror(self.bucket, version, self.files(version))

    def test_stable_order_and_retry(self):
        self.mirror("1.10.0")
        self.mirror("1.10.0")
        Path("install.sh").write_text("older installer")
        self.mirror("1.9.1")
        self.mirror("2.0.0-rc.1")
        self.assertEqual(self.objects["firebreak-ce/latest.txt"], b"1.10.0\n")
        self.assertEqual(self.objects["firebreak-ce/install.sh"], b"test installer")
        self.assertIn("firebreak-ce/2.0.0-rc.1/SHA256SUMS", self.objects)
        self.assertEqual(len(self.objects), 17)

    def test_mismatch_does_not_overwrite_or_promote(self):
        key = "firebreak-ce/1.2.3/firebreak-ce-1.2.3-linux-arm64.tar.gz"
        self.objects[key] = b"existing"
        with self.assertRaisesRegex(RuntimeError, "checksum conflict"):
            self.mirror("1.2.3")
        self.assertEqual(self.objects[key], b"existing")
        self.assertNotIn("firebreak-ce/latest.txt", self.objects)

    def test_invalid_and_incomplete(self):
        with self.assertRaises(ValueError):
            release.main("prepare", "v1.0.0/extra")
        with self.assertRaises(ValueError):
            release.prepare("1.0.0")

    def test_github_assets_match_oss(self):
        files = self.files("1.2.3")
        self.mirror("1.2.3")
        calls = []

        def gh(*args):
            calls.append(args)
            if args[0] == "list":
                return "[]"
            if args[0] == "view":
                return json.dumps({"isDraft": True, "assets": []})
            if args[0] == "upload":
                p = Path(args[2])
                self.assertEqual(p.read_bytes(), self.objects["firebreak-ce/1.2.3/" + p.name])

        with patch.object(release, "gh", side_effect=gh):
            release.github("1.2.3", files)
        create = next(c for c in calls if c[0] == "create")
        notes = create[create.index("--notes") + 1]
        self.assertIn("[AGPL-3.0-only](https://github.com/yaklang/firebreak/blob/v1.2.3/LICENSE)", notes)
        self.assertIn("https://github.com/yaklang/firebreak/tree/v1.2.3)", notes)
        self.assertEqual(sum(c[0] == "upload" for c in calls), 5)
        self.assertEqual(calls[-1], ("edit", "v1.2.3", "--draft=false", "--latest=true"))
