"""The published events of real malware (datasets/*/sandbox-*.log) name nothing of the sandbox they came from."""
from __future__ import annotations

import html
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
FILES = sorted((ROOT / "datasets").glob("*/sandbox-*.log"))
ZERO = "{00000000-0000-0000-0000-000000000000}"
FIELD = re.compile(r"""<Data Name=["'](\w+)["']>([^<]*)</Data>""")


def one(pattern: str, line: str) -> str:
    found = re.findall(pattern, line)
    return found[0] if len(found) == 1 else f"{len(found)} of {pattern}"


class SandboxEvents(unittest.TestCase):
    def test_each_file_is_declared(self):
        self.assertTrue(FILES)
        listed = {p.parent / sb["path"] for p in (ROOT / "datasets").glob("*/dataset.yml")
                  if (sb := (yaml.safe_load(p.read_text(encoding="utf-8")) or {}).get("sandbox_check") or {}).get("path")}
        self.assertEqual(set(FILES), listed)

    def test_only_stand_ins(self):
        for file in FILES:
            sha = yaml.safe_load((file.parent / "dataset.yml").read_text(encoding="utf-8"))["sandbox_check"]["malwarebazaar_sha256"]
            for n, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
                with self.subTest(f"{file.parent.name} line {n}"):
                    windows = "windows" in file.name
                    host = "sandbox-win-01" if windows else "sandbox-linux-01"
                    fields = FIELD.findall(line)
                    d = {k: html.unescape(v) for k, v in fields}
                    self.assertEqual(len(d), len(fields), "a field is there twice")
                    text = html.unescape(line)
                    self.assertEqual(one(r"<Computer>([^<]*)", line), host)
                    self.assertEqual(one(r"<EventRecordID>(\d+)", line), str(n))
                    self.assertEqual(one(r"<Execution ([^>/]*)", line), 'ProcessID="1000" ThreadID="1000"')
                    for k in ("User", "ParentUser"):
                        self.assertEqual(d[k], f"{host}\\user" if windows else "user")
                    for k in ("ProcessGuid", "ParentProcessGuid"):  # a Windows one ends in the machine's boot number
                        self.assertRegex(d[k], r"^\{00000000-[0-9a-f]{4}-[0-9a-f]{4}-0000-0{10}[0-9a-f]{2}\}$", k)
                    self.assertEqual(d.get("LogonGuid", ZERO), ZERO)
                    self.assertEqual(int(d["LogonId"], 0), 0x10000 if windows else 1000)
                    self.assertEqual(set(re.findall(r"(?i)[\\/](?:users|home)[\\/]([^\\/\"' ]+)", text)) - {"user"}, set())
                    self.assertNotRegex(text, r"(?i)visi|victim|S-1-5-21-|(?<![\d.])(?:10\.\d+|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+(?!\.?\d)(?! \(WinBuild)")
                    self.assertNotIn(sha[:8], text.lower())


if __name__ == "__main__":
    unittest.main()
