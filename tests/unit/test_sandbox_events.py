"""The published events of real malware (datasets/*/sandbox-*.log) name nothing of the sandbox they came from.

Ocelot's runner also runs this file on a draft's cleaned events before it offers them for publishing."""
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
EVENTS = {1: {"CommandLine", "ParentImage", "LogonId"}, 3: {"SourceIp", "DestinationIp"}, 11: {"TargetFilename"}, 13: {"TargetObject", "Details"}, 22: {"QueryName"}}
OF_THE_SYSTEM = {"windows": r"(?:NT AUTHORITY|NT SERVICE|Window Manager|Font Driver Host)\\[^\\]+|-", "linux": r"root|daemon|nobody|www-data|-"}
Q = "[\"']"
HEADER = re.compile(  # nothing in it is free text
    rf"<Event(?: xmlns={Q}http://schemas\.microsoft\.com/win/2004/08/events/event{Q})?><System><Provider Name={Q}(?:Linux-Sysmon|Microsoft-Windows-Sysmon){Q} "
    rf"Guid={Q}\{{(?:ff032593-a8d3-4f13-b0d6-01fc615a0f97|5770385f-c22a-43e0-bf4c-06f5698ffbd9)\}}{Q}(?:/>|></Provider>)"
    r"<EventID>\d+</EventID><Version>\d+</Version><Level>\d+</Level><Task>\d+</Task><Opcode>\d+</Opcode><Keywords>0x[0-9a-f]+</Keywords>"
    rf"<TimeCreated SystemTime={Q}[\d :TZ.-]+{Q}(?:/>|></TimeCreated>)<EventRecordID>\d+</EventRecordID>"
    rf"<Correlation(?: ActivityID={Q}{Q} RelatedActivityID={Q}{Q})?(?:/>|></Correlation>)<Execution [^<>]*(?:/>|></Execution>)"
    rf"<Channel>[\w-]+/Operational</Channel><Computer>[^<]*</Computer><Security UserID={Q}(?:S-1-5-18|\d+){Q}(?:/>|></Security>)</System>"
    r"<EventData></EventData></Event>", re.I)
MAC = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])", re.I)
PRIVATE = re.compile(r"(?<![\d.])(?:10\.\d+|192\.168|169\.254|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d+\.\d+(?!\.?\d)|(?<![0-9a-f:])(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}):[0-9a-f:]+", re.I)


def problems(line: str, n: int, platform: str, sha: str) -> list[str]:
    """What is wrong with one event, the n-th of its file; sha is the sample's sha256."""
    out: list[str] = []

    def want(ok: object, what: str) -> None:
        if not ok:
            out.append(what)

    host = "sandbox-win-01" if platform == "windows" else "sandbox-linux-01"
    user = f"{host}\\user" if platform == "windows" else "user"
    pairs = FIELD.findall(line)
    d = {k: html.unescape(v) for k, v in pairs}
    want(len(d) == len(pairs), "a field is there twice")
    want(HEADER.fullmatch(FIELD.sub("", line)), "it has more than Sysmon's header and fields")
    want(re.findall(r"<Computer>([^<]*)", line) == [host], "Computer")
    want(re.findall(r"<EventRecordID>(\d+)", line) == [str(n)], "EventRecordID")
    want(re.findall(r"<Execution ([^>/]*)", line) == ['ProcessID="1000" ThreadID="1000"'], "Execution")
    ids = [int(x) for x in re.findall(r"<EventID>(\d+)</EventID>", line)]
    want(len(ids) == 1 and ids[0] in EVENTS and EVENTS[ids[0]] | {"User", "ProcessGuid"} <= set(d), "its type, or a field of that type")
    for k in {"User", "ParentUser"} & set(d):
        want(d[k] == user or re.fullmatch(OF_THE_SYSTEM[platform], d[k]), k)
    for k in {"ProcessGuid", "ParentProcessGuid"} & set(d):  # a Windows one ends in the machine's boot number
        want(re.fullmatch(r"\{00000000-[0-9a-f]{4}-[0-9a-f]{4}-0000-0{10}[0-9a-f]{2}\}", d[k]), k)
    want(d.get("LogonGuid", ZERO) == ZERO, "LogonGuid")
    if "LogonId" in d:
        want(d["LogonId"] in ("0x0000000000010000", "1000"), "LogonId")
    if d.get("SourceHostname", "-") not in ("-", ""):
        want(d["SourceHostname"] == host, "SourceHostname")
    for k, v in d.items():
        if k == "FileVersion":  # 10.0.x.y reads like an address
            continue
        if k == "Hashes":  # the sample's own hash is what its report is filed under
            v = re.sub(rf"(?i)\bSHA256={sha}\b", "", v)
        want(not set(re.findall(r"(?i)[\\/](?:users|home)[\\/]([^\\/\"' ]+)", v)) - {"user", "Public", "Default"}, f"{k}: a home folder")
        want(not re.search(r"(?i)visi|victim", v), f"{k}: a name of the sandbox's")
        want(not re.search(r"(?i)S-1-5-21-(?!0-0-0-1001(?!\d))", v), f"{k}: a SID")
        want(not PRIVATE.search(v), f"{k}: a private address")
        want(not MAC.search(v), f"{k}: a hardware address")
        want(sha[:8] not in v.lower(), f"{k}: the sample's file name")
    return out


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
                    self.assertEqual(problems(line, n, "windows" if "windows" in file.name else "linux", sha), [])

    # ------------------------------------------------ the check itself, on made-up events

    SHA = "ab12cd34" * 8

    def event(self, eid: int = 1, **over: str) -> str:
        d = {"ProcessGuid": "{00000000-1cad-6b28-0000-000000000001}", "User": "sandbox-win-01\\user", "Image": "C:\\Users\\user\\sample.exe",
             **{1: {"CommandLine": "x", "ParentImage": "y", "LogonId": "0x0000000000010000", "Hashes": f"SHA256={self.SHA.upper()}", "FileVersion": "10.0.26100.1"},
                3: {"SourceIp": "192.0.2.1", "SourceHostname": "sandbox-win-01", "DestinationIp": "45.13.0.7"}, 11: {"TargetFilename": "C:\\x"},
                13: {"TargetObject": "HKU\\S-1-5-21-0-0-0-1001\\Software\\x", "Details": "y"}, 22: {"QueryName": "c2.example"}, 5: {}}[eid], **over}
        return ('<Event><System><Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>'
                f"<EventID>{eid}</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords>"
                '<TimeCreated SystemTime="2026-12-22 06:55:29.8"/><EventRecordID>1</EventRecordID><Correlation/><Execution ProcessID="1000" ThreadID="1000"/>'
                "<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>sandbox-win-01</Computer><Security UserID=\"S-1-5-18\"/></System><EventData>"
                + "".join(f'<Data Name="{k}">{html.escape(v, quote=False)}</Data>' for k, v in d.items()) + "</EventData></Event>")

    def test_clean_events_of_each_type_pass(self):
        for eid in EVENTS:
            with self.subTest(eid):
                self.assertEqual(problems(self.event(eid), 1, "windows", self.SHA), [])
        self.assertEqual(problems(self.event(User="NT AUTHORITY\\SYSTEM"), 1, "windows", self.SHA), [])

    def test_what_names_the_sandbox_is_found(self):
        for eid, over, what in ((1, {"User": "BOX-7\\user"}, "User"), (1, {"ParentUser": "carol"}, "ParentUser"), (5, {}, "its type, or a field of that type"),
                                (1, {"ProcessGuid": "{00000000-1cad-6b28-6e00-000000000a00}"}, "ProcessGuid"), (1, {"LogonId": "0x3f1c2"}, "LogonId"),
                                (1, {"CommandLine": "C:\\Users\\carol\\x"}, "CommandLine: a home folder"), (1, {"CommandLine": "ping 10.1.2.3"}, "CommandLine: a private address"),
                                (1, {"CommandLine": "ping 100.64.1.2"}, "CommandLine: a private address"),
                                (1, {"CommandLine": "x de:ad:be:ef:00:01"}, "CommandLine: a hardware address"), (3, {"SourceIp": "fe80::1:2"}, "SourceIp: a private address"), (3, {"SourceHostname": "BOX-7"}, "SourceHostname"),
                                (13, {"TargetObject": "HKU\\S-1-5-21-1-2-3-1002\\x"}, "TargetObject: a SID"), (11, {"TargetFilename": "C:\\" + self.SHA[:20] + ".exe"}, "TargetFilename: the sample's file name"),
                                (1, {"Hashes": "SHA256=" + self.SHA[:20]}, "Hashes: the sample's file name")):
            with self.subTest(what):
                self.assertEqual(problems(self.event(eid, **over), 1, "windows", self.SHA), [what])
        for old, new in (("</EventData>", "x</EventData>"), ("S-1-5-18", "S-1-5-21-1-2-3-1002"), ("<Correlation/>", "<Correlation/><Note>BOX-7</Note>")):
            self.assertEqual(problems(self.event().replace(old, new), 1, "windows", self.SHA), ["it has more than Sysmon's header and fields"])
        self.assertEqual(problems(self.event(), 2, "windows", self.SHA), ["EventRecordID"])


if __name__ == "__main__":
    unittest.main()
