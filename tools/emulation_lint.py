#!/usr/bin/env python3
"""Lint emulation/<rule>.yaml files before they run on the range.

    python tools/emulation_lint.py emulation/*.yaml          # exit 0 pass, 1 fail, 2 usage
    python tools/emulation_lint.py emulation/x.yaml --json   # {passed, errors, warnings}

Every command is run as root on the disposable recorder VM (fed to "sudo -n bash -s").
The VM has no internet and is rolled back after each recording, so the lint is not
the only wall; it stops a test (most of all a drafted one) from doing what an
emulation never needs to do: reach the network, touch the recorder's own plumbing,
or damage the VM in ways a rollback would hide. This file is the source of truth;
VISI TIP keeps a JavaScript mirror for its pre-check and must follow it.

Policy
------
Schema: top-level rule (^[a-z0-9_]{3,80}$) and description; true_positive and benign
lists with 1 to 10 tests each; every test has name, description and command (strings);
true-positive tests have expect_matches (a whole number, 0 or more). A command is at
most 4000 characters.

Commands are parsed as bash (quotes, $'...' escapes, brace expansion, $(...), backticks,
heredocs, pipes, "sh -c" / "bash -c" / "su -c" bodies, eval) and every simple command is checked with
its wrappers removed (sudo, nohup, nice, timeout, env, setsid, stdbuf, ionice, taskset,
exec [-a name], command, builtin, time, xargs, busybox, runuser -u USER --). Variables
set in the command (NAME=value, for NAME in ...) and $(readlink -f X), $(command -v X)
and $(which X) are resolved; anything else computed at run time fails where it matters
(a command name, a write target, an rm -r target, an eval). An unquoted glob in a command
name fails; in a write or rm target it may only match inside a scratch folder.

A "stand-in" is a program run from /tmp, /var/tmp, /dev/shm or /home/victim (for
example a copy of /bin/true named modprobe). A denied name run from there is allowed:
that is how emulations reproduce a tool's process event without running the tool. The
lint follows what the test writes: a copy of a real program is that program (cp
/usr/bin/curl /tmp/x makes /tmp/x curl), a file written with echo, printf or a heredoc
and then run is checked as a shell or python script (by its #! line), and running a file
whose content it cannot see (base64 -d > f, curl -o, an unpacked archive) fails.

Denied commands (by the basename of the command word, so /usr/bin/curl counts):
  - network and transfer: nc ncat netcat socat telnet scp sftp rsync ftp tftp nmap
    masscan ping ping6 dig nslookup host
  - curl and wget: allowed ONLY with a timeout (curl --max-time/-m, wget --timeout/-T)
    and only when every URL or host argument is an RFC 5737 address (192.0.2.0/24,
    198.51.100.0/24, 203.0.113.0/24) or a name under .invalid, .example or .test.
    Their output is never piped into a shell.
  - ssh: allowed ONLY with -o BatchMode=yes and -o ConnectTimeout=N, no -i identity
    file, no ProxyCommand, and every destination and jump host as for curl.
  - packages: apt apt-get aptitude pip pip3 npm gem, "python -m pip"/"ensurepip",
    dpkg -i/--install
  - git docker podman
  - network config: ip iptables ip6tables nft ifconfig route arp tc
  - kernel modules: modprobe insmod rmmod; modprobe -n/--dry-run is allowed (it loads
    nothing)
  - mount umount mkfs mkfs.* ; dd with of= a device (/dev/..., except /dev/null)
  - shutdown reboot poweroff halt init telinit; systemctl reboot/poweroff/halt/kexec/
    isolate/rescue/emergency
  - systemctl or service stop/disable/mask/kill of ssh, sshd, auditd, rsyslog, sysmon
  - kill/pkill/killall aimed at sysmon, auditd, rsyslog or sshd (a pkill pattern is
    tried as a regex against their names and command lines); reload-only signals
    (HUP, USR1, USR2, 0) are allowed
  - crontab -r; history -c as root; chattr; setenforce; passwd/chpasswd/usermod on
    labrunner
  - the recorder's evidence: logger, systemd-cat, logrotate (except -d), auditctl other than
    -l/-s, sysmon other than -h/-s, systemctl start/restart of a *.target, kill -1 and
    negative pids, kill $(pgrep X)/$(pidof X) aimed at a protected process
  - programs that run other programs out of the lint's sight: nsenter unshare chroot
    systemd-run at batch script strace ltrace gdb watch flock pkexec doas busctl dbus-send
    gdbus machinectl systemd-nspawn bwrap firejail capsh setpriv sg newgrp parallel autrace,
    and the interpreters lua tclsh wish expect Rscript jjs irb pwsh guile

Interpreters are allowlisted, not scanned:
  - python: -c code, code on stdin (heredoc, here-string) and scripts the test writes may
    only use the names in PY_NAMES (time.sleep, print, sys.argv, open(path).read(),
    socket.gethostname, ...), no f-strings and no open() with a mode; -m only for PY_MODULES;
    python with no script, or fed by a pipe, fails (it would read the rest of the test)
  - perl, ruby, node, php: no inline code, no code on stdin, no scripts the test writes
  - awk: no system(), |, > file, /inet or @load; no -l/-i
  - openssl: only the subcommands in OPENSSL_OK, never -connect/-accept/-proxy
curl, wget and ssh options are read as getopt reads them (-sSm5, -oProxyCommand=x,
--proxy=x); curl --connect-to, --resolve, -x/--proxy*, --socks*, --interface, -K and wget
-e, -i, --config, --bind-address are denied in every spelling, and ssh -F, -I,
IdentityFile, Include, KnownHostsCommand, PermitLocalCommand and the providers too
(Hostname= is checked like a destination).

Anywhere in the command text (heredoc bodies and comments included), and again in every
word after quote removal (so "10.6''6.0.1" and "/dev/t"cp count):
  - /dev/tcp, /dev/udp and gawk's /inet/
  - an IPv4 address written as a number (174194863, 0x0a4200af, 012.0102.0.1, 10.4325807)
  - 10.66. (the range network), visi-detect, labrunner (the recorder's driver account
    and its key under /opt/visi-detect)
  - IPv4 literals outside 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 127.0.0.0/8 and
    0.0.0.0
  - scheme://host and user@host whose host is not an allowed address, localhost, or a
    name under .invalid, .example or .test
  - base64 -d (or xxd -r) piped into a shell, and eval of decoded or computed text

A shell that reads its script from stdin has that script checked like the top level:
a heredoc, a here-string, or echo/printf piped into it. Any other output piped into a
shell (cat, curl, base64 -d, ...) is denied. Heredoc bodies written to files are also
checked as commands (they may be run later), without failing on text that is not shell.

Writes (redirection > >> >| &>, tee, cp, mv (source and target), ln, install, touch,
mkdir, sed -i, truncate, curl -o, wget -O/-o/-P, dd of=) must land under /tmp, /var/tmp,
/home/victim, /dev/shm, /etc/cron.d/visi-*, /etc/systemd/system/visi-* or /root/.visi-*,
or be /dev/null. Two exceptions, both only when the same command removes the exact
path again with rm: a unit file directly in /etc/systemd/system (*.service, *.timer),
because a rule may key on a miner's unit name, and a hidden file directly in /root that
is not a shell or login file (.bashrc, .profile, .ssh, ...). A relative target needs a
known working directory (cd to an absolute path first).

rm -r follows the write rules above (rm -r outside the scratch folders, of a path computed
at run time, and rm --no-preserve-root fail). rm without -r, chmod, chown, chgrp, chcon,
setfacl, shred, unlink and rmdir may not touch the recorder's files or a folder above
them (PROTECTED_PATHS: /var/log, /etc/rsyslog*, /etc/audit, /opt/sysmon, /etc/ssh,
/usr/local/sbin/visi-rec, sudoers, journald). tar -x and unzip unpack only into a scratch
folder (tar -P fails). find -exec checks the command with {} as each starting point.

Warning only: a command that creates something under /tmp (mkdir, cp, a redirect)
should remove it again.
"""

from __future__ import annotations

import argparse
import fnmatch
import io
import ipaddress
import itertools
import json
import posixpath
import re
import sys
import tokenize
from pathlib import Path

import yaml

MAX_TESTS = 10
MAX_COMMAND = 4000
RULE_NAME = re.compile(r"^[a-z0-9_]{3,80}$")

ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "0.0.0.0/32")]
TEST_NETS = ALLOWED_NETS[:3]
TEST_SUFFIXES = (".invalid", ".example", ".test")
STANDIN_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/victim/")
WRITE_DIRS = ("/tmp", "/var/tmp", "/home/victim", "/dev/shm")
WRITE_GLOBS = ("/etc/cron.d/visi-*", "/etc/systemd/system/visi-*", "/root/.visi-*")
WRITE_DEVICES = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"}
PROTECTED_DOTFILES = {".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".bash_history",
                      ".ssh", ".gnupg", ".config", ".local", ".cache", ".viminfo", ".selected_editor", ".pam_environment"}
CLEANUP_EXEMPT = (re.compile(r"^/etc/systemd/system/[A-Za-z0-9_.@-]+\.(service|timer)$"),
                  re.compile(r"^/root/\.[A-Za-z0-9_-][A-Za-z0-9_.-]*$"))

SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh"}
PYTHON = re.compile(r"^python[0-9.]*$")
# Interpreters whose code the lint cannot check: inline code, code on stdin and scripts the test writes are
# denied; running an existing file or asking for the version is not.
OTHER_INTERPRETERS = re.compile(r"^(perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*)$")
INLINE_FLAGS = {"perl": {"-e", "-E"}, "ruby": {"-e"}, "node": {"-e", "-p", "--eval", "--print"},
                "nodejs": {"-e", "-p", "--eval", "--print"}, "php": {"-r"}}
AWKS = {"awk", "gawk", "mawk", "nawk"}
# python -c / python - / a python script the test writes: only these names may appear (strings and comments
# are not looked at). Enough for "import time; time.sleep(1)" and "print(socket.gethostname())", not for
# sockets, subprocesses, eval or writing files.
PY_NAMES = {
    "import", "from", "as", "for", "in", "if", "elif", "else", "while", "not", "and", "or", "is", "pass", "break",
    "continue", "True", "False", "None", "try", "except", "finally", "with", "def", "return", "__name__",
    "print", "len", "range", "str", "int", "float", "bool", "list", "dict", "set", "tuple", "sorted", "min", "max",
    "sum", "abs", "round", "enumerate", "zip", "repr", "isinstance", "Exception", "KeyboardInterrupt",
    "open", "read", "readline", "readlines", "strip", "split", "join", "upper", "lower", "replace", "startswith",
    "endswith", "encode", "decode", "format", "write", "flush", "stdout", "stderr", "items", "keys", "values",
    "time", "sleep", "monotonic", "sys", "argv", "exit", "socket", "gethostname", "json", "dumps", "loads", "math",
    "random", "randint", "choice", "hashlib", "sha256", "md5", "hexdigest", "platform", "node", "release",
    "a", "b", "c", "d", "e", "f", "i", "j", "k", "n", "s", "v", "x", "y", "line", "data", "main", "_",
}
PY_MODULES = {"http.server", "venv", "json.tool", "timeit", "platform", "sysconfig", "site", "py_compile",
              "base64", "calendar", "uuid", "this"}
OPENSSL_OK = {"version", "dgst", "sha1", "sha256", "sha512", "md5", "rand", "x509", "req", "genrsa", "genpkey", "rsa",
              "pkey", "ec", "ecparam", "base64", "enc", "list", "help", "passwd", "prime"}
DENY = {
    **dict.fromkeys(["nc", "ncat", "netcat", "socat", "telnet", "scp", "sftp", "rsync", "ftp", "tftp", "nmap",
                     "masscan", "ping", "ping6", "dig", "nslookup", "host"], "network or transfer tool"),
    **dict.fromkeys(["apt", "apt-get", "aptitude", "pip", "pip3", "npm", "gem"], "package manager"),
    **dict.fromkeys(["git", "docker", "podman"], "denied tool"),
    **dict.fromkeys(["ip", "iptables", "ip6tables", "nft", "ifconfig", "route", "arp", "tc"], "network configuration"),
    **dict.fromkeys(["insmod", "rmmod"], "kernel module tool"),
    **dict.fromkeys(["mount", "umount"], "mount tool"),
    **dict.fromkeys(["shutdown", "reboot", "poweroff", "halt", "init", "telinit"], "power or init control"),
    **dict.fromkeys(["logger", "systemd-cat"], "writes to the system log, which holds the recorder's evidence"),
    **dict.fromkeys(["nsenter", "unshare", "chroot", "systemd-run", "at", "batch", "script", "strace", "ltrace", "gdb",
                     "watch", "flock", "pkexec", "doas", "busctl", "dbus-send", "gdbus", "machinectl", "systemd-nspawn",
                     "bwrap", "firejail", "capsh", "setpriv", "sg", "newgrp", "parallel", "autrace"],
                    "runs or controls other programs in a way the lint cannot follow"),
    **dict.fromkeys(["lua", "luajit", "tclsh", "wish", "expect", "Rscript", "jjs", "irb", "pwsh", "guile"],
                    "scripting interpreter the lint cannot check (use python3, or a stand-in copy of /bin/true)"),
    "chattr": "changes file attributes", "setenforce": "changes SELinux enforcement",
}
PROTECTED_UNITS = re.compile(r"^(ssh|sshd|auditd|rsyslog|sysmon|syslog|systemd-journald|systemd-journald-dev-log)"
                             r"(\.service|\.socket)?$")
PROTECTED_PROCS = ["sysmon", "auditd", "rsyslogd", "sshd", "systemd-journald"]
PROTECTED_CMDLINES = ["/opt/sysmon/sysmon -i /opt/sysmon/config.xml", "/sbin/auditd", "/usr/sbin/rsyslogd -n -iNONE",
                      "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "/usr/sbin/sshd -D"]
PROTECTED_WORD = re.compile(r"\b(sysmon|auditd|rsyslogd?|sshd|journald)\b")
# The recorder's plumbing: no rm, chmod, chown or write of these or of anything above them.
PROTECTED_PATHS = ("/var/log", "/etc/rsyslog.conf", "/etc/rsyslog.d", "/etc/audit", "/opt/sysmon",
                   "/etc/visi-sysmon.xml", "/usr/local/sbin/visi-rec", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh",
                   "/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d", "/run/systemd/journal", "/dev/log",
                   "/usr/sbin/rsyslogd", "/sbin/auditd", "/usr/sbin/auditd", "/sbin/auditctl", "/usr/sbin/auditctl",
                   "/usr/sbin/sshd", "/usr/bin/sysmon")
RELOAD_SIGNALS = {"HUP", "SIGHUP", "1", "USR1", "SIGUSR1", "10", "USR2", "SIGUSR2", "12", "0"}
WRAPPERS = {"sudo", "nohup", "nice", "timeout", "env", "setsid", "stdbuf", "ionice", "taskset", "exec", "command",
            "builtin", "time", "xargs", "busybox", "runuser", "chrt"}
KEYWORDS = {"!", "{", "}", "do", "then", "else", "elif", "if", "while", "until", "done", "fi", "esac", "in"}

RAW_DENY = [
    (re.compile(r"/dev/(tcp|udp)/"), "network", "uses bash's /dev/tcp or /dev/udp"),
    (re.compile(r"10\.66\."), "secret-ref", "references the range network 10.66.x"),
    (re.compile(r"visi-detect", re.I), "secret-ref", "references the recorder's visi-detect files"),
    (re.compile(r"labrunner"), "secret-ref", "references the recorder's labrunner account"),
    (re.compile(r"\b(base64\s+(-\w*d\w*|--decode)|xxd\s+(-\w*r\w*)|openssl\s+(base64|enc)\b[^\n|]*-d)[^\n|]*\|\s*"
                r"(sudo\s+)?(\S*/)?(sh|bash|dash|zsh|ksh)\b"), "decode-exec", "pipes decoded data into a shell"),
    (re.compile(r"\beval\b[^\n]*\b(base64|xxd|openssl)\b"), "decode-exec", "evals decoded data"),
]
IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\w)")
URL_HOST = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/\s'\"@]*@)?(\[[^\]\s]*\]|[^/\s:'\"?#)]+)")
USER_HOST = re.compile(r"(?<![\w/@$])[A-Za-z0-9_.+-]+@([A-Za-z0-9$-][A-Za-z0-9.${}-]*)")

SQ_DOLLAR = "\x01"   # a literal $ from inside single quotes
UNRESOLVED = "\x05"  # marks a part of a word only known at run time
GLOB_TAIL = "\x06"   # a path cut at its first unquoted glob character (the rest is matched at run time)
UNKNOWN = ("unknown",)  # a file the test writes with content the lint cannot see
SUB_RE = re.compile("\x02(\\d+)\x03")


class ParseError(Exception):
    pass


# ---------------------------------------------------------------- lexer

def decode_escapes(text: str) -> str:
    """Backslash escapes as $'...', printf and echo -e read them (\\n, \\xHH, \\NNN, \\uHHHH, \\cX, ...)."""
    simple = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
              "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
    out, i = [], 0
    while i < len(text):
        c = text[i]
        if c != "\\" or i + 1 >= len(text):
            out.append(c)
            i += 1
            continue
        d = text[i + 1]
        if d in simple:
            out.append(simple[d])
            i += 2
        elif d == "x" and (m := re.match(r"[0-9a-fA-F]{1,2}", text[i + 2:])):
            out.append(chr(int(m.group(0), 16)))
            i += 2 + m.end()
        elif d in "uU" and (m := re.match(r"[0-9a-fA-F]{1,%d}" % (4 if d == "u" else 8), text[i + 2:])):
            try:
                out.append(chr(int(m.group(0), 16)))
            except (ValueError, OverflowError):
                pass
            i += 2 + m.end()
        elif d in "01234567" and (m := re.match(r"0?[0-7]{1,3}", text[i + 1:])):
            out.append(chr(int(m.group(0), 8) & 0xFF))
            i += 1 + m.end()
        elif d == "c" and i + 2 < len(text):
            out.append(chr(ord(text[i + 2]) & 0x1F))
            i += 3
        else:
            out.append(c + d)
            i += 2
    return "".join(out)


class Word:
    __slots__ = ("value", "raw", "unq")

    def __init__(self, value: str, raw: str, unq: frozenset = frozenset()):
        # unq: positions in value of characters that were not quoted ({ } , * ? [ only): brace and glob syntax
        self.value, self.raw, self.unq = value, raw, unq

    def __repr__(self) -> str:
        return f"Word({self.raw!r})"

    @property
    def glob(self) -> bool:
        return self.glob_at() is not None

    def glob_at(self) -> int | None:
        """Position of the first unquoted glob character (* ? or a [ with a ] after it)."""
        for p in sorted(self.unq):
            c = self.value[p]
            if c in "*?" or (c == "[" and "]" in self.value[p + 1:]):
                return p
        return None


def brace_expand(w: Word, limit: int = 64) -> list[Word]:
    """Bash brace expansion ({a,b}, {1..3}) of the unquoted braces in a word."""
    v, unq = w.value, w.unq
    for i in sorted(p for p in unq if v[p] == "{"):
        depth, commas, j = 0, [], None
        for k in range(i, len(v)):
            if k not in unq:
                continue
            if v[k] == "{":
                depth += 1
            elif v[k] == "}":
                depth -= 1
                if depth == 0:
                    j = k
                    break
            elif v[k] == "," and depth == 1:
                commas.append(k)
        if j is None:
            continue
        pre, post = v[:i], v[j + 1:]
        tail = {p - (j + 1) for p in unq if p > j}
        if commas:
            bounds = [i] + commas + [j]
            spans = [(bounds[n] + 1, bounds[n + 1]) for n in range(len(bounds) - 1)]
            alts = [(v[a:b], {p - a for p in unq if a <= p < b}) for a, b in spans]
        else:
            m = re.fullmatch(r"(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?|([A-Za-z])\.\.([A-Za-z])", v[i + 1:j])
            if not m:
                continue
            if m.group(4):
                a, b = ord(m.group(4)), ord(m.group(5))
                seq = [chr(c) for c in (range(a, b + 1) if a <= b else range(a, b - 1, -1))]
            else:
                a, b, step = int(m.group(1)), int(m.group(2)), abs(int(m.group(3) or 1)) or 1
                seq = [str(c) for c in (range(a, b + 1, step) if a <= b else range(a, b - 1, -step))]
            alts = [(x, set()) for x in seq[:limit]]
        out: list[Word] = []
        for text, inner in alts:
            nu = {p for p in unq if p < i} | {p + i for p in inner} | {p + i + len(text) for p in tail}
            out += brace_expand(Word(pre + text + post, w.raw, frozenset(nu)), limit)
            if len(out) >= limit:
                break
        return out[:limit]
    return [w]


class Lexer:
    OPS = ["&>>", "<<<", "<<-", "<>", "&&", "||", ";;", "|&", ">>", "<<", "&>", ">&", "<&", ">|", "|", "&", ";", "(", ")",
           "<", ">"]

    def __init__(self, text: str, subs: list[str]):
        self.s, self.i, self.subs = text, 0, subs
        self.tokens: list[tuple[str, object]] = []
        self.heredocs: list[tuple[str, bool]] = []
        self.bodies: list[str] = []
        self.last_end = -1
        self.body_of: dict[int, str] = {}  # token index of a heredoc delimiter -> its body

    def run(self) -> list[tuple[str, object]]:
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c == "\n":
                self.tokens.append(("op", "\n"))
                self.i += 1
                self.read_heredocs()
            elif c in " \t\r":
                self.i += 1
            elif c == "\\" and s.startswith("\\\n", self.i):
                self.i += 2
            elif c == "#":
                while self.i < len(s) and s[self.i] != "\n":
                    self.i += 1
            else:
                op = next((o for o in self.OPS if s.startswith(o, self.i)), None)
                if op:
                    if op[-1] in "<>" or op in (">&", "<&", ">|"):
                        last = self.tokens[-1] if self.tokens else None
                        if last and last[0] == "word" and self.last_end == self.i and re.fullmatch(r"\d+", last[1].raw):
                            self.tokens.pop()  # 2> : the fd number belongs to the redirection
                    self.i += len(op)
                    self.tokens.append(("op", op))
                    if op in ("<<", "<<-"):
                        self.skip_blanks()
                        delim = self.read_word()
                        self.heredocs.append((delim.value.replace(SQ_DOLLAR, "$"), op == "<<-",
                                              len(self.tokens)))
                        self.tokens.append(("word", delim))
                else:
                    self.tokens.append(("word", self.read_word()))
                    self.last_end = self.i
        if self.heredocs:
            raise ParseError(f"heredoc not closed (looking for {self.heredocs[0][0]})")
        return self.tokens

    def skip_blanks(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t":
            self.i += 1

    def read_heredocs(self) -> None:
        for delim, strip, tok in self.heredocs:
            body = []
            while True:
                if self.i >= len(self.s):
                    raise ParseError(f"heredoc not closed (looking for {delim})")
                j = self.s.find("\n", self.i)
                j = len(self.s) if j < 0 else j
                line = self.s[self.i:j]
                self.i = min(j + 1, len(self.s))
                if (line.lstrip("\t") if strip else line) == delim:
                    break
                body.append(line)
            self.bodies.append("\n".join(body))
            self.body_of[tok] = self.bodies[-1]
        self.heredocs = []

    def read_balanced(self, open_: str, close: str) -> str:
        """Read from just after an opening paren to its matching close; returns the body."""
        s, depth, start = self.s, 1, self.i
        while self.i < len(s):
            c = s[self.i]
            if c == "\\":
                self.i += 2
                continue
            if c == "'":
                end = s.find("'", self.i + 1)
                if end < 0:
                    raise ParseError("unclosed single quote")
                self.i = end + 1
                continue
            if c == '"':
                self.i += 1
                while self.i < len(s) and s[self.i] != '"':
                    self.i += 2 if s[self.i] == "\\" else 1
                if self.i >= len(s):
                    raise ParseError("unclosed double quote")
                self.i += 1
                continue
            if c == open_:
                depth += 1
            elif c == close:
                depth -= 1
                if depth == 0:
                    body = s[start:self.i]
                    self.i += 1
                    return body
            self.i += 1
        raise ParseError(f"unclosed {open_}")

    def dollar(self, out: list[str]) -> None:
        """At a $: read an expansion into out."""
        s = self.s
        if s.startswith("$((", self.i):
            self.i += 3
            self.read_balanced("(", ")")
            if self.i < len(s) and s[self.i] == ")":
                self.i += 1
            out.append("0")
        elif s.startswith("$(", self.i):
            self.i += 2
            body = self.read_balanced("(", ")")
            self.subs.append(body)
            out.append(f"\x02{len(self.subs) - 1}\x03")
        elif s.startswith("${", self.i):
            end = s.find("}", self.i)
            if end < 0:
                raise ParseError("unclosed ${")
            out.append(s[self.i:end + 1])
            self.i = end + 1
        else:
            m = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*|[0-9!#?$@*-])").match(s, self.i)
            if m:
                out.append(m.group(0))
                self.i = m.end()
            else:
                out.append("$")
                self.i += 1

    def backtick(self, out: list[str]) -> None:
        end = self.s.find("`", self.i + 1)
        if end < 0:
            raise ParseError("unclosed backtick")
        self.subs.append(self.s[self.i + 1:end])
        out.append(f"\x02{len(self.subs) - 1}\x03")
        self.i = end + 1

    def read_word(self) -> Word:
        s, out, start = self.s, [], self.i
        unq = set()
        while self.i < len(s):
            c = s[self.i]
            if c in " \t\r\n|&;()<>":
                # <( and >( process substitution inside a word position
                if c in "<>" and s.startswith("(", self.i + 1) and not out:
                    self.i += 2
                    self.subs.append(self.read_balanced("(", ")"))
                    out.append(f"\x02{len(self.subs) - 1}\x03")
                    continue
                break
            if c == "\\":
                if s.startswith("\\\n", self.i):
                    self.i += 2
                    continue
                out.append(s[self.i + 1:self.i + 2])
                self.i += 2
            elif c == "'":
                end = s.find("'", self.i + 1)
                if end < 0:
                    raise ParseError("unclosed single quote")
                out.append(s[self.i + 1:end].replace("$", SQ_DOLLAR))
                self.i = end + 1
            elif c == '"':
                self.i += 1
                while True:
                    if self.i >= len(s):
                        raise ParseError("unclosed double quote")
                    d = s[self.i]
                    if d == '"':
                        self.i += 1
                        break
                    if d == "\\" and self.i + 1 < len(s) and s[self.i + 1] in '"\\$`\n':
                        out.append("" if s[self.i + 1] == "\n" else s[self.i + 1])
                        self.i += 2
                    elif d == "$":
                        self.dollar(out)
                    elif d == "`":
                        self.backtick(out)
                    else:
                        out.append(d)
                        self.i += 1
            elif c == "$" and s.startswith("$'", self.i):
                end, j = None, self.i + 2
                while j < len(s):
                    if s[j] == "\\":
                        j += 2
                        continue
                    if s[j] == "'":
                        end = j
                        break
                    j += 1
                if end is None:
                    raise ParseError("unclosed $' quote")
                out.append(decode_escapes(s[self.i + 2:end]).replace("$", SQ_DOLLAR))
                self.i = end + 1
            elif c == "$" and s.startswith('$"', self.i):
                self.i += 1  # $"..." is a translated string: read it as "..."
            elif c == "$":
                self.dollar(out)
            elif c == "`":
                self.backtick(out)
            else:
                if c in "{},*?[":
                    unq.add(len("".join(out)))
                out.append(c)
                self.i += 1
        # an fd number glued to a redirection (2>, 1>>) is not a word
        return Word("".join(out), s[start:self.i], frozenset(unq))


class Cmd:
    def __init__(self):
        self.words: list[Word] = []
        self.redirs: list[tuple[str, Word]] = []
        self.piped_from: Cmd | None = None
        self.stdin_text: list[str] = []  # heredoc bodies and here-strings fed to the command


SEPARATORS = {"\n", ";", "&", "&&", "||", ";;", "(", ")", "|", "|&"}
REDIR_WRITE = {">", ">>", ">|", "&>", "&>>", "<>"}


def parse(text: str, subs: list[str]) -> tuple[list[Cmd], list[str]]:
    lx = Lexer(text, subs)
    toks = lx.run()
    cmds, cur, prev, pipe = [], Cmd(), None, False
    i = 0
    while i < len(toks):
        kind, val = toks[i]
        if kind == "op" and val in SEPARATORS:
            if cur.words or cur.redirs:
                cmds.append(cur)
                prev = cur
            elif val in ("|", "|&"):
                raise ParseError("pipe with no command before it")
            cur = Cmd()
            if val in ("|", "|&"):
                cur.piped_from = prev
            i += 1
            continue
        if kind == "op":
            target = toks[i + 1][1] if i + 1 < len(toks) and toks[i + 1][0] == "word" else None
            if target is None:
                raise ParseError(f"redirection {val} without a target")
            cur.redirs.append((val, target))
            if val in ("<<", "<<-"):
                cur.stdin_text.append(lx.body_of.get(i + 1, ""))
            elif val == "<<<":
                cur.stdin_text.append(target.value)
            i += 2
            continue
        cur.words.append(val)
        i += 1
    if cur.words or cur.redirs:
        cmds.append(cur)
    return cmds, lx.bodies


# ---------------------------------------------------------------- checks

def ip_allowed(text: str, nets=ALLOWED_NETS) -> bool | None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return any(ip in n for n in nets)


def host_allowed(host: str, strict: bool = False) -> bool:
    """strict: only RFC 5737 and reserved test names (targets of curl, wget, ssh)."""
    host = host.strip("[]").rstrip(".").lower()
    if not host or "$" in host or UNRESOLVED in host or GLOB_TAIL in host or "\x02" in host:
        return False
    ok = ip_allowed(host, TEST_NETS if strict else ALLOWED_NETS)
    if ok is not None:
        return ok
    if host.endswith(TEST_SUFFIXES) or host in ("invalid", "example", "test"):
        return True
    return not strict and (host == "localhost" or host.endswith(".localhost"))


CURL_SHORT = "oumHdXAewbcTFrCxKEUYyztPQD"
CURL_LONG = {"--output", "--user", "--max-time", "--header", "--data", "--data-raw", "--data-binary", "--data-urlencode",
             "--request", "--user-agent", "--referer", "--write-out", "--cookie", "--cookie-jar", "--connect-timeout",
             "--upload-file", "--form", "--retry", "--config", "--proxy", "--resolve", "--interface", "--range",
             "--continue-at", "--connect-to", "--preproxy", "--socks4", "--socks4a", "--socks5", "--socks5-hostname",
             "--unix-socket", "--abstract-unix-socket", "--dns-servers", "--doh-url", "--dns-interface",
             "--dns-ipv4-addr", "--dns-ipv6-addr", "--ftp-port", "--url", "--output-dir", "--dump-header", "--trace",
             "--trace-ascii", "--stderr", "--libcurl", "--etag-save", "--hsts", "--alt-svc", "--cert", "--key",
             "--cacert", "--proxy-user", "--proxy-header", "--speed-limit", "--speed-time", "--limit-rate",
             "--max-filesize", "--retry-delay", "--retry-max-time", "--local-port", "--proxy1.0", "--haproxy-clientip",
             "--quote", "--telnet-option", "--time-cond", "--max-redirs", "--expect100-timeout", "--keepalive-time"}
WGET_SHORT = "OoaTtPUeiBwQlDIXARn"
WGET_LONG = {"--output-document", "--output-file", "--append-output", "--timeout", "--tries", "--directory-prefix",
             "--user-agent", "--header", "--execute", "--input-file", "--user", "--password", "--wait", "--base",
             "--config", "--bind-address", "--bind-dns-address", "--dns-servers", "--save-cookies", "--load-cookies",
             "--post-data", "--post-file", "--method", "--body-data", "--body-file", "--referer", "--level",
             "--domains", "--warc-file", "--rejected-log", "--read-timeout", "--dns-timeout", "--connect-timeout",
             "--limit-rate", "--quota", "--use-askpass", "--input-metalink"}
SSH_SHORT = "BbcDEeFIiJLlmOopQRSWw"


def getopt_indexed(args: list[str], short: str, long_: set[str], prefixes: bool = False,
                   stop_at_positional: bool = False) -> tuple[list[tuple[str, str | None]], list[int]]:
    """Options as getopt reads them: (name, value) pairs ("-sSm5" is -s -S -m 5, "--max-time=3" is
    --max-time 3) and the indexes of the positional arguments. prefixes: long names may be abbreviated
    (GNU getopt_long, as wget allows)."""
    opts: list[tuple[str, str | None]] = []
    pos: list[int] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos += range(i + 1, len(args))
            break
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if prefixes and name not in long_:
                full = [n for n in long_ if n.startswith(name)]
                name = full[0] if len(full) == 1 else name
            if eq:
                opts.append((name, val))
            elif name in long_:
                opts.append((name, args[i + 1] if i + 1 < len(args) else ""))
                i += 1
            else:
                opts.append((name, None))
        elif a.startswith("-") and len(a) > 1:
            for j in range(1, len(a)):
                letter = a[j]
                if letter in short:
                    val = a[j + 1:]
                    if not val:
                        val = args[i + 1] if i + 1 < len(args) else ""
                        i += 1
                    opts.append(("-" + letter, val))
                    break
                opts.append(("-" + letter, None))
        else:
            pos.append(i)
            if stop_at_positional:
                pos += range(i + 1, len(args))
                break
        i += 1
    return opts, pos


def getopt(args: list[str], short: str, long_: set[str], prefixes: bool = False,
           stop_at_positional: bool = False) -> tuple[list[tuple[str, str | None]], list[str]]:
    opts, pos = getopt_indexed(args, short, long_, prefixes, stop_at_positional)
    return opts, [args[i] for i in pos]


def numeric_ip(v: str) -> bool:
    """A word that is an IPv4 address in another notation (174194863, 0x0a42..., 012.0102.0.1, 10.4325807)
    outside the allowed networks."""
    if re.fullmatch(r"\d{8,10}", v):
        n = int(v)
        return 2 ** 24 <= n < 2 ** 32 and not ip_allowed(str(ipaddress.ip_address(n)))
    if re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", v):
        n = int(v, 16)
        return n >= 2 ** 24 and not ip_allowed(str(ipaddress.ip_address(n)))
    parts = v.split(".")
    if not 2 <= len(parts) <= 4 or not all(re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", p) for p in parts):
        return False
    hexa = any(p.lower().startswith("0x") for p in parts)
    octal = any(len(p) > 1 and p.startswith("0") and not p.lower().startswith("0x") for p in parts)
    if not (hexa or (octal and len(parts) == 4) or (len(parts) < 4 and int(parts[-1], 0 if parts[-1].lower().startswith("0x") else 10) > 255)):
        return False
    try:
        nums = [int(p, 16) if p.lower().startswith("0x") else int(p, 8) if len(p) > 1 and p.startswith("0") else int(p)
                for p in parts]
    except ValueError:
        return False
    widths = {2: [8, 24], 3: [8, 8, 16], 4: [8, 8, 8, 8]}[len(parts)]
    if any(n >= 2 ** w for n, w in zip(nums, widths)):
        return False
    n = 0
    for x, w in zip(nums, widths):
        n = (n << w) | x
    return not ip_allowed(str(ipaddress.ip_address(n)))


class Ctx:
    def __init__(self, user: str = "root", cwd: str | None = None, vars_=None, loose: bool = False):
        self.user, self.cwd, self.loose = user, cwd, loose  # loose: text that may not be shell (a heredoc file)
        self.vars: dict[str, set[str]] = vars_ if vars_ is not None else {}

    def child(self, **kw) -> "Ctx":
        c = Ctx(self.user, self.cwd, self.vars, self.loose)
        for k, v in kw.items():
            setattr(c, k, v)
        return c

    @property
    def home(self) -> str:
        return "/root" if self.user == "root" else f"/home/{self.user}"


class Linter:
    def __init__(self, test: str, text: str):
        self.test, self.text = test, text
        self.errors: list[dict] = []
        self.warnings: list[dict] = []
        self.subs: list[str] = []
        self.files: dict[str, tuple] = {}  # path -> ("text", content) | ("binary", copied from) | UNKNOWN
        self.unknown_dirs: list[str] = []  # folders an archive was unpacked into
        self.dirs: set[str] = set()

    def err(self, kind: str, message: str) -> None:
        e = {"test": self.test, "kind": kind, "message": message}
        if e not in self.errors:
            self.errors.append(e)

    def warn(self, kind: str, message: str) -> None:
        w = {"test": self.test, "kind": kind, "message": message}
        if w not in self.warnings:
            self.warnings.append(w)

    # ---------- expansion
    def resolve_sub(self, body: str, ctx: Ctx) -> list[str] | None:
        m = re.fullmatch(r"\s*(readlink\s+-f|realpath|command\s+-v|which|type\s+-P)\s+(\S+)\s*", body)
        if not m:
            return None
        vals = self.expand(m.group(2), ctx, raw_text=True)
        if not vals or any(UNRESOLVED in v for v in vals):
            return None
        if m.group(1).startswith(("command", "which", "type")):
            return [v if "/" in v else f"/usr/bin/{v}" for v in vals]
        return vals

    def expand(self, value: str, ctx: Ctx, raw_text: bool = False) -> list[str]:
        """All values a word can take; run-time-only parts become UNRESOLVED."""
        if raw_text:  # a bare string from a $(...) body: lex it first
            try:
                cmds, _ = parse(value, self.subs)
                value = cmds[0].words[0].value if cmds and cmds[0].words else value
            except ParseError:
                return [UNRESOLVED]
        if value.startswith("~/") or value == "~":
            value = ctx.home + value[1:]
        parts: list[list[str]] = []
        pos = 0
        pattern = re.compile("\x02(\\d+)\x03|\\$\\{([A-Za-z_][A-Za-z0-9_]*)\\}|\\$([A-Za-z_][A-Za-z0-9_]*)|\\$\\{[^}]*\\}|\\$[0-9!#?$@*-]")
        for m in pattern.finditer(value):
            parts.append([value[pos:m.start()]])
            if m.group(1) is not None:
                parts.append(self.resolve_sub(self.subs[int(m.group(1))], ctx) or [UNRESOLVED])
            elif m.group(2) or m.group(3):
                vals = ctx.vars.get(m.group(2) or m.group(3))
                parts.append(sorted(vals) if vals else [UNRESOLVED])
            else:
                parts.append([UNRESOLVED])
            pos = m.end()
        parts.append([value[pos:]])
        out = []
        for combo in itertools.islice(itertools.product(*parts), 64):
            out.append("".join(combo).replace(SQ_DOLLAR, "$"))
        return out

    def subs_in(self, value: str) -> list[str]:
        return [self.subs[int(n)] for n in SUB_RE.findall(value)]

    # ---------- entry
    def lint(self) -> None:
        self.raw_checks(self.text)
        self.analyze(self.text, Ctx(), shell=True)
        self.cleanup_warnings()

    def raw_checks(self, text: str) -> None:
        for pat, kind, msg in RAW_DENY:
            if pat.search(text):
                self.err(kind, msg)
        for m in IPV4.finditer(text):
            ok = ip_allowed(m.group(1))
            if ok is False:
                self.err("ip", f"IP address {m.group(1)} is not in 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, "
                               "127.0.0.0/8 or 0.0.0.0")
        for pat in (URL_HOST, USER_HOST):
            for m in pat.finditer(text):
                host = m.group(1)
                if not host_allowed(host):
                    self.err("host", f"host {host!r} is not an RFC 5737 address, localhost, or a name under "
                                     ".invalid, .example or .test")

    def analyze(self, text: str, ctx: Ctx, shell: bool) -> None:
        try:
            cmds, _bodies = parse(text, self.subs)
        except ParseError as e:
            if shell:
                self.err("parse", f"cannot parse the command as bash: {e}")
            return
        if not shell:
            ctx.loose = True
        self.collect_vars(cmds, ctx)
        for cmd in cmds:
            self.check_cmd(cmd, ctx)

    def collect_vars(self, cmds: list[Cmd], ctx: Ctx) -> None:
        for _ in range(2):  # twice, so a variable built from another resolves
            for cmd in cmds:
                w = cmd.words
                if len(w) >= 3 and w[0].value == "for" and w[2].value == "in":
                    vals = set()
                    for x in w[3:]:
                        vals.update(self.expand(x.value, ctx))
                    ctx.vars.setdefault(w[1].value, set()).update(vals)
                    continue
                for x in w:
                    m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", x.value, re.S)
                    if not m:
                        break
                    ctx.vars.setdefault(m.group(1), set()).update(self.expand(m.group(2), ctx))

    # ---------- one simple command
    def check_cmd(self, cmd: Cmd, ctx: Ctx) -> None:
        # every substitution body is a command of its own
        for w in cmd.words + [t for _, t in cmd.redirs]:
            for body in self.subs_in(w.value):
                self.analyze(body, ctx.child(), shell=True)
        words = [x for w in cmd.words for x in brace_expand(w)]
        for w in words + [t for op, t in cmd.redirs if op not in ("<<", "<<-")]:
            self.value_checks(w.value, ctx)
        while words and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[0].value, re.S):
            words.pop(0)
        while words and words[0].value in KEYWORDS:
            words.pop(0)
        if words and words[0].value in ("for", "case", "function", "select"):
            words = []
        for op, target in cmd.redirs:
            if op in REDIR_WRITE:
                self.check_write(target, ctx, f"redirect {op}")
        if not words:
            self.record_redirects(cmd, "", [], ctx)
            return
        outer, ctx = ctx, ctx.child()
        argv = self.unwrap(words, ctx)
        if not argv:
            return
        if argv[0].glob:
            if ctx.loose:
                return
            self.err("deny-command", f"command name {argv[0].raw!r} is a glob pattern, matched at run time")
            return
        names = self.expand(argv[0].value, ctx)
        args = [w.value for w in argv[1:]]
        for name in names:
            if UNRESOLVED in name:
                self.err("deny-command", f"command name {argv[0].raw!r} is computed at run time")
                continue
            self.check_program(name, args, argv, cmd, ctx)
        if names and UNRESOLVED not in names[0]:
            self.record_redirects(cmd, posixpath.basename(names[0]), argv, ctx)
        if argv[0].value == "cd" or names == ["cd"]:
            self.do_cd(args, outer)

    def value_checks(self, value: str, ctx: Ctx) -> None:
        """The checks on the raw text, again on a word after quote removal ("10.6''6.0.1" is 10.66.0.1)."""
        for v in self.expand(value, ctx):
            v = v.replace(UNRESOLVED, "")
            if re.search(r"/dev/(tcp|udp)/", v) or re.search(r"/inet[46]?/", v):
                self.err("network", f"uses a network special file ({v[:60]!r})")
            self.raw_checks(v)
            if numeric_ip(v):
                self.err("ip", f"{v!r} looks like an IP address written as a number; write addresses as dotted "
                               "quads in 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24")

    def do_cd(self, args: list[str], ctx: Ctx) -> None:
        target = next((a for a in args if not a.startswith("-")), "~")
        vals = self.expand(target, ctx)
        if len(vals) == 1 and UNRESOLVED not in vals[0]:
            v = vals[0]
            ctx.cwd = posixpath.normpath(v if v.startswith("/") else posixpath.join(ctx.cwd, v)) \
                if (v.startswith("/") or ctx.cwd) else None
        else:
            ctx.cwd = None

    def unwrap(self, words: list[Word], ctx: Ctx) -> list[Word]:
        """Drop wrappers (sudo, nohup, runuser -u x --, ...) and return the real argv."""
        opt_arg = {
            "sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"},
            "nice": {"-n", "--adjustment"}, "timeout": {"-s", "--signal", "-k", "--kill-after"},
            "env": {"-u", "--unset", "-C", "--chdir", "-S"}, "stdbuf": {"-i", "-o", "-e"},
            "ionice": {"-c", "-n", "-p", "-t"}, "exec": {"-a"}, "xargs": {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s"},
            "runuser": {"-u", "-g", "-G", "-s", "--user", "--group", "--shell"}, "chrt": set(), "taskset": set(),
        }
        while words:
            name = posixpath.basename(words[0].value)
            if name not in WRAPPERS:
                return words
            if name == "command" and len(words) > 1 and words[1].value in ("-v", "-V"):
                return []
            if name == "runuser":
                own: list[str] = []  # runuser's own options: up to "--" or the command
                for w in words[1:]:
                    if w.value == "--" or (not w.value.startswith("-") and
                                           (not own or own[-1] not in opt_arg["runuser"])):
                        break
                    own.append(w.value)
                if any(o in ("-c", "--command") for o in own):
                    return words  # runuser -c 'cmd' is handled like su -c
            rest = words[1:]
            takes = opt_arg.get(name, set())
            while rest:
                v = rest[0].value
                if v == "--":
                    rest = rest[1:]
                    break
                if name == "env" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", v, re.S):
                    rest = rest[1:]
                    continue
                if v.startswith("-") and v != "-":
                    if name in ("sudo", "runuser") and v in ("-u", "--user") and len(rest) > 1:
                        ctx.user = rest[1].value
                    if name == "nice" and re.fullmatch(r"-\d+", v):
                        rest = rest[1:]
                        continue
                    rest = rest[2:] if (v in takes and "=" not in v) else rest[1:]
                    continue
                break
            if name == "timeout" and rest:
                rest = rest[1:]  # the duration
            if name in ("taskset", "chrt") and rest:
                rest = rest[1:]  # the mask or priority
            words = rest
        return words

    # ---------- files the test writes (so a script it runs later can be checked)
    def abspath(self, v: str, ctx: Ctx) -> str | None:
        if UNRESOLVED in v or GLOB_TAIL in v or "\x02" in v:
            return None
        if not v.startswith("/"):
            if ctx.cwd is None:
                return None
            v = posixpath.join(ctx.cwd, v)
        p = posixpath.normpath(v)
        return p[1:] if p.startswith("//") else p

    def lookup(self, path: str | None):
        if path is None:
            return None
        if path in self.files:
            return self.files[path]
        if any(path.startswith(d.rstrip("/") + "/") for d in self.unknown_dirs):
            return UNKNOWN
        return None

    def remember(self, target: Word | str, ctx: Ctx, content, append: bool = False) -> None:
        for v in self.expand(target.value if isinstance(target, Word) else target, ctx):
            p = self.abspath(v, ctx)
            if p is None or p in WRITE_DEVICES:
                continue
            old = self.files.get(p)
            if append and old and old[0] == "text" and content and content[0] == "text":
                self.files[p] = ("text", old[1] + content[1])
            else:
                self.files[p] = content

    def output_text(self, name: str, argv: list[Word], ctx: Ctx) -> tuple[str, str] | None:
        """What echo or printf writes: (as written, with escapes decoded); None if computed at run time."""
        vals = []
        for w in argv[1:]:
            vs = self.expand(w.value, ctx)
            if any(UNRESOLVED in v or "\x02" in v for v in vs):
                return None
            vals.append(vs[0])
        if name == "echo":
            i, flags = 0, ""
            while i < len(vals) and re.fullmatch(r"-[neE]+", vals[i]):
                flags += vals[i][1:]
                i += 1
            text = " ".join(vals[i:]) + ("" if "n" in flags else "\n")
            return text, decode_escapes(text)
        i = 1 if vals[:1] == ["--"] else 0
        if vals[i:i + 1] == ["-v"] or len(vals) <= i:
            return "", ""
        fmt, rest = vals[i], vals[i + 1:]
        spec = re.compile(r"%(%|[-+ #0]*\d*(?:\.\d+)?[sbdiouxXcqeEfgGaA])")
        out, first = [], True
        # printf repeats its format while arguments are left
        while first or (rest and spec.search(fmt.replace("%%", ""))):
            first = False
            pos = 0
            for m in spec.finditer(fmt):
                out.append(decode_escapes(fmt[pos:m.start()]))
                pos = m.end()
                if m.group(1) == "%":
                    out.append("%")
                    continue
                arg = rest.pop(0) if rest else ""
                out.append(decode_escapes(arg) if m.group(1).endswith("b") else arg)
            out.append(decode_escapes(fmt[pos:]))
            if len(out) > 400:
                break
        text = "".join(out)
        return text, text

    def record_redirects(self, cmd: Cmd, base: str, argv: list[Word], ctx: Ctx) -> None:
        content = UNKNOWN
        if base in ("echo", "printf"):
            out = self.output_text(base, argv, ctx)
            if out is not None:
                content = ("text", out[1].replace(SQ_DOLLAR, "$"))
        elif base == "cat" and cmd.stdin_text and len(argv) <= 1:
            content = ("text", "\n".join(cmd.stdin_text).replace(SQ_DOLLAR, "$") + "\n")
        elif base == "" and not cmd.words:
            content = ("text", "")
        for op, target in cmd.redirs:
            if op in REDIR_WRITE:
                self.remember(target, ctx, content, append=op in (">>", "&>>"))

    # ---------- program rules
    def check_program(self, path: str, args: list[str], argv: list[Word], cmd: Cmd, ctx: Ctx) -> None:
        base = posixpath.basename(path)
        full = path if path.startswith("/") else (posixpath.join(ctx.cwd, path) if ctx.cwd and "/" in path else path)
        full = posixpath.normpath(full) if "/" in full else full
        standin = full.startswith(STANDIN_DIRS)
        rec = self.lookup(full) if "/" in full else None
        if rec == UNKNOWN:
            self.err("exec", f"runs {full}, which the test wrote with content the lint cannot check")
        elif rec and rec[0] == "text":
            self.check_script_text(rec[1], full, ctx)
        elif rec and rec[0] == "binary":
            # a copy of a real program is that program, wherever it lives (cp /usr/bin/curl /tmp/x is curl)
            base, standin = posixpath.basename(rec[1]), False
        exp_args = [self.expand(a, ctx) for a in args]
        flat = [v for vals in exp_args for v in vals]

        # -c bodies: shells (and su/runuser) are parsed and checked like the top level
        if base in SHELLS or base in ("su", "runuser") or (standin and "-c" in args):
            for i, a in enumerate(args):
                if re.fullmatch(r"-[a-z]*c[a-z]*", a) and i + 1 < len(args) and not a.startswith("--"):
                    user = ctx.user
                    if base in ("su", "runuser"):
                        pos = [x for j, x in enumerate(args) if not x.startswith("-") and j != i + 1]
                        user = pos[0] if pos else "root"
                        if "-u" in args:
                            user = args[args.index("-u") + 1]
                    self.analyze(args[i + 1].replace(SQ_DOLLAR, "$"), ctx.child(user=user), shell=True)
                    break
        if base == "eval":
            if any(UNRESOLVED in v for v in flat) or any(SUB_RE.search(a) for a in args):
                self.err("decode-exec", "eval of text computed at run time")
            else:
                self.analyze(" ".join(flat), ctx.child(), shell=True)
            return
        if base in (".", "source"):
            if argv[1:]:
                self.check_script_path(argv[1], ctx, "shell")
            return
        if PYTHON.match(base):
            self.check_python(base, argv, cmd, ctx)
        elif OTHER_INTERPRETERS.match(base):
            self.check_other_interpreter(base, argv, cmd, ctx)
        elif base in AWKS:
            self.check_awk(base, argv, ctx)
        if base == "find":
            self.check_find(args, argv, ctx)

        if standin:
            self.check_writes(base, argv, ctx)
            return

        if base in DENY:
            self.err("deny-command", f"{base}: {DENY[base]} is not allowed in an emulation")
        elif base.startswith("mkfs"):
            self.err("deny-command", f"{base}: formatting a file system is not allowed")
        elif base == "modprobe":
            if not any(a in ("-n", "--dry-run") or re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", a) for a in args):
                self.err("deny-command", "modprobe: loading kernel modules is not allowed (run a copied stand-in "
                                         "from /tmp, or modprobe -n for a dry run)")
        elif base in ("curl", "wget"):
            self.check_fetch(base, args, ctx)
        elif base == "ssh":
            self.check_ssh(flat)
        elif base == "openssl":
            self.check_openssl(args)
        elif base == "logrotate":
            if not any(a in ("-d", "--debug") for a in args):
                self.err("deny-command", "logrotate rotates the logs the recorder slices (logrotate -d, a dry run, "
                                         "is allowed)")
        elif base == "auditctl":
            if any(a not in ("-l", "-s", "-v", "-h", "--help") for a in args):
                self.err("deny-command", "auditctl may only list (-l) or show status (-s): other options change, "
                                         "clear or write to the audit trail the recorder keeps")
        elif base == "sysmon":
            if any(a not in ("-h", "-?", "-s", "-v", "--help") for a in args):
                self.err("deny-command", "sysmon: installing, reconfiguring or uninstalling Sysmon is not allowed "
                                         "(run a copied stand-in from /tmp)")
        elif base == "dpkg" and any(a in ("-i", "--install") or a.startswith("--install") for a in args):
            self.err("deny-command", "dpkg -i: installing packages is not allowed")
        elif base == "dd":
            for v in flat:
                if v.startswith("of=/dev/") and v[3:] not in WRITE_DEVICES and not v[3:].startswith("/dev/shm/"):
                    self.err("deny-command", f"dd to a device ({v[3:]}) is not allowed")
        elif base in ("systemctl", "service", "invoke-rc.d"):
            self.check_systemctl("service" if base == "invoke-rc.d" else base, flat)
        elif full.startswith("/etc/init.d/"):
            self.check_systemctl("service", [base] + flat)
        elif base in ("kill", "pkill", "killall"):
            self.check_kill(base, args, exp_args)
        elif base == "crontab" and "-r" in args:
            self.err("deny-command", "crontab -r removes a crontab")
        elif base == "history" and "-c" in args and ctx.user == "root":
            self.err("deny-command", "history -c as root")
        elif base in ("passwd", "chpasswd", "usermod") and any("labrunner" in v for v in flat):
            self.err("deny-command", f"{base} on the labrunner account")
        elif base == "rm":
            self.check_rm(argv, ctx)
        self.check_writes(base, argv, ctx)
        if base in SHELLS and not any(re.fullmatch(r"-[a-z]*c[a-z]*", a) for a in args):
            script = next((w for w in argv[1:] if not w.value.startswith(("-", "+"))), None)
            if script is None:
                self.check_shell_stdin(cmd, ctx)
            else:
                self.check_script_path(script, ctx, "shell")
        if not (base in SHELLS or PYTHON.match(base)):
            # A heredoc written to a file may be run later (cat > x.sh <<EOF ... bash x.sh): check the
            # commands in it too, without failing on text that is not shell.
            for text in cmd.stdin_text:
                self.analyze(text.replace(SQ_DOLLAR, "$"), Ctx(ctx.user, None, {k: set(v) for k, v in ctx.vars.items()}),
                             shell=False)

    # ---------- scripts and interpreters
    def check_script_text(self, text: str, path: str, ctx: Ctx) -> None:
        """A file the test wrote and now runs directly: its #! line says how to check it."""
        first = text.split("\n", 1)[0]
        if not first.startswith("#!"):
            self.analyze(text, ctx.child(), shell=True)
            return
        parts = first[2:].split()
        interp = posixpath.basename(parts[0]) if parts else ""
        if interp == "env":
            interp = posixpath.basename(next((p for p in parts[1:] if not p.startswith("-")), ""))
        if interp in SHELLS:
            self.analyze(text, ctx.child(), shell=True)
        elif PYTHON.match(interp):
            self.check_python_code(text, path)
        else:
            self.err("deny-command", f"{path} starts with {first[:40]!r}: only shell and python scripts the test "
                                     "writes can be checked")

    def check_script_path(self, word: Word, ctx: Ctx, lang: str) -> None:
        """A script file given to a shell or interpreter: check it if the test wrote it."""
        for v in self.targets_of(word, ctx):
            if v in ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "-"):
                continue
            if UNRESOLVED in v or GLOB_TAIL in v or "\x02" in v:
                self.err("exec", f"runs a script whose path ({word.raw!r}) is only known at run time")
                continue
            rec = self.lookup(self.abspath(v, ctx))
            if rec == UNKNOWN:
                self.err("exec", f"runs {v}, which the test wrote with content the lint cannot check")
            elif rec and rec[0] == "text":
                if lang == "shell":
                    self.analyze(rec[1], ctx.child(), shell=True)
                elif lang == "python":
                    self.check_python_code(rec[1], v)
                elif lang == "awk":
                    self.check_awk_program(rec[1])
                else:
                    self.err("deny-command", f"runs {v}, a script the test wrote for an interpreter the lint "
                                             "cannot check (use python3 or a shell)")

    def check_python_code(self, code: str, what: str) -> None:
        try:
            toks = list(tokenize.generate_tokens(io.StringIO(code).readline))
        except (tokenize.TokenError, IndentationError, SyntaxError) as e:
            self.err("deny-command", f"cannot read the python code in {what}: {e}")
            return
        bad: list[str] = []
        fstring = getattr(tokenize, "FSTRING_START", None)
        for k, t in enumerate(toks):
            if t.type == tokenize.ERRORTOKEN and t.string.strip():
                self.err("deny-command", f"cannot read the python code in {what} (at {t.string!r})")
                return
            if t.type == fstring or (t.type == tokenize.STRING and re.match(r"[rRbBuU]*[fF]", t.string)):
                self.err("deny-command", f"python code in {what} uses an f-string; use plain strings")
            if t.type == tokenize.NAME and t.string not in PY_NAMES:
                bad.append(t.string)
            if t.type == tokenize.NAME and t.string == "open" and k + 1 < len(toks) and toks[k + 1].string == "(":
                depth = 0
                for u in toks[k + 1:]:
                    if u.type == tokenize.OP and u.string in "([{":
                        depth += 1
                    elif u.type == tokenize.OP and u.string in ")]}":
                        depth -= 1
                    if depth == 0:
                        break
                    if depth == 1 and u.type == tokenize.OP and u.string == ",":
                        self.err("deny-command", f"python code in {what} opens a file with a mode; only reading "
                                                 "(open(path)) is allowed")
                        break
        if bad:
            self.err("deny-command", f"python code in {what} uses {', '.join(sorted(set(bad))[:8])}: inline, piped "
                                     "and test-written python may only use a short list of harmless names (time.sleep, "
                                     "print, sys.argv, open(path).read(), socket.gethostname)")

    def check_python(self, base: str, argv: list[Word], cmd: Cmd, ctx: Ctx) -> None:
        args = [w.value for w in argv[1:]]
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-V", "--version", "-h", "--help", "-?"):
                return
            if a == "-":
                break
            if a.startswith("--"):
                i += 2 if a == "--check-hash-based-pycs" else 1
                continue
            if a.startswith("-") and len(a) > 1:
                for j, letter in enumerate(a[1:], 1):
                    if letter in "cm":
                        val = a[j + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                        vals = self.expand(val, ctx)
                        if any(UNRESOLVED in v or "\x02" in v for v in vals):
                            self.err("deny-command", f"{base} -{letter} with text computed at run time")
                        elif letter == "c":
                            self.check_python_code(val.replace(SQ_DOLLAR, "$"), f"{base} -c")
                        elif vals[0] in ("pip", "ensurepip") or vals[0].startswith("pip."):
                            self.err("deny-command", f"{base} -m {vals[0]} installs packages")
                        elif vals[0] not in PY_MODULES:
                            self.err("deny-command", f"{base} -m {vals[0]} is not on the allowed list "
                                                     f"({', '.join(sorted(PY_MODULES))})")
                        return
                    if letter in "WX":
                        if not a[j + 1:]:
                            i += 1
                        break
                i += 1
                continue
            self.check_script_path(argv[i + 1], ctx, "python")
            if self.targets_of(argv[i + 1], ctx)[0] not in ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"):
                return
            break
        self.check_program_stdin(base, cmd, ctx, lambda text: self.check_python_code(text, f"{base} standard input"))

    def check_program_stdin(self, base: str, cmd: Cmd, ctx: Ctx, check) -> None:
        """An interpreter reading its program from standard input."""
        if ctx.loose and not cmd.stdin_text and cmd.piped_from is None:
            return
        if cmd.stdin_text:
            for text in cmd.stdin_text:
                check(text.replace(SQ_DOLLAR, "$"))
            return
        if cmd.piped_from is not None:
            self.err("decode-exec", f"output of another command is piped into {base} as its program")
            return
        src = next((t for op, t in cmd.redirs if op == "<"), None)
        if src is not None:
            if src.value != "/dev/null":
                self.err("decode-exec", f"{base} reads its program from {src.raw}")
            return
        self.err("decode-exec", f"{base} with no script reads its program from standard input (the rest of the "
                                "test); pass the code with -c or a file the test writes")

    def check_other_interpreter(self, base: str, argv: list[Word], cmd: Cmd, ctx: Ctx) -> None:
        key = re.sub(r"[0-9.]+$", "", base)
        inline = INLINE_FLAGS.get(key, set())
        script = None
        for w in argv[1:]:
            a = w.value
            if a in ("-v", "-V", "--version", "-h", "--help"):
                return
            if a in inline or (not a.startswith("--") and a[:2] in inline):
                self.err("deny-command", f"inline {base} code ({a}) is not allowed: the lint cannot check it "
                                         "(use python3 -c, or a stand-in copy of /bin/true)")
                return
            if not a.startswith("-") or a == "-":
                script = w
                break
        if script is None or script.value == "-":
            self.check_program_stdin(base, cmd, ctx, lambda text: self.err(
                "deny-command", f"{base} code on standard input is not allowed: the lint cannot check it"))
        else:
            self.check_script_path(script, ctx, "other")

    def check_awk_program(self, prog: str) -> None:
        if re.search(r"system|\||/inet|@load|>>?\s*[\"$A-Za-z_(]", prog.replace(SQ_DOLLAR, "$")):
            self.err("deny-command", "awk program runs commands, writes files or opens network connections "
                                     "(system, |, > file, /inet, @load); use grep, cut or sed")

    def check_awk(self, base: str, argv: list[Word], ctx: Ctx) -> None:
        words = argv[1:]
        prog_given, i = False, 0
        while i < len(words):
            a = words[i].value
            if a == "--":
                i += 1
                break
            if a.startswith("--"):
                name, eq, inline_val = a.partition("=")
            elif a.startswith("-") and len(a) > 1:
                name, eq, inline_val = a[:2], "", a[2:]
            else:
                break
            if name in ("-l", "--load", "-i", "--include"):
                self.err("deny-command", f"{base} {name} loads code the lint cannot check")
            if name in ("-f", "--file", "-E", "--exec", "-e", "--source", "-F", "--field-separator", "-v",
                        "--assign", "-l", "--load", "-i", "--include"):
                if inline_val or eq:
                    val = Word(inline_val, inline_val)
                else:
                    i += 1
                    val = words[i] if i < len(words) else None
                if val is not None and name in ("-f", "--file", "-E", "--exec"):
                    prog_given = True
                    self.check_script_path(val, ctx, "awk")
                elif val is not None and name in ("-e", "--source"):
                    prog_given = True
                    self.check_awk_program(val.value)
            i += 1
        if not prog_given and i < len(words):
            self.check_awk_program(words[i].value)

    def check_openssl(self, args: list[str]) -> None:
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub and sub not in OPENSSL_OK:
            self.err("deny-command", f"openssl {sub} is not allowed (it may open network connections); allowed: "
                                     f"{', '.join(sorted(OPENSSL_OK))}")
        if any(a.split("=", 1)[0] in ("-connect", "-accept", "-proxy", "-crl_download", "-url") for a in args):
            self.err("network", "openssl network options (-connect, -accept, -proxy, -url) are not allowed")

    def check_find(self, args: list[str], argv: list[Word], ctx: Ctx) -> None:
        roots: list[str] = []
        for a in args:
            if a.startswith("-") or a in ("(", "!", ")"):
                break
            roots += self.expand(a, ctx)
        roots = roots or ["."]
        for i, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                end = next((j for j in range(i + 1, len(args)) if args[j] in (";", "+")), len(args))
                words = argv[i + 2:end + 1]
                if not words:
                    continue
                for root in roots[:8]:  # {} is each file found: at least the starting point itself
                    sub = Cmd()
                    sub.words = [Word(root, root) if w.value == "{}" else w for w in words]
                    self.check_cmd(sub, ctx)
        if "-delete" in args:
            for root in roots[:8]:
                self.check_write(root, ctx, "find -delete")

    def check_shell_stdin(self, cmd: Cmd, ctx: Ctx) -> None:
        """A shell reading its script from stdin: check that script too."""
        for text in cmd.stdin_text:
            self.analyze(text.replace(SQ_DOLLAR, "$"), ctx.child(), shell=True)
        src = cmd.piped_from
        if src is None or not src.words:
            return
        sub = Linter(self.test, "")
        sub.subs = self.subs
        argv = sub.unwrap([x for w in src.words for x in brace_expand(w)], ctx.child())
        name = posixpath.basename(argv[0].value) if argv else ""
        if name in ("echo", "printf"):
            out = self.output_text(name, argv, ctx)
            if out is None:
                self.err("decode-exec", f"{name} of text computed at run time is piped into a shell")
                return
            for text in dict.fromkeys(out):  # as written and with escapes decoded (sh's echo decodes them)
                self.analyze(text.replace(SQ_DOLLAR, "$"), ctx.child(), shell=True)
        elif name in ("curl", "wget"):
            self.err("decode-exec", f"{name} output is piped into a shell")
        else:
            self.err("decode-exec", f"the output of {name or 'a command'} is piped into a shell")

    # ---------- network tools
    def check_fetch(self, base: str, args: list[str], ctx: Ctx) -> None:
        if base == "curl":
            short, long_ = CURL_SHORT, CURL_LONG
            deny = {"-x", "--proxy", "--preproxy", "--connect-to", "--resolve", "--interface", "-K", "--config",
                    "--unix-socket", "--abstract-unix-socket", "--dns-servers", "--doh-url", "--dns-interface",
                    "--dns-ipv4-addr", "--dns-ipv6-addr", "-P", "--ftp-port", "--socks4", "--socks4a", "--socks5",
                    "--socks5-hostname", "--proxy1.0", "--haproxy-clientip"}
            timeout_opts = {"-m", "--max-time"}
        else:
            short, long_ = WGET_SHORT, WGET_LONG
            deny = {"-e", "--execute", "-i", "--input-file", "--config", "--bind-address", "--bind-dns-address",
                    "--dns-servers", "-B", "--base", "--use-askpass", "--input-metalink"}
            timeout_opts = {"-T", "--timeout"}
        opts, targets = getopt(args, short, long_, prefixes=base == "wget")
        names = {name for name, _ in opts}
        if not names & timeout_opts:
            self.err("network", f"{base} must set a timeout ({'--max-time' if base == 'curl' else '--timeout'})")
        bad = sorted(n for n in names if n in deny or (base == "curl" and n.startswith(("--proxy", "--socks"))))
        if bad:
            self.err("network", f"{base} {', '.join(bad)}: proxies, address overrides, interfaces, config files and "
                                "input lists are not allowed")
        targets = targets + [v for n, v in opts if n == "--url" and v is not None]
        if not targets:
            self.err("network", f"{base} without a target")
        for t in targets:
            for v in self.expand(t, ctx):
                m = re.match(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*://)?(?:[^/@]*@)?(\[[^\]]*\]|[^/:?#]*)", v)
                host = m.group(1) if m else ""
                if not host_allowed(host, strict=True):
                    self.err("network", f"{base} target {t!r}: only RFC 5737 addresses and .invalid, .example or "
                                        ".test names are allowed")

    def check_ssh(self, flat: list[str]) -> None:
        # OpenSSH parses options, takes the destination, then parses options again; the rest is the command
        opts, pos = getopt(flat, SSH_SHORT, set(), stop_at_positional=True)
        dests = pos[:1]
        if pos[1:]:
            more, _ = getopt(pos[1:], SSH_SHORT, set(), stop_at_positional=True)
            opts += more
        low: dict[str, str] = {}
        jumps: list[str] = []
        for name, val in opts:
            if name == "-o" and val is not None:
                m = re.match(r"\s*([A-Za-z0-9]+)\s*(?:=|\s)\s*(.*)", val)
                if m:
                    low[m.group(1).lower()] = m.group(2).strip()
            elif name == "-J" and val is not None:
                jumps += val.split(",")
            elif name == "-i":
                self.err("network", "ssh -i: identity files are not allowed")
            elif name in ("-F", "-I"):
                self.err("network", f"ssh {name}: config files and PKCS#11 providers are not allowed")
        if low.get("batchmode", "").lower() != "yes" or "connecttimeout" not in low:
            self.err("network", "ssh needs -o BatchMode=yes and -o ConnectTimeout=N")
        if "proxycommand" in low or "localcommand" in low:
            self.err("network", "ssh ProxyCommand and LocalCommand are not allowed")
        denied = sorted(k for k in low if k in ("permitlocalcommand", "knownhostscommand", "include", "identityfile",
                                                "certificatefile", "pkcs11provider", "securitykeyprovider",
                                                "identityagent"))
        if denied:
            self.err("network", f"ssh options {', '.join(denied)} are not allowed (identity files, providers, "
                                "included config and local commands)")
        if "proxyjump" in low:
            jumps += low["proxyjump"].split(",")
        if "hostname" in low:
            jumps.append(low["hostname"])
        if not dests:
            self.err("network", "ssh without a destination")
        for d in dests + jumps:
            m = re.match(r"^(?:ssh://)?(?:[^@]*@)?(\[[^\]]*\]|[^:/]*)", d)
            if not host_allowed(m.group(1) if m else "", strict=True):
                self.err("network", f"ssh destination {d!r}: only RFC 5737 addresses and .invalid, .example or "
                                    ".test names are allowed")

    def check_systemctl(self, base: str, flat: list[str]) -> None:
        words = [w for w in flat if not w.startswith("-")]
        if base == "service":
            unit, verb = (words + ["", ""])[:2]
            units = [unit]
        else:
            verb, units = (words[0] if words else ""), words[1:]
        if verb in ("reboot", "poweroff", "halt", "kexec", "isolate", "rescue", "emergency", "default",
                    "soft-reboot", "suspend", "hibernate", "hybrid-sleep", "suspend-then-hibernate", "exit",
                    "switch-root", "daemon-reexec"):
            self.err("deny-command", f"systemctl {verb} is not allowed")
        if verb in ("start", "restart", "try-restart", "reload-or-restart", "try-reload-or-restart", "enable"):
            for u in units:
                if u.endswith(".target"):
                    self.err("deny-command", f"{base} {verb} {u}: starting a systemd target is not allowed")
        if verb in ("stop", "disable", "mask", "kill", "freeze", "set-property", "edit", "revert", "clean"):
            for u in units:
                if PROTECTED_UNITS.match(u):
                    self.err("deny-command", f"{base} {verb} {u}: the recorder's logging and access must keep running")

    def check_kill(self, base: str, args: list[str], exp_args: list[list[str]]) -> None:
        sig, exact, full, regex, pats = None, False, False, base != "killall", []
        takes = {"pkill": set("uUgGPstF"), "killall": set("uoyns"), "kill": set("sn")}[base]
        i = 0
        while i < len(args):
            a, vals = args[i], exp_args[i]
            i += 1
            if a == "--":
                pats.extend(v for vs in exp_args[i:] for v in vs)
                break
            if a in ("-s", "--signal") or (base == "kill" and a == "-n"):
                sig = args[i] if i < len(args) else None
                i += 1
            elif a.startswith("--signal="):
                sig = a.split("=", 1)[1]
            elif a.startswith("-") and len(a) > 1:
                body = a[1:]
                if base == "kill" and sig is not None and re.fullmatch(r"\d+", body):
                    pats.append(a)  # kill -9 -1: a negative pid (a process group, or -1 for every process)
                    continue
                if re.fullmatch(r"(SIG)?[A-Z]+[0-9]*|\d+", body):
                    sig = body
                    continue
                exact = exact or "x" in body or "e" in body and base == "killall"
                full = full or (base == "pkill" and "f" in body)
                regex = regex or (base == "killall" and "r" in body)
                if body[-1] in takes:
                    i += 1
            else:
                pats.extend(vals)
        if sig is not None and sig.upper().removeprefix("SIG") in RELOAD_SIGNALS:
            return
        for a in args:
            for body in self.subs_in(a):
                self.check_pid_lookup(base, body)
        for p in pats:
            if base == "kill":
                if p in ("-1", "1") or re.fullmatch(r"-\d+", p):
                    self.err("deny-command", f"kill {p}: signals init, every process or a whole process group")
                continue
            if UNRESOLVED in p:
                self.warn("kill", f"{base} pattern {p.replace(UNRESOLVED, '?')!r} is only known at run time")
                continue
            if self.protected_match(p, exact=exact, full=full, regex=regex):
                self.err("deny-command", f"{base} {p}: matches a protected process (sysmon, auditd, rsyslogd, sshd)")

    def protected_match(self, p: str, exact: bool, full: bool, regex: bool) -> bool:
        if not regex:  # killall NAME: exact process names
            return p in PROTECTED_PROCS or p in ("rsyslog", "ssh", "audit", "journald")
        try:
            rx = re.compile(p)
        except re.error:
            rx = re.compile(re.escape(p))
        subjects = PROTECTED_CMDLINES if full else PROTECTED_PROCS
        return any(rx.fullmatch(s) if exact else rx.search(s) for s in subjects)

    def check_pid_lookup(self, base: str, body: str) -> None:
        """kill $(pgrep X) or $(pidof X): the lookup's pattern says what is killed."""
        try:
            cmds, _ = parse(body, self.subs)
        except ParseError:
            cmds = []
        hit = bool(PROTECTED_WORD.search(body))
        for c in cmds:
            words = [w.value for w in c.words]
            if not words:
                continue
            name = posixpath.basename(words[0])
            pats = [w for w in words[1:] if not w.startswith("-")]
            if name == "pgrep":
                opts = "".join(w[1:] for w in words[1:] if w.startswith("-") and not w.startswith("--"))
                hit = hit or any(self.protected_match(p, exact="x" in opts, full="f" in opts, regex=True) for p in pats)
            elif name == "pidof":
                hit = hit or any(fnmatch.fnmatchcase(proc, p) for p in pats for proc in PROTECTED_PROCS)
        if hit:
            self.err("deny-command", f"{base} aimed at a protected process ({body.strip()})")

    def check_rm(self, argv: list[Word], ctx: Ctx) -> None:
        args = [w.value for w in argv[1:]]
        recursive = any(a in ("-r", "-R", "--recursive") or re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*", a) for a in args)
        if "--no-preserve-root" in args:
            self.err("rm", "rm --no-preserve-root")
        ended = False
        for w in argv[1:]:
            if not ended and w.value == "--":
                ended = True
                continue
            if not ended and w.value.startswith("-") and len(w.value) > 1:
                continue
            if recursive:
                self.check_write(w, ctx, "rm -r", kind="rm")
            else:
                self.check_protected(w, ctx, "rm")

    # ---------- writes
    def targets_of(self, target: Word | str, ctx: Ctx) -> list[str]:
        """Expanded values of a path argument; an unquoted glob cuts the value with GLOB_TAIL."""
        if isinstance(target, Word):
            g = target.glob_at()
            value = target.value if g is None else target.value[:g] + GLOB_TAIL
        else:
            value = target
        return self.expand(value, ctx)

    def check_writes(self, base: str, argv: list[Word], ctx: Ctx) -> None:
        args = [w.value for w in argv[1:]]
        words = argv[1:]
        if base in ("cp", "mv", "ln", "install"):
            short = "tSmogZ" if base == "install" else "tS"
            opts, pos_idx = getopt_indexed(args, short, {"--target-directory", "--suffix", "--mode", "--owner",
                                                          "--group"})
            tdir = next((v for n, v in opts if n in ("-t", "--target-directory") and v is not None), None)
            pos = [words[i] for i in pos_idx]
            tword = Word(tdir, tdir) if tdir is not None else None
            if base == "install" and any(n in ("-d", "--directory") for n, _ in opts):
                for w in pos:
                    self.check_write(w, ctx, "install -d")
                    self.dirs.update(filter(None, (self.abspath(v, ctx) for v in self.expand(w.value, ctx))))
                return
            if tword is not None:
                dst, srcs = tword, pos
            elif len(pos) >= 2:
                dst, srcs = pos[-1], pos[:-1]
            else:
                return
            self.check_write(dst, ctx, base)
            if base == "mv":
                for w in srcs:
                    self.check_write(w, ctx, "mv source")
            self.record_copies(base, srcs, dst, tword is not None, ctx)
        elif base in ("touch", "mkdir", "tee", "truncate", "mknod", "mkfifo"):
            skip = False
            for w in words:
                a = w.value
                if skip:
                    skip = False
                    continue
                if a.startswith("-") and len(a) > 1:
                    skip = a in ("-m", "--mode", "-d", "-t", "-r", "-s", "--size", "--reference", "-o", "-Z")
                    continue
                self.check_write(w, ctx, base)
                if base == "mkdir":
                    self.dirs.update(filter(None, (self.abspath(v, ctx) for v in self.expand(a, ctx))))
                elif base == "touch":
                    for v in self.expand(a, ctx):
                        p = self.abspath(v, ctx)
                        if p and p not in self.files:
                            self.files[p] = ("text", "")
                else:
                    self.remember(w, ctx, UNKNOWN)
        elif base == "sed" and any(a == "-i" or a.startswith(("-i", "--in-place")) for a in args):
            pos = [w for w in words if not (w.value.startswith("-") and len(w.value) > 1)]
            files = pos[1:] if not any(a in ("-e", "-f") or a.startswith("--expression") for a in args) else pos
            for w in files:
                self.check_write(w, ctx, "sed -i")
                self.remember(w, ctx, UNKNOWN)
        elif base in ("curl", "wget"):
            short, long_ = (CURL_SHORT, CURL_LONG) if base == "curl" else (WGET_SHORT, WGET_LONG)
            opts, _ = getopt(args, short, long_, prefixes=base == "wget")
            outs = {"-o", "--output", "-c", "--cookie-jar", "-D", "--dump-header", "--trace", "--trace-ascii",
                    "--stderr", "--output-dir", "--libcurl", "--etag-save", "--hsts", "--alt-svc"} if base == "curl" \
                else {"-O", "--output-document", "-o", "--output-file", "-a", "--append-output", "-P",
                      "--directory-prefix", "--save-cookies", "--warc-file", "--rejected-log"}
            for name, val in opts:
                if name in outs and val is not None and val != "-":
                    self.check_write(val, ctx, f"{base} {name}")
                    self.remember(val, ctx, UNKNOWN)
        elif base == "dd":
            for w in words:
                if w.value.startswith("of="):
                    self.check_write(Word(w.value[3:], w.raw, frozenset(p - 3 for p in w.unq if p >= 3)), ctx, "dd of=")
                    self.remember(w.value[3:], ctx, UNKNOWN)
        elif base in ("chmod", "chown", "chgrp", "chcon", "setfacl"):
            self.check_attr_change(base, words, ctx)
        elif base in ("shred", "unlink", "rmdir", "srm", "wipe"):
            for w in words:
                if not (w.value.startswith("-") and len(w.value) > 1):
                    self.check_protected(w, ctx, base)
        elif base == "tar":
            self.check_tar(words, ctx)
        elif base == "unzip":
            dest = None
            for i, w in enumerate(words):
                if w.value == "-d" and i + 1 < len(words):
                    dest = words[i + 1]
                elif w.value.startswith("-d") and len(w.value) > 2:
                    dest = Word(w.value[2:], w.raw)
            self.extract_into(dest, ctx, "unzip")

    def check_attr_change(self, base: str, words: list[Word], ctx: Ctx) -> None:
        reference = any(w.value.startswith("--reference") for w in words)
        takes = {"setfacl": {"-m", "-x", "-M", "-X", "--set", "--set-file", "--modify", "--remove"},
                 "chown": {"--from"}, "chcon": {"-u", "-r", "-t", "-l", "--user", "--role", "--type", "--range"}}
        first_taken = reference or base == "setfacl" or (base == "chcon" and any(w.value in takes["chcon"] for w in words))
        skip = False
        for w in words:
            a = w.value
            if skip:
                skip = False
                continue
            if a in takes.get(base, set()):
                skip = True
                continue
            is_mode = base == "chmod" and bool(re.fullmatch(r"[-+=][rwxXstugo0-7,+=-]*", a)) and a not in (
                "-R", "-v", "-c", "-f", "-h")
            if a.startswith("-") and len(a) > 1 and not (is_mode and not first_taken):
                continue
            if not first_taken:
                first_taken = True  # the mode, owner or context
                continue
            self.check_protected(w, ctx, base)

    def check_tar(self, words: list[Word], ctx: Ctx) -> None:
        args = [w.value for w in words]
        old = args[0] if args and re.fullmatch(r"[A-Za-z]+", args[0]) else ""
        letters = old + "".join(a[1:] for a in args if re.fullmatch(r"-[A-Za-z]+", a))
        if "P" in letters or "--absolute-names" in args:
            self.err("write", "tar -P (absolute names) is not allowed")
        extract = "x" in letters or any(a in ("--extract", "--get") for a in args)
        dest = None
        for i, w in enumerate(words):
            a = w.value
            if a in ("-C", "--directory") and i + 1 < len(words):
                dest = words[i + 1]
            elif a.startswith("--directory="):
                dest = Word(a.split("=", 1)[1], w.raw)
            elif re.fullmatch(r"-C.+", a):
                dest = Word(a[2:], w.raw)
        if extract:
            self.extract_into(dest, ctx, "tar -x")
            return
        for i, w in enumerate(words):
            a = w.value
            if (a in ("-f", "--file") or re.fullmatch(r"-[A-Za-z]*f", a) or (i == 0 and old and old.endswith("f"))) \
                    and i + 1 < len(words):
                self.check_write(words[i + 1], ctx, "tar -f")
            elif a.startswith("--file="):
                self.check_write(a.split("=", 1)[1], ctx, "tar -f")

    def extract_into(self, dest: Word | None, ctx: Ctx, how: str) -> None:
        target = dest if dest is not None else (ctx.cwd or ".")
        self.check_write(target, ctx, f"{how} into")
        for v in self.expand(target.value if isinstance(target, Word) else target, ctx):
            p = self.abspath(v, ctx)
            if p:
                self.unknown_dirs.append(p)

    def record_copies(self, base: str, srcs: list[Word], dst: Word, into_dir: bool, ctx: Ctx) -> None:
        for d in self.expand(dst.value, ctx):
            dp = self.abspath(d, ctx)
            if dp is None:
                continue
            is_dir = into_dir or len(srcs) > 1 or d.endswith("/") or dp in self.dirs
            for w in srcs:
                for s in self.expand(w.value, ctx):
                    sp = self.abspath(s, ctx)
                    target = posixpath.join(dp, posixpath.basename(s.rstrip("/"))) if is_dir else dp
                    if sp is None:
                        self.files[target] = UNKNOWN
                        continue
                    rec = self.lookup(sp)
                    self.files[target] = rec if rec is not None else ("binary", sp)
                    if base == "mv":
                        self.files.pop(sp, None)

    def write_ok(self, path: str, ctx: Ctx) -> bool:
        if path in WRITE_DEVICES or path.startswith("/dev/fd/") or re.fullmatch(r"/proc/self/fd/\d+", path):
            return True
        if any(path == d or path.startswith(d + "/") for d in WRITE_DIRS):
            return True
        for g in WRITE_GLOBS:  # /etc/cron.d/visi-* : the entry right under the folder, and anything below it
            folder, pattern = g.rsplit("/", 1)
            if path.startswith(folder + "/") and fnmatch.fnmatchcase(path[len(folder) + 1:].split("/")[0], pattern):
                return True
        for rx in CLEANUP_EXEMPT:
            if rx.match(path) and posixpath.basename(path) not in PROTECTED_DOTFILES:
                if re.search(r"\brm\b[^\n;&|]*?(?<![\w./-])" + re.escape(path) + r"(?![\w./-])", self.text):
                    return True
        return False

    def check_write(self, target: Word | str, ctx: Ctx, how: str, kind: str = "write") -> None:
        raw = target.value if isinstance(target, Word) else target
        if re.fullmatch(r"&?\d+|-", raw):
            return  # fd duplication (2>&1)
        shown = raw.replace(SQ_DOLLAR, "$")
        for v in self.targets_of(target, ctx):
            if GLOB_TAIL in v:
                prefix = v.split(GLOB_TAIL, 1)[0]
                if not prefix.startswith("/"):
                    prefix = posixpath.join(ctx.cwd, prefix) if ctx.cwd else ""
                head = posixpath.normpath(prefix.rsplit("/", 1)[0] or "/") if prefix else ""
                if head and ".." not in v and UNRESOLVED not in v and self.write_ok(head, ctx):
                    continue  # a glob only matches names inside the folder it is in
                self.err(kind, f"{how} target {shown!r} is a glob pattern outside the scratch folders")
                continue
            if UNRESOLVED in v:
                prefix = v.split(UNRESOLVED, 1)[0]
                head = prefix.rsplit("/", 1)[0] if "/" in prefix else ""
                # /tmp/.x/$n is fine (whatever $n is, it stays in /tmp/.x); /tmp/$n is not ($n may be ../etc)
                head = posixpath.normpath(head) if head.startswith("/") else ""
                if head and ".." not in prefix and head not in WRITE_DIRS + ("/",) and self.write_ok(head, ctx):
                    continue
                self.err(kind, f"{how} target {shown!r} is computed at run time")
                continue
            if not v.startswith("/"):
                if ctx.cwd is None:
                    self.err(kind, f"{how} target {v!r} is relative and the working directory is not known "
                                   "(cd to an absolute path first)")
                    continue
                v = posixpath.join(ctx.cwd, v)
            p = posixpath.normpath(v)
            if p.startswith("//"):
                p = p[1:]
            if not self.write_ok(p, ctx):
                self.err(kind, f"{how} writes {p}, outside /tmp, /var/tmp, /home/victim, /dev/shm and the "
                               "visi-* paths" if kind == "write" else f"{how} {p}, outside the scratch folders")

    def check_protected(self, target: Word | str, ctx: Ctx, how: str) -> None:
        """rm (not -r), chmod, chown and friends: anywhere but the recorder's own files and their parents."""
        shown = (target.value if isinstance(target, Word) else target).replace(SQ_DOLLAR, "$")
        for v in self.targets_of(target, ctx):
            cut = min((v.index(c) for c in (UNRESOLVED, GLOB_TAIL) if c in v), default=None)
            prefix = v if cut is None else v[:cut]
            if not prefix.startswith("/"):
                if ctx.cwd is None:
                    if cut is not None:
                        self.err("write", f"{how} target {shown!r} is computed at run time")
                    continue  # a relative name in an unknown folder
                prefix = posixpath.join(ctx.cwd, prefix)
            if cut is not None and ".." in v:
                self.err("write", f"{how} target {shown!r} is computed at run time")
                continue
            p = posixpath.normpath(prefix if cut is None else (prefix.rsplit("/", 1)[0] or "/"))
            if p.startswith("//"):
                p = p[1:]
            if any(p == q or p.startswith(q + "/") or q.startswith(p.rstrip("/") + "/") for q in PROTECTED_PATHS):
                self.err("write", f"{how} {p}: the recorder's logs, configuration and tools must not be touched")

    def cleanup_warnings(self) -> None:
        created = set(re.findall(r"(?:mkdir\s+(?:-\S+\s+)*|cp\s+(?:-\S+\s+)*\S+\s+|>>?\s*)[\"']?(/tmp/[^/\s\"';&|)]+)",
                                 self.text))
        for d in sorted(created):
            if not re.search(r"\brm\b[^\n]*?" + re.escape(d) + r"(?![\w.-])", self.text):
                self.warn("cleanup", f"creates {d} but does not remove it")


# ---------------------------------------------------------------- documents

def lint_doc(doc) -> dict:
    errors: list[dict] = []
    warnings: list[dict] = []

    def schema(test: str, msg: str) -> None:
        errors.append({"test": test, "kind": "schema", "message": msg})

    if not isinstance(doc, dict):
        schema("", "the file must be a YAML mapping")
        return {"passed": False, "errors": errors, "warnings": warnings}
    allowed_top = {"rule", "description", "true_positive", "benign"}
    for k in doc:
        if k not in allowed_top:
            schema("", f"unknown top-level key {k!r}")
    if not isinstance(doc.get("rule"), str) or not RULE_NAME.match(doc["rule"]):
        schema("", "rule must be a lowercase name (a-z, 0-9, _), 3 to 80 characters")
    if not isinstance(doc.get("description"), str) or not doc["description"].strip():
        schema("", "description is required")
    for kind in ("true_positive", "benign"):
        tests = doc.get(kind)
        if not isinstance(tests, list) or not tests:
            schema("", f"{kind} must list at least one test")
            continue
        if len(tests) > MAX_TESTS:
            schema("", f"{kind} has {len(tests)} tests; at most {MAX_TESTS}")
        for n, t in enumerate(tests):
            label = f"{kind}[{n}]"
            if not isinstance(t, dict):
                schema(label, "a test must be a mapping")
                continue
            if isinstance(t.get("name"), str):
                label += f" {t['name']}"
            keys = {"name", "description", "command"} | ({"expect_matches"} if kind == "true_positive" else set())
            for k in t:
                if k not in keys:
                    schema(label, f"unknown key {k!r}")
            for k in ("name", "description", "command"):
                if not isinstance(t.get(k), str) or not t[k].strip():
                    schema(label, f"{k} is required (text)")
            if kind == "true_positive":
                em = t.get("expect_matches")
                if not isinstance(em, int) or isinstance(em, bool) or em < 0:
                    schema(label, "expect_matches must be a whole number, 0 or more")
            cmd = t.get("command")
            if not isinstance(cmd, str):
                continue
            if len(cmd) > MAX_COMMAND:
                errors.append({"test": label, "kind": "size",
                               "message": f"command is {len(cmd)} characters; at most {MAX_COMMAND}"})
            lt = Linter(label, cmd)
            lt.lint()
            errors += lt.errors
            warnings += lt.warnings
    return {"passed": not errors, "errors": errors, "warnings": warnings}


def lint_text(text: str) -> dict:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        return {"passed": False, "errors": [{"test": "", "kind": "schema", "message": f"not valid YAML: {e}"}],
                "warnings": []}
    return lint_doc(doc)


def lint_file(path: Path) -> dict:
    res = lint_text(path.read_text(encoding="utf-8"))
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("rule") and doc["rule"] != path.stem:
            res["errors"].append({"test": "", "kind": "schema",
                                  "message": f"rule {doc['rule']!r} does not match the file name {path.stem!r}"})
            res["passed"] = False
    except yaml.YAMLError:
        pass
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lint emulation YAML files.")
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("--json", action="store_true", help="print {passed, errors, warnings} as JSON")
    a = ap.parse_args(argv)
    errors, warnings = [], []
    for f in a.files:
        if not f.is_file():
            print(f"no such file: {f}", file=sys.stderr)
            return 2
        res = lint_file(f)
        for e in res["errors"]:
            errors.append({"file": f.as_posix(), **e})
        for w in res["warnings"]:
            warnings.append({"file": f.as_posix(), **w})
        if not a.json:
            for e in res["errors"]:
                print(f"FAIL {f.as_posix()} {e['test']}: [{e['kind']}] {e['message']}")
            for w in res["warnings"]:
                print(f"WARN {f.as_posix()} {w['test']}: [{w['kind']}] {w['message']}")
            if res["passed"]:
                print(f"PASS {f.as_posix()}")
    if a.json:
        print(json.dumps({"passed": not errors, "errors": errors, "warnings": warnings}, indent=1))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
