#!/usr/bin/env python3
"""Yoinkable: what an AI agent on this computer could yoink.

Lists every key, token and credential on this computer that an AI coding agent running as
you could read, so you can decide what to rotate, move or delete.

Three promises, enforced by the code you are reading:

1. It never prints a secret value. It prints paths, file names, key names, variable names,
   key types and value shapes (length and prefix class). See ``shape``. A name read out of a
   file (a host, a profile, a JSON key, a variable) is printed only when it looks like a name;
   otherwise it is counted. See ``safe_host`` and ``safe_label``. That check is about shape: a
   hand-written file that puts a short, word-like password where a host name belongs can still
   get it printed, so read a report before you share it.
2. It changes nothing it scans. Every file is opened read-only. It writes one file, the
   report, and only when you pass ``--report``, and it refuses to write over a file that is
   already there. The only program it runs is ``ssh-keygen -y`` to ask whether a private key
   has a passphrase.
3. It makes no network calls and imports only the Python standard library. When you run it
   as a script, ``lock_down`` also makes Python refuse to open a socket or to start any
   program other than ``ssh-keygen`` for the rest of the run. That is a tripwire for a mistake
   in this file, not a sandbox: see ``lock_down`` for what it cannot see. To have the operating
   system enforce it, use the ``sandbox-exec`` or ``unshare`` command in the README.

``test_yoinkable.py`` checks all three against this source, so a change that breaks one fails
the tests.

It also leaves two things alone on purpose: the macOS Keychain, and the contents of browser
password and cookie databases. Opening those is what endpoint security is tuned to catch, and
it would add nothing to the finding this tool exists to make: an agent does not need them,
because the credentials that matter are plain files and CLI caches that nothing alerts on.

Run it with ``python3 -I yoinkable.py``. That prints a one-page Markdown summary and writes
no file. ``--report PATH`` also writes the summary to PATH, readable only by you, as a
self-contained HTML page when PATH ends in ``.html``. ``--full``
prints every finding with sizes and dates instead, ``--json`` does the same as JSON, and
``--home PATH`` scans another home directory, for example a mounted backup.
Needs Python 3.9 or newer.
"""

from __future__ import annotations

import argparse
import configparser
import datetime as dt
import html
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

VERSION = "0.2.0"

# The one program this tool runs, looked up only in directories that an ordinary user cannot
# write to. /usr/local/bin and /opt/homebrew/bin are left out because Homebrew makes them
# writable by the user, so anything running as you could put its own ssh-keygen there.
SSH_KEYGEN = shutil.which("ssh-keygen", path="/usr/bin:/bin:/usr/sbin:/run/current-system/sw/bin")


def lock_down() -> None:
    """Make Python refuse network and process calls for the rest of the run.

    Python reports every socket operation and every program start to an audit hook before it
    happens. This hook raises on all of them except starting ``SSH_KEYGEN``. A hook cannot be
    removed once added, so nothing later in the run can undo it. ``main`` does not call this;
    the ``__main__`` block does, so importing the module in a test leaves the test process alone.

    What it cannot see: Python raises no audit event for the private ``_posixsubprocess`` module,
    so a direct call to it would start a program unnoticed, and the hook does not look at file
    writes at all. Loading a C library through ``ctypes`` does raise an event, and is refused
    here, because a C library can do both of the things this hook exists to stop. This file uses
    none of those. The hook catches an ordinary mistake in it; it does not contain hostile code.
    """
    def hook(event: str, args) -> None:
        if event.startswith("socket."):
            raise RuntimeError(f"yoinkable makes no network calls; blocked {event}")
        if event.startswith("ctypes."):
            raise RuntimeError(f"yoinkable loads no C library; blocked {event}")
        if event in ("os.system", "os.spawn", "os.fork", "os.forkpty"):
            raise RuntimeError(f"yoinkable runs only ssh-keygen; blocked {event}")
        if event in ("subprocess.Popen", "os.exec", "os.posix_spawn"):
            program = args[0] if args else None
            if SSH_KEYGEN is None or not isinstance(program, (str, bytes)) or os.fsdecode(program) != SSH_KEYGEN:
                raise RuntimeError(f"yoinkable runs only ssh-keygen; blocked {event}")

    sys.addaudithook(hook)

# --------------------------------------------------------------------------------------
# What a token looks like. Names only ever reach the report; the matched text never does.
# --------------------------------------------------------------------------------------

_B = r"(?<![A-Za-z0-9_-])"  # a token starts where an identifier does not continue
TOKEN_PATTERNS: dict[str, re.Pattern[str]] = {
    "Anthropic API key": re.compile(_B + r"sk-ant-[A-Za-z0-9_-]{20,}"),
    "OpenAI API key": re.compile(_B + r"sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}"),
    "GitHub token": re.compile(_B + r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
    "GitLab token": re.compile(_B + r"glpat-[A-Za-z0-9_-]{20,}"),
    "Slack token": re.compile(_B + r"xox[abeprs]-[0-9A-Za-z-]{20,}"),
    "HubSpot token": re.compile(_B + r"pat-(?:na|eu)\d-[0-9a-f-]{30,}"),
    "Linear API key": re.compile(_B + r"lin_api_[A-Za-z0-9]{30,}"),
    "Resend API key": re.compile(_B + r"re_[A-Za-z0-9]{20,}"),
    "Google API key": re.compile(_B + r"AIza[0-9A-Za-z_-]{30,}"),
    "Google OAuth access token": re.compile(_B + r"ya29\.[A-Za-z0-9_-]{30,}"),
    "AWS access key id": re.compile(_B + r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
    "Stripe key": re.compile(_B + r"[sr]k_(?:live|test)_[A-Za-z0-9]{20,}"),
    "npm token": re.compile(_B + r"npm_[A-Za-z0-9]{30,}"),
    "DigitalOcean token": re.compile(_B + r"dop_v1_[a-f0-9]{60,}"),
    "JSON Web Token": re.compile(_B + r"eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"),
    "private key block": re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----"),
}

# A variable, key or field name that usually carries a credential.
SECRET_NAME_RE = re.compile(
    r"(?i)(?:^|[_.-])(?:api[_-]?key|secret|token|password|passwd|pwd|credential|private[_-]?key|"
    r"auth|access[_-]?key|client[_-]?secret|refresh[_-]?token|signing[_-]?key)(?:$|[_.-])|"
    r"(?:api[_-]?key|secret|token|password|credential)s?$"
)
# Names that match the pattern above but carry a number or a setting, not a credential.
NOT_A_SECRET_NAME_RE = re.compile(
    r"(?i)max|min|num|count|limit|budget|date|time|expir|ttl|usage|cache|path|file|url|helper|type|mode|"
    r"enabled|dismiss|seen|impression|install|buffer|interval|delay|_ms$|ms$|sock|agent|^(old)?pwd$|display"
)

# A value that is a reference to a secret, not the secret itself.
REFERENCE_RE = re.compile(r"^\s*['\"]?(?:\$\{|\{\{|<|\$\(|secretRef|valueFrom|op://|vault:)")
PLACEHOLDERS = {"injected-by-ringleader", "changeme", "replace-me", "your-token-here", "xxx", "todo", "none", "null"}


def is_reference(value: str) -> bool:
    """True when a value points at a secret instead of being one: ${…}, {{…}}, $(…), <…>, or a known placeholder."""
    v = value.strip().strip("\"'")
    return not v or bool(REFERENCE_RE.match(v)) or "${" in v or "{{" in v or v.lower() in PLACEHOLDERS

HOST_RE = re.compile(r"(?i)^(?:[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])(?::\d+)?$")


def credential_url_host(line: str):
    """The host of a ``scheme://user:password@host/path`` line, or None when it cannot be read safely.

    Only the text after the LAST ``@`` is used, because a hand-written password can contain an
    ``@`` and everything before the last one may be secret. A result that does not look like a
    host name is dropped instead of printed.
    """
    line = line.strip()
    if "://" not in line or "@" not in line:
        return None
    host = re.split(r"[/?#]", line.rsplit("@", 1)[-1], maxsplit=1)[0]
    return host if HOST_RE.match(host) and not looks_secret(host) else None


# Control characters, and the Unicode format characters that hide text or reverse its direction.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")


def clean(text: str) -> str:
    """A file, profile or host name with control and format characters replaced, so a name can
    neither drive the terminal nor display as something it is not."""
    return _CONTROL_RE.sub("?", text)


# --------------------------------------------------------------------------------------
# Names read out of a file. A name is printed only when it looks like one.
# --------------------------------------------------------------------------------------

_OPAQUE_RUN_RE = re.compile(r"[A-Za-z0-9+/=]{20,}")
_HEX_RUN_RE = re.compile(r"[0-9a-fA-F]{32,}")
LABEL_RE = re.compile(r"^[A-Za-z0-9_@.+:/~\[\] -]{1,120}$")
ADC_TYPES = {"authorized_user", "service_account", "external_account", "external_account_authorized_user",
             "impersonated_service_account", "gdch_service_account"}
GCP_PROJECT_RE = re.compile(r"^(?:[a-z0-9.-]{1,60}:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$")


def looks_secret(text: str) -> bool:
    """True when text that should be a name looks like a credential: a known token format, a long
    hex string, or a run of 20 or more characters that mixes lower case, upper case and digits."""
    if any(p.search(text) for p in TOKEN_PATTERNS.values()) or _HEX_RUN_RE.search(text):
        return True
    return any(re.search(r"[a-z]", run) and re.search(r"[A-Z]", run) and re.search(r"[0-9]", run)
               for run in _OPAQUE_RUN_RE.findall(text))


def safe_label(text):
    """A profile, key, variable or helper name that is safe to print, or None."""
    if isinstance(text, str) and LABEL_RE.match(text) and not looks_secret(text):
        return text
    return None


def safe_host(text):
    """The host in ``host``, ``.host``, ``host:port`` or a URL, or None when it does not look like one."""
    if not isinstance(text, str):
        return None
    host = re.sub(r"(?i)^[a-z][a-z0-9+.-]*://", "", text.strip())
    host = re.split(r"[/?#]", host, maxsplit=1)[0].lstrip(".")
    if len(host) > 253 or not HOST_RE.match(host) or looks_secret(host):
        return None
    return host


def listing(items, check) -> str:
    """The items that pass ``check``, joined, followed by a count of the ones that did not."""
    kept, withheld = [], 0
    for item in items:
        value = check(item)
        if value is None:
            withheld += 1
        elif value not in kept:
            kept.append(value)
    out = ", ".join(kept)
    if withheld:
        out += ("; " if out else "") + f"{withheld} not printed because it does not look like a name"
    return out


def var_entry(name: str, value: str) -> str:
    """``NAME (shape of its value)`` for a variable, with the name left out when it does not look like one."""
    return f"{safe_label(name) or 'a name that is not printed'} ({shape(value)})"


def netrc_machines(text: str) -> list[str]:
    """The word after each ``machine`` keyword in a .netrc file.

    The file is read as the tokens it is made of. The word after ``login``, ``password`` or
    ``account`` is a value and is skipped, and so is the body of a ``macdef`` macro, which runs to
    the next blank line. Neither can then be mistaken for a host.
    """
    tokens, in_macro = [], False
    for line in text.splitlines():
        if in_macro:
            in_macro = bool(line.strip())
            continue
        parts = line.split()
        if "macdef" in parts:
            parts, in_macro = parts[:parts.index("macdef")], True
        tokens.extend(parts)
    out, i = [], 0
    while i < len(tokens):
        if tokens[i] in ("login", "password", "account"):
            i += 2
        elif tokens[i] == "machine" and i + 1 < len(tokens):
            out.append(tokens[i + 1])
            i += 2
        else:
            i += 1
    return out


# File systems that live on another machine. Reading a file on one sends traffic over the network.
NETWORK_FS = {"nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "afs", "ceph", "glusterfs", "lustre", "davfs",
              "fuse.sshfs", "fuse.rclone", "fuse.gcsfuse", "fuse.s3fs", "fuse.davfs2", "fuse.goofys"}
# macOS sets this flag on a file whose contents are in iCloud and not on disk. Reading it downloads it.
SF_DATALESS = 0x40000000


def is_dataless(st) -> bool:
    """True for a file or directory whose contents are in iCloud and not on this disk."""
    return bool(getattr(st, "st_flags", 0) & SF_DATALESS)


def network_mounts() -> set[str]:
    """Mount points of network file systems, from /proc/self/mountinfo. Empty where that file does not exist."""
    try:
        text = Path("/proc/self/mountinfo").read_text(errors="ignore")
    except OSError:
        return set()
    out = set()
    for line in text.splitlines():
        left, _, right = line.partition(" - ")
        fields, fstype = left.split(), right.split()[:1]
        if len(fields) >= 5 and fstype and fstype[0] in NETWORK_FS:
            out.add(fields[4].replace("\\040", " "))
    return out


# Directory names never descended into, anywhere under the home directory. Tool directories
# such as ~/.claude and ~/.ringleader are read by their own scanner, not by the general walk.
PRUNE_DIRS = {
    "node_modules", ".git", ".hg", ".svn", ".cache", ".npm", ".nvm", ".pnpm", ".yarn",
    ".pub-cache", ".rustup", "registry", "__pycache__", "site-packages", ".venv", "venv",
    ".tox", ".Trash", "Library", "Applications", "Movies", "Music", "Pictures", "Photos",
    "google-cloud-sdk", ".vscode", ".vscode-server", ".terraform", ".gradle", ".m2",
    ".ivy2", ".sbt", ".conda", "miniconda3", "anaconda3", ".docker", ".lima", ".colima",
    ".ringleader", ".werkr", ".codex", ".claude", ".cursor", ".copilot", ".local",
    "go", "pkg", "dist", "build", "target", ".next", ".nuxt", ".parcel-cache", "vendor",
    "CloudStorage", "OneDrive", "Dropbox",
}

TEXT_EXTS = {
    ".txt", ".md", ".csv", ".json", ".jsonl", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".conf", ".env", ".sh", ".zsh", ".bash", ".fish", ".py", ".js", ".ts", ".tsx", ".jsx",
    ".go", ".rb", ".rs", ".java", ".kt", ".swift", ".php", ".tf", ".tfvars", ".hcl",
    ".xml", ".properties", ".log", ".sql", ".http", ".rest", ".ipynb",
}
CODE_EXTS = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rb", ".rs", ".java", ".kt", ".swift", ".php", ".c", ".h", ".cpp", ".cs"}

KEY_FILE_SUFFIXES = {".pem", ".p12", ".pfx", ".key", ".ppk", ".jks", ".keystore", ".kdbx"}
KEY_FILE_STEMS = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")

SENSITIVE_NAME_RE = re.compile(
    r"(?i)password|passwd|recovery|backup[ _-]?code|emergency[ _-]?kit|secret|credential|"
    r"token|api[ _-]?key|accesskeys|rootkey|\.kdbx$|\.1pux$|\.1pif$|\.ovpn$|\.mobileconfig$|"
    r"seed[ _-]?phrase|mnemonic|statement|checking|savings|\.pem$|\.p12$|\.pfx$|\.ppk$|"
    r"client_secret|service[ _-]?account"
)
# Names the pattern above catches that are not what it is looking for.
NOT_SENSITIVE_NAME_RE = re.compile(r"(?i)statement of work|statement of information|designation|\bsow\b|invoice|receipt|installer|1password(?!.*emergency)|tokenizer|\.app$")
# The folders searched for sensitive file names, each with the advice for a bank statement found
# there. Downloads and the desktop are where such files land by accident; Documents and iCloud
# Drive are where people keep their records, so moving it "into your records" is no advice there.
SENSITIVE_NAME_FOLDERS = (
    ("Downloads", "Move it out of Downloads into your records, or delete it."),
    ("Desktop", "Move it off your desktop into your records, or delete it."),
    ("Documents", "Delete it if you no longer need it."),
    ("Library/Mobile Documents/com~apple~CloudDocs", "Delete it if you no longer need it."),
)

# The settings and MCP files in an AI tool's project folder, keyed by the folder's name. The walk
# skips these folders with the rest of PRUNE_DIRS and keeps their paths, and scan_tool_settings
# reads these files and nothing else in them. A project's .mcp.json is not in a skipped folder,
# so the walk itself sends it to the same check.
TOOL_SETTINGS_FILES = {
    ".claude": (("settings.json", "Claude Code"), ("settings.local.json", "Claude Code")),
    ".cursor": (("mcp.json", "Cursor"),),
    ".vscode": (("mcp.json", "VS Code"),),
}

# Directories whose credential files have their own scanner, so the general walk reports neither
# their JSON files nor their token-shaped strings a second time. gcloud's logs are not excluded:
# they are a leak of their own.
COVERED_PREFIXES = (".aws", ".azure", ".config/configstore", ".config/gws", ".mcp-auth", ".config/gh", ".kube")


def covered(rel: Path) -> bool:
    s = str(rel)
    if s.startswith(".config/gcloud") and not s.startswith(".config/gcloud/logs"):
        return True
    return any(s == p or s.startswith(p + "/") for p in COVERED_PREFIXES)

MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_JSON_BYTES = 512 * 1024
FILE_BUDGET = 400_000

TIER_PLAINTEXT = "plaintext"
TIER_REACHABLE = "reachable"
TIER_STALE = "stale"
TIER_INFO = "info"

TIER_TITLES = {
    TIER_PLAINTEXT: "Plain text on disk, live, readable by any process running as you",
    TIER_REACHABLE: "Protected by a tool or encryption, still usable by a process running as you",
    TIER_STALE: "Stale, worth deleting",
    TIER_INFO: "Checked, nothing to act on, or not opened by design",
}


@dataclass
class Finding:
    tier: str
    category: str
    path: str
    summary: str
    detail: str = ""
    action: str = ""


@dataclass
class Context:
    home: Path
    native: bool
    findings: list[Finding] = field(default_factory=list)
    files_seen: int = 0
    truncated: bool = False
    notes: list[str] = field(default_factory=list)
    show_progress: bool = False
    pruned: dict[str, int] = field(default_factory=dict)
    network_mounts: set[str] = field(default_factory=set)
    network_skipped: int = 0
    dataless_skipped: int = 0
    dataless_dirs: int = 0
    # The device the home directory is on, set on macOS only. A directory on another device is
    # another volume. /proc/self/mountinfo does not exist there to say whether it is a network one.
    home_dev: object = None
    other_volume_skipped: int = 0
    denied: list[str] = field(default_factory=list)
    # .claude, .cursor and .vscode folders the walk skipped by name, for scan_tool_settings.
    tool_dirs: list[Path] = field(default_factory=list)

    def stat(self, p):
        """``os.stat`` that returns None when the path cannot be examined, and records a refusal.

        ``Path.exists`` and ``Path.is_file`` raise PermissionError on an unreadable directory, and
        one raise would end the whole scanner. Every existence check goes through here instead.
        """
        try:
            return os.stat(p)
        except PermissionError:
            self.denied.append(clean(display(p, self.home)))
        except (OSError, ValueError):
            pass
        return None

    def exists(self, p) -> bool:
        return self.stat(p) is not None

    def is_file(self, p) -> bool:
        st = self.stat(p)
        return st is not None and stat.S_ISREG(st.st_mode)

    def is_dir(self, p) -> bool:
        st = self.stat(p)
        return st is not None and stat.S_ISDIR(st.st_mode)

    def children(self, p: Path) -> list[Path]:
        """The entries of a directory, sorted. Empty when it cannot be listed."""
        try:
            return sorted(p.iterdir())
        except PermissionError:
            self.denied.append(clean(display(p, self.home)))
        except OSError:
            pass
        return []

    def glob(self, p: Path, pattern: str, recursive: bool = False) -> list[Path]:
        """Matches of a pattern under a directory, sorted. Empty when it cannot be listed."""
        try:
            return sorted(p.rglob(pattern) if recursive else p.glob(pattern))
        except PermissionError:
            self.denied.append(clean(display(p, self.home)))
        except OSError:
            pass
        return []

    def add(self, tier: str, category: str, path, summary: str, detail: str = "", action: str = "") -> None:
        self.findings.append(Finding(tier, category, clean(display(path, self.home)), clean(summary), clean(detail), action))

    def progress(self, done: bool = False) -> None:
        """A one-line counter on stderr while the walk runs, so a long scan does not look stuck."""
        if not self.show_progress:
            return
        if done:
            sys.stderr.write("\r" + " " * 60 + "\r")
        elif self.files_seen % 1000 == 0:
            sys.stderr.write(f"\rscanning… {self.files_seen:,} files")
        sys.stderr.flush()


# --------------------------------------------------------------------------------------
# Helpers that keep values out of the report
# --------------------------------------------------------------------------------------

def shape(value: str) -> str:
    """Describe a value without revealing it: its length and what kind of thing it looks like."""
    v = value.strip().strip("\"'")
    if not v:
        return "empty"
    if is_reference(v):
        return "a reference, not a value"
    for name, pat in TOKEN_PATTERNS.items():
        if pat.match(v):
            return f"len {len(v)}, looks like a {name}"
    if re.fullmatch(r"[0-9a-fA-F]{16,}", v):
        return f"len {len(v)}, hex"
    if re.fullmatch(r"[A-Za-z0-9+/=_-]{16,}", v):
        return f"len {len(v)}, base64-like"
    if re.fullmatch(r"[A-Za-z0-9]{8,}", v):
        return f"len {len(v)}, alphanumeric"
    return f"len {len(v)}, text"


def display(path, home: Path) -> str:
    p = Path(str(path))
    try:
        return "~/" + str(p.relative_to(home))
    except ValueError:
        return str(path)


def age_days(p: Path):
    try:
        return int((dt.datetime.now().timestamp() - p.stat().st_mtime) // 86400)
    except OSError:
        return None


def stat_line(p: Path) -> str:
    try:
        st = p.stat()
    except OSError:
        return "unreadable"
    when = dt.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d")
    mode = oct(st.st_mode & 0o777)
    return f"{st.st_size} bytes, modified {when}, mode {mode}"


def read_text(p: Path, limit: int = MAX_TEXT_BYTES):
    """The text of a regular file no larger than ``limit``, or None.

    A named pipe or a device is never opened, whether it sits at the path or behind a symlink:
    reading one can block for ever or never end.
    """
    try:
        st = os.stat(p)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        return p.read_text(errors="ignore")
    except OSError:
        return None


def read_json(p: Path):
    text = read_text(p, MAX_JSON_BYTES)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def json_key_paths(obj, prefix: str = "", out=None, depth: int = 0) -> list[str]:
    """Every key path in a JSON document whose name looks like a credential and whose value is a string."""
    if out is None:
        out = []
    if depth > 8:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            k = str(k)
            if isinstance(v, str) and len(v.strip()) >= 8 and SECRET_NAME_RE.search(k) and not NOT_A_SECRET_NAME_RE.search(k) and not is_reference(v):
                out.append(path)
            else:
                json_key_paths(v, path, out, depth + 1)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:50]):
            json_key_paths(v, f"{prefix}[{i}]", out, depth + 1)
    return out


def token_type_counts(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for name, pat in TOKEN_PATTERNS.items():
        n = len(pat.findall(text))
        if n:
            counts[name] = n
    return counts


def fmt_counts(counts: dict[str, int]) -> str:
    return ", ".join(f"{n} {name}" for name, n in sorted(counts.items(), key=lambda kv: -kv[1]))


def private_key_header(p: Path):
    """The key type named in the first line of a PEM or OpenSSH private key, or None."""
    try:
        if not stat.S_ISREG(os.stat(p).st_mode):
            return None
        with p.open("rb") as f:
            head = f.read(200)
    except OSError:
        return None
    m = re.match(rb"-----BEGIN ((?:[A-Z]+ )?PRIVATE KEY)-----", head)
    if m:
        return m.group(1).decode()
    if head.startswith(b"PuTTY-User-Key-File"):
        return "PuTTY PRIVATE KEY"
    return None


def key_has_passphrase(p: Path) -> str:
    """'yes', 'no' or 'unknown'. Uses ssh-keygen, which reads the key and prints only the public half."""
    if SSH_KEYGEN is None:
        return "unknown"
    try:
        r = subprocess.run([SSH_KEYGEN, "-y", "-P", "", "-f", str(p)], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if r.returncode == 0:
        return "no"
    err = (r.stderr or "").lower()
    if "passphrase" in err or "bad decrypt" in err:
        return "yes"
    return "unknown"


def exists(ctx: Context, rel: str):
    p = ctx.home / rel
    return p if ctx.exists(p) else None


# --------------------------------------------------------------------------------------
# Scanners
# --------------------------------------------------------------------------------------

def report_private_key(ctx: Context, p: Path, category: str, extra_note: str = "") -> None:
    header = private_key_header(p)
    if header is None:
        return
    passphrase = key_has_passphrase(p) if "PuTTY" not in header else "unknown"
    days = age_days(p)
    detail = f"{header}; passphrase: {passphrase}; {stat_line(p)}"
    if extra_note:
        detail += f"; {extra_note}"
    if passphrase == "no":
        tier = TIER_PLAINTEXT
        action = "Add a passphrase, move the key to an agent such as 1Password's, or delete it if unused."
    else:
        tier = TIER_REACHABLE
        action = ""
    if days is not None and days > 365 and category == "loose key file":
        if passphrase == "no":
            action = "Older than a year, outside ~/.ssh and without a passphrase. Delete it if nothing uses it."
        else:
            tier = TIER_STALE
            action = "Older than a year and outside ~/.ssh. Delete it if nothing uses it."
    ctx.add(tier, category, p, f"private key ({header.lower()}), passphrase: {passphrase}", detail, action)


def scan_ssh(ctx: Context) -> None:
    ssh = exists(ctx, ".ssh")
    if ssh:
        for p in ctx.children(ssh):
            if not ctx.is_file(p) or p.name.endswith(".pub") or p.name in ("config", "known_hosts", "known_hosts.old", "authorized_keys"):
                continue
            note = ""
            pub = p.with_name(p.name + ".pub")
            text = read_text(pub)
            if text and len(text.split()) >= 3:
                comment = safe_label(text.split()[-1])
                note = f"public key comment: {comment}" if comment else "public key comment not printed"
            report_private_key(ctx, p, "ssh key", note)
        cfg = ssh / "config"
        text = read_text(cfg)
        if text:
            hosts = len(re.findall(r"(?im)^\s*Host\s+", text))
            idents = len(re.findall(r"(?im)^\s*IdentityFile\s+", text))
            ctx.add(TIER_INFO, "ssh config", cfg, f"{hosts} Host blocks, {idents} IdentityFile lines", stat_line(cfg))
    for rel in (".lima/_config/user", ".colima/_lima/_config/user", ".ollama/id_ed25519", ".ringleader/node/id_ed25519", ".ringleader/ssh/local__local-runtime"):
        p = ctx.home / rel
        if ctx.is_file(p):
            report_private_key(ctx, p, "tool ssh key")


def ini_sections_with(p: Path, key_re: str) -> list[str]:
    text = read_text(p)
    if text is None:
        return []
    cp = configparser.RawConfigParser(strict=False, interpolation=None)
    try:
        cp.read_string(text)
    except configparser.Error:
        return []
    return [s for s in cp.sections() if any(re.search(key_re, k, re.I) for k in cp.options(s))]


# (relative path, tool, regex that marks a live credential, what it is)
SIMPLE_STORES = [
    (".npmrc", "npm", r"(?m)^\s*(?://[^=]*)?_auth(?:Token)?\s*=|^\s*//.*:_password=", "registry auth token"),
    (".pypirc", "PyPI", r"(?m)^\s*password\s*=", "upload password or token"),
    (".cargo/credentials", "cargo", r"token", "crates.io token"),
    (".cargo/credentials.toml", "cargo", r"token", "crates.io token"),
    (".terraform.d/credentials.tfrc.json", "Terraform", r"\"token\"", "Terraform Cloud token"),
    (".terraformrc", "Terraform", r"token", "Terraform Cloud token"),
    (".vault-token", "Vault", r".", "Vault token"),
    (".gem/credentials", "RubyGems", r"rubygems_api_key|:", "RubyGems API key"),
    (".composer/auth.json", "Composer", r"github-oauth|http-basic", "package registry credentials"),
    (".databrickscfg", "Databricks", r"(?m)^\s*token\s*=", "personal access token"),
    (".snowflake/connections.toml", "Snowflake", r"password|private_key", "connection password or key"),
    (".fly/config.yml", "Fly.io", r"access_token", "access token"),
    (".config/doctl/config.yaml", "DigitalOcean", r"access-token", "access token"),
    (".config/hcp/credentials", "HashiCorp Cloud", r".", "credentials"),
    (".vercel/auth.json", "Vercel", r"token", "token"),
    (".netlify/config.json", "Netlify", r"token", "token"),
    (".config/gws/client_secret.json", "Google Workspace CLI", r"client_secret", "OAuth client secret"),
    (".config/configstore/firebase-tools.json", "Firebase CLI", r"refresh_token", "refresh token; this can deploy your Firebase projects"),
    (".boto", "boto", r"(?m)^\s*(aws_secret_access_key|gs_oauth2_refresh_token|gs_secret_access_key)\s*=", "cloud keys"),
    (".m2/settings.xml", "Maven", r"<password>", "repository passwords"),
    (".pgpass", "PostgreSQL", r"(?m)^[^#\s]", "database passwords"),
    (".my.cnf", "MySQL", r"(?im)^\s*password\s*=", "database password"),
    (".s3cfg", "s3cmd", r"(?m)^\s*secret_key\s*=\s*\S", "S3 secret key"),
    (".config/rclone/rclone.conf", "rclone", r"(?im)^\s*(pass|password|token|secret_access_key|client_secret|key)\s*=\s*\S", "cloud storage credentials"),
    (".pulumi/credentials.json", "Pulumi", r"accessToken", "access token"),
    (".config/containers/auth.json", "Podman", r"\"auth\"", "registry credentials"),
    (".config/sops/age/keys.txt", "age", r"AGE-SECRET-KEY-", "age private key; this decrypts your sops files"),
    (".config/glab-cli/config.yml", "GitLab CLI", r"(?m)^\s*token:\s*\S", "access token"),
    (".config/stripe/config.toml", "Stripe CLI", r"_api_key|secret_key", "API keys"),
    (".gradle/gradle.properties", "Gradle", r"(?im)^\s*[a-z0-9_.]*(password|token|key)\s*=", "repository credentials"),
]


def scan_cloud_clis(ctx: Context) -> None:
    # AWS
    p = exists(ctx, ".aws/credentials")
    if p:
        profiles = ini_sections_with(p, r"aws_secret_access_key|aws_session_token")
        if profiles:
            ctx.add(TIER_PLAINTEXT, "AWS CLI", p, f"long-lived access keys for {len(profiles)} profile(s): {listing(profiles, safe_label)}",
                    stat_line(p), "Replace with SSO or short-lived credentials; rotate the keys.")
    p = exists(ctx, ".aws/config")
    if p:
        profiles = ini_sections_with(p, r"sso_|role_arn|credential_process")
        if profiles:
            ctx.add(TIER_INFO, "AWS CLI", p, f"{len(profiles)} profile(s) use SSO, a role or a credential process", stat_line(p))
    sso = exists(ctx, ".aws/sso/cache")
    if sso:
        docs = [read_json(f) for f in ctx.glob(sso, "*.json")]
        n = sum(1 for d in docs if isinstance(d, dict) and "accessToken" in d)
        if n:
            ctx.add(TIER_PLAINTEXT, "AWS CLI", sso, f"{n} cached SSO access token file(s)", "", "Run `aws sso logout` when you leave an agent unattended.")
    cache = exists(ctx, ".aws/cli/cache")
    if cache:
        n = len(ctx.glob(cache, "*.json"))
        if n:
            ctx.add(TIER_PLAINTEXT, "AWS CLI", cache, f"{n} cached role credential file(s)", "", "Delete the files; each holds temporary keys until they expire.")
    # GCP
    g = exists(ctx, ".config/gcloud")
    if g:
        for name in ("credentials.db", "access_tokens.db"):
            f = g / name
            if ctx.exists(f):
                ctx.add(TIER_PLAINTEXT, "Google Cloud SDK", f, "user refresh and access tokens (SQLite)", stat_line(f),
                        "Any process can mint GCP and Workspace tokens as you. `gcloud auth revoke` for accounts you no longer use.")
        adc = g / "application_default_credentials.json"
        if ctx.exists(adc):
            d = read_json(adc)
            d = d if isinstance(d, dict) else {}
            kind, quota = d.get("type"), d.get("quota_project_id")
            kind = kind if isinstance(kind, str) and kind in ADC_TYPES else ("?" if kind is None else "not a known type")
            quota = quota if isinstance(quota, str) and GCP_PROJECT_RE.match(quota) else ("none" if quota is None else "not printed")
            ctx.add(TIER_PLAINTEXT, "Google Cloud SDK", adc,
                    f"application default credentials, type {kind}, quota project {quota}", stat_line(adc),
                    "Delete with `gcloud auth application-default revoke` unless a local tool needs it.")
        legacy = g / "legacy_credentials"
        if ctx.is_dir(legacy):
            accounts = [c.name for c in ctx.children(legacy) if ctx.is_dir(c)]
            if accounts:
                ctx.add(TIER_PLAINTEXT, "Google Cloud SDK", legacy, f"legacy credential files for {len(accounts)} account(s): {', '.join(accounts)}",
                        "", "Revoke the accounts you no longer use.")
    # Azure
    for rel, what in ((".azure/msal_token_cache.json", "Entra refresh and access tokens"), (".azure/accessTokens.json", "legacy access tokens")):
        p = ctx.home / rel
        if ctx.exists(p):
            ctx.add(TIER_PLAINTEXT, "Azure CLI", p, what, stat_line(p), "`az logout` when you leave an agent unattended.")
    # Kubernetes
    p = exists(ctx, ".kube/config")
    if p:
        text = read_text(p) or ""
        block = re.search(r"(?ms)^contexts:\n(.*?)(?=^[A-Za-z]|\Z)", text)
        contexts = len(re.findall(r"(?m)^- ", block.group(1))) if block else 0
        inline = bool(re.search(r"(?m)^\s*(token|client-key-data|client-certificate-data|password):", text))
        ctx.add(TIER_PLAINTEXT if inline else TIER_INFO, "kubectl", p, f"{contexts} context(s); inline credentials: {'yes' if inline else 'no'}", stat_line(p),
                "Prefer an exec credential plugin so no token sits in the file." if inline else "")
    # Docker
    p = exists(ctx, ".docker/config.json")
    if p:
        d = read_json(p)
        d = d if isinstance(d, dict) else {}
        auths = d.get("auths") if isinstance(d.get("auths"), dict) else {}
        inline = [h for h, v in auths.items() if isinstance(v, dict) and v.get("auth")]
        store = d.get("credsStore") or d.get("credStore")
        helpers = list(d["credHelpers"]) if isinstance(d.get("credHelpers"), dict) else []
        if inline:
            ctx.add(TIER_PLAINTEXT, "Docker", p, f"inline registry credentials for {len(inline)} registry(ies): {listing(inline, safe_host)}", stat_line(p),
                    "Use a credential store so the file holds no password.")
        elif store or helpers:
            ctx.add(TIER_REACHABLE, "Docker", p, f"registry credentials in store '{safe_label(store) or 'name not printed'}' plus {len(helpers)} helper(s); none inline", stat_line(p))
    # git
    p = exists(ctx, ".git-credentials")
    if p:
        lines = [ln for ln in (read_text(p) or "").splitlines() if ln.strip()]
        found = [credential_url_host(ln) for ln in lines]
        hosts = sorted({h for h in found if h})
        unread = found.count(None)
        ctx.add(TIER_PLAINTEXT, "git", p, f"stored passwords or tokens for {len(hosts)} host(s): {', '.join(hosts)}"
                + (f"; {unread} more line(s) whose host could not be read safely" if unread else ""), stat_line(p),
                "Switch to a credential helper backed by the keychain or to SSH.")
    p = exists(ctx, ".gitcookies")
    if p:
        hosts = sorted({ln.split("\t")[0] for ln in (read_text(p) or "").splitlines() if ln and not ln.startswith("#") and "\t" in ln})
        ctx.add(TIER_PLAINTEXT, "git", p, f"HTTP cookies for {len(hosts)} host(s): {listing(hosts, safe_host)}", stat_line(p), "Delete if you no longer use these hosts.")
    p = exists(ctx, ".gitconfig")
    if p:
        values = [v.strip() for v in re.findall(r"(?m)^[ \t]*helper[ \t]*=[ \t]*(\S.*)$", read_text(p) or "")]
        # A helper is a program name or path. One that starts with ! or a quote is a shell command
        # written into the file, which can hold a password, so it is counted and not printed.
        named = [v.split()[0] for v in values if re.match(r"[A-Za-z0-9_./~-]+(?:\s|$)", v)]
        inline = len(values) - len(named)
        if values:
            ctx.add(TIER_INFO, "git", p, f"credential helper(s): {listing(named, safe_label) or 'none by name'}"
                    + (f"; {inline} written as a shell command, not printed" if inline else ""), stat_line(p))
    p = exists(ctx, ".netrc")
    if p:
        machines = netrc_machines(read_text(p) or "")
        ctx.add(TIER_PLAINTEXT, "netrc", p, f"passwords for {len(machines)} host(s): {listing(machines, safe_host)}", stat_line(p), "Move these to a credential helper.")
    # Package managers and infrastructure tools
    for rel, tool, pattern, what in SIMPLE_STORES:
        p = ctx.home / rel
        if not ctx.is_file(p):
            continue
        text = read_text(p, MAX_JSON_BYTES)
        if text is None or re.search(pattern, text):
            ctx.add(TIER_PLAINTEXT, tool, p, what, stat_line(p), "Rotate or delete if you no longer use this tool.")
    p = exists(ctx, ".config/gws/token_cache.json")
    if p:
        if read_json(p) is None:
            ctx.add(TIER_REACHABLE, "Google Workspace CLI", p, "OAuth token cache, encrypted by gws", stat_line(p))
        else:
            ctx.add(TIER_PLAINTEXT, "Google Workspace CLI", p, "OAuth token cache in plain JSON", stat_line(p))
    p = exists(ctx, ".config/gh/hosts.yml")
    if p:
        if re.search(r"(?m)^\s*oauth_token:", read_text(p) or ""):
            ctx.add(TIER_PLAINTEXT, "GitHub CLI", p, "OAuth token stored in the file", stat_line(p), "Newer gh versions keep it in the keychain; run `gh auth login` again.")
        else:
            ctx.add(TIER_REACHABLE, "GitHub CLI", p, "token kept in the system keychain; `gh auth token` prints it to any process running as you", stat_line(p))
    g = exists(ctx, ".gnupg/private-keys-v1.d")
    if g:
        n = len(ctx.glob(g, "*.key"))
        if n:
            ctx.add(TIER_REACHABLE, "GnuPG", g, f"{n} private key file(s), encrypted with their passphrases if you set one", "")
    for rel, tool in ((".password-store", "pass"), (".local/share/keyrings", "GNOME keyring"), (".config/op", "1Password CLI")):
        p = exists(ctx, rel)
        if p:
            ctx.add(TIER_REACHABLE, tool, p, "secret store present (its own encryption applies)", "")


def scan_ai_tools(ctx: Context) -> None:
    p = exists(ctx, ".claude.json")
    if p:
        d = read_json(p)
        paths = [k for k in json_key_paths(d) if k.startswith(("mcpServers", "projects")) and (".env." in k or ".headers." in k)]
        servers = sorted(d["mcpServers"]) if isinstance(d, dict) and isinstance(d.get("mcpServers"), dict) else []
        if paths:
            ctx.add(TIER_PLAINTEXT, "Claude Code", p, f"{len(paths)} MCP server setting(s) carry a literal token or key: {listing(paths[:6], safe_label)}",
                    stat_line(p), "Move these to the keychain or an OAuth-based MCP connection.")
        else:
            ctx.add(TIER_INFO, "Claude Code", p, f"{len(servers)} global MCP server(s), no literal tokens in their settings", stat_line(p))
    p = exists(ctx, ".claude/.credentials.json")
    if p:
        ctx.add(TIER_PLAINTEXT, "Claude Code", p, "OAuth credentials file (Linux and WSL keep it here; macOS uses the keychain)", stat_line(p))
    p = exists(ctx, ".codex/auth.json")
    if p:
        d = read_json(p)
        keys = sorted(d.keys()) if isinstance(d, dict) else []
        ctx.add(TIER_PLAINTEXT, "Codex", p, f"sign-in file with fields: {listing(keys, safe_label)}", stat_line(p), "Holds an API key and OAuth tokens in plain JSON.")
    mcp = exists(ctx, ".mcp-auth")
    if mcp:
        for p in ctx.glob(mcp, "*tokens.json", recursive=True):
            d = read_json(p)
            keys = sorted(d.keys()) if isinstance(d, dict) else []
            ctx.add(TIER_PLAINTEXT, "MCP remote proxy", p, f"OAuth tokens for a remote MCP server: {listing(keys, safe_label)}", stat_line(p),
                    "Delete token files for servers you no longer use.")
    for rel in ("Library/Application Support/Claude/claude_desktop_config.json", ".config/Claude/claude_desktop_config.json"):
        p = ctx.home / rel
        if ctx.is_file(p):
            paths = json_key_paths(read_json(p))
            if paths:
                ctx.add(TIER_PLAINTEXT, "Claude Desktop", p, f"{len(paths)} MCP server setting(s) carry a literal token or key", stat_line(p))
    for rel, tool in ((".continue/config.json", "Continue"), (".aider.conf.yml", "aider"), (".config/goose/config.yaml", "Goose"),
                      (".gemini/settings.json", "Gemini CLI"), (".cursor/mcp.json", "Cursor")):
        p = ctx.home / rel
        if ctx.is_file(p):
            text = read_text(p, MAX_JSON_BYTES) or ""
            literal = sorted({m.group(1) for m in re.finditer(r"(?im)^[ \t]*\"?([A-Za-z0-9_-]*(?:api[_-]?key|token|secret)[A-Za-z0-9_-]*)\"?[ \t]*[:=][ \t]*\"?([^\"\s${][^\"\n]*)", text)})
            if literal:
                ctx.add(TIER_PLAINTEXT, tool, p, f"literal credential field(s): {listing(literal[:6], safe_label)}", stat_line(p))
    rl = exists(ctx, ".ringleader/state.db")
    if rl:
        ctx.add(TIER_REACHABLE, "Ringleader", rl, "control plane session and the master key that encrypts local Secrets (mode 0600)", stat_line(rl),
                "`rl auth logout` when you leave an agent unattended. Secret values in local.db are encrypted; this file is what decrypts them.")
    snaps = exists(ctx, ".ringleader/login-snapshots")
    if snaps:
        literal = 0
        for f in ctx.glob(snaps, "*.yaml", recursive=True):
            for m in re.finditer(r"(?im)^\s*(token|authorization|password|[a-z_]*secret[a-z_]*|api[_-]?key)\s*:\s*(.+)$", read_text(f) or ""):
                v = m.group(2).strip()
                if len(v) >= 20 and not is_reference(v):
                    literal += 1
        if literal:
            ctx.add(TIER_PLAINTEXT, "Ringleader", snaps, f"{literal} literal credential value(s) in config snapshots", "", "Use ${secret:name} references instead of pasting values into a WorkstationConfig.")
        else:
            ctx.add(TIER_INFO, "Ringleader", snaps, "config snapshots hold ${secret:name} references only", "")


def report_tool_settings(ctx: Context, p: Path, tool: str) -> None:
    """Literal credentials in an AI tool's settings or MCP file: key paths, and counts of token-shaped values.

    A key path finds a literal value under a credential-like name, such as an MCP server's env
    block. The token count finds a value with no such name, such as a permission rule that saved
    a command with a token in it, or an Authorization header.
    """
    text = read_text(p, MAX_JSON_BYTES)
    if not text:
        return
    try:
        d = json.loads(text)
    except ValueError:
        d = None
    paths = json_key_paths(d) if isinstance(d, (dict, list)) else []
    counts = token_type_counts(text)
    if not paths and not counts:
        return
    parts = []
    if paths:
        parts.append(f"{len(paths)} setting(s) carry a literal token or key: {listing(paths[:6], safe_label)}")
    if counts:
        parts.append(f"token-shaped values: {fmt_counts(counts)}")
    ctx.add(TIER_PLAINTEXT, tool, p, "; ".join(parts), stat_line(p),
            "Rotate it and take it out of the file. Any agent working in this folder can read the file.")


def scan_tool_settings(ctx: Context) -> None:
    """Settings and MCP files in the .claude, .cursor and .vscode folders the walk skipped.

    Runs after scan_files, whose walk collects the folders. ~/.cursor/mcp.json is left to
    scan_ai_tools. A folder that is a symlink is not followed, the same as in the walk.
    """
    for d in ctx.tool_dirs:
        if d == ctx.home / ".cursor" or os.path.islink(d) or skip_directory(ctx, str(d)):
            continue
        for name, tool in TOOL_SETTINGS_FILES[d.name]:
            p = d / name
            try:
                st = os.lstat(p)
            except PermissionError:
                ctx.denied.append(clean(display(p, ctx.home)))
                continue
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if is_dataless(st):
                ctx.dataless_skipped += 1
                continue
            report_tool_settings(ctx, p, tool)


def scan_shell(ctx: Context) -> None:
    for rel in (".zshrc", ".zprofile", ".zshenv", ".bash_profile", ".bashrc", ".profile", ".config/fish/config.fish", ".envrc"):
        p = ctx.home / rel
        text = read_text(p)
        if not text:
            continue
        names = []
        for m in re.finditer(r"(?m)^[ \t]*(?:export[ \t]+|set[ \t]+-gx[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*[= ][ \t]*(\S.*)$", text):
            name, value = m.group(1), m.group(2)
            if SECRET_NAME_RE.search(name) and not NOT_A_SECRET_NAME_RE.search(name) and not is_reference(value) and not value.startswith("$"):
                names.append(var_entry(name, value))
        if names:
            ctx.add(TIER_PLAINTEXT, "shell startup file", p, f"{len(names)} exported credential(s): {', '.join(names)}", stat_line(p),
                    "Move these out of the file; every process you start inherits them.")
    for rel in (".zsh_history", ".bash_history", ".local/share/fish/fish_history", ".python_history", ".node_repl_history", ".psql_history", ".mysql_history"):
        p = ctx.home / rel
        text = read_text(p, 50 * 1024 * 1024)
        if text is None:
            continue
        counts = token_type_counts(text)
        words = len(re.findall(r"(?im)^.*(?:api[_-]?key|token|secret|password).*$", text))
        if counts:
            ctx.add(TIER_PLAINTEXT, "shell history", p, f"token-shaped values typed on the command line: {fmt_counts(counts)}",
                    f"{words} lines mention keys, tokens, secrets or passwords; {stat_line(p)}", "Rotate these tokens, then delete the lines (or the file).")
        elif words:
            ctx.add(TIER_INFO, "shell history", p, f"{words} lines mention keys, tokens, secrets or passwords; no token-shaped value found", stat_line(p))
    if ctx.native and os.environ.get("SSH_AUTH_SOCK"):
        ctx.add(TIER_REACHABLE, "ssh agent", "SSH_AUTH_SOCK", "an SSH agent is running; a process running as you can use every key loaded in it, passphrase or not")
    if ctx.native:
        names = sorted(k for k, v in os.environ.items() if SECRET_NAME_RE.search(k) and not NOT_A_SECRET_NAME_RE.search(k) and not is_reference(v))
        if names:
            ctx.add(TIER_PLAINTEXT, "environment", "current shell", f"{len(names)} credential-looking variable(s) set: {listing(names, safe_label)}", "",
                    "Anything started from this shell, including an agent, inherits these.")
    else:
        ctx.notes.append("The current environment was not scanned because --home points somewhere other than your own home directory.")


def skip_directory(ctx: Context, path: str) -> bool:
    """True when a directory must not be listed, with the reason counted for the notes.

    Listing a network mount sends traffic. Listing an iCloud directory that is not on disk makes
    macOS fetch it. A directory on a different device from the home directory is another volume,
    which on macOS may be a network share.
    """
    if path in ctx.network_mounts:
        ctx.network_skipped += 1
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if is_dataless(st):
        ctx.dataless_dirs += 1
        return True
    if ctx.home_dev is not None and stat.S_ISDIR(st.st_mode) and st.st_dev != ctx.home_dev:
        ctx.other_volume_skipped += 1
        return True
    return False


def walk(ctx: Context, roots=None):
    """Yield regular files under the home directory, pruning noisy and off-limits directories.

    Four kinds of thing are skipped and counted, and ``run`` reports each count in the notes:
    directories named in PRUNE_DIRS, network mounts, other volumes on macOS, and iCloud files
    and directories that are not on disk.

    Only regular files come out. A named pipe looks like a file to os.walk, and opening one
    blocks until something writes to it, which is a scan that never finishes. Sockets and
    device nodes are skipped for the same reason.
    """
    for root in roots or [ctx.home]:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            keep = []
            for d in dirnames:
                if d in PRUNE_DIRS or d.startswith(".Trash") or d.endswith(".app"):
                    ctx.pruned[d] = ctx.pruned.get(d, 0) + 1
                    if d in TOOL_SETTINGS_FILES:
                        ctx.tool_dirs.append(Path(dirpath) / d)
                elif not skip_directory(ctx, os.path.join(dirpath, d)):
                    keep.append(d)
            dirnames[:] = keep
            for f in filenames:
                ctx.files_seen += 1
                if ctx.files_seen > FILE_BUDGET:
                    ctx.truncated = True
                    return
                ctx.progress()
                p = Path(dirpath) / f
                try:
                    st = p.lstat()
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if is_dataless(st):
                    ctx.dataless_skipped += 1
                    continue
                yield p


def is_env_file(name: str) -> bool:
    if re.search(r"(?i)example|sample|template|\.dist$", name):
        return False
    return name == ".env" or name.startswith(".env.") or name.endswith(".env") or name == ".envrc"


def scan_files(ctx: Context) -> None:
    """One pass over the home directory: .env files, loose keys, credential JSONs and token-shaped strings."""
    env_hits = 0
    token_files = []
    for p in walk(ctx):
        rel = p.relative_to(ctx.home)
        if rel.parts and rel.parts[0] == ".ssh":
            continue
        name, suffix = p.name, p.suffix.lower()
        if is_env_file(name):
            text = read_text(p, MAX_JSON_BYTES) or ""
            names = []
            for m in re.finditer(r"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(.*)$", text):
                var, value = m.group(1), m.group(2).strip()
                if SECRET_NAME_RE.search(var) and not NOT_A_SECRET_NAME_RE.search(var) and not is_reference(value):
                    names.append(var_entry(var, value))
            if names:
                env_hits += 1
                ctx.add(TIER_PLAINTEXT, "project .env file", p, f"{len(names)} credential(s): {', '.join(names)}", stat_line(p),
                        "Rotate if the project is dead; otherwise keep it out of any folder an agent works in.")
            continue
        if suffix in KEY_FILE_SUFFIXES or (name.startswith(KEY_FILE_STEMS) and not name.endswith(".pub")):
            if suffix == ".kdbx":
                ctx.add(TIER_REACHABLE, "password database", p, "KeePass database (encrypted with its master password)", stat_line(p))
                continue
            if suffix in (".p12", ".pfx", ".jks", ".keystore"):
                ctx.add(TIER_REACHABLE, "key store", p, f"{suffix[1:]} key store (usually password protected)", stat_line(p), "Delete if unused.")
                continue
            if private_key_header(p):
                report_private_key(ctx, p, "loose key file")
                continue
        if name == ".mcp.json":
            report_tool_settings(ctx, p, "Claude Code")
            continue
        if covered(rel):
            continue
        if suffix == ".json":
            text = read_text(p, MAX_JSON_BYTES)
            if text and re.search(r"\"(private_key|client_secret|refresh_token|private_key_id)\"\s*:\s*\"[^\"]{8,}", text):
                if '"private_key_id"' in text and '"client_email"' in text:
                    kind, action = "Google service-account key", "A service-account key is a long-lived password for that identity. Delete it and use keyless auth."
                elif '"client_secret"' in text:
                    kind, action = "OAuth client secret", "Move it out of a folder an agent works in."
                else:
                    kind, action = "token file", "Move it out of a folder an agent works in."
                ctx.add(TIER_PLAINTEXT, "credential JSON", p, kind, stat_line(p), action)
                continue
        if suffix in TEXT_EXTS:
            text = read_text(p)
            if text:
                counts = token_type_counts(text)
                if counts:
                    token_files.append((p, counts))
    # Many hits under one log, cache or session folder are one finding, not one per file.
    def group_key(p: Path) -> Path:
        rel = p.relative_to(ctx.home)
        for i, part in enumerate(rel.parts[:-1]):
            if part in ("logs", "log", "cache", "tmp", "sessions", "history"):
                return ctx.home.joinpath(*rel.parts[: i + 1])
        return p.parent

    def looks_like_fixture(p: Path) -> bool:
        return bool(re.search(r"(?i)test|fixture|example|sample|mock|spec|e2e|suites?/|/docs?[./]|reference", str(p)))

    by_dir: dict[Path, list] = {}
    for p, counts in token_files:
        by_dir.setdefault(group_key(p), []).append((p, counts))
    for parent, items in by_dir.items():
        if len(items) >= 4:
            total: dict[str, int] = {}
            for _, counts in items:
                for k, v in counts.items():
                    total[k] = total.get(k, 0) + v
            fixture = all(looks_like_fixture(p) for p, _ in items)
            ctx.add(TIER_INFO if fixture else TIER_PLAINTEXT, "token-shaped strings in a directory", parent,
                    f"{len(items)} files hold token-shaped values: {fmt_counts(total)}",
                    "paths suggest test data or documentation; check them" if fixture else "a tool's log or cache folder, most likely",
                    "" if fixture else "Clear the folder; tokens that were logged live on in it.")
            continue
        for p, counts in items:
            fixture = looks_like_fixture(p)
            ctx.add(TIER_INFO if fixture else TIER_PLAINTEXT, "token-shaped string in a text file", p, fmt_counts(counts),
                    "path suggests test data or documentation; check it" if fixture else stat_line(p),
                    "" if fixture else "Open the file and decide: rotate, move to a secret store, or delete.")
    if env_hits == 0:
        ctx.notes.append("No .env file with a literal credential was found under the home directory.")


def scan_sensitive_names(ctx: Context) -> None:
    roots = [(ctx.home / d, advice) for d, advice in SENSITIVE_NAME_FOLDERS if ctx.is_dir(ctx.home / d) and not skip_directory(ctx, str(ctx.home / d))]
    for root, records_advice in roots:
        base = len(root.parts)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in PRUNE_DIRS and not d.endswith(".app")
                           and not skip_directory(ctx, os.path.join(dirpath, d))]
            if len(Path(dirpath).parts) - base >= 3:
                dirnames[:] = []
            for f in filenames:
                if Path(f).suffix.lower() in CODE_EXTS or NOT_SENSITIVE_NAME_RE.search(f):
                    continue
                if SENSITIVE_NAME_RE.search(f):
                    p = Path(dirpath) / f
                    if re.search(r"(?i)statement|checking|savings|wire", f):
                        what, action = "name suggests a bank statement or account details", records_advice
                    else:
                        what, action = "name suggests recovery material or a credential file", "Move it into your password manager or delete it."
                    ctx.add(TIER_PLAINTEXT, "sensitive file name", p, what, stat_line(p), action)


def scan_ai_logs(ctx: Context) -> None:
    roots = [ctx.home / rel for rel in (".claude/history.jsonl", ".claude/projects", ".codex/sessions", ".codex/history.jsonl", ".continue/sessions",
                                        ".aider.chat.history.md", ".gemini/tmp", ".cursor", ".config/goose/sessions", ".local/share/goose/sessions")
             if ctx.exists(ctx.home / rel)]
    total = hit_files = 0
    by_type: dict[str, int] = {}
    for root in roots:
        files = [root] if ctx.is_file(root) else [f for f in ctx.glob(root, "*", recursive=True)
                                                    if f.suffix in (".jsonl", ".json", ".md", ".txt", ".log") and ctx.is_file(f)]
        for f in files:
            total += 1
            text = read_text(f, 64 * 1024 * 1024)
            counts = token_type_counts(text) if text else {}
            if counts:
                hit_files += 1
                for k, v in counts.items():
                    by_type[k] = by_type.get(k, 0) + v
                ctx.add(TIER_PLAINTEXT, "AI session log", f, f"token-shaped value(s) in a transcript: {fmt_counts(counts)}", stat_line(f),
                        "A token that was pasted or printed in a session lives on in the log. Rotate it and delete the log.")
    if total:
        ctx.add(TIER_INFO, "AI session logs", "~/.claude, ~/.codex and friends", f"{total} transcript file(s) scanned, {hit_files} with token-shaped values",
                fmt_counts(by_type) if by_type else "")


def scan_presence(ctx: Context) -> None:
    """Stores this tool never opens. It reports that they exist, with size and date, and nothing else."""
    mac = ctx.home / "Library" / "Application Support"
    chromium = [
        ("Chrome", mac / "Google/Chrome"), ("Brave", mac / "BraveSoftware/Brave-Browser"), ("Edge", mac / "Microsoft Edge"),
        ("Arc", mac / "Arc/User Data"), ("Vivaldi", mac / "Vivaldi"), ("Chrome", ctx.home / ".config/google-chrome"),
        ("Chromium", ctx.home / ".config/chromium"), ("Brave", ctx.home / ".config/BraveSoftware/Brave-Browser"),
    ]
    for browser, base in chromium:
        if not ctx.is_dir(base):
            continue
        for prof in ctx.children(base):
            if not ctx.is_dir(prof) or not (prof.name == "Default" or prof.name.startswith("Profile")):
                continue
            for fname, label in (("Login Data", "saved passwords"), ("Cookies", "cookies"), ("Network/Cookies", "cookies")):
                f = prof / fname
                if ctx.is_file(f):
                    ctx.add(TIER_REACHABLE, f"{browser} {label}", f, "encrypted with a key in the OS keychain; any process running as you can ask for that key",
                            stat_line(f) + "; not opened")
    for ffdir in (mac / "Firefox/Profiles", ctx.home / ".mozilla/firefox"):
        if ctx.is_dir(ffdir):
            for prof in ctx.children(ffdir):
                for fname, label in (("logins.json", "Firefox saved passwords"), ("cookies.sqlite", "Firefox cookies")):
                    f = prof / fname
                    if ctx.is_file(f):
                        ctx.add(TIER_REACHABLE, label, f, "readable by any process running as you", stat_line(f) + "; not opened")
    for rel, label in (("Library/Cookies/Cookies.binarycookies", "Safari cookies"),
                       ("Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies", "Safari cookies"),
                       ("Library/Application Support/Slack/storage", "Slack desktop tokens"),
                       ("Library/Mail", "Mail"), ("Library/Messages", "Messages"),
                       ("Library/Group Containers/group.com.apple.notes", "Notes"),
                       ("Library/Application Support/1Password", "1Password app data (encrypted)"),
                       (".config/Slack/storage", "Slack desktop tokens")):
        p = ctx.home / rel
        if ctx.exists(p):
            ctx.add(TIER_REACHABLE, label, p, "present; readable by any process running as you", (stat_line(p) if ctx.is_file(p) else "directory") + "; not opened")
    if sys.platform == "darwin":
        ctx.add(TIER_INFO, "macOS Keychain", "login keychain", "not listed and not opened, on purpose",
                "Dumping keychain items is the pattern endpoint security watches for, and it adds nothing to this report. "
                "Every CLI that keeps its token in the keychain will hand it to a process running as you: "
                "`gh auth token`, `gcloud auth print-access-token`, `az account get-access-token`, `docker-credential-osxkeychain get`.")


# --------------------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------------------

def first_actions(findings: list[Finding]) -> list[str]:
    cats = {f.category for f in findings}
    out = []
    if any(f.category == "shell history" and f.tier == TIER_PLAINTEXT for f in findings):
        out.append("Rotate every token that appears in shell history, then delete those lines.")
    if any(f.category in ("ssh key", "loose key file", "tool ssh key") and "passphrase: no" in f.summary and f.tier == TIER_PLAINTEXT for f in findings):
        out.append("Put a passphrase on the SSH keys that have none, or move them to an agent such as 1Password's.")
    if "sensitive file name" in cats or "credential JSON" in cats:
        out.append("Move recovery kits, backup codes, OAuth client files and service-account keys into your password manager and delete the files.")
    if any(f.tier == TIER_STALE for f in findings):
        out.append("Delete the stale keys and the credentials of accounts you no longer use.")
    if any(f.category in ("Google Cloud SDK", "Azure CLI", "AWS CLI", "Firebase CLI") and f.tier == TIER_PLAINTEXT for f in findings):
        out.append("Log out of cloud CLIs you are not using today; their refresh tokens are the highest-value files on this machine.")
    if "project .env file" in cats:
        out.append("Rotate the credentials in .env files of projects you no longer run, and delete the files.")
    if "AI session log" in cats:
        out.append("Delete AI session logs that contain a token, after rotating it.")
    return out[:6]


def render_text(ctx: Context) -> str:
    lines = [f"Yoinkable {VERSION}",
             f"Home: {ctx.home}    Scanned: {dt.datetime.now().strftime('%Y-%m-%d %H:%M')}    Files walked: {ctx.files_seen}"
             + (" (budget reached, scan truncated)" if ctx.truncated else ""),
             "Every item below is something a process running as you, such as an AI coding agent, can read. No value is printed.", ""]
    by_tier: dict[str, list[Finding]] = {t: [] for t in TIER_TITLES}
    for f in ctx.findings:
        by_tier.setdefault(f.tier, []).append(f)
    for tier, title in TIER_TITLES.items():
        items = by_tier.get(tier, [])
        lines.append(f"== {title} ({len(items)}) ==")
        if not items:
            lines.append("  nothing found")
        for f in sorted(items, key=lambda x: (x.category, x.path)):
            lines.append(f"  [{f.category}] {f.path}")
            lines.append(f"      {f.summary}")
            if f.detail:
                lines.append(f"      {f.detail}")
            if f.action:
                lines.append(f"      -> {f.action}")
        lines.append("")
    actions = first_actions(ctx.findings)
    if actions:
        lines.append("== First actions ==")
        lines.extend(f"  {i}. {a}" for i, a in enumerate(actions, 1))
        lines.append("")
    if ctx.notes:
        lines.append("== Notes ==")
        lines.extend(f"  {n}" for n in ctx.notes)
        lines.append("")
    lines.append("Why this matters: an agent running as you can run gh auth token and get your GitHub token, whether it is stored encrypted or not.")
    lines.append("Endpoint security watches for keychain dumps and browser database copies, not for a process reading your own dotfiles.")
    lines.append("The only credential an agent cannot take is one that is not on this computer.")
    return "\n".join(lines)


def short_path(path: str) -> str:
    """A path short enough for a table cell: the first two components, then the file name."""
    parts = path.split("/")
    if len(parts) <= 4:
        return path
    return "/".join(parts[:3]) + "/…/" + parts[-1]


def render_markdown(ctx: Context) -> str:
    """A one-page summary: counts, first actions, and one table row per kind of finding."""
    by_tier: dict[str, list[Finding]] = {t: [] for t in TIER_TITLES}
    for f in ctx.findings:
        by_tier.setdefault(f.tier, []).append(f)
    n = {t: len(v) for t, v in by_tier.items()}
    out = ["# Yoinkable: what an agent on this computer can read", "",
           f"Scanned `{ctx.home}` on {dt.datetime.now().strftime('%Y-%m-%d %H:%M')}. {ctx.files_seen:,} files walked"
           + (", scan truncated at the file budget" if ctx.truncated else "") + ". No secret value appears in this report.", "",
           "| | Findings |", "|---|---|",
           f"| Plain text on disk, live | {n[TIER_PLAINTEXT]} |",
           f"| Protected, still usable by a process running as you | {n[TIER_REACHABLE]} |",
           f"| Stale, worth deleting | {n[TIER_STALE]} |", ""]
    actions = first_actions(ctx.findings)
    if actions:
        out.append("## Do these first")
        out.append("")
        out.extend(f"{i}. {a}" for i, a in enumerate(actions, 1))
        out.append("")

    def table(items: list[Finding], with_action: bool) -> list[str]:
        groups: dict[str, list[Finding]] = {}
        for f in items:
            groups.setdefault(f.category, []).append(f)
        rows = ["| Kind | Count | Where | " + ("What to do |" if with_action else "Note |"),
                "|---|---|---|---|"]
        for cat, fs in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            where = ", ".join("`" + short_path(f.path).replace("`", "'") + "`" for f in fs[:3]) + (f" and {len(fs) - 3} more" if len(fs) > 3 else "")
            last = next((f.action for f in fs if f.action), "") if with_action else fs[0].summary
            rows.append("| " + " | ".join(cell.replace("|", "\\|") for cell in (cat, str(len(fs)), where, last)) + " |")
        return rows

    for tier, heading, with_action in ((TIER_PLAINTEXT, "Plain text on disk, live", True),
                                       (TIER_REACHABLE, "Protected by a tool or encryption, still usable as you", False),
                                       (TIER_STALE, "Stale, worth deleting", True)):
        items = by_tier.get(tier, [])
        out.append(f"## {heading} ({len(items)})")
        out.append("")
        if items:
            out.extend(table(items, with_action))
        else:
            out.append("Nothing found.")
        out.append("")
    out.append("## Not opened, by design")
    out.append("")
    out.append("The macOS Keychain was not listed or opened, and browser password and cookie databases were only checked for "
               "presence. Those are the patterns endpoint security watches for, and an agent does not need them: every CLI that "
               "keeps a token in the keychain hands it to a process running as you on request.")
    out.append("")
    checked = [f for f in by_tier.get(TIER_INFO, []) if f.category not in ("macOS Keychain",)]
    if checked:
        out.append(f"{len(checked)} further item(s) were checked and need no action; the full text or JSON report lists them.")
        out.append("")
    if ctx.notes:
        out.append("## Notes")
        out.append("")
        out.extend(f"- {x}" for x in ctx.notes)
        out.append("")
    out.append("An agent running as you can run `gh auth token` and get your GitHub token, whether it is stored encrypted or not. "
               "The only credential an agent cannot take is one that is not on this computer.")
    return "\n".join(out) + "\n"


# The Ringleader logo, mark and wordmark, from Ringleader's brand files.
# The page colors each path with CSS, so one copy serves both themes.
LOGO_VIEWBOX = "0 0 1083.49 200"
LOGO_MARK_PATH = "M105.94 187.52C95.57 195.42 82.62 200 68.12 200 31.59 200 0 168.1 0 130.14c0-30.18 20.39-54.85 48.37-57.1 4.11-.34 8.35-.49 13.01-.17a.2.2 0 0 0 .2-.1q.05-.11-.01-.23c-6.53-9.17-10.81-19.75-11.76-30.58-1.19-13.58 3.1-25.05 11.08-32.44A36.8 36.8 0 0 1 85.16.01c4.12-.06 8.52.19 13.67 1.27 23.9 5.02 47.46 27.84 53.67 52.05 3.13 12.19 1.44 22.68-3.57 30.44a.2.2 0 0 0 0 .22.2.2 0 0 0 .2.1c2.85-.28 5.95-.26 9.29.16 25.16 3.14 51.54 27.64 60.46 55.05 5.24 16.08 3.58 30.05-2.7 39.99-1.67 2.66-3.77 5.62-6.07 7.69-8.4 7.51-17.66 12.61-30.63 12.6-21.76-.01-43.82-14.1-56.86-34.47a.2.2 0 0 0-.19-.1.2.2 0 0 0-.18.13c-3.61 8.79-9.14 16.92-16.31 22.38m20.11-45.55c8.6 27.06 33.9 47.87 58.44 47.95 11.97.04 21.8-4.85 27-13.59 6.59-11.1 6.31-26.26 3.1-35.94-2.82-8.49-7.47-17.79-13.19-25.09-11.37-14.49-28.15-23.6-43.67-25.54-6.57-.82-12.07.11-16.38 1.9a2.8 2.8 0 0 1-3.47-1.18 2.8 2.8 0 0 1 .72-3.59c8.47-6.48 12.4-18.39 8.95-32.6-5.87-24.14-25.44-42.81-49.16-48.28-11.37-2.63-21.62.8-27.96 6.77-6.36 5.99-9.48 15.38-8.41 26.43 1.5 15.39 10.79 30.73 24.17 41.1a2.78 2.78 0 0 1-3 4.65 57 57 0 0 0-19.71-6.31c-28.73-3.41-51.57 21.09-51.29 50.42.32 33.92 30.13 60.88 62.46 60.97 26.65.07 46.82-19.77 45.98-47.14a2.78 2.78 0 0 1 5.42-.93M98.14 92.29c-.29-.24-.37-.66-.28-.88.2-.46.68-.25.74-.22a56 56 0 0 0 16 4.3 41 41 0 0 0 15.36-1.13c.2-.06.59.06.81.38.04.05.36.51.04.82-6.18 6.1-10.14 15.38-10.54 26.57-.01.06-.02.55-.56.51a1 1 0 0 1-.75-.61 77 77 0 0 0-20.82-29.74m-32.79-6.06c22.66 2.37 43.35 23.13 46.99 46.83 4.09 26.61-14.2 46.89-39.19 46.45-26.16-.46-49.15-23.67-49.99-51.12-.77-25.36 17.61-44.74 42.19-42.16M40.12 99.48c-7.4 6.67-11.76 16.99-11.41 28.74.75 24.51 21.18 45.33 44.53 45.74 1.47.03 3.55.06 4.32-.17 15.12-4.51 24.98-19.12 22.36-37.2-2.99-20.73-20.93-38.92-40.89-40.94-7.08-.72-13.94-.64-18.91 3.83m60.57-87.99c18.56 3.68 36.77 21.42 41.23 40.16 2.57 10.77.23 19.8-5.21 25.84-5.45 6.06-14.11 9.22-24.55 7.97C90.98 82.91 71 62.98 68.47 41.7c-1.2-10.11 1.75-18.63 7.47-24.14 5.74-5.53 14.35-8.13 24.75-6.07M78.77 22.63c-3.9 4.43-5.67 10.9-4.78 18.42C76.23 59.96 94 77.68 112.82 79.94q2.59.31 4.98.21a18.3 18.3 0 0 0 9.26-5.3c4.2-4.58 5.74-11.46 3.87-19.59-3.74-16.32-20.11-30.82-35.86-34.94-6.36-1.67-12.17-2.39-16.3 2.31m82.64 73.58c19.45 2.16 39.93 21.02 46.49 42.38 3.74 12.18 2.32 22.8-2.55 30.35-4.98 7.72-13.61 12.35-24.48 12.14-22.07-.43-44.95-21.1-49.7-45.91-2.21-11.56-.04-21.78 5.21-28.84 5.42-7.27 14.1-11.33 25.03-10.12m-19.56 12.26c-.43.36-.83.93-1.01 1.18-4.46 5.98-6.09 14.68-4.21 24.48 4.26 22.25 24.56 41.01 44.35 41.4 1.1.02 2.55.01 4.48-.33 4.71-.82 7.02-3.95 9.53-7.76 4.04-6.1 4.97-14.72 2.04-24.55-5.62-18.79-23.4-35.6-40.67-37.45-5.92-.64-11.6.58-14.51 3.03"
LOGO_WORDMARK_PATH = "m393.82 130.14-.18-.18v-.03l.18.17-.18-.18v-3.33l-.01-.06V60.76c0-.59.47-1.08 1.07-1.08h18.96q.44.01.76.32.31.32.31.76v59.2l-.16.18q.07 0 .12-.05a.2.2 0 0 0 .04-.13q.08 2.22 1.13 3.31 1.06 1.1 3.06 1.09h5.36q.45.01.77.31.3.33.31.77v15.27q-.01.44-.31.77-.32.3-.77.31h-20.56l-.21-.03a11.7 11.7 0 0 1-6.51-4.1c-1.83-2.21-3.24-5.08-3.36-7.68q.01.15.18.16m-.01-3.42h-.06l-.05-.03zm-31.2-38.4a13 13 0 0 1 8.74 4.43c2.44 2.82 3.36 6.57 3.36 11.22v16.99l.01.11a4 4 0 0 0 1.31 2.61q1.06.86 2.91.86h5.52c.28 0 .56.1.76.31q.31.3.32.76v15.28q-.01.44-.32.75c-.2.21-.48.32-.76.32h-21.12q-.12 0-.21-.02a12 12 0 0 1-6.69-4.1 14 14 0 0 1-2.97-6.02l-.02-.03a13 13 0 0 1-.49-3.52v-21.18q.01-3.88-2.02-6.3-2-2.41-6.69-2.41h-29.33q-.31.01-.52.22a.7.7 0 0 0-.21.51v41.6q-.01.44-.31.77-.32.3-.78.31h-19.9q-.43-.01-.76-.31a1.2 1.2 0 0 1-.31-.77V27.42c0-.59.48-1.07 1.07-1.07h49.09q10.9 0 18.98 3.81a29.3 29.3 0 0 1 12.56 10.74q4.47 6.96 4.48 16.37v1.98q0 10.42-4.98 16.88c-3.12 4.06-6.66 6.67-11.43 9.08-1.99 1-3.06 1.53-3.44 1.78a.8.8 0 0 0-.25.82c.09.3.39.36.63.36.47 0 3.77.15 3.77.15m-48.42-10.73q0 .3.21.5t.52.21h25.07q7.65 0 11.95-4.13 4.31-4.15 4.31-10.97v-1.65q0-6.83-4.22-10.97-4.24-4.14-12.04-4.15h-25.07q-.31 0-.52.21a.8.8 0 0 0-.21.52zm311.92 51.54.02-101.99a1.06 1.06 0 0 1 1.07-1.07h18.95q.44.01.77.31.3.33.31.76v93.65a4 4 0 0 0 1.28 2.68q1.03.9 2.87.89h5.36q.46.01.78.31.3.33.31.77v15.27q-.01.44-.31.77-.32.3-.78.31h-20.63l-.2-.03c-3.32-.65-5.55-2.91-6.53-4.1a15.3 15.3 0 0 1-3.27-8.43zm299.88-9.69.18-.18v.36q0 2.39 1.04 3.56 1.07 1.18 3.15 1.18h5.36a1.1 1.1 0 0 1 1.08 1.08v15.27a1.1 1.1 0 0 1-1.08 1.08h-20.55l-.22-.03a11.7 11.7 0 0 1-6.49-4.1 17 17 0 0 1-2.71-5.02.4.4 0 0 0-.3-.27.4.4 0 0 0-.37.12c-3.09 3.42-6.15 5.08-11.07 7.76-4.1 2.23-9.63 3.8-17.14 3.8a36 36 0 0 1-18.28-4.87q-8.53-4.9-13.66-14.33-5.12-9.42-5.12-22.82V99.4q0-13.4 5.12-22.82t13.57-14.32a36 36 0 0 1 18.37-4.89q7.47 0 12.5 1.74a33 33 0 0 1 8.21 4.39c3.3 2.28 4.29 3.06 6.3 4.54q.35.26.76.08.39-.22.4-.66V27.14q.01-.43.31-.76.33-.3.77-.31h18.95a1.1 1.1 0 0 1 1.09 1.07l.01 92.12zm-42.84 6.14q9.47 0 15.85-6.13t6.37-17.91v-1.65q0-11.78-6.29-17.92-6.3-6.13-15.93-6.12-9.5 0-15.86 6.12-6.4 6.14-6.38 17.92v1.65q-.01 11.78 6.38 17.91 6.36 6.13 15.86 6.13m-75.66 6.97a.4.4 0 0 0-.32-.33c-.17-.01-.33.06-.4.21a39 39 0 0 1-2.07 3.4q-2.34 3.25-7.31 5.74c-3.32 1.65-10.99 2.48-16.72 2.48q-8.78 0-15.73-3.06a25.6 25.6 0 0 1-11.03-8.95q-4.06-5.9-4.07-14.35.01-8.47 4.07-14.2a25 25 0 0 1 11.29-8.62q7.2-2.9 16.45-2.9h21.5q.31 0 .53-.21.2-.2.2-.52v-3.71q0-5.69-3.56-9.35-3.6-3.66-11.42-3.66-7.66 0-11.41 3.51a16.3 16.3 0 0 0-4.67 8.1c-.07.28-.27.54-.53.69q-.41.2-.85.07l-17.33-5.83a1 1 0 0 1-.63-.53 1 1 0 0 1-.04-.83 33 33 0 0 1 6.09-10.65q4.38-5.21 11.76-8.45 7.35-3.22 17.94-3.23 16.22 0 25.65 8.12 9.45 8.12 9.45 23.53v30.48q0 2.39 1.12 3.58 1.1 1.19 3.33 1.19h5.68q.44 0 .77.31c.19.19.31.48.31.76v15.34q-.01.43-.31.76-.33.3-.77.31h-12.93q-6.17 0-10.16-3a9.5 9.5 0 0 1-3.88-6.2m-23.2-5.65q8.65 0 14.14-4.82 5.46-4.81 5.45-12.79v-.76c0-.4-.32-.71-.73-.71h-20.02q-5.69 0-8.94 2.42-3.24 2.43-3.23 6.79 0 4.36 3.39 7.11 3.42 2.76 9.94 2.76m-258.43-25.86v-2.63q0-12.9 5.13-22.09a36 36 0 0 1 13.66-14.06 37 37 0 0 1 18.62-4.89c7.51 0 15.67 1.79 19.65 4.24 3.3 2.03 5.56 3.86 7.22 5.82.2.24.51.33.81.23a.7.7 0 0 0 .47-.67c.02-2.1.02-4.83.02-6.23 0-.59.47-1.08 1.07-1.08h18.62c.59 0 1.08.49 1.08 1.08v95.32q0 8.46-4.99 13.54t-13.3 5.08h-53.8q-.44-.01-.76-.31a1 1 0 0 1-.31-.76v-16.34q0-.44.31-.75.32-.31.76-.32h46.55q2.22 0 3.32-1.17 1.12-1.2 1.12-3.6v-18.47a.7.7 0 0 0-.49-.68.7.7 0 0 0-.8.22 24 24 0 0 1-11 7.74c-3.32 1.21-10.48 1.82-15.55 1.82a37 37 0 0 1-18.62-4.88 36 36 0 0 1-13.66-14.07q-5.13-9.2-5.13-22.09m43.34 22.56q9.48 0 15.86-6.05t6.38-17V98.9q0-11.11-6.29-17.09-6.3-5.96-15.95-5.96-9.48 0-15.86 5.96-6.37 5.98-6.37 17.09v1.65q0 10.95 6.37 17t15.86 6.05m133.22 20.45q-12.25 0-21.6-5.2a37 37 0 0 1-14.57-14.74q-5.2-9.51-5.2-22.4v-1.98q0-12.9 5.13-22.41a36.3 36.3 0 0 1 14.4-14.73q9.25-5.22 21.49-5.22 12.1 0 21.02 5.38A37 37 0 0 1 737 77.65q4.96 9.51 4.97 22.08v6.18q0 .44-.33.76c-.19.2-.48.31-.76.31h-57.62q-.3 0-.54.24a.8.8 0 0 0-.18.55 18 18 0 0 0 6.14 12.58q5.9 5.23 14.39 5.23h27.01c.59 0 1.07.49 1.07 1.08V143q0 .44-.32.75-.32.32-.75.32zm-19.58-53.77a.73.73 0 0 0 .71.86c5.55.02 30.77.02 36.14.02a.8.8 0 0 0 .55-.26.8.8 0 0 0 .16-.58q-.9-6.3-5.5-10.24-4.99-4.23-12.99-4.23-8.32 0-13.23 4.23-4.5 3.93-5.84 10.2m298.38 53.77q-12.23 0-21.58-5.2a37 37 0 0 1-14.58-14.74q-5.2-9.51-5.2-22.4v-1.98q0-12.9 5.13-22.41a36.3 36.3 0 0 1 14.4-14.73q9.26-5.22 21.51-5.22 12.06 0 21.01 5.38a37 37 0 0 1 13.9 14.9q4.96 9.51 4.96 22.08v6.18q0 .44-.31.76-.32.3-.77.31h-57.61a.7.7 0 0 0-.53.24.7.7 0 0 0-.2.55 18 18 0 0 0 6.16 12.58q5.87 5.23 14.37 5.23h27c.6 0 1.07.49 1.07 1.08V143q0 .44-.31.75-.3.32-.76.32zm-19.55-53.77a.7.7 0 0 0 .14.59.7.7 0 0 0 .55.27c5.55.02 30.77.02 36.14.02q.34-.02.54-.26a.7.7 0 0 0 .18-.58 16 16 0 0 0-5.51-10.24q-4.98-4.23-12.98-4.23-8.33 0-13.24 4.23-4.5 3.93-5.82 10.2m93.15-25.03c0 .33.21.59.51.7.31.09.64-.03.82-.28a11.6 11.6 0 0 1 4.37-3.99c2.09-1.11 6.94-2.61 12.9-2.33h8.99q.44.01.76.31.32.32.32.77v16.65a1.07 1.07 0 0 1-1.08 1.07h-9.3q-7.86 0-12.92 4.16-5.04 4.17-5.04 12.8v45.57c0 .59-.47 1.07-1.07 1.07h-18.96q-.44-.01-.76-.31a1 1 0 0 1-.31-.76V60.76c0-.59.47-1.08 1.07-1.08h18.62c.59 0 1.08.49 1.08 1.08zM392.86 40.53a11.74 11.74 0 1 0 23.48 0 11.74 11.74 0 1 0-23.48 0m98.73 69.53v-15.6q0-9.15-4.48-13.72t-12.81-4.57q-9.46 0-14.68 6.29-5.23 6.3-5.23 17.6v40.62q0 .43-.33.76a1 1 0 0 1-.76.31h-18.95q-.44-.01-.77-.31a1.2 1.2 0 0 1-.31-.76V60.76c0-.59.49-1.08 1.08-1.08h18.63c.59 0 1.07.49 1.07 1.08v6.63c0 .31.2.59.5.7.31.09.64-.02.82-.28 1.57-2.01 3.83-4 6.36-5.8 3.64-2.59 11.27-4.07 19.01-3.64 6.39.34 12.01 1.45 16.81 4.38a30 30 0 0 1 11.18 12.1q3.97 7.7 3.98 17.96v27.64q.17 1.97 1.22 2.94 1.04.98 2.97.97h5.38q.44 0 .76.33.31.3.31.75v15.27q0 .44-.31.77-.32.3-.76.31h-20.67l-.23-.01a12 12 0 0 1-6.54-4.12 15 15 0 0 1-3.27-8.2v-19.32z"

# Yoinkable's logo, a robot arm lifting a key out of a terminal folder, then the wordmark. The canonical
# copy is logo.svg beside this file; the viewBox here is cropped to its ink. The page colors each path.
YOINKABLE_VIEWBOX = "226 152 1788 454"
YOINKABLE_SYMBOL_PATH = "M287.22 603.26 C281.82 601.55 275.5 596.43 273.19 591.88 C270.37 586.32 270.5 590.81 270.5 501.45 C270.5 420.39 270.52 419.05 271.5 415.85 C273.57 409.17 278.76 403.58 285.39 400.91 L288.25 399.75 325.75 399.6 C365.44 399.45 365.46 399.45 370.37 401.84 C373.11 403.17 378.16 408.12 379.49 410.77 C379.9 411.59 380.71 413.04 381.3 414 C383.08 416.91 389.07 427.11 390.32 429.38 C393.98 435.98 394.24 436.44 397.08 441.38 C397.67 442.41 398.63 444.13 399.2 445.2 C400.96 448.47 404.37 451.86 407.4 453.35 L410.25 454.75 498 455 L585.75 455.25 588.67 456.35 C598.63 460.11 604 467.39 604 477.11 C604 480.71 603.65 482.13 600.08 492.91 C597.92 499.42 595.19 507.79 594 511.5 C591.55 519.21 584.2 541.29 578.94 556.75 C576.98 562.52 575.19 567.92 574.97 568.75 C574.75 569.58 573.32 573.85 571.8 578.25 C570.27 582.65 569.02 586.56 569.01 586.93 C568.98 588.65 565.76 594.13 563.32 596.61 C560.34 599.64 557.17 601.59 552.89 603.04 C550.09 603.98 547.16 604 419.64 603.95 C315.14 603.91 288.85 603.77 287.22 603.26 Z M431.77 563.22 C434.85 562.76 438.01 558.33 437.99 554.5 C437.97 551.38 435.19 547.73 432.12 546.78 C431.5 546.59 421.49 546.41 409.87 546.38 C386.36 546.32 386.89 546.26 383.48 549.77 C381.9 551.4 381.79 551.73 381.79 554.91 C381.79 557.6 382.02 558.63 382.88 559.84 C384.32 561.85 386.09 562.97 388.66 563.48 C390.72 563.89 428.81 563.66 431.77 563.22 Z M330.72 559.4 C334.04 557.42 338.33 554.74 340.27 553.45 C342.21 552.17 346.14 549.71 349.02 547.99 C351.9 546.27 355.19 544.22 356.34 543.44 C357.49 542.65 358.57 542 358.75 542 C358.93 542 360.05 541.33 361.25 540.5 C362.45 539.67 363.56 539 363.71 539 C363.86 539 366.57 537.29 369.73 535.21 C375.67 531.29 377.32 529.48 377.83 526.37 C378.27 523.66 376.35 520.23 373.3 518.27 C371.9 517.38 367.76 514.7 364.11 512.32 C360.46 509.94 357.38 508 357.27 508 C357.17 508 354.19 506.17 350.66 503.93 C347.14 501.7 343.5 499.44 342.59 498.92 C341.67 498.4 338.97 496.68 336.59 495.09 C328.09 489.44 325.35 488 323.08 488 C320.58 488 317.51 489.44 316.05 491.3 C312.66 495.61 314.18 501.46 319.5 504.6 C320.46 505.17 323.95 507.37 327.25 509.48 C333.41 513.44 341.29 518.47 348.12 522.8 C350.25 524.15 351.99 525.4 351.99 525.59 C352 525.78 351.38 526.37 350.62 526.9 C349.46 527.72 335.51 536.2 330.75 538.99 C329.93 539.47 327.45 540.97 325.25 542.31 C323.05 543.65 320.6 545.09 319.8 545.5 C312.61 549.22 312.34 558.51 319.32 562 C322.69 563.68 324.09 563.36 330.72 559.4 Z M481.75 442.4 C480.19 441.85 478 440.12 478 439.43 C478 439.22 476.58 436.05 474.84 432.39 C473.1 428.74 470.49 423.12 469.04 419.91 C465.24 411.47 465.86 411.92 461.18 414.21 C453.27 418.07 449.42 419.59 448.26 419.3 C447.02 418.99 446.38 417.81 443.03 409.76 C440.43 403.51 440.43 402.95 443.12 401.64 C444.29 401.07 447.43 399.55 450.09 398.27 C452.75 396.98 455.17 395.65 455.46 395.3 C456.04 394.6 455.86 394.08 453 388.29 C451.53 385.31 451.07 384.77 450.1 384.87 C449.14 384.98 440.32 388.89 437.38 390.52 C436.9 390.78 435.95 391 435.27 391 C434.16 391 433.66 390.24 430.76 384.22 C428.97 380.49 427.5 376.92 427.5 376.29 C427.5 374.97 428.71 373.5 430.5 372.65 C431.19 372.32 434.42 370.8 437.69 369.27 C444.78 365.94 444.62 367.01 439.56 356.38 L436.05 349 431.15 348.98 C421.22 348.95 413.27 345.6 406.07 338.44 C401.82 334.21 399.12 329.58 396.93 322.75 C396.01 319.87 395.81 318.14 395.82 313 C395.84 304.87 396.75 301.43 400.6 294.83 C407.73 282.61 422.5 275.42 436.19 277.49 C443.51 278.6 452.73 283.2 457.01 287.87 C470.25 302.3 471.49 320.91 460.2 335.52 L457.41 339.14 461.03 346.69 C463.02 350.85 466.06 357.19 467.79 360.78 C469.51 364.37 471.81 369.21 472.9 371.53 C473.99 373.85 476.89 379.91 479.36 385 C481.82 390.09 484.24 395.15 484.74 396.25 C485.24 397.35 488.79 404.65 492.62 412.48 C496.46 420.31 499.71 427.4 499.85 428.24 C499.98 429.08 499.73 431.04 499.27 432.59 C497.92 437.27 494.51 441.1 490.55 442.43 C488.47 443.13 483.79 443.11 481.75 442.4 Z M434.63 321 C440.93 318.64 443.82 312 441.15 305.98 C437.42 297.54 424.56 297.22 420.38 305.47 C418.6 308.97 418.56 311.93 420.25 315.32 C421.83 318.49 423.23 319.8 426.31 321 C429.46 322.23 431.34 322.23 434.63 321 Z M385 349.66 C382.65 348.82 378.9 346.72 376.43 344.87 C374.88 343.7 372.87 342.19 371.95 341.5 C367.47 338.13 354.04 325 351.24 321.25 C350.42 320.15 348.99 318.41 348.05 317.39 C345.63 314.72 345.26 314.11 344.07 310.72 C343.42 308.88 343 306.47 343 304.62 C343 301.62 343.17 300.98 345.07 296.63 C345.58 295.46 346 294.39 346 294.25 C346 294.11 346.47 292.92 347.05 291.62 C347.63 290.32 348.27 288.8 348.48 288.25 C348.69 287.7 349.12 286.63 349.43 285.88 C349.74 285.12 350.2 283.99 350.45 283.38 C350.7 282.76 351.24 281.46 351.66 280.5 C352.08 279.54 353.58 275.82 355 272.25 C356.42 268.68 357.9 265.02 358.29 264.12 C358.68 263.23 359.32 261.77 359.71 260.88 C360.1 259.98 361.69 255.99 363.25 252 C366.57 243.52 366.66 243.29 367.66 241 C368.07 240.04 369.03 237.68 369.78 235.75 C370.53 233.82 371.34 232.04 371.57 231.78 C372.36 230.9 372.01 229.62 370.77 228.81 C368.03 227.01 362.73 221.56 360.53 218.26 C358.1 214.62 356 210.49 356 209.36 C356 208.99 355.81 208.49 355.58 208.22 C353.76 206.16 353.12 191.29 354.62 186 C356.65 178.85 359.44 173.88 364.58 168.26 C371.01 161.23 379.5 156.94 389.88 155.51 C398.47 154.33 408.86 157.04 416.22 162.39 C427.58 170.65 433.58 181.97 433.56 195.1 L433.55 200.45 436.4 202.2 C440.82 204.91 448.56 209.86 455.21 214.21 C458.53 216.38 462.26 218.77 463.5 219.51 C464.74 220.25 468.64 222.69 472.16 224.93 C475.69 227.17 478.68 229 478.81 229 C478.94 229 480.67 230.09 482.65 231.42 C484.63 232.74 489.03 235.49 492.43 237.51 C499.46 241.7 502.69 244.4 505.02 248.03 C507.83 252.41 507.99 254.06 507.22 271.1 C506.85 279.43 506.44 286.7 506.31 287.25 C506.18 287.8 505.81 289.71 505.48 291.5 C504.73 295.71 501.84 305.68 500.5 308.75 C495.23 320.77 493.16 323.1 487.68 323.18 C482.1 323.26 479.01 319.78 478.99 313.39 C478.99 311.66 478.64 308.23 478.22 305.75 C477.09 299.16 476.71 296.71 475.27 286.8 C473.89 277.29 473.91 277.37 472.3 275.58 C471.05 274.18 459.69 268.67 438.04 258.96 L433.83 257.07 430.54 258.32 C425.98 260.06 406.2 267.02 400.81 268.79 L396.37 270.25 394.24 274.31 C392.01 278.57 388.53 285.02 386.84 288 C386.3 288.96 385.18 290.99 384.35 292.5 C383.52 294.01 382.23 296.15 381.49 297.25 C379.62 300.02 378 303.29 378 304.32 C378 305.99 379.3 308.91 386.53 323.5 C395.66 341.9 395.31 341.01 394.51 343.65 C394.17 344.81 393.44 346.37 392.9 347.14 C391.34 349.33 387.52 350.55 385 349.66 Z M396.6 213.43 C403.11 212.05 407.54 208.83 410.1 203.62 C411.62 200.54 411.75 199.89 411.75 195.5 C411.75 191.14 411.61 190.45 410.14 187.46 C407.65 182.4 404.92 180.01 398.85 177.56 C398.08 177.25 395.67 177 393.5 177 C391.33 177 388.92 177.25 388.15 177.56 C381.2 180.36 378.36 183.2 375.56 190.15 C375.25 190.92 375 193.21 375 195.25 C375 198.95 375.23 199.87 377.14 203.88 C379.44 208.68 383.62 211.82 389.67 213.29 C393.01 214.1 393.44 214.11 396.6 213.43 Z M230.66 308.41 C228.54 307.38 228.46 306.38 228.61 281.37 L228.75 257.52 230 256.3 C230.99 255.33 251.58 243 252.21 243 C252.3 243 254.37 241.8 256.81 240.34 C259.25 238.88 263.18 236.64 265.55 235.37 C267.91 234.1 271.69 231.92 273.96 230.53 C276.22 229.14 278.16 228 278.27 228 C278.39 228 281.58 226.17 285.36 223.94 C289.15 221.71 293.49 219.2 295 218.36 C296.51 217.52 299.32 215.89 301.25 214.74 C303.18 213.58 305.76 212.08 307 211.38 C309.15 210.18 314.08 207.33 327.62 199.43 C330.99 197.47 334.98 195.2 336.49 194.4 C337.99 193.59 339.53 192.68 339.9 192.37 C340.74 191.67 341.61 192.82 341.21 194.1 C340.62 196 342.56 209.53 343.59 210.72 C343.82 210.99 344 211.51 344 211.88 C344 214.4 351.44 226.48 355.86 231.14 C358.08 233.48 358.49 234.16 358.01 234.74 C357.68 235.14 354.92 236.87 351.88 238.6 C348.84 240.33 345.41 242.31 344.27 243 C343.13 243.69 340.52 245.24 338.47 246.44 C336.42 247.65 331.04 250.82 326.5 253.5 C321.96 256.18 314.31 260.69 309.5 263.53 C304.69 266.36 296.93 270.97 292.25 273.77 C287.57 276.56 279.06 281.59 273.33 284.95 C267.6 288.3 261.41 291.97 259.58 293.1 C246.74 301.04 233.17 308.99 232.52 308.97 C232.1 308.95 231.26 308.7 230.66 308.41 Z"
YOINKABLE_WORDMARK_PATH = "M1928.75 549.02 C1917.59 548.29 1906.88 545.41 1896.52 540.35 C1879.23 531.9 1867.24 520.01 1859.83 503.97 C1854.2 491.76 1851.29 476.33 1852.49 465.02 C1853.77 452.88 1857.01 443.02 1863.16 432.5 C1865.01 429.33 1870.62 422.39 1874.47 418.52 C1879.91 413.04 1888.3 406.97 1894 404.4 C1899.98 401.69 1901.58 401.04 1904.5 400.11 C1914.87 396.8 1922.26 395.75 1935 395.77 C1946.79 395.79 1950.83 396.29 1960.62 398.94 C1974.36 402.66 1987.66 411.13 1995.06 420.88 C1996.26 422.46 1997.38 423.86 1997.54 424 C1999.05 425.31 2004.77 435.68 2006.57 440.38 C2006.81 440.99 2007.22 442.01 2007.48 442.62 C2010.2 448.94 2012 459.95 2012 470.17 C2012 477.22 2011.98 477.34 2010.71 478.54 L2009.42 479.75 1952.71 479.88 L1896 480.01 1896 481.43 C1896 484.08 1897.99 490.75 1900.02 494.87 C1901.58 498.06 1902.99 499.94 1906.19 503.17 C1912.16 509.2 1916.55 511.57 1926.25 514.01 C1932.63 515.61 1943.48 515.63 1949.23 514.04 C1957.83 511.66 1963.75 507.22 1968.77 499.38 C1970.13 497.25 1971.65 495.37 1972.15 495.21 C1973.12 494.89 1981.87 498.5 1995.25 504.73 C1997.72 505.89 2001.14 507.37 2002.85 508.03 C2007.57 509.85 2007.67 510.53 2004.16 516.43 C1999.72 523.86 1993.91 530.28 1986.7 535.68 C1983.5 538.08 1974.3 542.99 1972.97 543 C1972.55 543 1971.99 543.18 1971.72 543.41 C1971.46 543.64 1969.56 544.34 1967.5 544.97 C1965.44 545.6 1963.19 546.29 1962.5 546.51 C1955.64 548.63 1940.3 549.77 1928.75 549.02 Z M1969.84 452.82 C1970.32 452.35 1968.99 448.05 1967.15 444.12 C1963.11 435.5 1955.49 429.46 1945.48 426.96 C1939.68 425.52 1929.71 425.54 1924.18 427.01 C1911.77 430.3 1901.15 439.45 1898.2 449.4 C1897.77 450.86 1897.54 452.37 1897.68 452.76 C1897.91 453.36 1903.3 453.44 1933.75 453.29 C1953.44 453.2 1969.68 452.99 1969.84 452.82 Z M924.75 548.46 C923.38 548.23 920.79 547.79 919 547.49 C913.95 546.66 904.47 543.92 900.5 542.16 C880.28 533.18 866.99 520.58 858.13 502 C849.17 483.22 849.04 458.55 857.81 440.25 C863.59 428.17 873.19 417.22 884.83 409.43 C893.96 403.31 904.81 399.14 917.75 396.78 C921.55 396.09 933.15 395 936.75 395 C940.5 395 952.43 396.14 955.75 396.81 C964.11 398.51 975.51 402.26 980.79 405.05 C1002.03 416.29 1015.51 433.9 1020.05 456.35 C1021.42 463.16 1021.55 475.93 1020.3 482.42 C1018.5 491.84 1017.04 496.29 1013.26 503.89 C1006.4 517.67 996.59 528.3 983.5 536.12 C977.78 539.53 975.52 540.71 972.25 541.95 C970.6 542.58 968.8 543.28 968.25 543.5 C967.23 543.91 965.66 544.43 962.5 545.4 C960.41 546.04 951.68 547.74 946.65 548.47 C942.45 549.09 928.38 549.08 924.75 548.46 Z M945.5 511.26 C954.43 509.17 962.44 504.15 968.15 497.07 C973.61 490.32 976.11 484.15 977 475.2 C977.88 466.38 976.59 458.71 972.91 451 C971.19 447.41 970.13 446.01 966.06 441.99 C959.24 435.23 953.27 432.29 943.25 430.72 C935.42 429.5 928.53 429.99 921.75 432.25 C911.49 435.67 902.91 443.42 899.01 452.8 C895.7 460.75 894.58 467.65 895.48 474.44 C896.96 485.59 900.49 493.76 906.4 499.73 C913.75 507.17 922.27 511.28 932.25 512.2 C935.34 512.48 942.45 511.98 945.5 511.26 Z M1490 548.2 C1479.15 547.26 1466.93 542.74 1458.74 536.63 C1450.68 530.62 1446.44 524.82 1442.92 515 C1441.87 512.06 1441.76 510.94 1441.79 503.25 C1441.83 494.91 1442.19 492.38 1443.98 487.76 C1448.28 476.7 1457.71 467.78 1469.93 463.2 C1483.76 458.02 1498.16 456.07 1525.5 455.66 C1536.83 455.49 1544.5 455.18 1544.88 454.88 C1546.24 453.79 1545.31 443.22 1543.49 439.11 C1542.06 435.89 1537.33 431.21 1533.77 429.51 C1528.12 426.81 1523.45 425.82 1516.25 425.79 C1509 425.76 1505.05 426.44 1499.79 428.6 C1495.89 430.19 1493.66 431.73 1490.75 434.81 C1488.82 436.86 1488.09 438.07 1486.33 442.12 C1485.78 443.4 1485.2 444 1484.51 444 C1482.72 444 1449 435.62 1448.24 434.99 C1447.06 434.02 1447.36 432.67 1449.58 428.84 C1453.86 421.46 1458.87 415.53 1464.25 411.48 C1469.28 407.69 1473.88 405.13 1479.78 402.83 C1499.29 395.21 1521.45 393.9 1543 399.08 C1560.22 403.22 1572.07 410.46 1579.1 421.13 C1583.54 427.87 1585.56 433.1 1587.48 442.9 C1587.82 444.62 1588 462.58 1588 494.28 L1588 543.01 1586.38 544.01 C1584.84 544.94 1583.82 545 1567.9 545 C1550.67 545 1548.79 544.81 1548.3 543.05 C1548.17 542.61 1547.94 539.89 1547.77 537 C1547.61 534.11 1547.34 530.19 1547.18 528.27 L1546.88 524.79 1545.39 526.52 C1534.34 539.33 1526.12 544.42 1511.5 547.5 C1508.72 548.09 1494.16 548.56 1490 548.2 Z M1516.1 516.49 C1522.65 515.23 1524.44 514.75 1527.32 513.47 C1533.3 510.82 1538.14 506.86 1541.34 502 C1544.66 496.95 1545.49 493.57 1545.5 485.13 L1545.5 480.02 1544.14 479.68 C1542.6 479.29 1520.37 480.25 1512.75 481.04 C1500.99 482.25 1492.69 484.81 1488.83 488.42 C1485.22 491.8 1483.36 497.85 1484.44 502.69 C1485.26 506.36 1486.11 507.98 1488.49 510.43 C1490.45 512.45 1493.34 514.19 1496.24 515.11 C1501.58 516.81 1511.03 517.47 1516.1 516.49 Z M1693.75 547.43 C1692.65 547.18 1690.51 546.72 1689 546.42 C1678.11 544.25 1667.22 538.16 1657.7 528.91 C1654.93 526.21 1652.51 524 1652.33 524 C1652.15 524 1652 525.72 1652 527.82 C1652 529.92 1651.73 534.23 1651.4 537.39 C1650.55 545.58 1652.17 545 1630.19 545 C1613.19 545 1612.59 544.97 1611.32 543.96 L1610 542.93 1610 440.06 C1610 337.22 1610 337.19 1611.02 336.09 C1612.03 335.01 1612.13 335 1631.2 335 L1650.36 335 1651.68 336.32 L1653 337.64 1653 377.07 C1653 398.76 1653.13 416.5 1653.3 416.5 C1653.46 416.5 1655.03 415.19 1656.78 413.58 C1670.53 400.98 1683.7 395.98 1703.1 396.01 C1712.39 396.02 1720.02 397.33 1729.6 400.56 C1747.85 406.71 1764.39 423.92 1770.56 443.19 C1773.91 453.62 1775 460.59 1774.99 471.37 C1774.98 482.31 1773.84 489.41 1770.42 499.75 C1765.65 514.16 1757.01 526.64 1746.09 534.86 C1739.1 540.11 1728.74 544.67 1719.75 546.45 C1718.38 546.72 1716.05 547.18 1714.59 547.47 C1711.37 548.11 1696.55 548.08 1693.75 547.43 Z M1699.25 511.32 C1717.7 507.71 1730.95 490.96 1730.99 471.18 C1731.02 457.49 1725.92 446.26 1716.2 438.58 C1707.63 431.81 1694.36 428.57 1684.09 430.73 C1667.45 434.23 1657.26 442.95 1653.1 457.25 C1651.28 463.5 1650.72 469.37 1651.45 474.62 C1653.4 488.57 1658.23 497.24 1668.21 504.72 C1672.3 507.8 1677.07 509.9 1683 511.24 C1686.78 512.1 1695.03 512.14 1699.25 511.32 Z M765.55 544.45 C762.93 543.41 763.03 545.14 763.02 502.16 L763 462.08 760.47 457.71 C759.09 455.3 757.51 452.72 756.97 451.96 C756.44 451.21 756 450.46 756 450.29 C756 450.13 754.8 448.14 753.33 445.87 C746.67 435.59 736.95 420.7 736.61 420.25 C735.32 418.55 728 407.52 728 407.28 C728 407.11 718.52 392.77 706.93 375.41 C688.12 347.21 685.91 343.69 686.31 342.57 C686.61 341.73 687.3 341.17 688.42 340.88 C689.33 340.64 699.83 340.52 711.74 340.6 C735.87 340.77 734.25 340.52 736.24 344.34 C737.35 346.49 739.92 350.54 747.76 362.5 C753.51 371.27 756.38 375.82 761.02 383.56 C762.61 386.21 765.36 390.6 767.13 393.31 C768.9 396.03 771.47 400.05 772.85 402.25 C778.63 411.49 784.97 421.33 785.88 422.47 L786.86 423.7 789.1 420.22 C790.33 418.31 792.73 414.56 794.42 411.88 C796.11 409.19 798.82 404.92 800.43 402.38 C802.05 399.83 804.83 395.39 806.62 392.5 C808.4 389.61 814.2 380.39 819.49 372 C824.78 363.61 830.92 353.82 833.12 350.25 C835.33 346.68 837.57 343.13 838.1 342.38 L839.07 341 862.18 341 C879.5 341 885.45 341.15 885.9 341.6 C887.15 342.85 886.82 343.56 881.06 352.2 C879.79 354.1 878.52 356.01 878.25 356.44 C876.82 358.69 821.85 441.96 816.21 450.43 C814.26 453.36 811.7 457.27 810.53 459.13 L808.41 462.51 808.44 500.63 C808.47 521.6 808.35 539.73 808.18 540.92 C807.93 542.65 807.56 543.29 806.31 544.04 C804.85 544.94 803.58 544.99 785.75 544.97 C774.81 544.95 766.24 544.73 765.55 544.45 Z M1042.38 543.94 L1041 542.92 1041 471.79 L1041 400.65 1042.05 399.7 C1043.05 398.8 1044.12 398.75 1062.21 398.75 C1083.13 398.75 1082.28 398.63 1083.32 401.75 C1083.64 402.72 1083.81 427.58 1083.78 472.67 L1083.75 542.08 1082.12 543.54 L1080.48 545 1062.12 544.98 C1044.39 544.97 1043.7 544.93 1042.38 543.94 Z M1112.38 543.94 L1111 542.92 1111 471.79 L1111 400.65 1112.05 399.7 C1113.05 398.8 1114.12 398.75 1132.04 398.75 C1150.31 398.75 1151.01 398.79 1151.96 399.75 C1152.87 400.66 1152.96 401.52 1153.05 409.62 C1153.11 414.51 1153.31 418.5 1153.51 418.5 C1153.7 418.5 1155.97 416.4 1158.55 413.83 C1165.47 406.95 1172.15 402.82 1181.35 399.73 C1190.69 396.6 1203.11 395.28 1211.65 396.52 C1216.07 397.17 1220.34 397.98 1222 398.5 C1222.69 398.71 1224.26 399.16 1225.5 399.5 C1232.32 401.37 1238.05 404.36 1243.58 408.93 C1254.51 417.99 1260.58 428.55 1263.45 443.5 C1263.74 445.01 1264.21 447.44 1264.49 448.9 C1264.81 450.58 1265 468.12 1265 496.75 L1265 541.94 1263.79 543.35 L1262.59 544.75 1243.59 544.89 L1224.6 545.03 1223.17 543.81 L1221.75 542.59 1221.49 498.67 L1221.23 454.75 1220.07 451.5 C1216.01 440.14 1207.92 432.7 1197.43 430.7 C1185.92 428.51 1173.36 431.84 1165.42 439.18 C1160.27 443.96 1157.38 448.77 1155.49 455.77 C1154.44 459.66 1154.41 460.71 1154.21 500.75 C1154.06 530.11 1153.84 542.06 1153.43 542.85 C1153.11 543.46 1152.18 544.19 1151.35 544.48 C1150.41 544.81 1143.14 544.99 1131.8 544.98 C1114.39 544.97 1113.7 544.93 1112.38 543.94 Z M1289.75 544.42 C1289.2 544.12 1288.47 543.52 1288.12 543.09 C1287.63 542.47 1287.5 521.09 1287.5 439.97 L1287.5 337.63 1288.54 336.32 L1289.57 335 1309.46 335 C1329.04 335 1329.36 335.02 1330.3 336.05 C1331.22 337.07 1331.25 338.91 1331.37 397.63 C1331.44 430.92 1331.61 458.28 1331.75 458.42 C1331.89 458.56 1332.5 458.13 1333.1 457.46 C1337.61 452.43 1339.03 450.86 1341.71 448 C1343.39 446.21 1347.34 441.94 1350.5 438.51 C1353.66 435.07 1357.04 431.46 1358 430.48 C1358.96 429.5 1361.44 426.91 1363.51 424.73 C1365.57 422.54 1371.1 416.7 1375.8 411.75 C1380.49 406.8 1385.14 401.85 1386.13 400.75 L1387.92 398.75 1412.73 398.75 C1439.2 398.75 1438.74 398.71 1438.38 401.1 C1438.31 401.56 1433.97 406.31 1428.75 411.63 C1423.53 416.96 1417.8 422.88 1416.02 424.79 C1414.25 426.69 1410.65 430.51 1408.02 433.28 C1405.4 436.05 1401.79 439.87 1400 441.78 C1398.21 443.69 1393.44 448.76 1389.39 453.04 C1380.82 462.11 1379.82 463.31 1380.15 464.16 C1380.39 464.8 1386.93 473.55 1387.5 474 C1387.88 474.3 1401.7 491.58 1403.5 494 C1405.07 496.11 1407.14 498.67 1407.54 499 C1407.71 499.14 1410.39 502.51 1413.5 506.5 C1416.61 510.49 1419.3 513.86 1419.48 514 C1419.65 514.14 1424.39 519.99 1430 527 C1435.61 534.01 1440.38 539.83 1440.6 539.92 C1440.82 540.01 1441 540.85 1441 541.78 C1441 544.99 1440.92 545 1415.3 545 C1400.36 545 1392.15 544.82 1391.4 544.47 C1390.77 544.18 1389.65 543.11 1388.91 542.1 C1388.17 541.08 1387.12 539.69 1386.56 539 C1386 538.31 1380.36 531.23 1374.02 523.25 C1367.68 515.27 1361.76 507.86 1360.87 506.77 C1359.98 505.68 1358.47 503.77 1357.52 502.52 C1356.56 501.27 1355.28 499.7 1354.67 499.03 C1354.05 498.36 1352.25 496.06 1350.65 493.92 C1349.06 491.78 1347.45 489.91 1347.08 489.76 C1346.67 489.6 1343.44 492.34 1338.98 496.62 L1331.55 503.75 1331.53 522.4 C1331.5 543.41 1331.48 543.54 1328.12 544.47 C1325.51 545.2 1291.09 545.15 1289.75 544.42 Z M1791.96 543.54 L1790.5 542.08 1790.5 440.26 C1790.5 363.8 1790.64 338.16 1791.08 337.34 C1792.32 335.02 1792.25 335.03 1812.31 335.02 L1831.36 335 1832.68 336.32 L1834 337.64 1834 439.86 L1834 542.08 1832.54 543.54 L1831.08 545 1812.25 545 L1793.42 545 1791.96 543.54 Z M1057.05 376.23 C1050.1 374.54 1042.31 368.57 1039.64 362.88 C1036.41 356 1036.44 349.92 1039.74 342.75 C1042.51 336.73 1047.37 332.37 1054 329.96 C1058.66 328.27 1066.83 328.27 1071.5 329.96 C1081.07 333.42 1087.39 341.16 1088.29 350.5 C1089.28 360.72 1083.69 369.53 1073.2 374.34 C1067.59 376.9 1062.34 377.52 1057.05 376.23 Z"

# Colors, fonts, radius and shadow from Ringleader's design tokens, light then dark.
# The fonts are named but not bundled: the page loads nothing, so it uses them only when installed.
HTML_STYLE = """
:root{color-scheme:light dark;
--canvas:#f6f5f1;--surface:#fffefb;--fill:#e9e6de;--row:#f7f5f0;--text:#141414;--muted:#5c5b57;--subtle:#66645e;
--primary:#0065b9;--primary-subtle:#dcf2f6;--primary-text:#00539a;
--danger:#ca1010;--danger-subtle:#f8dede;--danger-dot:#e5352b;
--warning:#8f4e04;--warning-subtle:#f1e7dc;--warning-dot:#e0a030;--neutral-dot:#b89d77;
--shadow:0 1px 2px rgb(20 20 20 / .06),0 8px 24px rgb(20 20 20 / .08)}
@media (prefers-color-scheme:dark){:root{
--canvas:#141413;--surface:#1c1b19;--fill:#2a2926;--row:#22211f;--text:#fafaf8;--muted:#b5b2ab;--subtle:#8f8c85;
--primary:#499bf4;--primary-subtle:#172a40;--primary-text:#7cb8f7;
--danger:#ff8a7a;--danger-subtle:#3a1714;--danger-dot:#f0564a;
--warning:#f2b45a;--warning-subtle:#33240f;--warning-dot:#e0a030;
--shadow:inset 0 1px 0 rgb(255 255 255 / .04),0 1px 2px rgb(0 0 0 / .3),0 4px 12px rgb(0 0 0 / .22)}}
*{box-sizing:border-box}
body{font:300 15px/1.55 "DM Sans Variable","DM Sans",-apple-system,BlinkMacSystemFont,"Segoe UI Variable","Segoe UI",sans-serif;
color:var(--text);background:var(--canvas);margin:0 auto;max-width:76rem;padding:1.75rem 1.25rem 4rem}
b,strong,th{font-weight:500}
header{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:2.25rem;flex-wrap:wrap}
.brand svg{height:64px;width:auto;display:block}
.by{display:flex;align-items:center;gap:.5rem;color:var(--muted);font-size:13px;font-weight:500}
.by svg{height:18px;width:auto;display:block}
.mark{fill:var(--primary)}.word{fill:var(--text)}

h1,h2,.count b{font-family:"Space Grotesk Variable","Space Grotesk",-apple-system,BlinkMacSystemFont,"Segoe UI Variable",sans-serif}
h1{font-size:2rem;font-weight:600;line-height:1.15;letter-spacing:-.01em;margin:0 0 .5rem}
h2{font-size:1.2rem;font-weight:600;margin:2.5rem 0 .9rem;display:flex;align-items:center;gap:.6rem}
p.meta{color:var(--muted);margin:0 0 1.75rem}
.card{background:var(--surface);border-radius:20px;box-shadow:var(--shadow);padding:1.1rem 1.25rem}
.counts{display:grid;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr));gap:1rem}
.count b{display:block;font-size:2.4rem;font-weight:600;line-height:1.05;margin-bottom:.35rem;font-variant-numeric:tabular-nums}
.count span{color:var(--muted)}
.dot{display:inline-block;width:.6rem;height:.6rem;border-radius:9999px;background:var(--neutral-dot);flex:none}
.plaintext .dot{background:var(--danger-dot)}.reachable .dot{background:var(--warning-dot)}
.pill{font:500 12px/1 "DM Sans Variable","DM Sans",-apple-system,sans-serif;border-radius:9999px;padding:.3rem .6rem;
background:var(--fill);color:var(--muted)}
.plaintext .pill{background:var(--danger-subtle);color:var(--danger)}.reachable .pill{background:var(--warning-subtle);color:var(--warning)}
.actions{background:var(--primary-subtle);box-shadow:none;margin-top:1.5rem}
.actions h2{margin-top:0;color:var(--primary-text)}
.actions ol{margin:0;padding-left:1.3rem}.actions li{margin:.35rem 0}
.card.table{padding:0;overflow:hidden}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:.7rem 1rem}
th{color:var(--subtle);font-size:11px;text-transform:uppercase;letter-spacing:.06em;background:var(--fill)}
tbody tr:nth-child(even) td{background:var(--row)}
td.n{text-align:right;font-variant-numeric:tabular-nums;width:4rem}
td.kind{font-weight:500;white-space:nowrap}
code{font:13px "Space Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere}
details summary{cursor:pointer;color:var(--primary-text)}
details summary code{color:var(--text)}
details ul{margin:.5rem 0 .2rem;padding-left:1.1rem}details li{margin:.5rem 0}
details li span{display:block;color:var(--muted);font-size:13px}
.none{color:var(--muted);margin:0}
.notes ul{margin:0;padding-left:1.1rem;color:var(--muted)}.notes li{margin:.3rem 0}
footer{margin-top:3.5rem;color:var(--muted);font-size:13px;text-align:center}
footer p{max-width:40rem;margin:0 auto 1.75rem}
footer svg{height:32px;width:auto;display:inline-block}
ul.all{display:none;margin:0;padding-left:1.1rem}ul.all li{margin:.5rem 0}ul.all li span{display:block;color:var(--muted);font-size:13px}
@media (max-width:44rem){thead{display:none}table,tbody,tr,td{display:block}tr{padding:.6rem 0}
td{padding:.15rem 1rem}td.kind,td.n{display:inline;padding-right:0}td.n{width:auto;color:var(--muted)}td.n::before{content:"\\00b7  "}
td.kind{padding-left:1rem;white-space:normal}td:last-child{color:var(--muted)}
tbody tr:nth-child(even){background:var(--row)}tbody tr:nth-child(even) td{background:none}}
@media print{body{background:#fff}details{display:none}ul.all{display:block}.card{box-shadow:none}}
"""


def yoinkable_svg() -> str:
    """Yoinkable's logo as inline SVG, colored by the page's CSS."""
    return (f'<svg viewBox="{YOINKABLE_VIEWBOX}" role="img" aria-label="Yoinkable">'
            f'<path class="mark" fill-rule="evenodd" d="{YOINKABLE_SYMBOL_PATH}"/>'
            f'<path class="word" fill-rule="evenodd" d="{YOINKABLE_WORDMARK_PATH}"/></svg>')


def logo_svg() -> str:
    """The Ringleader logo, mark and wordmark, as inline SVG, colored by the page's CSS."""
    return (f'<svg viewBox="{LOGO_VIEWBOX}" role="img" aria-label="Ringleader">'
            f'<path class="mark" fill-rule="evenodd" d="{LOGO_MARK_PATH}"/>'
            f'<path class="word" fill-rule="evenodd" d="{LOGO_WORDMARK_PATH}"/></svg>')


def render_html(ctx: Context) -> str:
    """The summary as one self-contained HTML page, with every finding one click away.

    Every string that came from the scanned disk goes through ``html.escape``, and the page's
    Content-Security-Policy refuses scripts and every outside fetch, so a hostile file name can
    neither run nor phone home when the report is opened.
    """
    def e(text) -> str:
        return html.escape(str(text), quote=True)

    def prose(text) -> str:
        """Escape the tool's own wording, then show its `command` spans as code, as the Markdown does."""
        return re.sub(r"`([^`<>]+)`", r"<code>\1</code>", e(text))

    by_tier: dict[str, list[Finding]] = {t: [] for t in TIER_TITLES}
    for f in ctx.findings:
        by_tier.setdefault(f.tier, []).append(f)
    scanned = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    out = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
           "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
           '<meta name="referrer" content="no-referrer">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           f"<title>Yoinkable report, {e(scanned)}</title><style>{HTML_STYLE}</style></head><body>",
           f'<header><div class="brand">{yoinkable_svg()}</div>'
           f'<div class="by">by {logo_svg()}</div></header>',
           "<h1>What an agent on this computer can read</h1>",
           f"<p class=\"meta\">Scanned <code>{e(ctx.home)}</code> on {e(scanned)} with Yoinkable {e(VERSION)}. "
           f"{ctx.files_seen:,} files walked" + (", scan truncated at the file budget" if ctx.truncated else "")
           + ". No secret value appears in this report.</p>",
           '<div class="counts">']
    for tier, label in ((TIER_PLAINTEXT, "Plain text on disk, live"),
                        (TIER_REACHABLE, "Protected, still usable by a process running as you"),
                        (TIER_STALE, "Stale, worth deleting")):
        out.append(f'<div class="card count {tier}"><b>{len(by_tier[tier])}</b><span class="dot"></span> <span>{e(label)}</span></div>')
    out.append("</div>")
    actions = first_actions(ctx.findings)
    if actions:
        out.append('<div class="card actions"><h2>Do these first</h2><ol>')
        out.extend(f"<li>{prose(a)}</li>" for a in actions)
        out.append("</ol></div>")

    def table(items: list[Finding], last_heading: str, last) -> None:
        groups: dict[str, list[Finding]] = {}
        for f in items:
            groups.setdefault(f.category, []).append(f)
        out.append(f'<div class="card table"><table><thead><tr><th>Kind</th><th class="n">Count</th><th>Where</th><th>{e(last_heading)}</th></tr></thead><tbody>')
        for cat, fs in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            rows = []
            for f in sorted(fs, key=lambda x: x.path):
                extra = "".join(f"<span>{prose(x)}</span>" for x in (f.summary, f.detail, f.action and "What to do: " + f.action) if x)
                rows.append(f"<li><code>{e(f.path)}</code>{extra}</li>")
            # A closed <details> prints nothing, and CSS cannot open it, so the same list is
            # written twice: inside the <details> on screen, and as ul.all when printed.
            where = (f"<details><summary><code>{e(short_path(fs[0].path))}</code>"
                     + (f" and {len(fs) - 1} more" if len(fs) > 1 else "") + f"</summary><ul>{''.join(rows)}</ul></details>"
                     + f'<ul class="all">{"".join(rows)}</ul>')
            out.append(f'<tr><td class="kind">{e(cat)}</td><td class="n">{len(fs)}</td><td>{where}</td><td>{prose(last(fs))}</td></tr>')
        out.append("</tbody></table></div>")

    def first_action(fs: list[Finding]) -> str:
        return next((f.action for f in fs if f.action), "")

    for tier, heading, last_heading, last in (
            (TIER_PLAINTEXT, "Plain text on disk, live", "What to do", first_action),
            (TIER_REACHABLE, "Protected by a tool or encryption, still usable as you", "Note", lambda fs: fs[0].summary),
            (TIER_STALE, "Stale, worth deleting", "What to do", first_action),
            (TIER_INFO, "Checked, nothing to act on, or not opened by design", "Note", lambda fs: fs[0].summary)):
        items = by_tier.get(tier, [])
        out.append(f'<section class="{tier}"><h2><span class="dot"></span>{e(heading)} <span class="pill">{len(items)}</span></h2>')
        if items:
            table(items, last_heading, last)
        else:
            out.append('<div class="card"><p class="none">Nothing found.</p></div>')
        out.append("</section>")
    out.append('<h2>Not opened, by design</h2><div class="card"><p class="none">The macOS Keychain was not listed or opened, '
               "and browser password and cookie databases were only checked for presence. Those are the patterns endpoint "
               "security watches for, and an agent does not need them: every CLI that keeps a token in the keychain hands it "
               "to a process running as you on request.</p></div>")
    if ctx.notes:
        out.append('<h2>Notes</h2><div class="card notes"><ul>')
        out.extend(f"<li>{e(n)}</li>" for n in ctx.notes)
        out.append("</ul></div>")
    out.append("<footer><p>An agent running as you can run <code>gh auth token</code> and get your GitHub token, whether it is "
               "stored encrypted or not. The only credential an agent cannot take is one that is not on this computer.</p>"
               f"{logo_svg()}</footer>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"


def render_json(ctx: Context) -> str:
    doc = {
        "tool": "yoinkable",
        "version": VERSION,
        "home": str(ctx.home),
        "scanned_at": dt.datetime.now().isoformat(timespec="seconds"),
        "files_walked": ctx.files_seen,
        "truncated": ctx.truncated,
        "summary": {t: sum(1 for f in ctx.findings if f.tier == t) for t in TIER_TITLES},
        "first_actions": first_actions(ctx.findings),
        "notes": ctx.notes,
        "findings": [asdict(f) for f in ctx.findings],
    }
    return json.dumps(doc, indent=2)


SCANNERS = (scan_ssh, scan_cloud_clis, scan_ai_tools, scan_shell, scan_files, scan_tool_settings, scan_sensitive_names, scan_ai_logs,
            scan_presence)


def run(home: Path, native: bool, show_progress: bool = False) -> Context:
    ctx = Context(home=home, native=native, show_progress=show_progress, network_mounts=network_mounts())
    if sys.platform == "darwin":
        try:
            ctx.home_dev = os.stat(home).st_dev
        except OSError:
            pass
    if show_progress:
        sys.stderr.write(f"Yoinkable {VERSION}: scanning {home} (read-only; a minute or so on a full developer home)\n")
    for scanner in SCANNERS:
        try:
            scanner(ctx)
        except Exception as e:  # one scanner failing must not take the report down with it
            # The exception's message is left out: it can quote the file it was reading.
            ctx.notes.append(f"{scanner.__name__} stopped early with {type(e).__name__}; what it would have checked after that point is missing from this report.")
    ctx.progress(done=True)
    if ctx.pruned:
        top = sorted(ctx.pruned.items(), key=lambda kv: (-kv[1], kv[0]))
        names = ", ".join(f"{clean(name)} ({n})" for name, n in top[:8]) + (f" and {len(top) - 8} other names" if len(top) > 8 else "")
        skipped = sum(ctx.pruned.values())
        ctx.notes.append(f"The file walk skipped {skipped} {'directory' if skipped == 1 else 'directories'} by name: {names}. Known credential files in tool "
                         "directories such as ~/.aws are still checked, and so are the settings and MCP files in every .claude, .cursor "
                         "and .vscode folder. Anything else inside a skipped directory is not in this report.")
    if ctx.denied:
        paths = sorted(set(ctx.denied))
        ctx.notes.append(f"Permission was refused for {len(paths)} path(s), so they were not checked: {', '.join(paths[:8])}"
                         + (f" and {len(paths) - 8} more" if len(paths) > 8 else "") + ".")
    if ctx.network_skipped:
        ctx.notes.append(f"{ctx.network_skipped} network mount(s) under the home directory were not scanned, because reading them sends traffic over the network.")
    if ctx.other_volume_skipped:
        ctx.notes.append(f"{ctx.other_volume_skipped} directory(ies) on another volume were not scanned, because this tool cannot tell "
                         "a local disk from a network share on macOS. Scan one with --home if you want it checked.")
    if ctx.dataless_skipped or ctx.dataless_dirs:
        ctx.notes.append(f"{ctx.dataless_skipped} iCloud file(s) and {ctx.dataless_dirs} iCloud folder(s) that are not on this disk "
                         "were not read, because reading them downloads them.")
    return ctx


def write_private(path: str, text: str) -> None:
    """Write the report to a new file that only you can read. This is the only place the tool writes a file.

    O_EXCL makes the open fail when anything is already at the path, a symlink included, so the
    report can never replace a file or be written through a link to one.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="List the credentials an AI agent running as you could read. Prints no secret values.")
    ap.add_argument("--home", default=None, help="home directory to scan (default: yours)")
    ap.add_argument("--report", default=None, metavar="PATH",
                    help="also write the summary to PATH, a new file readable only by you: a self-contained HTML page "
                         "when PATH ends in .html or .htm, Markdown otherwise (default: write no file)")
    ap.add_argument("--full", "--no-report", dest="full", action="store_true",
                    help="print every finding with sizes and dates instead of the summary; writes no file")
    ap.add_argument("--json", action="store_true", help="print every finding as JSON instead of the summary; writes no file")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)
    if args.report and (args.full or args.json):
        ap.error("--report writes the summary, so it cannot be combined with --full or --json")
    if args.report and os.path.lexists(args.report):
        print(f"{args.report} already exists and will not be overwritten; choose a new path", file=sys.stderr)
        return 2
    real_home = Path.home().resolve()
    home = Path(args.home).expanduser().resolve() if args.home else real_home
    if not home.is_dir():
        print(f"not a directory: {home}", file=sys.stderr)
        return 2
    ctx = run(home, native=(home == real_home), show_progress=sys.stderr.isatty())
    if args.json:
        print(render_json(ctx))
        return 0
    if args.full:
        print(render_text(ctx))
        return 0
    summary = render_markdown(ctx)
    print(summary, end="")
    if args.report:
        try:
            as_html = args.report.lower().endswith((".html", ".htm"))
            write_private(args.report, render_html(ctx) if as_html else summary)
        except OSError as e:
            print(f"could not write {args.report}: {e.strerror}", file=sys.stderr)
            return 1
        print(f"\nWritten to {args.report}, readable only by you.", file=sys.stderr)
    print("\nFor every finding with sizes and dates, run again with --full.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    lock_down()
    sys.exit(main())
