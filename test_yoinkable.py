"""Tests for Yoinkable. Run with ``python3 -m unittest`` in this directory.

The fixtures use made-up values shaped like real tokens. Two groups of tests matter most.
``PromiseTests`` reads the source of yoinkable.py and fails if it imports a module outside the
allowlist, runs a program other than ssh-keygen, or writes a file anywhere but the report.
``test_no_secret_value_reaches_the_report`` scans a home directory seeded with the made-up
values and fails if any of them appears in a report.
"""

import ast
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yoinkable as oak

FAKE_GITHUB = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAKE_ANTHROPIC = "sk-ant-api03-" + "x" * 40
FAKE_OPENAI = "sk-proj-" + "y" * 40
FAKE_AWS_ID = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
FAKE_LINEAR = "lin_api_" + "z" * 40
FAKE_JWT = "eyJ" + "a" * 30 + ".eyJ" + "b" * 30 + "." + "c" * 30
FAKE_PASSWORD = "correct-horse-battery-staple-9"
FAKE_GIT_TOKEN = "ghp_" + "Q9w8E7r6T5y4U3i2O1p0A9s8D7f6G5h4J3k2"
FAKE_GIT_AT_TOKEN = "glpat-" + "N1m2B3v4C5x6Z7l8K9j0"
FAKE_GIT_SLASH_PASSWORD = "tr0ub4dor/and/3-slashes"
FAKE_NETRC_PASSWORD = "netrc-hunter2-password-77"
FAKE_COOKIE = "git-cookie-value-1//0abcDEFghiJKL"
FAKE_DOCKER_AUTH = "ZG9ja2VyLXVzZXI6ZG9ja2VyLXBhc3N3b3JkLTQy"
FAKE_NPM = "npm_" + "R4t5Y6u7I8o9P0a1S2d3F4g5H6j7K8l9Z0x1"
ALL_FAKES = (FAKE_GITHUB, FAKE_ANTHROPIC, FAKE_OPENAI, FAKE_AWS_SECRET, FAKE_LINEAR, FAKE_PASSWORD, "M" * 64,
             FAKE_GIT_TOKEN, FAKE_GIT_AT_TOKEN, FAKE_GIT_SLASH_PASSWORD, FAKE_NETRC_PASSWORD, FAKE_COOKIE, FAKE_DOCKER_AUTH, FAKE_NPM, FAKE_JWT)
HERE = Path(__file__).resolve().parent


class PromiseTests(unittest.TestCase):
    """The three promises in yoinkable.py's docstring, checked against its source."""

    ALLOWED_IMPORTS = {"__future__", "argparse", "configparser", "dataclasses", "datetime", "html", "json", "os", "pathlib",
                       "re", "shutil", "stat", "subprocess", "sys"}
    # Every standard-library call that changes a file system. None may appear outside write_private.
    WRITERS = {"write_text", "write_bytes", "unlink", "rmdir", "rmtree", "remove", "removedirs", "rename", "renames",
               "mkdir", "makedirs", "touch", "chmod", "lchmod", "chown", "symlink", "symlink_to", "link", "hardlink_to",
               "truncate", "copy", "copy2", "copyfile", "copytree", "move", "utime", "mkfifo", "mknod"}
    STARTERS = {"system", "popen", "fork", "forkpty", "posix_spawn", "posix_spawnp", "startfile", "execv", "execve",
                "execl", "execle", "execlp", "execlpe", "execvp", "execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe",
                "spawnv", "spawnve", "spawnvp", "spawnvpe"}

    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse((HERE / "yoinkable.py").read_text())
        cls.writer = next(n for n in ast.walk(cls.tree) if isinstance(n, ast.FunctionDef) and n.name == "write_private")
        inside = {id(n) for n in ast.walk(cls.writer)}
        cls.calls = [n for n in ast.walk(cls.tree) if isinstance(n, ast.Call)]
        cls.calls_outside_writer = [n for n in cls.calls if id(n) not in inside]

    @staticmethod
    def attr(call):
        """('os', 'open') for os.open(...), ('', 'open') for open(...)."""
        f = call.func
        if isinstance(f, ast.Attribute):
            return ast.unparse(f.value), f.attr
        return "", f.id if isinstance(f, ast.Name) else ""

    def test_imports_only_the_allowlisted_standard_library_modules(self):
        seen = set()
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Import):
                seen.update(a.name.split(".")[0] for a in n.names)
            elif isinstance(n, ast.ImportFrom):
                self.assertEqual(n.level, 0, "a relative import")
                seen.add(n.module.split(".")[0])
        self.assertEqual(seen - self.ALLOWED_IMPORTS, set())

    def test_no_dynamic_code(self):
        names = {name for owner, name in map(self.attr, self.calls) if owner in ("", "builtins", "importlib")}
        self.assertEqual(names & {"eval", "exec", "compile", "__import__", "import_module", "open"}, set())

    def test_runs_exactly_one_program_and_it_is_ssh_keygen(self):
        sub = [c for c in self.calls if self.attr(c)[0] == "subprocess"]
        self.assertEqual([self.attr(c)[1] for c in sub], ["run"])
        argv = sub[0].args[0]
        self.assertIsInstance(argv, ast.List)
        self.assertEqual(ast.unparse(argv.elts[0]), "SSH_KEYGEN")
        self.assertEqual(ast.unparse(argv.elts[1]), "'-y'")
        self.assertEqual([self.attr(c) for c in self.calls if self.attr(c)[1] in self.STARTERS], [])

    def test_the_only_file_it_writes_is_the_report(self):
        for call in self.calls_outside_writer:
            owner, name = self.attr(call)
            self.assertNotIn(name, self.WRITERS, f"{owner}.{name} at line {call.lineno}")
            self.assertNotIn(name, ("fdopen", "fchmod"), f"line {call.lineno}")
            if name == "write":
                self.assertEqual(owner, "sys.stderr", f"line {call.lineno}")
            if name == "open":
                self.assertNotEqual(owner, "os", f"os.open outside write_private at line {call.lineno}")
                self.assertEqual([ast.unparse(a) for a in call.args], ["'rb'"], f"line {call.lineno}")
                self.assertEqual(call.keywords, [], f"line {call.lineno}")
        callers = [ast.unparse(c) for c in self.calls if self.attr(c) == ("", "write_private")]
        self.assertEqual(callers, ["write_private(args.report, render_html(ctx) if as_html else summary)"])

    def run_locked(self, code):
        """Run a snippet in a fresh interpreter after lock_down, the way the script runs."""
        prelude = f"import sys; sys.path.insert(0, {str(HERE)!r}); import yoinkable; yoinkable.lock_down(); "
        return subprocess.run([sys.executable, "-I", "-c", prelude + code], capture_output=True, text=True, timeout=60)

    def test_lock_down_refuses_a_socket(self):
        r = self.run_locked("import socket; socket.socket()")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("yoinkable makes no network calls", r.stderr)
        r = self.run_locked("import socket; socket.getaddrinfo('example.com', 443)")
        self.assertIn("yoinkable makes no network calls", r.stderr)

    def test_lock_down_refuses_another_program(self):
        for code in ("import subprocess; subprocess.run(['true'])", "import os; os.system('true')",
                     "import os; os.fork()", "import os; os.execv('/bin/true', ['true'])",
                     "import os; os.posix_spawn('/bin/true', ['true'], {})",
                     "import subprocess, yoinkable; subprocess.run([yoinkable.SSH_KEYGEN], executable='/bin/true')"):
            r = self.run_locked(code)
            self.assertNotEqual(r.returncode, 0, code)
            self.assertIn("yoinkable runs only ssh-keygen", r.stderr, code)

    def test_lock_down_refuses_a_c_library(self):
        try:
            import ctypes  # noqa: F401
        except ImportError:
            self.skipTest("this Python has no ctypes")
        r = self.run_locked("import ctypes; ctypes.CDLL(None).system(b'true')")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("yoinkable loads no C library", r.stderr)

    def test_ssh_keygen_is_looked_up_only_where_a_user_cannot_write(self):
        call = next(c for c in self.calls if self.attr(c) == ("shutil", "which"))
        path = next(k.value.value for k in call.keywords if k.arg == "path")
        self.assertEqual(set(path.split(":")) & {"/usr/local/bin", "/opt/homebrew/bin", "", "."}, set())

    @unittest.skipUnless(oak.SSH_KEYGEN, "ssh-keygen not in a system directory")
    def test_the_script_still_checks_passphrases_when_locked_down(self):
        with tempfile.TemporaryDirectory(prefix="yoinkable-locked-") as tmp:
            (Path(tmp) / ".ssh").mkdir(mode=0o700)
            subprocess.run([oak.SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(Path(tmp) / ".ssh/id_open")], check=True)
            r = subprocess.run([sys.executable, "-I", str(HERE / "yoinkable.py"), "--home", tmp, "--json"], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            doc = json.loads(r.stdout)
            self.assertFalse([n for n in doc["notes"] if "stopped early" in n])
            self.assertTrue(any("passphrase: no" in f["summary"] for f in doc["findings"]))


class HostTests(unittest.TestCase):
    def test_host_is_what_follows_the_last_at_sign(self):
        self.assertEqual(oak.credential_url_host("https://alice:tok@github.com"), "github.com")
        self.assertEqual(oak.credential_url_host("https://bob@corp.example:tok@gitlab.example.com:8443/x"), "gitlab.example.com:8443")
        self.assertEqual(oak.credential_url_host("https://u:pa/ss@bitbucket.org\n"), "bitbucket.org")

    def test_a_line_that_cannot_be_read_safely_gives_nothing(self):
        for line in ("https://github.com", "not a url", "https://u:tok@", "https://u:tok@bad host", "https://u:tok@host:notaport"):
            self.assertIsNone(oak.credential_url_host(line), line)

    def test_control_characters_are_replaced(self):
        self.assertEqual(oak.clean("pass\x1b[31mword\n.txt"), "pass?[31mword?.txt")

    def test_characters_that_hide_or_reverse_text_are_replaced(self):
        self.assertEqual(oak.clean("invoice\u202egnp.exe"), "invoice?gnp.exe")
        self.assertEqual(oak.clean("a\u200bb\u2066c\ufeff"), "a?b?c?")

    def test_safe_host(self):
        self.assertEqual(oak.safe_host("ghcr.io"), "ghcr.io")
        self.assertEqual(oak.safe_host("https://index.docker.io/v1/"), "index.docker.io")
        self.assertEqual(oak.safe_host(".googlesource.com"), "googlesource.com")
        self.assertEqual(oak.safe_host("localhost:5000"), "localhost:5000")
        for bad in (HOSTILE[0], FAKE_GITHUB, "two words", "user@host", "a" * 40 + "0" * 8 + "B", "0123456789abcdef" * 2, None, {"a": 1}):
            self.assertIsNone(oak.safe_host(bad), bad)

    def test_safe_label(self):
        for good in ("default", "profile work", "me@laptop.local", "osxkeychain", "mcpServers.s.env.API_KEY", "AWS_SECRET_ACCESS_KEY"):
            self.assertEqual(oak.safe_label(good), good)
        for bad in (HOSTILE[0], FAKE_LINEAR, FAKE_AWS_SECRET, "has'quote", "!sh -c x", "", "x" * 121, 7):
            self.assertIsNone(oak.safe_label(bad), bad)

    def test_netrc_hosts_are_read_as_tokens(self):
        text = ("machine a.example.com login machine password pw1\n"
                "machine b.example.com\n  login me\n  password machine\n"
                "macdef init\nquote USER machine " + HOSTILE[0] + "\n\n"
                "default login x password y\nmachine c.example.com login z password q\n")
        self.assertEqual(oak.netrc_machines(text), ["a.example.com", "b.example.com", "c.example.com"])


class ShapeTests(unittest.TestCase):
    def test_shape_never_contains_the_value(self):
        for v in (FAKE_GITHUB, FAKE_ANTHROPIC, FAKE_OPENAI, FAKE_AWS_SECRET, FAKE_PASSWORD, "deadbeefdeadbeefdeadbeef"):
            s = oak.shape(v)
            self.assertNotIn(v, s)
            self.assertNotIn(v[:8], s)

    def test_shape_names_the_token_type(self):
        self.assertIn("GitHub", oak.shape(FAKE_GITHUB))
        self.assertIn("Anthropic", oak.shape(FAKE_ANTHROPIC))
        self.assertIn("OpenAI", oak.shape(FAKE_OPENAI))
        self.assertIn("Linear", oak.shape(FAKE_LINEAR))
        self.assertIn("reference", oak.shape("${secret:gh-token}"))
        self.assertEqual("empty", oak.shape("  "))

    def test_anthropic_key_is_not_counted_as_openai(self):
        counts = oak.token_type_counts("key=" + FAKE_ANTHROPIC)
        self.assertEqual(counts, {"Anthropic API key": 1})

    def test_prefix_inside_a_word_is_not_a_token(self):
        self.assertEqual(oak.token_type_counts("task-" + "a" * 40 + " desk-" + "b" * 40), {})
        self.assertEqual(oak.token_type_counts("https://x/ghp_" + "c" * 36), {"GitHub token": 1})

    def test_references_and_placeholders(self):
        for v in ("${secret:x}", "Bearer ${secret:x/token}", "{{ token }}", "$(op read x)", "injected-by-ringleader", "<your-key>"):
            self.assertTrue(oak.is_reference(v), v)
        self.assertFalse(oak.is_reference(FAKE_GITHUB))

    def test_token_counts(self):
        text = f"a {FAKE_GITHUB} b {FAKE_AWS_ID} c {FAKE_JWT} d {FAKE_LINEAR}"
        counts = oak.token_type_counts(text)
        self.assertEqual(counts["GitHub token"], 1)
        self.assertEqual(counts["AWS access key id"], 1)
        self.assertEqual(counts["JSON Web Token"], 1)
        self.assertEqual(counts["Linear API key"], 1)


class NameTests(unittest.TestCase):
    def test_secret_names(self):
        for name in ("API_KEY", "GITHUB_TOKEN", "apiKey", "accessToken", "client_secret", "DB_PASSWORD", "AWS_SECRET_ACCESS_KEY"):
            self.assertIsNotNone(oak.SECRET_NAME_RE.search(name), name)
        for name in ("PORT", "NODE_ENV", "HOME", "EDITOR"):
            self.assertIsNone(oak.SECRET_NAME_RE.search(name), name)

    def test_setting_names_are_excluded(self):
        for name in ("maxTokens", "tokenRefreshBufferMs", "cacheReadInputTokens", "PWD", "SSH_AUTH_SOCK"):
            self.assertIsNotNone(oak.NOT_A_SECRET_NAME_RE.search(name), name)

    def test_json_key_paths(self):
        doc = {"mcpServers": {"x": {"env": {"API_TOKEN": FAKE_GITHUB, "MAX_TOKENS": "4096", "REF": "${secret:a}"}}},
               "projects": {"p": {"lastTotalInputTokens": 12}}}
        paths = oak.json_key_paths(doc)
        self.assertEqual(paths, ["mcpServers.x.env.API_TOKEN"])

    def test_env_file_names(self):
        self.assertTrue(oak.is_env_file(".env"))
        self.assertTrue(oak.is_env_file(".env.production"))
        self.assertTrue(oak.is_env_file("dev.env"))
        self.assertFalse(oak.is_env_file(".env.example"))
        self.assertFalse(oak.is_env_file(".env.sample"))


# Made-up secrets for files that are malformed or written by hand. Each mixes cases and digits
# over 20 characters, the way a generated credential does.
HOSTILE = tuple(f"Hx{i:02d}q7Zk2Lm9Wp4Rt6Yv8Nb3" for i in range(21))


def seed_hostile_home(home: Path) -> None:
    """A home whose files put a secret where a name belongs."""
    h = HOSTILE
    (home / ".git-credentials").write_text(f"https://hooks.example.com/services/T0@{h[0]}\nhttps://alice@{h[1]}\n")
    (home / ".gitcookies").write_text(f"{h[2]}\tFALSE\t/\tTRUE\t0\to\tx\n")
    (home / ".gitconfig").write_text(f"[credential]\n\thelper = !{h[3]}\n\thelper = \"!f() {{ echo password={h[4]}; }}; f\"\n\thelper = {h[5]}\n\thelper = store\n")
    (home / ".netrc").write_text(f"machine ok.example.com login machine password {h[6]}\nmacdef init\nquote USER machine {h[7]}\n")
    (home / ".config/gcloud").mkdir(parents=True)
    (home / ".config/gcloud/application_default_credentials.json").write_text(json.dumps({"type": {"refresh_token": h[8]}, "quota_project_id": h[9]}))
    (home / ".docker").mkdir()
    (home / ".docker/config.json").write_text(json.dumps({"auths": {h[10]: {"auth": "x"}, "ghcr.io": {"auth": "y"}}}))
    (home / ".aws").mkdir()
    (home / ".aws/credentials").write_text(f"[{h[11]}]\naws_secret_access_key = x\n[default]\naws_secret_access_key = y\n")
    (home / ".cursor").mkdir()
    (home / ".cursor/mcp.json").write_text(f"{h[12]}secrettoken==\n")
    (home / ".zshrc").write_text(f"cat <<EOF\n{h[13]}_secret_\n  an indented line\nEOF\nexport {h[14]}_TOKEN=abcdefgh\n")
    (home / "proj").mkdir()
    (home / "proj/.env").write_text(f"{h[15]}_token\n=x\nAPI_KEY=abcdefgh12345678\n")
    (home / ".codex").mkdir()
    (home / ".codex/auth.json").write_text(json.dumps({h[16]: 1, "tokens": {}}))
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"s": {"env": {"API_KEY": {h[17] + "_secret": "longenoughvalue"}}}}}))
    (home / ".ssh").mkdir(mode=0o700)
    (home / ".ssh/id_x").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nnotarealkey\n-----END OPENSSH PRIVATE KEY-----\n")
    (home / ".ssh/id_x.pub").write_text(f"ssh-ed25519 AAAA {h[18]}\n")
    (home / ".mcp-auth").mkdir()
    (home / ".mcp-auth/a_tokens.json").write_text(json.dumps({h[19]: "x", "access_token": "y"}))
    (home / "proj/.claude").mkdir()
    (home / "proj/.claude/settings.local.json").write_text(json.dumps({"env": {h[20] + "_TOKEN": "longenoughvalue"}}))


def seed_home(home: Path) -> None:
    (home / ".aws").mkdir()
    (home / ".aws/credentials").write_text(f"[default]\naws_access_key_id = {FAKE_AWS_ID}\naws_secret_access_key = {FAKE_AWS_SECRET}\n")
    (home / "proj").mkdir()
    (home / "proj/.env").write_text(f"DATABASE_URL=postgres://x\nAPI_KEY={FAKE_OPENAI}\nREF=${{secret:x}}\nPORT=3000\n")
    (home / "proj/.env.example").write_text("API_KEY=\n")
    (home / "notes.txt").write_text(f"my token is {FAKE_GITHUB}\n")
    (home / "Downloads").mkdir()
    (home / "Downloads/Backup-codes.txt").write_text("1234 5678\n")
    (home / "Downloads/sa.json").write_text(json.dumps({"type": "service_account", "private_key_id": "abcdef0123456789",
                                                        "private_key": "-----BEGIN PRIVATE KEY-----\n" + "M" * 64 + "\n-----END PRIVATE KEY-----\n",
                                                        "client_email": "x@y.iam.gserviceaccount.com"}))
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"s": {"env": {"LINEAR_API_KEY": FAKE_LINEAR}}}}))
    (home / ".zsh_history").write_text(f": 1700000000:0;export GITHUB_TOKEN={FAKE_GITHUB}\n: 1700000001:0;ls\n")
    (home / ".zshrc").write_text(f"export OPENAI_API_KEY={FAKE_OPENAI}\nexport EDITOR=vim\nexport REF_TOKEN=$(op read x)\n")
    (home / ".ringleader/login-snapshots/2026-01-01").mkdir(parents=True)
    (home / ".ringleader/login-snapshots/2026-01-01/a.yaml").write_text("spec:\n  token: ${secret:gh/token}\n  Authorization: Bearer ${secret:linear/key}\n")
    (home / "Downloads/Statement of Work - draft.docx").write_text("x")
    (home / "Downloads/checking-2026.csv").write_text("DATE,AMOUNT\n")
    (home / "Documents/Company").mkdir(parents=True)
    (home / "Documents/Company/savings-2025.pdf").write_text("x")
    (home / "Documents/Company/Statement and Designation by Foreign Corporation.pdf").write_text("x")
    (home / "Documents/Company/Third Party Designation Statement.pdf").write_text("x")
    (home / "Documents/Company/Statement of Information.pdf").write_text("x")
    (home / ".kube").mkdir()
    (home / ".kube/config").write_text("contexts:\n- context:\n    cluster: a\n  name: a\n- context:\n    cluster: b\n  name: b\nusers:\n- name: a\n  user:\n    token: " + FAKE_JWT + "\n")
    (home / "old-server.pem").write_text("-----BEGIN RSA PRIVATE KEY-----\nnotarealkey\n-----END RSA PRIVATE KEY-----\n")
    (home / ".git-credentials").write_text(f"https://alice:{FAKE_GIT_TOKEN}@github.com\n"
                                           f"https://bob@corp.example:{FAKE_GIT_AT_TOKEN}@gitlab.example.com\n"
                                           f"https://carol:{FAKE_GIT_SLASH_PASSWORD}@bitbucket.org\n"
                                           f"https://dave:{FAKE_PASSWORD}@\n")
    (home / ".netrc").write_text(f"machine api.example.com login me password {FAKE_NETRC_PASSWORD}\n")
    (home / ".gitcookies").write_text(f"source.example.com\tFALSE\t/\tTRUE\t2147483647\to\t{FAKE_COOKIE}\n")
    (home / ".docker").mkdir()
    (home / ".docker/config.json").write_text(json.dumps({"auths": {"registry.example.com": {"auth": FAKE_DOCKER_AUTH}}}))
    (home / ".npmrc").write_text(f"//registry.npmjs.org/:_authToken={FAKE_NPM}\n")
    (home / ".pgpass").write_text(f"db.example.com:5432:app:me:{FAKE_PASSWORD}\n")
    (home / "Downloads/password\x1b[31m|red.txt").write_text("x")
    (home / "proj/build").mkdir()
    (home / "proj/build/.env").write_text(f"API_KEY={FAKE_OPENAI}\n")
    (home / "mnt").mkdir()
    (home / "mnt/.env").write_text(f"API_KEY={FAKE_OPENAI}\n")
    # AI tool settings in a project, which the walk skips by name, and one in the home directory.
    (home / "proj/.claude").mkdir()
    (home / "proj/.claude/settings.local.json").write_text(json.dumps({"permissions": {"allow": [f"Bash(gh auth login --with-token {FAKE_GITHUB})"]}}))
    (home / "proj/.claude/settings.json").write_text(json.dumps({"permissions": {"allow": ["Bash(ls)"]}, "apiKeyHelper": "~/bin/key.sh"}))
    (home / "proj/.mcp.json").write_text(json.dumps({"mcpServers": {"linear": {"env": {"LINEAR_API_KEY": FAKE_LINEAR}}}}))
    (home / "proj/.vscode").mkdir()
    (home / "proj/.vscode/mcp.json").write_text(json.dumps({"servers": {"gh": {"headers": {"Authorization": f"Bearer {FAKE_GITHUB}"}}}}))
    (home / "proj/.vscode/settings.json").write_text(json.dumps({"x.token": FAKE_OPENAI}))
    (home / "proj/.cursor").mkdir()
    (home / "proj/.cursor/mcp.json").write_text(json.dumps({"mcpServers": {"s": {"env": {"API_KEY": "${env:API_KEY}"}}}}))
    (home / ".claude").mkdir()
    (home / ".claude/settings.json").write_text(json.dumps({"env": {"ANTHROPIC_API_KEY": FAKE_ANTHROPIC}}))
    (home / ".ssh").mkdir(mode=0o700)
    if shutil.which("ssh-keygen"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(home / ".ssh/id_open"), "-C", "open-test"], check=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", FAKE_PASSWORD, "-f", str(home / ".ssh/id_locked"), "-C", "locked-test"], check=True)


class ScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="yoinkable-home-")
        cls.home = Path(cls.tmp)
        seed_home(cls.home)
        cls.ctx = oak.Context(home=cls.home, native=False, network_mounts={str(cls.home / "mnt")})
        for scanner in oak.SCANNERS:
            scanner(cls.ctx)
        cls.plain_run = oak.run(cls.home, native=False)
        cls.text = oak.render_text(cls.ctx)
        cls.json = oak.render_json(cls.ctx)
        cls.md = oak.render_markdown(cls.ctx)
        cls.html = oak.render_html(cls.ctx)
        cls.by_cat = {}
        for f in cls.ctx.findings:
            cls.by_cat.setdefault(f.category, []).append(f)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_no_secret_value_reaches_the_report(self):
        for v in ALL_FAKES:
            for out in (self.text, self.json, self.md, self.html):
                self.assertNotIn(v, out)
                self.assertNotIn(v[:12], out)
                self.assertNotIn(v[-8:], out)

    def test_git_credential_hosts_without_the_credentials(self):
        f = next(f for f in self.by_cat["git"] if f.path.endswith(".git-credentials"))
        self.assertIn("3 host(s): bitbucket.org, github.com, gitlab.example.com", f.summary)
        self.assertIn("1 more line(s) whose host could not be read safely", f.summary)
        self.assertNotIn("corp.example", f.summary)

    def test_netrc_cookies_docker_and_pgpass_found(self):
        self.assertIn("api.example.com", self.by_cat["netrc"][0].summary)
        self.assertTrue(any("source.example.com" in f.summary for f in self.by_cat["git"]))
        self.assertIn("registry.example.com", self.by_cat["Docker"][0].summary)
        self.assertIn("PostgreSQL", self.by_cat)

    def test_a_file_name_cannot_send_control_characters_or_break_a_table(self):
        for out in (self.text, self.md, self.json, self.html):
            self.assertNotIn("\x1b", out)
        self.assertIn("password?[31m\\|red.txt", self.md)

    def test_skipped_directories_are_counted_and_reported(self):
        self.assertEqual(self.ctx.pruned.get("build"), 1)
        self.assertEqual(self.ctx.network_skipped, 1)
        self.assertEqual(len(self.by_cat["project .env file"]), 1)
        notes = " ".join(self.plain_run.notes)
        self.assertIn("directories by name", notes)
        self.assertIn("build (1)", notes)
        self.assertEqual(len([f for f in self.plain_run.findings if f.category == "project .env file"]), 2)

    def test_a_failed_scanner_reports_its_name_and_not_the_message(self):
        def scan_boom(ctx):
            raise ValueError("line 3: " + FAKE_GITHUB)
        scanners, oak.SCANNERS = oak.SCANNERS, (scan_boom,)
        try:
            notes = oak.run(self.home, native=False).notes
        finally:
            oak.SCANNERS = scanners
        self.assertTrue(any("scan_boom stopped early with ValueError" in n for n in notes))
        self.assertNotIn(FAKE_GITHUB, " ".join(notes))

    def test_every_store_pattern_compiles(self):
        # A pattern is compiled only when its file exists, so a bad one hides until someone has that file.
        import re
        for rel, _tool, pattern, _what in oak.SIMPLE_STORES:
            re.compile(pattern)

    def test_no_scanner_stops_early_on_the_seeded_home(self):
        self.assertEqual([n for n in self.plain_run.notes if "stopped early" in n], [])
        self.assertIn("npm", self.by_cat)
        self.assertIn("PostgreSQL", self.by_cat)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read every directory")
    def test_an_unreadable_directory_is_noted_and_the_scan_goes_on(self):
        with tempfile.TemporaryDirectory(prefix="yoinkable-denied-") as tmp:
            home = Path(tmp)
            (home / ".aws").mkdir()
            (home / ".aws/credentials").write_text("[default]\naws_secret_access_key = x\n")
            (home / ".ssh").mkdir()
            (home / ".netrc").write_text("machine api.example.com login me password " + FAKE_NETRC_PASSWORD + "\n")
            (home / ".aws").chmod(0)
            (home / ".ssh").chmod(0)
            try:
                ctx = oak.run(home, native=False)
            finally:
                (home / ".aws").chmod(0o700)
                (home / ".ssh").chmod(0o700)
            notes = " ".join(ctx.notes)
            self.assertNotIn("stopped early", notes)
            self.assertIn("Permission was refused for", notes)
            self.assertIn("~/.aws/credentials", notes)
            self.assertIn("~/.ssh", notes)
            self.assertTrue(any(f.category == "netrc" for f in ctx.findings))

    def test_a_file_of_the_wrong_json_shape_does_not_stop_a_scanner(self):
        with tempfile.TemporaryDirectory(prefix="yoinkable-shape-") as tmp:
            home = Path(tmp)
            (home / ".config/gcloud").mkdir(parents=True)
            (home / ".config/gcloud/application_default_credentials.json").write_text("[1, 2]")
            (home / ".docker").mkdir()
            (home / ".docker/config.json").write_text(json.dumps({"auths": ["x"], "credHelpers": "y"}))
            (home / ".claude.json").write_text(json.dumps({"mcpServers": ["x"]}))
            (home / ".codex").mkdir()
            (home / ".codex/auth.json").write_text('"a string"')
            (home / ".netrc").write_text("machine api.example.com login me password x\n")
            ctx = oak.run(home, native=False)
            self.assertNotIn("stopped early", " ".join(ctx.notes))
            self.assertTrue(any(f.category == "netrc" for f in ctx.findings))

    def test_markdown_summary_shape(self):
        self.assertTrue(self.md.startswith("# Yoinkable"))
        for heading in ("## Do these first", "## Plain text on disk, live (", "## Stale, worth deleting (", "## Not opened, by design"):
            self.assertIn(heading, self.md)
        self.assertIn("| project .env file | 1 |", self.md)
        self.assertLess(self.md.count("\n"), self.text.count("\n"))

    def test_html_report_shape(self):
        self.assertTrue(self.html.startswith("<!DOCTYPE html>"))
        for heading in ("<h2>Do these first</h2>", '<span class="dot"></span>Plain text on disk, live <span class="pill">',
                        '<span class="dot"></span>Stale, worth deleting <span class="pill">0</span>',
                        '<span class="dot"></span>Checked, nothing to act on', "<h2>Not opened, by design</h2>"):
            self.assertIn(heading, self.html)
        self.assertIn('<td class="kind">project .env file</td><td class="n">1</td>', self.html)
        # The logo is drawn inline, mark and wordmark, so the page still needs nothing from outside.
        self.assertIn('<path class="mark" fill-rule="evenodd" d="' + oak.LOGO_MARK_PATH, self.html)
        self.assertIn('<path class="word" fill-rule="evenodd" d="' + oak.LOGO_WORDMARK_PATH, self.html)
        self.assertIn(f'<svg viewBox="{oak.YOINKABLE_VIEWBOX}" role="img" aria-label="Yoinkable">', self.html)
        self.assertIn('<path class="word" fill-rule="evenodd" d="' + oak.YOINKABLE_WORDMARK_PATH, self.html)

    def test_the_footer_carries_the_full_ringleader_logo(self):
        footer = self.html[self.html.index("<footer>"):self.html.index("</footer>")]
        self.assertIn('<path class="word" fill-rule="evenodd" d="' + oak.LOGO_WORDMARK_PATH, footer)

    def test_the_report_draws_the_logo_in_logo_svg(self):
        svg = (HERE / "logo.svg").read_text()
        for pid, d in (("symbol", oak.YOINKABLE_SYMBOL_PATH), ("wordmark", oak.YOINKABLE_WORDMARK_PATH)):
            found = re.search(rf'id="{pid}"[^>]* d="([^"]+)"', svg)
            self.assertIsNotNone(found, pid)
            self.assertEqual(" ".join(html.unescape(found.group(1)).split()), d, pid)
        # Every finding is in the page, not only the first three of each kind.
        for f in self.ctx.findings:
            self.assertIn(html.escape(f.path), self.html)

    def test_html_report_runs_nothing_and_fetches_nothing(self):
        self.assertIn("default-src 'none'; style-src 'unsafe-inline'", self.html)
        lowered = self.html.lower()
        for banned in ("<script", "<iframe", "<img", "<link", "<object", "<embed", "<form", "src=", "href=", "url(", "@import"):
            self.assertNotIn(banned, lowered, banned)
        self.assertIsNone(re.search(r"<[^>]*\son\w+\s*=", lowered), "an event-handler attribute")

    def test_a_printed_html_report_lists_every_finding(self):
        # A closed <details> prints nothing, so each row also carries its list as ul.all, shown only in print.
        printed = "".join(re.findall(r'<ul class="all">(.*?)</ul>', self.html))
        for f in self.ctx.findings:
            if f.tier != oak.TIER_INFO or f.path:
                self.assertIn(f"<code>{html.escape(f.path)}</code>", printed)
        print_rules = oak.HTML_STYLE[oak.HTML_STYLE.index("@media print{"):]
        self.assertIn("details{display:none}", print_rules)
        self.assertIn("ul.all{display:block}", print_rules)
        self.assertIn("ul.all{display:none", oak.HTML_STYLE[:oak.HTML_STYLE.index("@media (max-width")])

    def test_an_html_report_stacks_table_rows_on_a_phone(self):
        # Four columns do not fit a phone, and the card clips what overflows, so narrow screens stack each row.
        narrow = oak.HTML_STYLE[oak.HTML_STYLE.index("@media (max-width:44rem){"):oak.HTML_STYLE.index("@media print{")]
        self.assertIn("thead{display:none}", narrow)
        self.assertIn("table,tbody,tr,td{display:block}", narrow)

    def test_an_html_report_shows_commands_as_code_not_backticks(self):
        with tempfile.TemporaryDirectory(prefix="yoinkable-gh-") as tmp:
            home = Path(tmp)
            (home / ".config/gh").mkdir(parents=True)
            (home / ".config/gh/hosts.yml").write_text("github.com:\n    oauth_token: gho_" + "x" * 36 + "\n")
            page = oak.render_html(oak.run(home, native=False))
        self.assertIn("run <code>gh auth login</code> again", page)
        self.assertNotIn("`", page)

    def test_the_note_on_skipped_directories_uses_the_right_plural(self):
        for names, expected in ((["build"], "skipped 1 directory by name"), (["build", "dist"], "skipped 2 directories by name")):
            with tempfile.TemporaryDirectory(prefix="yoinkable-prune-") as tmp:
                for name in names:
                    (Path(tmp) / "app" / name).mkdir(parents=True)
                notes = oak.run(Path(tmp), native=False).notes
            self.assertTrue(any(expected in n for n in notes), notes)

    def test_a_file_name_cannot_inject_markup_into_the_html_report(self):
        with tempfile.TemporaryDirectory(prefix="yoinkable-markup-") as tmp:
            home = Path(tmp)
            (home / "Downloads").mkdir()
            (home / "Downloads/password<script>alert(1)<\u2215script>.txt").write_text("x")
            (home / "Downloads/backup-codes\" onmouseover=\"x.txt").write_text("x")
            page = oak.render_html(oak.run(home, native=False))
        self.assertIn("password&lt;script&gt;alert(1)", page)
        self.assertIn("backup-codes&quot; onmouseover=&quot;x.txt", page)
        self.assertNotIn("<script", page)
        self.assertNotIn('" onmouseover', page)

    def test_main_writes_html_when_the_report_path_ends_in_html(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as out:
            for name in ("r.html", "R.HTM"):
                report = Path(out) / name
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(oak.main(["--home", str(self.home), "--report", str(report)]), 0)
                self.assertTrue(report.read_text().startswith("<!DOCTYPE html>"))
                self.assertEqual(report.stat().st_mode & 0o777, 0o600)
                self.assertTrue(buf.getvalue().startswith("# Yoinkable"), "the terminal still gets the Markdown summary")
                for v in ALL_FAKES:
                    self.assertNotIn(v, report.read_text())

    def test_main_writes_a_file_only_when_asked_and_only_you_can_read_it(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as out:
            report = Path(out) / "r.md"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                rc = oak.main(["--home", str(self.home), "--report", str(report)])
            self.assertEqual(rc, 0)
            self.assertTrue(report.read_text().startswith("# Yoinkable"))
            self.assertEqual(report.stat().st_mode & 0o777, 0o600)
            cwd = os.getcwd()
            os.chdir(out)
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(oak.main(["--home", str(self.home)]), 0)
            finally:
                os.chdir(cwd)
            self.assertEqual(sorted(x.name for x in Path(out).iterdir()), ["r.md"])
            self.assertTrue(buf.getvalue().startswith("# Yoinkable"))
            self.assertNotIn(FAKE_GITHUB, report.read_text())
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                rc = oak.main(["--home", str(self.home), "--full"])
            self.assertEqual(rc, 0)
            self.assertIn("== Plain text on disk", buf.getvalue())
            # --report means the summary. Asking for it with another format is an error, not a silent no-op.
            for other in ("--full", "--json"):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stop:
                    oak.main(["--home", str(self.home), other, "--report", str(Path(out) / "never.md")])
                self.assertEqual(stop.exception.code, 2)
            self.assertFalse((Path(out) / "never.md").exists())

    def test_report_never_replaces_a_file_or_follows_a_link(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as out:
            kept = Path(out) / "kept.txt"
            kept.write_text("something you wanted")
            kept.chmod(0o644)
            link = Path(out) / "link.md"
            link.symlink_to(kept)
            dangling = Path(out) / "dangling.md"
            dangling.symlink_to(Path(out) / "not-there.md")
            for target in (kept, link, dangling):
                err = io.StringIO()
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                    self.assertEqual(oak.main(["--home", str(self.home), "--report", str(target)]), 2)
                self.assertIn("will not be overwritten", err.getvalue())
            self.assertEqual(kept.read_text(), "something you wanted")
            self.assertEqual(kept.stat().st_mode & 0o777, 0o644)
            self.assertFalse((Path(out) / "not-there.md").exists())
            # The check in main can be raced, so the open itself must refuse too.
            for target in (kept, link, dangling):
                with self.assertRaises(OSError):
                    oak.write_private(str(target), "x")
            self.assertEqual(kept.read_text(), "something you wanted")
            self.assertFalse((Path(out) / "not-there.md").exists())

    def test_icloud_folders_and_other_volumes_are_not_listed(self):
        # Neither can be made on every test machine, so the two checks are stood in for: a folder
        # named "evicted" reports the iCloud flag, and the home is said to be on device -1.
        with tempfile.TemporaryDirectory(prefix="yoinkable-volumes-") as tmp:
            home = Path(tmp)
            for d in ("proj", "Documents/evicted", "Documents/kept", "evicted"):
                (home / d).mkdir(parents=True)
                (home / d / ".env").write_text("API_KEY=" + FAKE_OPENAI + "\n")
                (home / d / "password.txt").write_text("x")
            real = oak.is_dataless
            oak.is_dataless = lambda st: False
            try:
                ctx = oak.Context(home=home, native=False)
                oak.scan_files(ctx)
                self.assertEqual(len(ctx.findings), 4)
                oak.is_dataless = lambda st: st.st_ino in {(home / "evicted").stat().st_ino, (home / "Documents/evicted").stat().st_ino}
                ctx = oak.Context(home=home, native=False)
                oak.scan_files(ctx)
                oak.scan_sensitive_names(ctx)
                self.assertEqual(sorted(f.path for f in ctx.findings),
                                 ["~/Documents/kept/.env", "~/Documents/kept/password.txt", "~/proj/.env"])
                self.assertEqual(ctx.dataless_dirs, 3)  # two in the walk, one more in the name scan
            finally:
                oak.is_dataless = real
            ctx = oak.Context(home=home, native=False, home_dev=-1)
            oak.scan_files(ctx)
            oak.scan_sensitive_names(ctx)
            self.assertEqual(ctx.findings, [])
            self.assertEqual(ctx.other_volume_skipped, 4)
            notes = " ".join(oak.run(home, native=False).notes)
            self.assertNotIn("another volume", notes)

    def test_short_path(self):
        self.assertEqual(oak.short_path("~/.ssh/id_rsa"), "~/.ssh/id_rsa")
        self.assertEqual(oak.short_path("~/.config/gcloud/legacy_credentials/x/adc.json"), "~/.config/gcloud/…/adc.json")

    def test_aws_profile_found(self):
        self.assertIn("default", self.by_cat["AWS CLI"][0].summary)

    def test_env_file_found_and_example_skipped(self):
        envs = self.by_cat["project .env file"]
        self.assertEqual(len(envs), 1)
        self.assertIn("API_KEY (len", envs[0].summary)
        self.assertNotIn("PORT", envs[0].summary)
        self.assertNotIn("REF", envs[0].summary)

    def test_token_in_text_file(self):
        hits = self.by_cat["token-shaped string in a text file"]
        self.assertTrue(any(h.path.endswith("notes.txt") and "GitHub" in h.summary for h in hits))

    def test_sensitive_name_and_service_account(self):
        names = {Path(f.path).name: f for f in self.by_cat["sensitive file name"]}
        self.assertIn("Backup-codes.txt", names)
        self.assertIn("password manager", names["Backup-codes.txt"].action)
        self.assertIn("records", names["checking-2026.csv"].action)
        self.assertNotIn("Statement of Work - draft.docx", names)
        self.assertIn("savings-2025.pdf", names)
        self.assertNotIn("Downloads", names["savings-2025.pdf"].action)
        for legal in ("Statement and Designation by Foreign Corporation.pdf", "Third Party Designation Statement.pdf", "Statement of Information.pdf"):
            self.assertNotIn(legal, names)
        self.assertTrue(any("service-account" in f.summary for f in self.by_cat["credential JSON"]))

    def test_kube_contexts_and_inline_token(self):
        f = self.by_cat["kubectl"][0]
        self.assertIn("2 context(s)", f.summary)
        self.assertIn("inline credentials: yes", f.summary)
        self.assertEqual(f.tier, oak.TIER_PLAINTEXT)

    def test_claude_json_literal_token(self):
        f = self.by_cat["Claude Code"][0]
        self.assertEqual(f.tier, oak.TIER_PLAINTEXT)
        self.assertIn("mcpServers.s.env.LINEAR_API_KEY", f.summary)

    def test_ai_tool_settings_in_projects_and_home(self):
        found = {f.path: f for f in self.by_cat["Claude Code"] + self.by_cat.get("VS Code", []) + self.by_cat.get("Cursor", [])}
        local = found["~/proj/.claude/settings.local.json"]
        self.assertEqual(local.tier, oak.TIER_PLAINTEXT)
        self.assertIn("token-shaped values: 1 GitHub", local.summary)
        self.assertIn("1 setting(s) carry a literal token or key: mcpServers.linear.env.LINEAR_API_KEY", found["~/proj/.mcp.json"].summary)
        self.assertIn("GitHub", found["~/proj/.vscode/mcp.json"].summary)
        self.assertIn("env.ANTHROPIC_API_KEY", found["~/.claude/settings.json"].summary)
        # A file with no literal value, a reference, and a file the scanner does not read.
        self.assertNotIn("~/proj/.claude/settings.json", found)
        self.assertNotIn("~/proj/.cursor/mcp.json", found)
        self.assertNotIn("~/proj/.vscode/settings.json", found)
        self.assertEqual(len([f for f in self.ctx.findings if f.path == "~/proj/.mcp.json"]), 1)

    def test_shell_history_and_rc(self):
        self.assertIn("GitHub", self.by_cat["shell history"][0].summary)
        rc = self.by_cat["shell startup file"][0]
        self.assertIn("OPENAI_API_KEY", rc.summary)
        self.assertNotIn("EDITOR", rc.summary)
        self.assertNotIn("REF_TOKEN", rc.summary)

    def test_ringleader_snapshot_references_are_not_literals(self):
        f = [f for f in self.by_cat["Ringleader"] if "snapshots" in f.path][0]
        self.assertEqual(f.tier, oak.TIER_INFO)

    def test_loose_pem_reported(self):
        self.assertTrue(any(f.path.endswith("old-server.pem") for f in self.by_cat.get("loose key file", [])))

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not available")
    def test_ssh_passphrase_detection(self):
        keys = {Path(f.path).name: f for f in self.by_cat["ssh key"]}
        self.assertIn("passphrase: no", keys["id_open"].summary)
        self.assertIn("passphrase: yes", keys["id_locked"].summary)
        self.assertEqual(keys["id_open"].tier, oak.TIER_PLAINTEXT)
        self.assertEqual(keys["id_locked"].tier, oak.TIER_REACHABLE)

    def test_json_output_is_valid(self):
        doc = json.loads(self.json)
        self.assertEqual(doc["tool"], "yoinkable")
        self.assertGreater(doc["summary"]["plaintext"], 0)
        self.assertTrue(doc["first_actions"])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no named pipes on this platform")
    def test_a_named_pipe_does_not_hang_the_scan(self):
        import threading
        with tempfile.TemporaryDirectory(prefix="yoinkable-fifo-") as tmp:
            home = Path(tmp)
            (home / "proj").mkdir()
            (home / "proj/.env").write_text("API_KEY=" + FAKE_OPENAI + "\n")
            os.mkfifo(home / "proj/notes.txt")   # opening this would block forever
            os.mkfifo(home / "proj/.env.local")  # and so would this, through the .env path
            # The scanners that open a known path must refuse a pipe too, and a symlink to one.
            (home / ".aws").mkdir()
            (home / ".ssh").mkdir()
            (home / ".claude").mkdir()
            for rel in (".netrc", ".aws/credentials", ".git-credentials", ".claude.json", ".zsh_history", ".ssh/id_pipe",
                        ".ssh/config", ".claude/history.jsonl", ".vault-token"):
                os.mkfifo(home / rel)
            (home / ".zshrc").symlink_to(home / ".netrc")
            result = {}
            t = threading.Thread(target=lambda: result.setdefault("ctx", oak.run(home, native=False)), daemon=True)
            t.start()
            t.join(20)
            self.assertFalse(t.is_alive(), "the scan blocked on a named pipe")
            self.assertTrue(any(f.category == "project .env file" for f in result["ctx"].findings))
            self.assertNotIn("stopped early", " ".join(result["ctx"].notes))

    def test_scan_does_not_modify_the_home(self):
        # Every entry, directories included: nothing added, removed, resized, re-moded, replaced or re-dated.
        def snapshot():
            out = {}
            for p in [self.home, *self.home.rglob("*")]:
                st = p.lstat()
                out[str(p)] = (st.st_mode, st.st_size, st.st_mtime_ns, st.st_ino, st.st_nlink)
            return out
        before = snapshot()
        oak.run(self.home, native=False)
        self.assertEqual(before, snapshot())


class HostileInputTests(unittest.TestCase):
    """Files that put a secret where a name belongs. None of it may reach a report."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="yoinkable-hostile-")
        cls.home = Path(cls.tmp)
        seed_hostile_home(cls.home)
        cls.ctx = oak.run(cls.home, native=False)
        cls.outputs = (oak.render_text(cls.ctx), oak.render_json(cls.ctx), oak.render_markdown(cls.ctx), oak.render_html(cls.ctx))
        cls.by_cat = {}
        for f in cls.ctx.findings:
            cls.by_cat.setdefault(f.category, []).append(f)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_no_scanner_stopped_early(self):
        self.assertNotIn("stopped early", " ".join(self.ctx.notes))

    def test_no_planted_value_reaches_a_report(self):
        for i, v in enumerate(HOSTILE):
            for out in self.outputs:
                self.assertNotIn(v, out, f"HOSTILE[{i}]")
                self.assertNotIn(v[:10], out, f"HOSTILE[{i}]")

    def test_each_file_is_still_reported_with_a_count(self):
        summary = {c: " | ".join(f.summary for f in fs) for c, fs in self.by_cat.items()}
        self.assertIn("0 host(s): ; 2 more line(s) whose host could not be read safely", summary["git"])
        self.assertIn("HTTP cookies for 1 host(s): 1 not printed", summary["git"])
        self.assertIn("credential helper(s): store; 1 not printed because it does not look like a name; 2 written as a shell command", summary["git"])
        self.assertIn("passwords for 1 host(s): ok.example.com", summary["netrc"])
        self.assertIn("type not a known type, quota project not printed", summary["Google Cloud SDK"])
        self.assertIn("2 registry(ies): ghcr.io; 1 not printed", summary["Docker"])
        self.assertIn("2 profile(s): default; 1 not printed", summary["AWS CLI"])
        self.assertIn("1 exported credential(s): a name that is not printed (len 8, alphanumeric)", summary["shell startup file"])
        self.assertIn("1 credential(s): API_KEY (len 16", summary["project .env file"])
        self.assertIn("fields: tokens; 1 not printed", summary["Codex"])
        self.assertIn("access_token; 1 not printed", summary["MCP remote proxy"])
        self.assertIn("1 MCP server setting(s) carry a literal token or key: 1 not printed", summary["Claude Code"])
        self.assertIn("1 setting(s) carry a literal token or key: 1 not printed", summary["Claude Code"])
        self.assertIn("literal credential field(s): 1 not printed", summary["Cursor"])
        self.assertIn("public key comment not printed", self.by_cat["ssh key"][0].detail)


if __name__ == "__main__":
    unittest.main()
