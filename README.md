<img src="logo.svg" alt="Yoinkable" width="360">

# Yoinkable

One Python file that lists the keys, tokens and credentials on your computer that an AI coding
agent running as you could read. It checks the places well-known tools keep credentials, and it
searches the rest of your home directory for files that look like one. It prints where each one
is and what kind of thing it is. It never prints the value.

Encrypting a credential does not keep it from an agent that runs as you: an agent that wants
your GitHub token just runs `gh auth token`, and endpoint security software does not flag it.

It is about 1,500 lines and uses only the Python standard library. It makes no network calls,
runs one program (`ssh-keygen`), and writes no file unless you ask for one.

```bash
python3 -I yoinkable.py                 # one-page summary, printed; writes no file
python3 -I yoinkable.py --report ~/keys.md   # one-page summary written to a new file only you can read
python3 -I yoinkable.py --report ~/keys.html # summary written as a self-contained web page, every finding included
python3 -I yoinkable.py --full          # every finding with sizes and dates
python3 -I yoinkable.py --json          # every finding as JSON
python3 -I yoinkable.py --home /Volumes/backup/Users/me   # scan another home directory
```

`-I` tells Python to load modules only from its own standard library. Without it, a file named
`json.py` in the folder you saved the script to would run in place of the real module.

Needs Python 3.9 or newer on macOS or Linux. `ssh-keygen` is used, when it is in a system
directory, to tell whether a private key has a passphrase.

## Check it before you trust it

You are about to point a script at every credential you own, so do not take the claims above
on trust. Each of these checks takes under a minute.

**Read the three places that matter.** These commands print every import, every program the
script starts and every file it writes:

```bash
grep -nE '^(import|from) ' yoinkable.py        # 14 lines, all standard library, none of them network modules
grep -n 'subprocess\.' yoinkable.py            # 3 lines: the one subprocess.run call, its error handler, an event name in lock_down
grep -nE 'os\.open|\.write\(' yoinkable.py     # 5 lines: 3 progress messages to the terminal, then os.open and f.write in write_private
```

**Run the tests.** `python3 -I -m unittest` runs `PromiseTests`, which reads the source and
fails if it imports a module outside the list, starts any program other than `ssh-keygen`, or
writes a file anywhere but the report. A second test scans a home directory seeded with made-up
credentials and fails if any of them appears in a report.

**Run it with the network turned off.** The script blocks sockets itself: when you run it, the
`lock_down` function makes Python raise an error on any socket call and on any program start
other than `ssh-keygen`. That catches a mistake in the script. It is not a sandbox: Python
reports nothing for a few private modules, and the function does not look at file writes. To have
the operating system enforce the same thing, run it like this:

```bash
unshare -rn python3 -I yoinkable.py                                               # Linux
sandbox-exec -p '(version 1)(allow default)(deny network*)' python3 -I yoinkable.py   # macOS
```

**Try it on a copy first.** `--home` scans any directory as if it were a home directory, so you
can make a folder with a fake `.env` in it and see exactly what a report says.

## What to expect when you run it

- **macOS asks for permission.** The script reads Documents, Desktop and Downloads, so macOS
  shows "Terminal would like to access files in your Documents folder" for each. Click
  Don't Allow to leave a folder out. The scan continues without it, and the report's notes
  name each path it was refused, so you can see what was not checked.
- **A managed laptop may raise an alert.** One process reading `~/.aws`, `~/.ssh` and the
  Google Cloud credential files in a row is what some endpoint security products watch for.
  Tell your security team before you run it on a work machine.
- **It takes about a minute** on a full developer home directory, and stops after 400,000 files.
- **iCloud files and folders that are not on your disk are left alone,** because reading one
  downloads it. Network mounts under your home directory are skipped for the same reason. On
  Linux they are recognised by file system type. On macOS the script cannot tell a network
  share from a local disk, so it skips every folder that is on another volume. The report's
  notes count each of these.
- **The report names your accounts and key files.** It contains no secret values, but treat it
  as yours. `--report` writes it to a new file that only you can read. It refuses a path
  where something already exists, and it cannot be combined with `--full` or `--json`.
  `yoinkable-report.md` and `yoinkable-report.html` are in this folder's `.gitignore`.
- **Read the report before you share it.** A short password typed where a name belongs can
  still be printed.

## Every path it opens, and why

| Path | What it reads | What it reports |
|---|---|---|
| `~/.ssh/*` and tool keys under `~/.lima`, `~/.ollama`, `~/.ringleader` | The first line of each private key, and `ssh-keygen -y` to test for a passphrase | Key type, passphrase yes or no, the public key comment |
| `~/.aws/credentials`, `~/.aws/config`, `~/.aws/sso/cache`, `~/.aws/cli/cache` | Section names and which keys each section has; a count of cache files | Profile names, whether long-lived keys, SSO tokens or cached role credentials exist |
| `~/.config/gcloud/*` | File presence, the `type` field of application default credentials, account directory names | Which accounts have credentials on disk |
| `~/.azure/msal_token_cache.json`, `accessTokens.json` | Presence only | Size and date |
| `~/.kube/config` | Context count and whether a `token:` or client key is inline | Count and yes or no |
| `~/.docker/config.json` | Whether `auths` carry an inline `auth` field, and which store or helpers are set | Registry names |
| `~/.git-credentials` | The host of each line, taken from the text after the last `@` | Host names, and a count of lines whose host could not be read safely |
| `~/.gitcookies`, `~/.gitconfig`, `~/.netrc` | Host names and helper names | Host and helper names |
| `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials*`, `~/.terraform.d/*`, `~/.terraformrc`, `~/.vault-token`, `~/.gem/credentials`, `~/.composer/auth.json`, `~/.databrickscfg`, `~/.snowflake/*`, `~/.fly/*`, `~/.config/doctl/*`, `~/.config/hcp/*`, `~/.vercel/*`, `~/.netlify/*`, `~/.config/gws/*`, `~/.config/configstore/firebase-tools.json`, `~/.boto`, `~/.m2/settings.xml`, `~/.gradle/gradle.properties`, `~/.pgpass`, `~/.my.cnf`, `~/.s3cfg`, `~/.config/rclone/rclone.conf`, `~/.pulumi/credentials.json`, `~/.config/containers/auth.json`, `~/.config/sops/age/keys.txt`, `~/.config/glab-cli/config.yml`, `~/.config/stripe/config.toml` | Whether a credential field is present | Tool name, file size and date |
| `~/.config/gh/hosts.yml` | Whether `oauth_token:` is in the file | File or keychain |
| `~/.gnupg`, `~/.password-store`, `~/.local/share/keyrings`, `~/.config/op` | Presence and key file count | Count |
| `~/.claude.json`, `~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.mcp-auth/**/*tokens.json`, Claude Desktop, Continue, aider, Goose, Gemini CLI and Cursor config files | JSON key names whose names look like credentials and whose values are literal strings | The key paths, never the values |
| `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/mcp.json` and `.vscode/mcp.json`, in your home directory and in every project the walk reaches, and every `.mcp.json` | JSON key names whose names look like credentials and whose values are literal strings; token-shaped strings, such as a token saved in a permission rule | The key paths and counts per token type, never the values |
| `~/.ringleader/state.db`, `~/.ringleader/login-snapshots` | Presence; whether snapshot fields hold `${secret:…}` references or literal values | Presence and a count |
| Shell startup files, shell and REPL history files | Exported variables with credential-like names; lines holding token-shaped strings | Variable names with the value's length and type; counts per token type |
| The current environment (only when scanning your own home) | Variable names, and whether `SSH_AUTH_SOCK` is set | Names, and that an SSH agent is running |
| Everything under your home directory, except the directories it skips by name | `.env` files (variable names and value shapes), loose key files (header line and passphrase test), JSON files with `private_key` or `client_secret` fields, text files holding token-shaped strings | Paths, names, counts and shapes |
| `~/Downloads`, `~/Desktop`, `~/Documents`, iCloud Drive, three levels deep | File names only | Names that look like passwords, backup codes, recovery kits, OAuth client files, bank exports |
| AI session logs under `~/.claude`, `~/.codex`, `~/.cursor`, `~/.continue`, `~/.gemini`, Goose | Token-shaped strings | Counts per file |
| Browser profiles, Safari cookies, Slack, Mail, Messages, Notes, 1Password | A `stat` call | Presence, size and date. The files are never opened. |

## What it does not cover

A report with no findings does not mean there is nothing to find. These are the known gaps.

- **Directories skipped by name.** The walk of your home directory does not enter a directory
  named in `PRUNE_DIRS` in the source, at any depth. The list holds package caches, virtualenvs
  and build output, and also common names such as `go`, `pkg`, `build`, `dist`, `target`,
  `vendor`, `.local` and `Library`. A `.env` file in `~/go/src/app/` is not found. The report's
  notes say how many directories were skipped and which names came up most.
  The exception is the settings and MCP files listed above in `.claude`, `.cursor` and `.vscode`
  folders, which are read wherever the walk finds the folder. Nothing else in those folders is.
- **Tools it has no entry for.** A credential file is found by name only if its tool is in the
  table above. Anything else is found only if its contents match a known token format.
- **Which keys your SSH agent holds.** The report says an agent is running. It does not list
  the keys, because that means running a second program.
- **Terraform state.** `*.tfstate` files often hold secrets and are not read.
- **Windows.** The script has not been run there.

## What it doesn't do

**It does not touch the macOS Keychain**, not even to list item names. A keychain dump is the
pattern endpoint-protection software is built to catch, it needs a prompt or a tool-specific
ACL for every item, and it adds nothing to the argument: every CLI that stores its token there
hands it to any process running as you.

**It does not open browser password or cookie databases.** Copying Chrome's `Login Data` or
`Cookies` is what an infostealer does, so it is what gets flagged. The report says the files
exist and that any process running as you can read them, which is the only fact that matters.

Both are deliberate. A tool that did either would be harder to trust and would tell you nothing
you did not already know.

## Tests

```bash
python3 -I -m unittest
```

The tests seed a temporary home directory with made-up credentials and check that the report
finds each kind and contains none of the values. `PromiseTests` checks the source itself, as
described under "Check it before you trust it".

## Status

Version 0.2.0. Yoinkable is young: new credential kinds will be added and the report's wording
may change between versions. Send questions and security reports to
[yoinkable@ringleader.dev](mailto:yoinkable@ringleader.dev).

## License

Apache 2.0. See [`LICENSE`](LICENSE).
