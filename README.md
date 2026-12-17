# serverscout

Lightweight SSH-based security scanner for Linux servers.

Checks open ports, firewall rules, SSH config, and malware persistence — no agent required.

This repository is a fork of [w1cee/serverscout](https://github.com/w1cee/serverscout) 1.0.0 (`c07789e`). [What this fork changes](#compared-with-the-original).

![serverscout report](docs/screenshot.png)

## Install

Python 3.11 or newer. The scanner reads inventory files with `tomllib`, which is not in Python 3.10. Ubuntu 22.04 ships 3.10.12, so `python3 -m venv` on that release fails with `requires a different Python: 3.10.12 not in '>=3.11'`.

`--local` is on branch `tws/local-mode-235a` until that branch is merged. After the merge, drop `@tws/local-mode-235a` from the URL.

### uv

```bash
uv python install 3.12
uv tool install --python 3.12 "git+https://github.com/sesquicadaver/serverscout.git@tws/local-mode-235a"
```

### Ubuntu 22.04 without uv

```bash
sudo apt install python3.11 python3.11-venv
python3.11 -m venv .venv
source .venv/bin/activate
pip install "git+https://github.com/sesquicadaver/serverscout.git@tws/local-mode-235a"
```

The published package also needs Python 3.11 or newer:

```bash
pip install serverscout
```

## CLI usage

```bash
serverscout --host 1.2.3.4 --key ~/.ssh/id_rsa
serverscout --host 1.2.3.4 --password mypass
serverscout --host 1.2.3.4 --key ~/.ssh/id_rsa --json
```

### This machine

`--local` runs the same checks on the computer where serverscout is installed. Nothing is sent over SSH. The result key is `localhost`. Root sees firewall rules and process names; without root those checks say what they could not read.

```bash
serverscout --local
serverscout --local --json
```

### Several servers

Describe hosts in a TOML file:

```toml
[defaults]
user = "root"
key = "~/.ssh/id_rsa"

[[hosts]]
host = "1.2.3.4"
groups = ["web"]

[[hosts]]
host = "5.6.7.8"
port = 2222
groups = ["db"]
```

```bash
serverscout --inventory hosts.toml
serverscout --inventory hosts.toml --group web --json
```

`--json` prints `{"host:port": {"status": "ok", "results": {...}}}` for every remote target. IPv6 addresses are wrapped in brackets (`[2001:db8::1]:22`). A `--local` scan uses the key `localhost`. Exit codes: `0` clean, `1` warnings or critical findings, `2` scan error (connection, auth, host key). With several hosts the worst code wins. SSH connect gives up after 10 seconds.

## Python usage

```python
from serverscout import scan

results = scan(
    [
        {"host": "1.2.3.4", "key": "~/.ssh/id_rsa"},
        {"host": "5.6.7.8", "password": "mypass"},
        {"local": True},
    ]
)
```

Disable Rich output and process results yourself:

```python
results = scan(servers, report=False)

for host, data in results.items():
    if data["status"] == "error":
        print(f"{host}: connection failed — {data['error']}")
        continue
    criticals = [
        msg
        for section in data["results"].values()
        for severity, msg in section
        if severity == "critical"
    ]
    if criticals:
        print(f"{host}: {len(criticals)} critical issues")
```

## Parallel scanning

```python
from serverscout import scan
from concurrent.futures import ThreadPoolExecutor

servers = [{"host": f"10.0.0.{i}", "key": "~/.ssh/id_rsa"} for i in range(1, 20)]

with ThreadPoolExecutor(max_workers=10) as executor:
    futures = [executor.submit(scan, [s], report=False) for s in servers]
    results = {}
    for f in futures:
        results.update(f.result())
```

## What it checks

| Section | Checks |
|---|---|
| Ports | Dangerous ports listening on a wildcard or public address (Redis, Postgres, MongoDB, etc.) |
| Firewall | iptables/nftables rules, fail2ban |
| SSH Config | Root login, password auth, empty passwords, X11 forwarding |
| Persistence | Executables in /tmp, postgres crontab, known malware processes, suspicious outgoing connections |

## Programs on the server

The machine that runs serverscout needs Python 3.11 or newer. Paramiko speaks SSH itself, so an OpenSSH client is not required there.

On each server the scan runs the commands below. It does not install them. When a command that a check needs is missing, that check is reported as not done: an empty result is not treated as clean. Firewall tools are alternatives — one of `iptables`, `ip6tables`, or `nft` is enough.

| Command | Debian/Ubuntu package | Used for |
|---|---|---|
| `ss` | `iproute2` | Listening ports and outgoing connections |
| `iptables` | `iptables` | IPv4 firewall |
| `ip6tables` | `iptables` | IPv6 firewall |
| `nft` | `nftables` | nftables ruleset |
| `systemctl` | `systemd` | fail2ban, ufw, firewalld, and nftables service state |
| `sshd` | `openssh-server` | Effective SSH configuration (`sshd -T`) |
| `find` | `findutils` | Executables in `/tmp` and `/var/tmp` |
| `ps` | `procps` | Known malware process names |
| `getent` | `libc-bin` | Accounts for the crontab check |
| `awk` | `mawk` | Account filter |
| `crontab` | `cron` | Per-user crontabs |
| `id` | `coreutils` | Whether the scan is running as root |
| `cat` | `coreutils` | `sshd_config` and shell startup files |
| `ls` | `coreutils` | Postgres user systemd units |

## Compared with the original

Baseline: [w1cee/serverscout](https://github.com/w1cee/serverscout) 1.0.0, commit `c07789e` (13 Dec 2026). This fork is 1.2.0. The original `main` has not moved past that commit.

### Scanning

- `--local` and `{"local": true}` run the same checks on the machine where serverscout is installed. No SSH session is opened. The result key is `localhost`.
- Each result is keyed by `host:port`. IPv6 is `[2001:db8::1]:22`. Two ports on one address stay separate. A duplicate target is an error.
- An SSH connect gives up after 10 seconds on TCP and on the banner, so a blackholed route cannot hang the scan.

### Fewer false results

- A dangerous port is reported when it listens on a wildcard or a public address. Loopback, link-local, and private addresses stay quiet.
- A missing `ss`, `find`, `ps`, `getent`, `awk`, `crontab`, `ls`, or `id` is reported as not checked. An empty result is no longer a clean result.
- If `iptables`, `ip6tables`, and `nft` are all missing, the firewall check says so. Any one of them is enough. Missing `systemctl` is not reported as "fail2ban is not running".
- `iptables` output no longer hides `ip6tables` or an nftables input chain. An IPv6 catch-all (`::/0`) is recognized.
- Outgoing connections are classified by the peer port. A local listener on 4444, 9999, 1337, or 31337 is no longer reported as a suspicious outgoing connection.
- One critical finding is "Needs attention". "Minor issues" is only for warnings whose score stays at 3 or below. A critical finding is never minor.

### Documentation

- The README lists every command the scan runs and the Debian/Ubuntu package that provides it.
- Install instructions cover a machine whose system Python is 3.10, including Ubuntu 22.04: `uv` with Python 3.12, or a Python 3.11 virtual environment.
