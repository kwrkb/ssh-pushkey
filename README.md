# ssh-pushkey

[日本語](README_ja.md)

An `ssh-copy-id` alternative for Windows OpenSSH servers.

Logs in with your own `ssh` command and automatically deploys your public key. Any login that works with `ssh` works here: existing keys, ssh-agent, passwords, `ProxyJump`. Handles all Windows-specific pitfalls (BOM, Admin branching, ACL). Sets proper ACL on both the `.ssh` directory and key file using well-known SIDs for cross-locale compatibility.

## Demo

![ssh-pushkey demo](demo/demo.gif)

## Installation

On Windows, via [Scoop](https://scoop.sh/):

```powershell
scoop bucket add kwrkb https://github.com/kwrkb/scoop-bucket
scoop install ssh-pushkey
```

On any platform, download an archive from **[GitHub Releases](https://github.com/kwrkb/ssh-pushkey/releases)** — the canonical distribution source. Each release ships `ssh-pushkey_<os>_<arch>.tar.gz` (`.zip` on Windows) with a `checksums.txt` to verify against.

Or install from source (requires Go 1.27.5 or later):

```bash
go install github.com/kwrkb/ssh-pushkey/v2@latest
```

[GitLab Releases](https://gitlab.com/kwrkb/ssh-pushkey/-/releases) is a mirror. It publishes the same set of platform builds, but as bare binaries with no checksums file — prefer GitHub unless you specifically need the GitLab mirror.

### Requirements

ssh-pushkey v2 runs the OpenSSH client (`ssh`), so it must be on your `PATH`. Linux and macOS have it, and Windows 10/11 offers it under **Settings > System > Optional features > OpenSSH Client**. If you cannot install it, use [v1.9.6](https://github.com/kwrkb/ssh-pushkey/releases/tag/v1.9.6), which has its own SSH client but supports password authentication only. v1 gets fixes for security and serious bugs only, until January 2028 at the latest.

## Usage

```bash
ssh-pushkey user@host
```

Log in as you do with `ssh`, and the rest is fully automated. You log in only once.

### SSH config (`~/.ssh/config`)

`ssh` reads your configuration, so `Host` aliases, `User`, `Port`, `IdentityFile`, `ProxyJump` and `Match` all apply:

```bash
ssh-pushkey myserver        # Host alias from ~/.ssh/config
```

`-i` is the **public key to deploy**, not the key to log in with. Choose the latter in `~/.ssh/config` or with `-o IdentityFile=<path>`.

Settings that would get in the way, such as port forwardings, `RemoteCommand`, `LocalCommand` and `SessionType none`, are turned off for the deployment.

Some versions of `ssh` reject a Windows domain account on the command line (`DOMAIN\user@host`). Put it in the configuration instead, as `User DOMAIN\user` under a `Host` alias.

### Default key discovery

When `-i` is not specified, ssh-pushkey discovers one public key automatically (unlike `ssh-copy-id`, which installs every key in the agent):

1. **ssh-agent** — runs `ssh-add -L`; uses the first key if available
2. **File fallback** — globs `~/.ssh/id_*.pub` and picks the newest by modification time (certificates, `*-cert.pub`, are ignored)
3. If neither source provides a key, exits with an error

Supported key types include `ed25519`, `rsa`, `ecdsa`, and FIDO/U2F (`sk-ssh-ed25519`, `sk-ecdsa-sha2-nistp256`).

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `-i` | *(auto-discover)* | Path to the public key file |
| `-p` | *(decided by `ssh`)* | SSH port number |
| `-o` | - | Option passed to `ssh` as is, for example `-o IdentityFile=~/.ssh/old`. Repeatable |
| `-n`, `--dry-run` | `false` | Preview the deployment target without writing the key |
| `--insecure` | `false` | Skip host key verification (not recommended) |
| `-h`, `--help` | - | Show help |
| `--version` | - | Show version |

`--dry-run` reports which file the key *would* go to and whether it is already
present, without writing anything or touching ACLs (like `ssh-copy-id -n`). It
still logs in, because the target is resolved on
the remote host. On a real run the destination path is printed too, so you can
confirm after the fact which file was written.

After a real run, the tool prints an `ssh -v` command that checks whether the
server accepts the key, and the lines to look for. Only those lines count, because a
login can also succeed with another key or a password. With a jump host, the output
contains its lines too, so look below the last `Authenticating to` line.

### Examples

```bash
# Auto-discover key and deploy
ssh-pushkey admin@192.168.1.10

# Specify key and port
ssh-pushkey -i ~/.ssh/id_rsa.pub -p 2222 user@server

# Use a ~/.ssh/config Host alias
ssh-pushkey myserver

# Add a new key, logging in with an existing one
ssh-pushkey -i ~/.ssh/new.pub -o IdentityFile=~/.ssh/old -o IdentitiesOnly=yes user@server
```

## What it does

1. Logs in with your `ssh` command
2. Detects whether the user is in the Administrators group
3. Checks whether sshd uses `administrators_authorized_keys` for this connection
4. Writes the public key in BOM-less UTF-8 to the appropriate file
5. Sets ACL via `icacls` using well-known SIDs: `SYSTEM`, `Administrators` and the current user on your `.ssh` directory and key file, or only `SYSTEM` and `Administrators` on `administrators_authorized_keys`

| User type | Key destination |
|-----------|-----------------|
| Admin (`administrators_authorized_keys` enabled) | `C:\ProgramData\ssh\administrators_authorized_keys` |
| Admin (disabled) / Regular user | `~\.ssh\authorized_keys` |

## If you used an earlier version

Some bugs in earlier versions left effects on the server that upgrading alone does not repair. **Upgrade, then deploy the same key again**: that repairs most of them. For the rest, follow the last column.

```bash
scoop update; scoop update ssh-pushkey                   # installed with Scoop
go install github.com/kwrkb/ssh-pushkey/v2@latest        # installed with go install
```

| Affected versions | What happened | What to do |
|---|---|---|
| Up to 2.0.1 (v1: up to 1.9.5) | Deploying an administrator's key gave that administrator personal full control of `administrators_authorized_keys` and `C:\ProgramData\ssh`. **Other administrators could no longer log in with a key**, and the access stays after the account leaves the Administrators group | Find and remove it with the [steps below](#check-for-leftover-access-of-administrators) |
| Up to 2.0.1 (v1: all) | When the key file was encoded in UTF-16, or another account could change it, the tool reported success although the key did not work | Deploy again. If the tool shows how to fix the file, follow that |
| Up to 2.0.0 (v1: all) | An SSH certificate was deployed as if it were a public key, and reported as a success. Such a line does not let you log in | Deploy the public key. You can delete lines whose key type ends in `-cert-v01@openssh.com` |
| Up to 1.9.4 | A crafted comment in a public key could run commands on the server (**security**) | Upgrade. If you deployed a key that someone else gave you, check that its comment had no quotes or commands |
| Up to 1.9.2 | Files that were already in a standard user's `.ssh`, such as `known_hosts`, `config` or private keys, became unreadable even for their owner | Deploy again. The contents are not lost |
| Up to 1.9.1 | The tool reported a key as already there, and did not add it, when its text appeared elsewhere, for example in the comment of another line | Deploy again |
| Up to 1.9.0 | After a failure while setting permissions, later runs reported success without repairing them | Deploy again |
| Up to 1.7.1 | With `Match Address` in `sshd_config`, the key could go to the file that sshd does not read | Deploy again |
| Up to 1.7.0 | Appending to a key file without a newline at the end joined the last key and the new one on one line, and neither worked | Open the key file and split that line in two |

See [CHANGELOG.md](CHANGELOG.md) for the details of each version.

### Check for leftover access of administrators

This also applies to servers with a single administrator. Run [this script](scripts/leftover-admin-access.ps1) on the server, in PowerShell opened as an administrator. It only reports what it finds and changes nothing.

```powershell
Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/kwrkb/ssh-pushkey/master/scripts/leftover-admin-access.ps1 -OutFile leftover-admin-access.ps1
powershell -ExecutionPolicy Bypass -File .\leftover-admin-access.ps1
```

To remove the access shown as `found`, add `-Remove`. The script asks before it removes each entry. It looks only for entries of the kind earlier versions left, and never touches `SYSTEM`, `Administrators` or `Authenticated Users`. If it shows access that was granted on purpose, answer `N` to keep it.

```powershell
powershell -ExecutionPolicy Bypass -File .\leftover-admin-access.ps1 -Remove
```

#### Without the script

1. Show the current permissions.

   ```powershell
   icacls "C:\ProgramData\ssh\administrators_authorized_keys"
   icacls "C:\ProgramData\ssh"
   ```

   You are affected if a personal account has `(F)`, like `SERVER\alice` here:

   ```
   C:\ProgramData\ssh SERVER\alice:(F)
                      BUILTIN\Administrators:(F)
                      NT AUTHORITY\SYSTEM:(F)
                      NT AUTHORITY\SYSTEM:(OI)(CI)(F)
                      BUILTIN\Administrators:(OI)(CI)(F)
                      NT AUTHORITY\Authenticated Users:(OI)(CI)(RX)
   ```

2. Remove only that account.

   ```powershell
   icacls "C:\ProgramData\ssh\administrators_authorized_keys" /remove:g "SERVER\alice"
   icacls "C:\ProgramData\ssh" /remove:g "SERVER\alice"
   ```

   **Do not remove `SYSTEM`, `Administrators` or `Authenticated Users`.** That would also remove the access sshd needs. Earlier versions also left the second pair of `SYSTEM` and `Administrators` lines, but those are harmless.

3. Repeat step 1 and check that the account is gone.

An entry shown as `S-1-5-21-…` belongs to a deleted account, and `icacls` cannot remove it. Use the Security tab in the properties of the file or folder.

Deploying again with the latest version also repairs the key file. While other administrators still have access, the tool changes nothing and lists them with the commands that remove it. Once that is done, **deploy once more** to remove your own access. The tool never touches `C:\ProgramData\ssh`, so clean that up by hand.

## Security

### Host key verification

`ssh` verifies the host key against your `known_hosts`, and asks you to confirm the fingerprint of an unknown host.

If the host key has changed since the last connection, `ssh` refuses to connect. When you know the change is legitimate, remove the old key with `ssh-keygen -R <host>` and run ssh-pushkey again.

Use `--insecure` to skip host key verification. **This is not recommended** as it makes the connection vulnerable to man-in-the-middle attacks, potentially exposing your password.

### ACL handling

ACL entries use well-known SIDs (`S-1-5-18` for SYSTEM, `S-1-5-32-544` for Administrators) instead of localized group names, ensuring correct behavior on non-English Windows installations and domain environments.

sshd does not accept your key from a file that is owned by, or can be changed by, any account other than you, `SYSTEM`, `Administrators` and `TrustedInstaller`. If the key file is in that state, the tool changes nothing, lists the accounts with the commands that fix it, and exits with an error. It does the same for a key file encoded in UTF-16, which sshd cannot read.

Versions up to 2.0.1 left personal access for the deploying administrator on the administrators key file and its directory. See [If you used an earlier version](#if-you-used-an-earlier-version) for the fix.

## Build

```bash
go build -ldflags "-X main.version=$(git describe --tags --abbrev=0)" -o ssh-pushkey
```

## Test

### Unit tests

```bash
go test ./...
```

### Integration tests

Integration tests connect to a real Windows OpenSSH server. They are gated behind the `integration` build tag and skipped when the required environment variables are not set.

**Setup:**

1. Copy the example env file and edit it:
   ```bash
   cp .env.integration.example .env.integration
   # Edit .env.integration with your host/user
   ```

2. Add your password (not stored in the file for security):
   ```bash
   read -rs SSH_TEST_PASSWORD && export SSH_TEST_PASSWORD
   ```

3. Run:
   ```bash
   source .env.integration && go test -tags=integration -count=1 -v ./...
   ```

   `-count=1` disables the test cache. Without it, re-running with the same source and environment prints a cached `ok` without connecting to the host, so changes on the Windows side (ACLs, `sshd_config`) are not re-checked. `make itest-admin` / `make itest-user` load the env file and pass `-count=1` for you.

**Environment variables:**

| Variable | Required | Description |
|----------|----------|-------------|
| `SSH_TEST_HOST` | Yes | Windows SSH server IP or hostname |
| `SSH_TEST_USER` | Yes | SSH username |
| `SSH_TEST_PASSWORD` | Yes | SSH password (use `read -rs` to set) |
| `SSH_TEST_EXPECT_KEYFILE` | Yes | Key file that sshd on the test host uses for this account: `admin` (`administrators_authorized_keys`) or `user` (`%USERPROFILE%\.ssh\authorized_keys`). The tests compare the tool's own decision against this value, so set it from the host's `sshd_config`, not from what the tool reports |
| `SSH_TEST_USER2` | No | Another administrator on the test host. When set, the tests check that this account can also log in with a key deployed to `administrators_authorized_keys` |
| `SSH_TEST_PORT` | No | SSH port (default: 22) |
| `SSH_TEST_PUBKEY` | No | Path to public key (default: `~/.ssh/id_ed25519.pub`) |

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release history.

## License

MIT
