# ssh-pushkey

[日本語](README_ja.md)

An `ssh-copy-id` alternative for Windows OpenSSH servers.

Connects via password authentication and automatically deploys your public key. Handles all Windows-specific pitfalls (BOM, Admin branching, ACL). Sets proper ACL on both the `.ssh` directory and key file using well-known SIDs for cross-locale compatibility.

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
go install github.com/kwrkb/ssh-pushkey@latest
```

[GitLab Releases](https://gitlab.com/kwrkb/ssh-pushkey/-/releases) is a mirror. It publishes the same set of platform builds, but as bare binaries with no checksums file — prefer GitHub unless you specifically need the GitLab mirror.

## Usage

```bash
ssh-pushkey user@host
```

Enter your password and the rest is fully automated.

### SSH config (`~/.ssh/config`)

The `<host>` argument may be a `Host` alias from `~/.ssh/config`. `HostName`,
`User` and `Port` are resolved from the matching block:

```bash
ssh-pushkey myserver        # resolves User/HostName/Port from ~/.ssh/config
```

Precedence is **CLI > ssh_config > built-in default**: an explicit `user@` or
`-p` always wins over the config. `known_hosts` is keyed on the resolved
`HostName` (OpenSSH default behavior).

Not honored: `ProxyJump`, `HostKeyAlias`, `Match`, and `IdentityFile`. Note that
`-i` is the **public key to deploy**, which is unrelated to `IdentityFile`
(ssh-pushkey authenticates with a password). A missing or unparseable config is
ignored gracefully.

### Default key discovery

When `-i` is not specified, ssh-pushkey discovers one public key automatically (unlike `ssh-copy-id`, which installs every key in the agent):

1. **ssh-agent** — runs `ssh-add -L`; uses the first key if available
2. **File fallback** — globs `~/.ssh/id_*.pub` and picks the newest by modification time
3. If neither source provides a key, exits with an error

Supported key types include `ed25519`, `rsa`, `ecdsa`, and FIDO/U2F (`sk-ssh-ed25519`, `sk-ecdsa-sha2-nistp256`).

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `-i` | *(auto-discover)* | Path to the public key file |
| `-p` | `22` | SSH port number (or `Port` from `~/.ssh/config`) |
| `-n`, `--dry-run` | `false` | Preview the deployment target without writing the key |
| `--insecure` | `false` | Skip host key verification (not recommended) |
| `--help` | - | Show help |
| `--version` | - | Show version |

`--dry-run` reports which file the key *would* go to and whether it is already
present, without writing anything or touching ACLs (like `ssh-copy-id -n`). It
still connects and prompts for the password, because the target is resolved on
the remote host. On a real run the destination path is printed too, so you can
confirm after the fact which file was written.

### Examples

```bash
# Auto-discover key and deploy
ssh-pushkey admin@192.168.1.10

# Specify key and port
ssh-pushkey -i ~/.ssh/id_rsa.pub -p 2222 user@server

# Use a ~/.ssh/config Host alias
ssh-pushkey myserver
```

## What it does

1. Connects via SSH with password authentication
2. Detects whether the user is in the Administrators group
3. Checks if `administrators_authorized_keys` is enabled in `sshd_config`
4. Writes the public key in BOM-less UTF-8 to the appropriate file
5. Sets ACL via `icacls` using well-known SIDs: `SYSTEM`, `Administrators` and the current user on your `.ssh` directory and key file, or only `SYSTEM` and `Administrators` on `administrators_authorized_keys`

| User type | Key destination |
|-----------|-----------------|
| Admin (`administrators_authorized_keys` enabled) | `C:\ProgramData\ssh\administrators_authorized_keys` |
| Admin (disabled) / Regular user | `~\.ssh\authorized_keys` |

## Security

### Host key verification

By default, ssh-pushkey verifies the remote host's key against `~/.ssh/known_hosts`, the same as OpenSSH. On first connection to an unknown host, you'll be prompted to verify the fingerprint (Trust on First Use). Accepted keys are automatically added to your `known_hosts` file.

If the host key has changed since a previous connection, you'll be prompted to confirm the update. This handles legitimate key rotations while still alerting you to potential MITM attacks.

Hashed `known_hosts` entries (`HashKnownHosts yes`) are fully supported — both matching and writing preserve the hashed format.

Use `--insecure` to skip host key verification. **This is not recommended** as it makes the connection vulnerable to man-in-the-middle attacks, potentially exposing your password.

### ACL handling

ACL entries use well-known SIDs (`S-1-5-18` for SYSTEM, `S-1-5-32-544` for Administrators) instead of localized group names, ensuring correct behavior on non-English Windows installations and domain environments.

**Several administrators on one server:** versions up to 1.9.5 gave each administrator who deployed a key personal write access to the shared `administrators_authorized_keys`, which locks the *other* administrators out of key login. Deploy again with this version. If other administrators still have an entry, it changes nothing and lists them with the commands that remove them. Once those are gone, **deploy once more**: that run removes your own entry. Those versions also left the same entries on `C:\ProgramData\ssh`. They do not block logins, but the account keeps full control of that directory, which holds `sshd_config` and the host keys, even after it leaves the Administrators group. The tool leaves that directory alone, so remove the entries yourself: run `icacls "C:\ProgramData\ssh" /remove:g "<DOMAIN or PC name>\<user>"` as an administrator. `icacls` cannot remove the entry of a deleted account; use the Security tab in the folder's properties for that.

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
| `SSH_TEST_PORT` | No | SSH port (default: 22) |
| `SSH_TEST_PUBKEY` | No | Path to public key (default: `~/.ssh/id_ed25519.pub`) |

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release history.

## License

MIT
