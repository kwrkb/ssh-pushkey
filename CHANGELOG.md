# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [2.1.0] - 2027-01-02

If several administrators use one server, upgrade and deploy again: see the first item under Fixed.

### Added

- After deploying a key, or finding it already there, the tool prints an `ssh -v` command that checks whether the server accepts the key, and the lines to look for. Only those lines count, because a login can succeed with another key or a password. The command works in `cmd.exe`, PowerShell and bash, and keeps your `-p` and `-o` options, except those that choose the login key or the authentication method. Notes follow when something needs your attention, such as a key that came from ssh-agent, or an option that cannot be quoted the same way in all of these shells.

### Fixed

- Deploying a key to the shared `administrators_authorized_keys` no longer locks other administrators out of key login. The tool gave the deploying administrator personal full control of the file, and sshd ignores the file for everyone else when a single account other than the one logging in can write to it. Once two administrators had deployed a key, neither could log in with one. Only `SYSTEM` and `Administrators` now get access, as Microsoft documents, and the ACL of `C:\ProgramData\ssh` is no longer changed. All earlier versions are affected, including 1.9.5. **To repair a server,** deploy again with this version. If other administrators still have an entry, it changes nothing and lists them with the commands that remove them. Once those are gone, deploy once more: that run removes your own entry.
- The tool no longer reports success when sshd will not accept the key because of the permissions of an existing key file. If another account owns the file or can change it, the tool now changes nothing, lists the accounts with the commands that fix it, and exits with an error. This follows the stricter check in OpenSSH for Windows 10.4, whatever the version on the server. This also applies to keys that are already there and to `--dry-run`. Hosts that set `StrictModes no` get this error too, although sshd would accept the file there.
- The tool no longer appends to an `authorized_keys` file encoded in UTF-16, which `>` in Windows PowerShell 5.1 produces. sshd cannot read UTF-16, but the tool could: it reported keys in such a file as already there although they did not work, and added new keys in UTF-8, which left the file in two encodings. It now changes nothing, shows how to convert the file, and exits with an error. Files in UTF-8 with a BOM are still accepted, because sshd can read them.
- Paths and account names with characters outside the code page of the server, such as Japanese user names, are no longer garbled in the output.

## [2.0.1] - 2027-01-02

### Fixed

- `-i ~/.ssh/id_rsa.pub`, as shown in `--help`, now works in `cmd.exe` and Windows PowerShell 5.1. These shells pass `~` as is, and the tool failed with `cannot read public key file`. A leading `~/` (and `~\` on Windows) is now replaced with your home directory.
- SSH certificates are no longer deployed as if they were public keys. When `~/.ssh/id_*-cert.pub` was the newest matching file, or a certificate came first in ssh-agent, the tool wrote it to `authorized_keys` and reported success, but sshd does not accept such a line. Certificates are now skipped, and `-i` with a certificate is an error.
- `-i` now explains what is wrong when the file is a private key or is encoded in UTF-16, which `>` in Windows PowerShell 5.1 produces. UTF-8 files with a BOM are now accepted.
- Options after the host, such as `ssh-pushkey user@host -p 2222`, now give a one-line error that says to put them before the host, instead of the whole help text.
- `--help` now lists `-h`.

## [2.0.0] - 2027-01-02

ssh-pushkey now logs in with your own `ssh` command. Scoop moves to v2 on the next `scoop update ssh-pushkey`, so make sure that `ssh` is on your `PATH`. v1 gets fixes for security and serious bugs only, until January 2028 at the latest. The product code is the same as in v2.0.0-rc.1.

### Changed

- **Breaking:** connecting and logging in are now done by the OpenSSH client (`ssh`), which must be on your `PATH`. The built-in SSH client, which supported password authentication only, is gone. If you cannot install `ssh`, stay on v1.9.5.
- **Breaking:** when the host key has changed, `ssh` refuses to connect, and the tool no longer offers to update `known_hosts`. Remove the old key with `ssh-keygen -R <host>` once you know the change is legitimate.
- **Breaking:** without `user@` and without a `User` in `~/.ssh/config`, `ssh` uses your local user name. This used to be an error.
- **Breaking:** the Go module path is now `github.com/kwrkb/ssh-pushkey/v2`. Install from source with `go install github.com/kwrkb/ssh-pushkey/v2@latest`; the old path stays on v1.
- The whole deployment now runs as one script over one connection, instead of up to five in a row.
- The 3-minute limit for an unresponsive host now starts after login, so it does not run out while you type a password.
- The tool now exits with an error when the host returns neither a result nor an error. It used to print the output and report success.

### Added

- Servers that only accept public keys are now supported: log in with a key you already have, and add a new one. Everything `ssh` supports applies, including ssh-agent, FIDO2 keys, `ProxyJump`, `Match` and multi-factor prompts.
- `-o <option>` passes an option to `ssh`, for example `-o IdentityFile=~/.ssh/old`. It can be repeated.

## [1.9.6] - 2027-01-02

This is a maintenance release of v1 for environments without the `ssh` command. Everyone else should use v2, which has the same fix since 2.1.0.

### Fixed

- Deploying a key to the shared `administrators_authorized_keys` no longer locks other administrators out of key login. The tool gave the deploying administrator personal full control of the file, and sshd ignores the file for everyone else when a single account other than the one logging in can write to it. Once two administrators had deployed a key, neither could log in with one. Only `SYSTEM` and `Administrators` now get access, as Microsoft documents, and the ACL of `C:\ProgramData\ssh` is no longer changed. **To repair a server,** deploy again with this version. If other accounts still have an entry or own the file, it changes nothing, lists them with the commands that fix it, and exits with an error, also with `--dry-run`. Once those are gone, deploy once more: that run removes your own entry. Earlier versions also left the same entries on `C:\ProgramData\ssh`; the README explains how to remove them.

## [1.9.5] - 2027-01-02

### Security

- A public key comment can no longer run commands on the server. PowerShell treats the curly quotes U+2018, U+2019, U+201A and U+201B as string delimiters in the same way as `'`, but only `'` was escaped when the key was placed in the deployment script. Deploying a `.pub` file with a crafted comment, for example one received from someone else, ran the commands in that comment on the server as the login user. Previous versions are affected, including with `--dry-run`. If you cannot upgrade, check the comment of a key you did not create yourself before deploying it.

### Fixed

- Keys with a curly quote in the comment, such as `John’s laptop`, can now be deployed. They used to fail with a PowerShell parse error for the reason above.
- The tool no longer waits forever when the remote PowerShell does not respond. Each remote step now has a 3-minute limit. When it is exceeded, the tool closes the connection and stops with an error that says the state of the host is unknown, unless the result had already arrived. Running it again is safe: a key that is already there is not added twice.
- RSA keys of 3072 bits or more can now be deployed to hosts whose OpenSSH default shell is `cmd.exe`, which is the Windows default. The deployment script, including the key, used to be passed on the command line, and with such a key it exceeded the 8,191-character limit of `cmd.exe`, so the tool stopped with `The command line is too long.` without changing anything on the host. The script is now sent over standard input, and the command line has a short fixed length whatever the key size. Ed25519, ECDSA and RSA 2048 keys, and hosts whose default shell is PowerShell, were not affected.

## [1.9.4] - 2026-12-22

### Changed

- Raised the `go` directive in `go.mod` from 1.27.3 to 1.27.5. Building from source (`go install`) now requires Go 1.27.5 or later, and release binaries are built with it. Go 1.27.4 (2026-11-10) and 1.27.5 (2026-12-08) include security fixes in `net/http`, `encoding/json`, `mime` and `mime/multipart` and in the toolchain. This tool imports none of these packages, so `govulncheck ./...` reports no reachable vulnerabilities under either version. The bump keeps both release pipelines on the same Go: GitHub builds with the `go` directive, while GitLab's `golang:1.27` image already resolves to 1.27.5. Termux's `golang` package is at 1.27.5, so `go install` there keeps working after `pkg upgrade`.

## [1.9.3] - 2026-11-15

### Fixed

- Deploying a key for a standard user no longer makes the other files in `.ssh` unreadable. The tool removes inheritance from `.ssh` and grants SYSTEM, Administrators and the user full control, but those grants were not inheritable. When `.ssh` still inherited its ACL from the user profile (the usual state before the first deployment), every file already in it, such as `known_hosts`, `config` or a private key, lost all of its ACEs, and even its owner could no longer read it. The three grants on a standard user's `.ssh` are now inheritable, so existing files keep access for the same three principals. The administrators path (`C:\ProgramData\ssh`) is unchanged: it already carries inheritable ACEs from the OpenSSH installation, and making the grants inheritable there would spread the deploying administrator's ACE to the files there that inherit their ACL, such as `sshd_config`.

  To repair files that an earlier version left unreadable, run this version once more against the same host and user with the same key, without `--dry-run`. It reports `Key already exists in …, permissions re-applied`, and the inheritable grants on `.ssh` restore access to every file below it, including files in subdirectories. File contents are not changed. A private key created on the server by Windows `ssh-keygen` is not affected in the first place, because `ssh-keygen` gives it its own ACL. If you cannot run the tool, the affected user can do the same repair on the server in `cmd.exe`:

  ```
  icacls %USERPROFILE%\.ssh /grant *S-1-5-18:(OI)(CI)F /grant *S-1-5-32-544:(OI)(CI)F /grant %USERNAME%:(OI)(CI)F
  ```

  In PowerShell, quote each grant, for example `'*S-1-5-18:(OI)(CI)F'` and `"${env:USERNAME}:(OI)(CI)F"`. Unquoted, `$env:USERNAME:F` makes `icacls` fail with an invalid parameter error. Granting access file by file with `icacls <file> /grant <user>:F` also works, but it restores only the owner's access, not SYSTEM's or Administrators', and a subdirectory has to be granted before the files in it.

### Added

- `TestIntegration_ExistingFilesStayReadable` places a file next to the key file before deploying and checks that it can still be read afterwards. It only exercises the bug above when the account's `.ssh` does not exist yet or still inherits its ACL.

## [1.9.2] - 2026-11-14

### Added

- Integration tests now check that a deployed key actually works and that the key file was chosen correctly. `TestIntegration_KeyAuthAfterDeploy` generates a one-time ed25519 key in memory, confirms the host rejects it, deploys it, and then logs in again using only that key. Previously every integration test logged in with the password, and the tests that inspect the key file picked the file from the same decision they were meant to check, so a key written to a file sshd does not read still passed. The new required variable `SSH_TEST_EXPECT_KEYFILE` (`admin` or `user`) states which file sshd uses for the test account; Every integration test that reads or writes the key file now gets the target through a check against this value, and stops before touching the file when the tool's decision differs from it or the variable is not set. `make itest-*` also stops early when the variable is missing from the env file.

### Fixed

- Hosts registered in `known_hosts` with an RSA key no longer trigger a false `REMOTE HOST IDENTIFICATION HAS CHANGED` warning when the server has disabled SHA-1 (`ssh-rsa`) signatures and also offers another key type such as ECDSA. The key type `ssh-rsa` from `known_hosts` was passed unchanged as the only allowed host key algorithm, so negotiation failed; the retry without restrictions then picked the ECDSA key, which is not in `known_hosts`, and answering `no` aborted the connection. `ssh-rsa` is now expanded to `rsa-sha2-512`, `rsa-sha2-256` and `ssh-rsa` (RFC 8332 keeps the `ssh-rsa` key format for SHA-2 signatures). A real RSA host key change is still reported and must be confirmed.
- The duplicate check no longer treats a key as already present when its text only appears in the comment of another key's line, or inside a quoted option such as `command="..."`. Previously the tool reported `Key already exists` and did not add the key, so it could not be used to log in. Only the key position of each line is compared now: the first two fields, or the two fields right after the options (spaces inside quotes are skipped, as OpenSSH does). Keys after options such as `no-pty` or `command="echo a b"` are still detected as duplicates.

### Changed

- Release pipelines now run `govulncheck` before publishing. On GitHub it runs after the tests and before GoReleaser; on GitLab the `vulncheck` job also runs on `v*` tags, so `build` and `release` do not start when it fails. Pull requests and pushes to `master` are not affected. `govulncheck` is pinned to v1.9.0 in both pipelines.
- The integration test commands in both READMEs and in the header of `integration_test.go` now pass `-count=1`, so a repeated run connects to the host instead of printing a cached `ok`. The READMEs also mention `make itest-admin` / `make itest-user`.
- Integration tests that temporarily rewrite `authorized_keys` on the test host no longer risk losing the original keys. Previously they used one fixed backup name: a second run against the same account (or the shared `administrators_authorized_keys`) could delete and replace the first run's backup, and a run that found no backup deleted the key file. A run also deleted a backup left by an interrupted run. Now every integration test that changes the key file (including `TestIntegration_DeployKey` and `TestIntegration_ReapplyACLOnExistingKey`, which previously changed it with no backup) takes a lock file first, so runs against the same file cannot overlap. Each run uses its own backup name, a missing original file is recorded explicitly instead of being inferred, and files left by an interrupted run stop the test without changing anything. The backup is restored by writing its contents back into the key file instead of moving the backup over it, so the key file keeps the ACL it has when the test ends (the tests leave the three-SID ACL that `ssh-pushkey` sets) instead of taking the ACL of the backup copy. The original ACL itself is not recorded or restored. When the test host already had the key file, it ends a run with the same contents it had before, so `TestIntegration_DeployKey` no longer leaves the test key deployed.

## [1.9.1] - 2026-10-31

### Fixed

- IPv6 literal targets now connect. The connect address was built as `host:port` with plain string formatting, so `user@::1` (or `HostName ::1` in `~/.ssh/config`) became `::1:22` and failed before connecting with `too many colons in address`; the same string was used for the `known_hosts` lookup, which therefore could not separate the port either. The address is now built with `net.JoinHostPort` (`[::1]:22`), and `known_hosts` entries follow the OpenSSH form (`::1` on port 22, `[::1]:2222` otherwise). A bracketed target such as `user@[::1]` or `HostName [::1]`, which happened to work before, is unwrapped first so it keeps working.
- Re-running the tool now repairs permissions when the key is already present. Previously the remote script stopped as soon as it found the key (`Key already exists …, skipping`), before the `icacls` calls. If an earlier run had appended the key but failed to set the ACL, every later run reported success and left the inherited permissions in place, which can make sshd ignore `administrators_authorized_keys`. The key is still never appended twice and existing lines are left as they are, but the directory and key file ACLs are now applied on every run, and an ACL failure is reported as an error again. The message is now `Key already exists in …, permissions re-applied`. `--dry-run` still changes nothing. ACEs that someone added explicitly (other than SYSTEM, Administrators and the connecting user) are not removed, as before.

### Changed

- Raised the `go` directive in `go.mod` from 1.27.2 to 1.27.3. Building from source (`go install`) now requires Go 1.27.3 or later, and release binaries are built with it. Go 1.27.3 (2026-10-19) includes a security fix in `crypto/x509`. Termux's `golang` package is already at 1.27.3, so `go install` there keeps working after `pkg upgrade`; the `golang:1.27` image used by GitLab CI resolves to 1.27.3 as well. `govulncheck ./...` reports no reachable vulnerabilities.
- `make check` and GitHub Actions CI now compile the integration tests with `go test -tags=integration -run '^$' ./...` instead of `go build -tags=integration ./...`. `go build` skips `_test.go` files, so a compile error in `integration_test.go` went unnoticed; the new command compiles the tests without running any of them or contacting a Windows host. `make itest-*` also passes `-count=1` so integration results against a live host are never served from the test cache.

## [1.9.0] - 2026-10-18

### Changed

- Raised the `go` directive in `go.mod` from 1.26.0 to 1.27.2 and dropped the separate `toolchain go1.26.6` line. Building from source (`go install`) now requires Go 1.27.2 or later; older toolchains either download it automatically (`GOTOOLCHAIN=auto`) or stop with a version error instead of building against an unpatched standard library. Termux's `golang` package is at 1.27.2, so `go install` there keeps working after `pkg upgrade`. Release binaries are now built with Go 1.27.2. Go 1.26.6, the previously pinned toolchain, is affected by twelve standard-library advisories published since the last release (in `net/http`, `net/textproto`, `crypto/tls`, `html/template` and `os`); none were reachable from this tool's code.
- Updated dependencies: `golang.org/x/crypto` v0.57.0 → v0.58.0, `golang.org/x/term` v0.46.0 → v0.47.0. Routine bump to the current releases; no advisory applies to the previous versions. `govulncheck ./...` reports no reachable vulnerabilities.
- GitLab CI jobs now use the `golang:1.27` image to satisfy the new `go` directive.

## [1.8.3] - 2026-09-18

### Fixed

- Host key verification no longer prints a false `REMOTE HOST IDENTIFICATION HAS CHANGED!` warning when `~/.ssh/known_hosts` matches the target through a wildcard pattern (`192.168.1.*`, `*.example.com`, …). The host key algorithms offered during negotiation are taken from `known_hosts`, but that lookup compared host fields for exact equality only, so a pattern entry was treated as "host unknown" and no restriction was applied. Against a server offering several host key types — which Windows OpenSSH does (rsa, ecdsa, ed25519) — the client could then negotiate a type absent from `known_hosts`, and the verification callback, which *does* expand patterns, reported it as a changed host key. Host matching for this lookup now follows OpenSSH: `*` and `?` wildcards, comma-separated lists, `!` negation, and case-insensitive comparison. `@cert-authority` and `@revoked` lines are skipped, because the algorithm on a `@cert-authority` line belongs to the CA key rather than the host key. Removal of stale entries deliberately keeps matching on exact equality, so accepting a changed host key never deletes a pattern line covering other hosts.
- The "remote host is not Windows" check no longer aborts on unrelated output. Unix shell prefixes (`bash:`, `sh:`, …) were matched as substrings anywhere in the remote output, so text such as `ssh: …` or `Publish: …` — both of which contain `sh:` — made the tool exit with "remote host does not appear to be Windows". Those prefixes are now anchored to the start of a line, matching the convention already used for the result markers. A shell that names itself by absolute path (`/bin/sh: 1: powershell: not found`, as dash does) is recognised too: when a line starts with `/`, the text up to the first colon is reduced to its basename before comparison.

### Changed

- Updated dependencies: `golang.org/x/crypto` v0.55.0 → v0.57.0, `golang.org/x/term` v0.45.0 → v0.46.0. Versions up to v0.55.0 are affected by GO-2026-6354 and GO-2026-6355, two denial-of-service issues in `golang.org/x/crypto/ssh` channel handling that `govulncheck` reports as reachable from this tool's `ssh.Dial` call; both are fixed in v0.56.0. `govulncheck ./...` now reports no reachable vulnerabilities under both Go 1.27.1 and the pinned `toolchain go1.26.6`.

## [1.8.2] - 2026-08-15

### Changed

- Updated dependencies: `golang.org/x/crypto` v0.54.0 → v0.55.0.
- Added `toolchain go1.26.6` to `go.mod` so local and CI builds use Go 1.26.6, which fixes several standard-library vulnerabilities reported by `govulncheck` against 1.26.5 (`net/url`, `encoding/asn1`, `crypto/tls`, `net/http`, `encoding/xml`, `html/template`, `x/net/idna`). None were reachable from this tool's code. The `go 1.26.0` directive is unchanged, so `go install` on toolchains that cannot auto-download (e.g. Termux) keeps working.

## [1.8.1] - 2026-08-12

### Changed

- Windows distribution moved from WinGet to a [Scoop](https://scoop.sh/) bucket at [kwrkb/scoop-bucket](https://github.com/kwrkb/scoop-bucket). Install with `scoop bucket add kwrkb https://github.com/kwrkb/scoop-bucket` followed by `scoop install ssh-pushkey`. The WinGet manifest pull request opened for 1.8.0 was blocked by a Microsoft Defender false positive during `microsoft/winget-pkgs` validation. Because this tool connects over SSH, appends to `authorized_keys`, and rewrites ACLs with `icacls` — behaviour a heuristic scanner cannot distinguish from installing a backdoor — that block is likely to recur, which would make every release depend on an external review passing. A Scoop bucket is self-contained and cannot stall a release. WinGet is not published anymore.

## [1.8.0] - 2026-08-11

### Added

- WinGet distribution. Releases now generate a WinGet manifest and open a pull request against `microsoft/winget-pkgs`. Windows OpenSSH ships no `ssh-copy-id` at all, making it the one client platform with no alternative; WinGet is preinstalled on Windows 11 and, unlike a personal Scoop bucket or Homebrew tap, is searchable without adding a source first. The package installs as a portable, so the binary lands on `PATH` without an installer. **`winget install kwrkb.ssh-pushkey` does not work yet:** this release only opens the manifest pull request, and WinGet cannot find the package until Microsoft reviews and merges it. Until then, use the archives below or `go install`.

### Changed

- A successful run now prints the file the key was written to (e.g. `=> Key deployed to C:\ProgramData\ssh\administrators_authorized_keys`), and a skipped run prints where the key was already found. Previously only `--dry-run` reported the destination path, so a real run left it implicit.
- Documentation: installation now lists GitHub Releases first as the canonical distribution source, and describes GitLab Releases as a mirror. The artifact difference is stated explicitly: GitHub ships archives plus `checksums.txt` (GoReleaser), GitLab ships bare binaries without checksums.
- Documentation: the options table now documents `-n` / `--dry-run` and `--help`, which have shipped since 1.6.0 but were missing from both READMEs.

## [1.7.3] - 2026-08-11

### Changed

- Updated dependencies: `golang.org/x/crypto` v0.53.0 → v0.54.0, `golang.org/x/term` v0.44.0 → v0.45.0.

### Fixed

- Development only: `make itest-*` now resolves 1Password `op://` references in `.env.integration*` by delegating to `op run --env-file` instead of sourcing the file in the shell, which failed to parse those references. Falls back to the previous `source` behaviour when the file contains no `op://` reference.

## [1.7.2] - 2026-06-21

### Fixed

- Host-key-dependent `Match` rules (e.g. `Match Address`) are now evaluated against the real client address. The `sshd -T -C` connection spec (`host`/`addr`/`laddr`/`lport`) is derived from `SSH_CONNECTION` instead of the previously hard-coded `localhost`/`127.0.0.1`, so the tool reads the effective `AuthorizedKeysFile` for the actual source address when choosing where to deploy the key. Verified end-to-end on a non-loopback client (see `docs/match-address-verification.md`).

## [1.7.1] - 2026-06-21

### Changed

- GitHub releases are now produced by [GoReleaser](https://goreleaser.com/). Each platform ships as an archive (`ssh-pushkey_<os>_<arch>.tar.gz`, `.zip` on Windows) alongside a `checksums.txt`, instead of bare binaries. Release notes still come from `CHANGELOG.md`. GitHub is the canonical distribution source; GitLab releases are unchanged.

### Fixed

- Appending a key to an existing `authorized_keys` / `administrators_authorized_keys` that does **not** end in a newline no longer concatenates the new key onto the last existing line (which corrupted both keys and broke authentication). The deploy script now checks the file's final byte and inserts a separating newline when needed, matching `ssh-copy-id`'s behavior. Files this tool wrote were already safe; the bug affected files created manually or by other tools (common for `administrators_authorized_keys`).
- Adding a new host entry to `known_hosts` (TOFU first-connect) applies the same trailing-newline guard, so a `known_hosts` file that does not end in a newline no longer has its last entry corrupted by the appended line.

## [1.7.0] - 2026-06-20

### Changed

- Duplicate-key detection now compares only the key blob (type + base64), ignoring the comment field. A key that is already present under a different comment is now correctly recognized as a duplicate and skipped, instead of being appended again.
- Module path moved to `github.com/kwrkb/ssh-pushkey` to match the primary repository. Install with `go install github.com/kwrkb/ssh-pushkey@latest` (the old `gitlab.com/...` path is no longer used). Binary downloads are unaffected.

### Fixed

- `known_hosts` updates (host-key replacement) are now written atomically via a temp file in the same directory followed by `rename`, the same approach OpenSSH itself uses. This prevents corruption from a partial write or concurrent access; readers always see either the complete old or the complete new file.

## [1.6.0] - 2026-06-20

### Added

- `-n` / `--dry-run` flag: preview the deployment target and whether the key already exists, without writing the key or changing ACLs (`ssh-copy-id -n` compatible). Still connects and prompts for the password, since the target is resolved on the remote host.
- Resolve `~/.ssh/config` for the target: a `<host>` may now be a `Host` alias, with `HostName`, `User` and `Port` resolved from the matching block. Resolution applies to any matching `Host` pattern (including `Host *`), not just explicit aliases, so a plain `user@host` also picks up matching config values. Precedence is CLI (`user@`, `-p`) > ssh_config > built-in default. `known_hosts` is keyed on the resolved `HostName`. `ProxyJump`, `HostKeyAlias`, `Match` and `IdentityFile` are not honored (`-i` is the public key to deploy, unrelated to `IdentityFile`); a missing or unparseable config is ignored gracefully.

### Changed

- Connection now times out after 30 seconds at the TCP dial stage, preventing indefinite hangs against unreachable hosts.
- ACL failures now propagate the underlying `icacls` error message (e.g. "Access is denied.") instead of a generic "failed to set ACL".

## [1.5.1] - 2026-06-04

### Security

- Upgraded `golang.org/x/crypto` v0.48.0 → v0.52.0 to resolve 7 reachable vulnerabilities (GO-2026-5013, GO-2026-5015, GO-2026-5017, GO-2026-5018, GO-2026-5019, GO-2026-5020, GO-2026-5021), including an authentication bypass in `knownhosts` (GO-2026-5021)

## [1.5.0] - 2026-06-04

### Added

- Explicit error when connecting to a non-Windows host; ssh-pushkey targets Windows OpenSSH servers
- Improved `--help` output: self-description line, `<required>`/`[optional]` notation, Arguments section with example, auto-discover fallback details for `-i`, and Examples section
- `-h` shorthand as alias for `--help` (stdout + exit 0)

### Changed

- Resolve the effective `AuthorizedKeysFile` via `sshd -T -C` (Match-aware) before falling back to textual `sshd_config` parsing, so admin-key detection handles configurations beyond a literal `Match Group administrators` block

## [1.4.1] - 2026-04-29

### Security

- Reject `.pub` files containing multiple non-empty lines and validate format with `ssh.ParseAuthorizedKey` (prevents malformed or unintended keys from landing in `authorized_keys`)
- Apply the same validation to keys returned by `ssh-add -L` so the agent path cannot bypass the gate
- Narrow `dialSSH` retry to host-key algorithm negotiation failures only; authentication failures no longer trigger a second password attempt (avoids server-side lockout and audit-log noise)

## [1.4.0] - 2026-03-10

### Added

- Auto-discover default public key when `-i` is not specified (ssh-copy-id compatible)
  - Try ssh-agent (`ssh-add -L`) first, use the first key if available
  - Fall back to newest `~/.ssh/id_*.pub` file by modification time
  - Support FIDO/U2F security key types (`sk-ssh-ed25519`, `sk-ecdsa-sha2-nistp256`)
- Display key source in output: file path or `(ssh-agent)`
- Unit tests for `parseSshAddOutput` and `findNewestPubKeyIn`

### Changed

- Replaced fixed `id_ed25519.pub` default with unified `resolveKey()` function

## [1.3.0] - 2026-03-10

### Added

- Interactive `yes/no` prompt to update `~/.ssh/known_hosts` when the remote host key has changed; approved entries are automatically appended
- Support hashed known_hosts entries (`HashKnownHosts yes`) with HMAC-SHA1 verification
- New TOFU entries preserve hashed format when existing known_hosts contains hashed entries
- Host key replacement preserves hashed format consistently across all code paths
- Unit tests for `matchHashedHost` and `hostMatchesAddr` helpers

### Changed

- Constrain `HostKeyAlgorithms` to algorithms already present in `known_hosts`; retry without the constraint when host-key algorithm negotiation fails, supporting key rotation without manual `known_hosts` edits

### Fixed

- Rewrite multi-alias `known_hosts` lines via field reconstruction instead of `strings.Replace`, eliminating false matches on Base64 content; remaining aliases are preserved when a single host entry is removed

## [1.1.2] - 2026-03-10

### Fixed

- Lower go directive to 1.26.0 for Termux compatibility (`go install` failed with Go 1.26.0)

## [1.1.1] - 2026-03-10

### Security

- Add host key verification using `~/.ssh/known_hosts` with TOFU (Trust on First Use) as default
- Add `--insecure` flag to explicitly opt-in to skip host key verification
- Replace English-named ACL principals (`SYSTEM`, `Administrators`) with well-known SIDs (`S-1-5-18`, `S-1-5-32-544`) for non-English Windows and domain environments
- Resolve user ACL entry via SID instead of `${env:USERNAME}` for domain account compatibility

### Fixed

- Admin key file detection now parses `AuthorizedKeysFile` inside `Match Group administrators` block instead of only checking block existence
- sshd_config parser now handles case-insensitive keywords and trailing comments
- TOFU prompt uses buffered line reading instead of raw terminal mode (backspace now works)

## [1.1.0] - 2026-03-10

### Added

- GitLab CI for running tests on merge requests
- GitHub Actions for automated cross-platform binary releases on tag push
- Integration tests with `//go:build integration` tag
- English README (`README.md`) with Japanese version as `README_ja.md`

### Changed

- All user-facing messages translated from Japanese to English (i18n)
- ACL ACEs unified to always grant `SYSTEM:(F)`, `Administrators:(F)`, `${env:USERNAME}:(F)` regardless of admin status

### Fixed

- Windows OpenSSH ACL compliance: apply ACL to both `.ssh` directory and key file
- Distinguish directory vs file errors on ACL failure
- Remove unreachable branch in ACL logic
- CLIXML output contamination breaking Admin/sshd_config detection (`strings.Contains` instead of exact match)
- `Select-String -SimpleMatch` with `[regex]::Escape()` causing duplicate key registration

## [1.0.0] - 2026-03-09

### Added

- Initial release
- SSH public key deployment for Windows OpenSSH servers (`ssh-copy-id` alternative)
- Password authentication support
- Administrators group detection with `administrators_authorized_keys` branching
- BOM-less UTF-8 key file writing
- Duplicate key detection
- PowerShell remote execution via `-EncodedCommand` (UTF-16LE Base64)

[Unreleased]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v2.0.1...HEAD
[2.1.0]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v2.0.1...v2.1.0
[2.0.1]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v2.0.0...v2.0.1
[2.0.0]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.9.5...v2.0.0
[1.9.6]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.9.5...v1.9.6
[1.9.5]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.9.4...v1.9.5
[1.9.4]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.9.3...v1.9.4
[1.9.3]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.9.2...v1.9.3
[1.9.2]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.9.1...v1.9.2
[1.9.1]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.9.0...v1.9.1
[1.9.0]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.8.3...v1.9.0
[1.8.3]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.8.2...v1.8.3
[1.8.2]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.8.1...v1.8.2
[1.8.1]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.8.0...v1.8.1
[1.8.0]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.7.3...v1.8.0
[1.7.3]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.7.2...v1.7.3
[1.7.2]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.7.1...v1.7.2
[1.7.1]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.7.0...v1.7.1
[1.7.0]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.6.0...v1.7.0
[1.6.0]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.5.1...v1.6.0
[1.5.1]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.5.0...v1.5.1
[1.5.0]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.4.1...v1.5.0
[1.4.1]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.4.0...v1.4.1
[1.4.0]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.3.0...v1.4.0
[1.1.2]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.1.1...v1.1.2
[1.1.1]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.1.0...v1.1.1
[1.1.0]: https://gitlab.com/kwrkb/ssh-pushkey/-/compare/v1.0.0...v1.1.0
[1.0.0]: https://gitlab.com/kwrkb/ssh-pushkey/-/tags/v1.0.0
