package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestBuildDeployScript_Content(t *testing.T) {
	pubKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample user@host"
	script := buildDeployScript(pubKey, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample", false)

	checks := []struct {
		name    string
		contain string
	}{
		{"admin key path", `C:\ProgramData\ssh\administrators_authorized_keys`},
		{"admin ssh dir", `$sshDir = 'C:\ProgramData\ssh'`},
		{"user key path", `$keyFile = Join-Path $env:USERPROFILE '.ssh\authorized_keys'`},
		{"user ssh dir", `$sshDir = Join-Path $env:USERPROFILE '.ssh'`},
		{"public key present", pubKey},
		{"BOM-less UTF8", "New-Object System.Text.UTF8Encoding $false"},
		{"AppendAllText", "[System.IO.File]::AppendAllText"},
		{"icacls SYSTEM SID", "*S-1-5-18:(F)"},
		{"icacls Administrators SID", "*S-1-5-32-544:(F)"},
		{"icacls user SID", "*${userSid}:(F)"},
		{"user SID lookup", "WindowsIdentity]::GetCurrent()).User.Value"},
		{"duplicate check by blob", "-ceq $keyBlob"},
		{"key blob assigned", "$keyBlob = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample'"},
		{"inheritance remove keyFile", "icacls $keyFile /inheritance:r"},
		{"inheritance remove sshDir", "icacls $sshDir /inheritance:r"},
		{"LASTEXITCODE check", "LASTEXITCODE"},
	}

	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(script, c.contain) {
				t.Errorf("script should contain %q\n\nscript:\n%s", c.contain, script)
			}
		})
	}
}

func TestBuildDeployScript_AclValidation(t *testing.T) {
	pubKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample user@host"

	script := buildDeployScript(pubKey, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample", false)
	if !strings.Contains(script, "ACL_SET_FAILED_DIR") || !strings.Contains(script, "ACL_SET_FAILED_FILE") {
		t.Errorf("script should contain ACL_SET_FAILED_DIR and ACL_SET_FAILED_FILE markers\n\nscript:\n%s", script)
	}
}

// 一般ユーザー側の .ssh には継承できる ACE を付け、既存ファイルの ACE が継承を外した時点で
// 空にならないようにする。管理者側は、共有の鍵ファイルに SYSTEM と Administrators だけを許可し、
// C:\ProgramData\ssh の ACL は変えない。個人の ACE を付けると、他の管理者が鍵でログインできなくなる。
func TestBuildDeployScript_ACLPerTarget(t *testing.T) {
	script := buildDeployScript("ssh-ed25519 AAAA user@host", "ssh-ed25519 AAAA", false)
	acl := script[strings.Index(script, "$ErrorActionPreference = 'Continue'"):]
	admin, user, ok := strings.Cut(acl, "\n} else {\n")
	if !ok {
		t.Fatalf("ACL section must branch on the target\n\nscript:\n%s", script)
	}
	for _, want := range []string{
		`& icacls $keyFile /inheritance:r /grant '*S-1-5-18:(F)' /grant '*S-1-5-32-544:(F)' 2>&1`,
		`& icacls $keyFile /remove:g "*${userSid}" 2>&1`,
		`& icacls $keyFile /setowner '*S-1-5-32-544' 2>&1`,
	} {
		if !strings.Contains(admin, want) {
			t.Errorf("administrators branch should contain %q\n\nbranch:\n%s", want, admin)
		}
	}
	for _, banned := range []string{"$sshDir", "${userSid}:"} {
		if strings.Contains(admin, banned) {
			t.Errorf("administrators branch must not contain %q\n\nbranch:\n%s", banned, admin)
		}
	}
	for _, want := range []string{
		`& icacls $sshDir /inheritance:r /grant '*S-1-5-18:(OI)(CI)(F)' /grant '*S-1-5-32-544:(OI)(CI)(F)' /grant "*${userSid}:(OI)(CI)(F)" 2>&1`,
		`& icacls $keyFile /inheritance:r /grant '*S-1-5-18:(F)' /grant '*S-1-5-32-544:(F)' /grant "*${userSid}:(F)" 2>&1`,
	} {
		if !strings.Contains(user, want) {
			t.Errorf("user branch should contain %q\n\nbranch:\n%s", want, user)
		}
	}
}

// 鍵ファイルの検査は、重複判定と dry-run の分岐より前にあること。登録済みの鍵でも dry-run でも知らせるため。
func TestBuildDeployScript_ChecksKeyFileFirst(t *testing.T) {
	script := buildDeployScript("ssh-ed25519 AAAA test", "ssh-ed25519 AAAA", true)
	check := strings.Index(script, `Write-Marker "KEYFILE_REJECTED:$keyFile"`)
	if check < 0 || check > strings.Index(script, "$exists = $false") || check > strings.Index(script, "if ($dryRun) {") {
		t.Errorf("the key file check must come before the duplicate check and the dry-run block\n\nscript:\n%s", script)
	}
}

// TestWriteMarker は、コードページに無い文字が化けず、Write-Output の行とも混ざらないことを確かめる。
func TestWriteMarker(t *testing.T) {
	const path = `C:\Users\佐々木 é\.ssh`
	out, err := runLocalPowerShell(t, writeMarkerFunction+"Write-Output 'A:1'\nWrite-Marker 'PATH:"+path+"'\nWrite-Output 'B:2'\n")
	if err != nil {
		t.Fatalf("PowerShell failed: %v\noutput:\n%s", err, out)
	}
	if got := markerValue(out, "PATH:"); got != path || !hasMarkerLine(out, "A:1") || !hasMarkerLine(out, "B:2") {
		t.Errorf("path = %q, want %q\noutput:\n%s", got, path, out)
	}
}

// TestKeyFileProblems は、所有者と ACE の判定を実際の PowerShell で動かして確かめる。
func TestKeyFileProblems(t *testing.T) {
	const system, admins, self, other, other2 = "S-1-5-18", "S-1-5-32-544", "S-1-5-21-1-1001", "S-1-5-21-1-1002", "S-1-5-21-1-1003"
	const full, readExec, write, appendOnly = "2032127", "1179817", "1048854", "4"
	tests := []struct {
		name, owner string
		aces        []string
		want        string
	}{
		{"clean", admins, []string{system + "|" + full, admins + "|" + full, self + "|" + full}, ""},
		{"owned by the user", self, nil, ""},
		{"other owner", other, []string{system + "|" + full}, "KEYFILE_OWNER:" + other},
		{"other can write", admins, []string{other + "|" + write}, "KEYFILE_WRITER:" + other},
		{"other can append", admins, []string{other + "|" + appendOnly}, "KEYFILE_WRITER:" + other},
		{"other can only read", admins, []string{other + "|" + readExec}, ""},
		{"other can delete", admins, []string{other + "|65536"}, "KEYFILE_WRITER:" + other},
		{"other can change permissions", admins, []string{other + "|262144"}, "KEYFILE_WRITER:" + other},
		{"other can take ownership", admins, []string{other + "|524288"}, "KEYFILE_WRITER:" + other},
		{"generic rights are negative numbers", admins, []string{other + "|-2147483648"}, ""},
		{"same account twice", admins, []string{other + "|" + write, other + "|" + full}, "KEYFILE_WRITER:" + other},
		{"owner and two accounts", other, []string{other + "|" + full, self + "|" + full, other2 + "|" + full},
			"KEYFILE_OWNER:" + other + " KEYFILE_WRITER:" + other + " KEYFILE_WRITER:" + other2},
	}
	var sb strings.Builder
	sb.WriteString("$ErrorActionPreference = 'Stop'\n" + keyFileCheckFunctions)
	for i, tt := range tests {
		aces := "@()"
		if len(tt.aces) > 0 {
			aces = "@('" + strings.Join(tt.aces, "', '") + "')"
		}
		fmt.Fprintf(&sb, "Write-Output ('CASE%d:[' + (@(Get-KeyFileProblems '%s' %s @('%s', '%s', '%s')) -join ' ') + ']')\n",
			i, tt.owner, aces, system, admins, self)
	}
	out, err := runLocalPowerShell(t, sb.String())
	if err != nil {
		t.Fatalf("PowerShell failed: %v\noutput:\n%s", err, out)
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := markerValue(out, fmt.Sprintf("CASE%d:", i)); got != "["+tt.want+"]" {
				t.Errorf("got %s, want [%s]", got, tt.want)
			}
		})
	}
}

func TestKeyFileEncodingProblem(t *testing.T) {
	tests := []struct{ name, bytes, want string }{
		{"UTF-16LE", "0xFF,0xFE,0x73,0x00", "KEYFILE_ENCODING:UTF-16LE"},
		{"UTF-16BE", "0xFE,0xFF,0x00,0x73", "KEYFILE_ENCODING:UTF-16BE"},
		{"only the BOM", "0xFF,0xFE", "KEYFILE_ENCODING:UTF-16LE"},
		{"UTF-8 with BOM", "0xEF,0xBB,0xBF,0x73", ""},
		{"UTF-8", "0x73,0x73,0x68", ""},
		{"one byte", "0xFF", ""},
		{"empty", "", ""},
	}
	var sb strings.Builder
	sb.WriteString("$ErrorActionPreference = 'Stop'\n" + keyFileCheckFunctions)
	for i, tt := range tests {
		fmt.Fprintf(&sb, "Write-Output ('CASE%d:[' + (@(Get-KeyFileEncodingProblem ([byte[]]@(%s))) -join ' ') + ']')\n", i, tt.bytes)
	}
	out, err := runLocalPowerShell(t, sb.String())
	if err != nil {
		t.Fatalf("PowerShell failed: %v\noutput:\n%s", err, out)
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := markerValue(out, fmt.Sprintf("CASE%d:", i)); got != "["+tt.want+"]" {
				t.Errorf("got %s, want [%s]", got, tt.want)
			}
		})
	}
}

func TestKeyFileRejectedError(t *testing.T) {
	const noise = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"></Objs>\r\n"
	admin := keyFileRejectedError(noise + "KEYFILE_OWNER:S-1-5-21-9|\r\nKEYFILE_WRITER:S-1-5-21-2|PC\\bob\r\n" +
		`KEYFILE_REJECTED:C:\ProgramData\ssh\administrators_authorized_keys` + "\r\n").Error()
	for _, want := range []string{
		"Nothing was changed",
		"unknown account (S-1-5-21-9) owns the file",
		`icacls "C:\ProgramData\ssh\administrators_authorized_keys" /setowner "*S-1-5-32-544"`,
		`PC\bob (S-1-5-21-2) can change the file. As an administrator, run:`,
		`icacls "C:\ProgramData\ssh\administrators_authorized_keys" /remove:g "*S-1-5-21-2"`,
		"2.0.1 and earlier",
		"it removes your own entry",
	} {
		if !strings.Contains(admin, want) {
			t.Errorf("message should contain %q, got:\n%s", want, admin)
		}
	}
	// 削除されたアカウントの SID には icacls が効かない。
	deleted := keyFileRejectedError("KEYFILE_WRITER:S-1-5-21-9|\r\n" + `KEYFILE_REJECTED:C:\Users\O'Neil\.ssh\authorized_keys`).Error()
	if want := `$f = 'C:\Users\O''Neil\.ssh\authorized_keys'; $a = Get-Acl -LiteralPath $f; $a.PurgeAccessRules([Security.Principal.SecurityIdentifier]'S-1-5-21-9');`; !strings.Contains(deleted, want) || strings.Contains(deleted, "icacls") {
		t.Errorf("message should use PowerShell for an unknown account, got:\n%s", deleted)
	}

	user := keyFileRejectedError("KEYFILE_WRITER:S-1-5-21-2|PC\\bob\r\n" + `KEYFILE_REJECTED:C:\Users\a\.ssh\authorized_keys`).Error()
	if strings.Contains(user, "2.0.1 and earlier") {
		t.Errorf("earlier versions did not cause this for a user's own file, got:\n%s", user)
	}

	encoding := keyFileRejectedError("KEYFILE_ENCODING:UTF-16LE|\r\n" + `KEYFILE_REJECTED:C:\Users\O'Neil\.ssh\authorized_keys`).Error()
	for _, want := range []string{"encoded in UTF-16LE,", "yyyyMMddHHmmss).bak\" -ErrorAction Stop;", `$f = 'C:\Users\O''Neil\.ssh\authorized_keys';`} {
		if !strings.Contains(encoding, want) {
			t.Errorf("message should contain %q, got:\n%s", want, encoding)
		}
	}
	if strings.Contains(encoding, "account") {
		t.Errorf("an encoding problem is not about accounts, got:\n%s", encoding)
	}
}

func TestBuildDeployScript_EscapesSingleQuotes(t *testing.T) {
	pubKey := "ssh-ed25519 AAAAC3 it's a test"
	script := buildDeployScript(pubKey, "ssh-ed25519 AAAAC3", false)

	if !strings.Contains(script, "it''s a test") {
		t.Errorf("single quotes should be escaped with double single quotes\n\nscript:\n%s", script)
	}
}

// PowerShell は曲がった引用符も単一引用符として扱う。1 種類でも漏れると、鍵のコメントで文字列が
// 終わり、続きがサーバー上でコマンドとして動く。
func TestBuildDeployScript_EscapesAllPowerShellSingleQuotes(t *testing.T) {
	for _, q := range []string{"'", "\u2018", "\u2019", "\u201a", "\u201b"} {
		t.Run(fmt.Sprintf("%U", []rune(q)[0]), func(t *testing.T) {
			pubKey := "ssh-ed25519 AAAA x" + q + "; Write-Output INJECTED; " + q
			script := buildDeployScript(pubKey, "ssh-ed25519 AAAA", false)
			want := "$pubKey = 'ssh-ed25519 AAAA x" + q + q + "; Write-Output INJECTED; " + q + q + "'\n"
			if !strings.Contains(script, want) {
				t.Errorf("quote %q must be doubled inside the single-quoted string", q)
			}
		})
	}
}

func TestBuildDeployScript_ErrorActionPreference(t *testing.T) {
	script := buildDeployScript("ssh-ed25519 AAAA test", "ssh-ed25519 AAAA", false)

	if !strings.Contains(script, "$ErrorActionPreference = 'Stop'") {
		t.Error("script should set ErrorActionPreference to Stop")
	}
}

func TestBuildDeployScript_NoHardcodedPrincipalNames(t *testing.T) {
	script := buildDeployScript("ssh-ed25519 AAAA test", "ssh-ed25519 AAAA", false)

	// 名前ベースのプリンシパルがicaclsコマンドに含まれないことを確認
	// （SIDベースの *S-1-5-18 等を使用すべき）
	lines := strings.Split(script, "\n")
	for _, line := range lines {
		if !strings.Contains(line, "icacls") {
			continue
		}
		if strings.Contains(line, "'SYSTEM:(F)'") {
			t.Errorf("icacls should use SID (*S-1-5-18) instead of name 'SYSTEM'\nline: %s", line)
		}
		if strings.Contains(line, "'Administrators:(F)'") {
			t.Errorf("icacls should use SID (*S-1-5-32-544) instead of name 'Administrators'\nline: %s", line)
		}
	}
}

func TestBuildDeployScript_DryRun(t *testing.T) {
	pubKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample user@host"
	script := buildDeployScript(pubKey, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample", true)

	// dry-run で出力されるべきもの
	for _, want := range []string{
		"$dryRun = $true",
		"DRY_RUN_TARGET:",
		"DRY_RUN_DUP:",
		"-ceq $keyBlob", // 重複チェックは実行する
	} {
		if !strings.Contains(script, want) {
			t.Errorf("dry-run script should contain %q\n\nscript:\n%s", want, script)
		}
	}

	// 単一スクリプト方式のため書き込み文はテキストとしては存在するが、
	// dry-run の `exit 0` ガードがそれらより前にあり実行時に到達不能であることを保証する。
	dryRunExit := strings.Index(script, "exit 0\n}")
	if dryRunExit < 0 {
		t.Fatalf("dry-run guard with exit 0 not found\n\nscript:\n%s", script)
	}
	for _, sideEffect := range []string{
		"[System.IO.File]::AppendAllText",
		"icacls",
		"New-Item",
	} {
		if idx := strings.Index(script, sideEffect); idx >= 0 && idx < dryRunExit {
			t.Errorf("side effect %q appears before dry-run exit guard (would run in dry-run)\n\nscript:\n%s", sideEffect, script)
		}
	}
}

func TestBuildDeployScript_NewlineGuardBeforeAppend(t *testing.T) {
	script := buildDeployScript("ssh-ed25519 AAAA test", "ssh-ed25519 AAAA", false)

	// 末尾改行ガード（ReadAllBytes で最終バイトを検査）が追記より前にあること
	guardIdx := strings.Index(script, "$existing = [System.IO.File]::ReadAllBytes($keyFile)")
	appendIdx := strings.Index(script, "[System.IO.File]::AppendAllText")
	if guardIdx < 0 {
		t.Fatalf("script should contain trailing-newline guard\n\nscript:\n%s", script)
	}
	if appendIdx < 0 {
		t.Fatalf("script should contain AppendAllText\n\nscript:\n%s", script)
	}
	if guardIdx > appendIdx {
		t.Errorf("newline guard must precede AppendAllText\n\nscript:\n%s", script)
	}

	// 補った改行 $nl を鍵本体の前に連結して追記すること
	if !strings.Contains(script, "AppendAllText($keyFile, $nl + $pubKey + \"`n\"") {
		t.Errorf("AppendAllText should prepend $nl to $pubKey\n\nscript:\n%s", script)
	}
	// 末尾バイトが LF(10) かを判定していること
	if !strings.Contains(script, "$existing[$existing.Length - 1] -ne 10") {
		t.Errorf("guard should compare the last byte against LF (10)\n\nscript:\n%s", script)
	}
}

func TestBuildDeployScript_NonDryRunWrites(t *testing.T) {
	script := buildDeployScript("ssh-ed25519 AAAA test", "ssh-ed25519 AAAA", false)
	if !strings.Contains(script, "$dryRun = $false") {
		t.Errorf("non-dry-run script should set $dryRun = $false\n\nscript:\n%s", script)
	}
	if !strings.Contains(script, "[System.IO.File]::AppendAllText") {
		t.Errorf("non-dry-run script should write the key\n\nscript:\n%s", script)
	}
}

func TestBuildDeployScript_AclErrorCapture(t *testing.T) {
	script := buildDeployScript("ssh-ed25519 AAAA test", "ssh-ed25519 AAAA", false)
	// icacls の出力を 2>&1 で捕捉し、失敗マーカーへ実エラーを付加すること
	for _, want := range []string{
		"2>&1",
		`Write-Output "ACL_SET_FAILED_DIR|$aclOut"`,
		`Write-Output "ACL_SET_FAILED_FILE|$fileAclOut"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script should contain %q\n\nscript:\n%s", want, script)
		}
	}

	// PS 5.1 の NativeCommandError 回避: icacls の 2>&1 リダイレクトより前に
	// ErrorActionPreference を Continue に落としていること（失敗時もマーカー出力を保証）
	continueIdx := strings.Index(script, "$ErrorActionPreference = 'Continue'")
	icaclsIdx := strings.Index(script, "& icacls")
	if continueIdx < 0 {
		t.Errorf("script should switch ErrorActionPreference to Continue before icacls\n\nscript:\n%s", script)
	} else if icaclsIdx >= 0 && continueIdx > icaclsIdx {
		t.Errorf("ErrorActionPreference=Continue must come before the first icacls call\n\nscript:\n%s", script)
	}
}

// 鍵が既に存在しても ACL 設定まで進むこと。追記は $exists で囲んでスキップし、結果マーカーは
// ACL 設定の後に出す。重複時に先に exit すると、前回 icacls が失敗した状態を再実行で修復できない。
func TestBuildDeployScript_ExistingKeyStillAppliesACL(t *testing.T) {
	script := buildDeployScript("ssh-ed25519 AAAA test", "ssh-ed25519 AAAA", false)

	// dry-run ブロック以降に exit 0 が無いこと（重複時の早期終了を戻さない）
	dryRunEnd := strings.Index(script, "if ($dryRun) {")
	if dryRunEnd < 0 {
		t.Fatalf("dry-run block not found\n\nscript:\n%s", script)
	}
	afterDryRun := script[dryRunEnd:]
	afterDryRun = afterDryRun[strings.Index(afterDryRun, "\n}\n")+3:]
	if strings.Contains(afterDryRun, "exit 0") {
		t.Errorf("script must not exit early after the dry-run block\n\nscript:\n%s", script)
	}

	guardIdx := strings.Index(script, "if (-not $exists) {")
	appendIdx := strings.Index(script, "[System.IO.File]::AppendAllText")
	fileAclIdx := strings.Index(script, "& icacls $keyFile")
	existsMarkerIdx := strings.Index(script, `Write-Marker "KEY_ALREADY_EXISTS:$keyFile"`)
	if guardIdx < 0 || appendIdx < guardIdx {
		t.Errorf("append must be guarded by if (-not $exists)\n\nscript:\n%s", script)
	}
	if fileAclIdx < 0 || existsMarkerIdx < fileAclIdx {
		t.Errorf("KEY_ALREADY_EXISTS must be emitted only after the key file ACL is set\n\nscript:\n%s", script)
	}
}

// 通常実行でも実際の配置先パスを報告できるよう、結果マーカーに $keyFile を付けていること。
// 非 Admin 時の配置先は $env:USERPROFILE 展開後にしか確定しないため、Go 側では組み立てられない。
func TestBuildDeployScript_ResultMarkersCarryKeyFile(t *testing.T) {
	script := buildDeployScript("ssh-ed25519 AAAA test", "ssh-ed25519 AAAA", false)

	for _, want := range []string{
		`Write-Marker "KEY_ALREADY_EXISTS:$keyFile"`,
		`Write-Marker "KEY_DEPLOYED:$keyFile"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script should contain %q\n\nscript:\n%s", want, script)
		}
	}

	// $keyFile を展開させるには二重引用符が必要。単一引用符のままだとリテラル出力になる。
	for _, notWant := range []string{
		"Write-Output 'KEY_ALREADY_EXISTS'",
		"Write-Output 'KEY_DEPLOYED'",
	} {
		if strings.Contains(script, notWant) {
			t.Errorf("script should not contain bare marker %q (path would be lost)\n\nscript:\n%s", notWant, script)
		}
	}
}

func TestMarkerValue(t *testing.T) {
	cases := []struct {
		name   string
		output string
		marker string
		want   string
	}{
		{
			name:   "admin path",
			output: "KEY_DEPLOYED:C:\\ProgramData\\ssh\\administrators_authorized_keys",
			marker: "KEY_DEPLOYED:",
			want:   "C:\\ProgramData\\ssh\\administrators_authorized_keys",
		},
		{
			name:   "path with spaces after CLIXML noise",
			output: "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"></Objs>\r\nKEY_DEPLOYED:C:\\Users\\John Doe\\.ssh\\authorized_keys\r\n",
			marker: "KEY_DEPLOYED:",
			want:   "C:\\Users\\John Doe\\.ssh\\authorized_keys",
		},
		{
			name:   "already exists marker",
			output: "noise\nKEY_ALREADY_EXISTS:C:\\Users\\test\\.ssh\\authorized_keys",
			marker: "KEY_ALREADY_EXISTS:",
			want:   "C:\\Users\\test\\.ssh\\authorized_keys",
		},
		{
			name:   "marker without value",
			output: "KEY_DEPLOYED:",
			marker: "KEY_DEPLOYED:",
			want:   "(unknown)",
		},
		{
			name:   "marker absent",
			output: "KEY_ALREADY_EXISTS:C:\\path",
			marker: "KEY_DEPLOYED:",
			want:   "(unknown)",
		},
		{
			// 配置先パスが他マーカーの文字列を含んでも拾わない（行頭一致を要求する）
			name:   "other marker appears inside the path",
			output: "KEY_DEPLOYED:C:\\Users\\KEY_ALREADY_EXISTS\\.ssh\\authorized_keys",
			marker: "KEY_ALREADY_EXISTS:",
			want:   "(unknown)",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := markerValue(c.output, c.marker); got != c.want {
				t.Errorf("markerValue() = %q, want %q", got, c.want)
			}
		})
	}
}

// マーカーが配置先パスを載せるようになったため、出力全体への部分一致で分岐すると
// パスに含まれる別マーカーの文字列を拾って結果を取り違える。行頭一致を要求すること。
func TestHasMarkerLine(t *testing.T) {
	deployedIntoTrapPath := "KEY_DEPLOYED:C:\\Users\\KEY_ALREADY_EXISTS\\.ssh\\authorized_keys"

	cases := []struct {
		name   string
		output string
		marker string
		want   bool
	}{
		{
			name:   "path containing another marker is not matched",
			output: deployedIntoTrapPath,
			marker: "KEY_ALREADY_EXISTS:",
			want:   false,
		},
		{
			name:   "own marker still matched on the same line",
			output: deployedIntoTrapPath,
			marker: "KEY_DEPLOYED:",
			want:   true,
		},
		{
			name:   "marker after CLIXML noise",
			output: "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"></Objs>\r\nKEY_DEPLOYED:C:\\path\r\n",
			marker: "KEY_DEPLOYED:",
			want:   true,
		},
		{
			name:   "acl failure marker with detail after pipe",
			output: "noise\nACL_SET_FAILED_DIR|Access is denied.",
			marker: "ACL_SET_FAILED_DIR",
			want:   true,
		},
		{
			name:   "acl marker mentioned mid-line is not matched",
			output: "KEY_DEPLOYED:C:\\Users\\ACL_SET_FAILED_DIR\\.ssh\\authorized_keys",
			marker: "ACL_SET_FAILED_DIR",
			want:   false,
		},
		{
			name:   "absent",
			output: "KEY_DEPLOYED:C:\\path",
			marker: "DRY_RUN_TARGET:",
			want:   false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hasMarkerLine(c.output, c.marker); got != c.want {
				t.Errorf("hasMarkerLine(%q, %q) = %v, want %v", c.output, c.marker, got, c.want)
			}
		})
	}
}

func TestExtractAclErrorDetail(t *testing.T) {
	cases := []struct {
		name   string
		output string
		marker string
		want   string
	}{
		{
			name:   "detail after pipe",
			output: "some line\nACL_SET_FAILED_DIR|Access is denied.\nKEY_DEPLOYED",
			marker: "ACL_SET_FAILED_DIR",
			want:   "Access is denied.",
		},
		{
			name:   "file marker",
			output: "ACL_SET_FAILED_FILE|The system cannot find the path specified.",
			marker: "ACL_SET_FAILED_FILE",
			want:   "The system cannot find the path specified.",
		},
		{
			name:   "marker without detail",
			output: "ACL_SET_FAILED_DIR",
			marker: "ACL_SET_FAILED_DIR",
			want:   "(unknown error)",
		},
		{
			name:   "marker absent",
			output: "KEY_DEPLOYED",
			marker: "ACL_SET_FAILED_DIR",
			want:   "(unknown error)",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := extractAclErrorDetail(c.output, c.marker); got != c.want {
				t.Errorf("extractAclErrorDetail() = %q, want %q", got, c.want)
			}
		})
	}
}

// TestTargetFunctions は、配置先の判定のうち文字列の解釈を、実際の PowerShell で動かして確かめる。
func TestTargetFunctions(t *testing.T) {
	const fallback = "host=localhost,addr=127.0.0.1"
	const adminFile = "__PROGRAMDATA__/ssh/administrators_authorized_keys"
	tests := []struct {
		name, fn string
		lines    []string
		want     string
	}{
		{"IPv4", "Get-MatchSpec", []string{"203.0.113.5 51234 198.51.100.2 22"}, "host=203.0.113.5,addr=203.0.113.5,laddr=198.51.100.2,lport=22"},
		{"IPv6", "Get-MatchSpec", []string{"2001:DB8::5 51234 ::1 2222"}, "host=2001:DB8::5,addr=2001:DB8::5,laddr=::1,lport=2222"},
		{"extra whitespace", "Get-MatchSpec", []string{"  203.0.113.5   51234  198.51.100.2   22 "}, "host=203.0.113.5,addr=203.0.113.5,laddr=198.51.100.2,lport=22"},
		{"empty", "Get-MatchSpec", []string{""}, fallback},
		{"too few fields", "Get-MatchSpec", []string{"203.0.113.5 51234 198.51.100.2"}, fallback},
		{"too many fields", "Get-MatchSpec", []string{"203.0.113.5 51234 198.51.100.2 22 extra"}, fallback},
		{"invalid client IP", "Get-MatchSpec", []string{"not-an-ip 51234 198.51.100.2 22"}, fallback},
		{"invalid server IP", "Get-MatchSpec", []string{"203.0.113.5 51234 nope 22"}, fallback},
		{"number is not an IP", "Get-MatchSpec", []string{"1 51234 198.51.100.2 22"}, fallback},
		{"extra criterion in address", "Get-MatchSpec", []string{"::1,user=x 51234 ::1 22"}, fallback},
		{"zone", "Get-MatchSpec", []string{"fe80::1%12 51234 ::1 22"}, fallback},
		{"non-numeric port", "Get-MatchSpec", []string{"203.0.113.5 51234 198.51.100.2 ssh"}, fallback},
		{"port out of range", "Get-MatchSpec", []string{"203.0.113.5 51234 198.51.100.2 70000"}, fallback},
		{"port zero", "Get-MatchSpec", []string{"203.0.113.5 51234 198.51.100.2 0"}, fallback},

		{"admin file", "Get-SshdTTarget", []string{"port 22", "authorizedkeysfile " + adminFile + " .ssh/authorized_keys"}, "sshd-t-admin"},
		{"user file", "Get-SshdTTarget", []string{"authorizedkeysfile .ssh/authorized_keys"}, "sshd-t-user"},
		{"keyword case", "Get-SshdTTarget", []string{"AuthorizedKeysFile Administrators_Authorized_Keys"}, "sshd-t-admin"},
		{"no such line", "Get-SshdTTarget", []string{"port 22", "authorizedkeyscommand none"}, ""},
		{"no output", "Get-SshdTTarget", nil, ""},

		{"admin block", "Get-ConfigTarget", []string{"Port 22", "", "Match Group administrators", "       AuthorizedKeysFile " + adminFile}, "config-admin"},
		{"admin block with comment", "Get-ConfigTarget", []string{"match group Administrators # x", "authorizedkeysfile " + adminFile}, "config-admin"},
		{"commented out", "Get-ConfigTarget", []string{"#Match Group administrators", "#       AuthorizedKeysFile " + adminFile}, "config-no-block"},
		{"block without key file", "Get-ConfigTarget", []string{"Match Group administrators", "PasswordAuthentication no"}, "config-other-file"},
		{"block with user file", "Get-ConfigTarget", []string{"Match Group administrators", "AuthorizedKeysFile .ssh/authorized_keys"}, "config-other-file"},
		{"key file belongs to the next block", "Get-ConfigTarget", []string{"Match Group administrators", "Match User x", "AuthorizedKeysFile " + adminFile}, "config-other-file"},
		{"other group only", "Get-ConfigTarget", []string{"Match Group staff", "AuthorizedKeysFile " + adminFile}, "config-no-block"},
		{"empty file", "Get-ConfigTarget", nil, "config-no-block"},
	}

	// PowerShell の起動は遅いので、全件を 1 本のスクリプトで動かす。
	var sb strings.Builder
	sb.WriteString("$ErrorActionPreference = 'Stop'\n" + targetFunctions)
	for i, tt := range tests {
		quoted := make([]string, len(tt.lines))
		for j, l := range tt.lines {
			quoted[j] = "'" + escapePowerShellSingleQuoted(l) + "'"
		}
		arg := "@(" + strings.Join(quoted, ", ") + ")"
		if tt.fn == "Get-MatchSpec" {
			arg = quoted[0]
		}
		fmt.Fprintf(&sb, "Write-Output ('CASE%d:[' + (%s %s) + ']')\n", i, tt.fn, arg)
	}
	out, err := runLocalPowerShell(t, sb.String())
	if err != nil {
		t.Fatalf("PowerShell failed: %v\noutput:\n%s", err, out)
	}
	for i, tt := range tests {
		t.Run(tt.fn+"/"+tt.name, func(t *testing.T) {
			if got := markerValue(out, fmt.Sprintf("CASE%d:", i)); got != "["+tt.want+"]" {
				t.Errorf("got %s, want [%s]", got, tt.want)
			}
		})
	}
}

// targetDecision が返す理由には、すべて表示が用意されていること。
func TestTargetReasons_CoverTheScript(t *testing.T) {
	found := map[string]bool{}
	for _, m := range regexp.MustCompile(`'((?:standard-user|admin-check|sshd-t|config)[a-z-]*)'`).FindAllStringSubmatch(targetFunctions+targetDecision, -1) {
		found[m[1]] = true
	}
	for reason := range found {
		if targetReasons[reason] == nil {
			t.Errorf("no message for reason %q", reason)
		}
	}
	for reason := range targetReasons {
		if !found[reason] {
			t.Errorf("the script never returns reason %q", reason)
		}
	}
}

func TestDeployKey_Results(t *testing.T) {
	const target = "TARGET_REASON:standard-user\r\n"
	tests := []struct {
		name    string
		ssh     fakeSSH
		dryRun  bool
		wantErr string // 空なら成功
	}{
		{"deployed", fakeSSH{Output: target + "KEY_DEPLOYED:C:\\x\r\n"}, false, ""},
		{"deployed after CLIXML noise", fakeSSH{Output: "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"></Objs>\r\n" + target + "KEY_DEPLOYED:C:\\x\r\n"}, false, ""},
		{"already exists", fakeSSH{Output: target + "KEY_ALREADY_EXISTS:C:\\x\r\n"}, false, ""},
		{"dry-run", fakeSSH{Output: target + "DRY_RUN_TARGET:C:\\x\r\nDRY_RUN_DUP:False\r\n"}, true, ""},
		{"directory ACL failure", fakeSSH{Output: target + "ACL_SET_FAILED_DIR|denied\r\n", Exit: 1}, false, "directory ACL: denied"},
		{"file ACL failure", fakeSSH{Output: target + "ACL_SET_FAILED_FILE|denied\r\n", Exit: 1}, false, "key file ACL: denied"},
		{"key file rejected", fakeSSH{Output: "#< CLIXML\r\n" + target + "KEYFILE_WRITER:S-1-5-21-2|PC\\bob\r\nKEYFILE_REJECTED:C:\\x\r\n", Exit: 1}, false, "/remove:g \"*S-1-5-21-2\""},
		{"key file rejected in dry-run", fakeSSH{Output: target + "KEYFILE_OWNER:S-1-5-21-2|\r\nKEYFILE_REJECTED:C:\\x\r\n", Exit: 1}, true, "would not accept your key from C:\\x"},
		{"script error", fakeSSH{Output: target, Exit: 1}, false, "remote script failed"},
		{"not windows", fakeSSH{Output: "NOT_WINDOWS\n", Exit: 1}, false, errNoRemotePowerShell.Error()},
		// 終了コードが 0 でも、結果が届いていなければ成功にしない。
		{"no result", fakeSSH{Output: target}, false, "unexpected output"},
		{"no target", fakeSSH{Output: "KEY_DEPLOYED:C:\\x\r\n"}, false, "unexpected output"},
		// 上限を超えても、結果が届いていればそれに従う。
		{"deployed, then no exit", fakeSSH{Output: target + "KEY_DEPLOYED:C:\\x\r\n", Hang: true}, false, ""},
		{"already exists, then no exit", fakeSSH{Output: target + "KEY_ALREADY_EXISTS:C:\\x\r\n", Hang: true}, false, ""},
		{"dry-run, then no exit", fakeSSH{Output: target + "DRY_RUN_TARGET:C:\\x\r\nDRY_RUN_DUP:False\r\n", Hang: true}, true, ""},
		{"dry-run cut short", fakeSSH{Output: target + "DRY_RUN_TARGET:C:\\x\r\n", Hang: true}, true, errRemoteTimeout.Error()},
		{"no response", fakeSSH{Hang: true}, false, errRemoteTimeout.Error()},
	}
	setRemoteTimeout(t, 300*time.Millisecond)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.ssh.Output = loginLine + tt.ssh.Output
			conn, _ := fakeConn(t, tt.ssh)
			err := DeployKey(conn, newTestPubKeyBlob(t)+" x@y", tt.dryRun)
			if tt.wantErr == "" && err != nil {
				t.Errorf("err = %v, want success", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// authorizedKeysLineHasBlob は buildDeployScript が生成する PowerShell の重複判定を Go に
// 写したもの（テスト専用）。生成スクリプト側との対応は TestBuildDeployScript_DuplicateCheckParsesKeyPosition
// で文字列として固定し、アルゴリズムの正しさはここで ssh.ParseAuthorizedKey と突き合わせる。
// PowerShell そのものの実行はこのテストでは確認できないため、実機は統合テストで確かめる。
func authorizedKeysLineHasBlob(line, keyBlob string) bool {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return false
	}
	pair := func(s string) string {
		parts := strings.Fields(s)
		if len(parts) < 2 {
			return ""
		}
		return parts[0] + " " + parts[1]
	}
	if pair(t) == keyBlob {
		return true
	}
	quoted := false
	j := 0
	for j < len(t) {
		c := t[j]
		if !quoted && (c == ' ' || c == '\t') {
			break
		}
		if c == '\\' && j+1 < len(t) && t[j+1] == '"' {
			j += 2
			continue
		}
		if c == '"' {
			quoted = !quoted
		}
		j++
	}
	return pair(t[j:]) == keyBlob
}

// TestAuthorizedKeysDuplicateCheck は重複判定が「行の鍵本体」だけを比較し、
// コメントや引用 options に紛れた鍵文字列を既存扱いしないことを検証する（Issue #33 AUD-001）。
// 期待値は ssh.ParseAuthorizedKey（OpenSSH 互換の正規 parser）の結果からも求め、両者の一致を確認する。
func TestAuthorizedKeysDuplicateCheck(t *testing.T) {
	keyA := newTestPubKeyBlob(t)
	keyB := newTestPubKeyBlob(t)

	cases := []struct {
		name string
		line string
		want bool // keyB が既存か
	}{
		{"plain key", keyB + " user@host", true},
		{"plain key without comment", keyB, true},
		{"tab separated", strings.Replace(keyB, " ", "\t", 1) + "\tuser@host", true},
		{"simple options", "no-pty,no-port-forwarding " + keyB + " user@host", true},
		{"quoted option with spaces", `command="echo hello world" ` + keyB + " user@host", true},
		{"escaped quote in option", `command="echo \"a b\"" ` + keyB, true},
		{"other key with target in comment", keyA + " note " + keyB, false},
		{"other key with target right after blob", keyA + " " + keyB, false},
		{"target inside quoted option of other key", `command="echo ` + keyB + `" ` + keyA, false},
		{"options line with target in comment", "no-pty " + keyA + " " + keyB, false},
		{"unterminated quote", `command="echo ` + keyB, false},
		{"other key only", keyA + " user@host", false},
		{"comment line", "# " + keyB, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := authorizedKeysLineHasBlob(c.line, keyB); got != c.want {
				t.Errorf("authorizedKeysLineHasBlob = %v, want %v\nline: %q", got, c.want, c.line)
			}
			// 正規 parser の解釈とも一致すること
			parsed := false
			if pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.line)); err == nil {
				parsed = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) == keyB
			}
			if parsed != c.want {
				t.Errorf("ssh.ParseAuthorizedKey disagrees with expected: got %v, want %v\nline: %q", parsed, c.want, c.line)
			}
		})
	}
}

// TestBuildDeployScript_DuplicateCheckParsesKeyPosition は生成スクリプトの重複判定が、
// 行頭の鍵本体 → options 読み飛ばし後の鍵本体、の2か所だけを比較する形になっていることを固定する。
// 以前の「全トークンをスライドして比較」に戻ると AUD-001 が再発する。
func TestBuildDeployScript_DuplicateCheckParsesKeyPosition(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		script := buildDeployScript("ssh-ed25519 AAAA user@host", "ssh-ed25519 AAAA", dryRun)
		for _, want := range []string{
			"if ($parts.Count -ge 2 -and ($parts[0] + ' ' + $parts[1]) -ceq $keyBlob) { $exists = $true; break }",
			"if (-not $quoted -and ($c -eq [char]32 -or $c -eq [char]9)) { break }",
			"if ($c -eq [char]92 -and ($j + 1) -lt $t.Length -and $t[$j + 1] -eq [char]34) { $j += 2; continue }",
			"if ($c -eq [char]34) { $quoted = -not $quoted }",
			"$rest = $t.Substring($j).Trim()",
			"if ($restParts.Count -ge 2 -and ($restParts[0] + ' ' + $restParts[1]) -ceq $keyBlob) { $exists = $true; break }",
		} {
			if !strings.Contains(script, want) {
				t.Errorf("dryRun=%v: script should contain %q\n\nscript:\n%s", dryRun, want, script)
			}
		}
		if strings.Contains(script, "$parts[$i+1]") {
			t.Errorf("dryRun=%v: sliding-window duplicate check must not come back\n\nscript:\n%s", dryRun, script)
		}
	}
}

// newTestPubKeyBlob はランダムな ed25519 公開鍵の "type base64" を返す。
func newTestPubKeyBlob(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("new public key: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}

// TestLeftoverAccessScript は、配布するスクリプトが Windows PowerShell 5.1 でも読めることを確かめる。
// 5.1 は BOM の無いファイルを ANSI として読むので、ASCII だけで書く。動作は統合テストで確かめる。
func TestLeftoverAccessScript(t *testing.T) {
	script, err := os.ReadFile("scripts/leftover-admin-access.ps1")
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range script {
		if b > 0x7e {
			t.Fatalf("the script must be ASCII only, found byte %#x at offset %d", b, i)
		}
	}
	out, err := runLocalPowerShell(t, "$errors = $null\n"+
		"$null = [System.Management.Automation.Language.Parser]::ParseInput('"+escapePowerShellSingleQuoted(string(script))+"', [ref]$null, [ref]$errors)\n"+
		"Write-Output \"ERRORS:$($errors.Count) $errors\"\n")
	if err != nil || markerValue(out, "ERRORS:") != "0" {
		t.Errorf("the script has syntax errors: %v\noutput:\n%s", err, out)
	}
}
