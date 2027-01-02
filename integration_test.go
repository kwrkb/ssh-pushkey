//go:build integration

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// 実行方法: 正規の入口は make itest-admin / make itest-user（env ファイルを読み込み -count=1 を付ける）。
// 生コマンドで実行する場合（パスワード手打ち）:
//   read -rs SSH_TEST_PASSWORD && export SSH_TEST_PASSWORD
//   SSH_TEST_HOST=192.168.1.10 SSH_TEST_USER=pushuser go test -tags=integration -count=1 -v ./...
// -count=1 が無いと、同じ入力での再実行はキャッシュ済みの PASS を返し実機に接続しない。

type testEnv struct {
	host     string
	port     int
	user     string
	password string
}

func loadTestEnv(t *testing.T) testEnv {
	t.Helper()

	host := os.Getenv("SSH_TEST_HOST")
	user := os.Getenv("SSH_TEST_USER")
	password := os.Getenv("SSH_TEST_PASSWORD")

	if host == "" || user == "" || password == "" {
		t.Skip("SSH_TEST_HOST, SSH_TEST_USER, SSH_TEST_PASSWORD are required")
	}

	port := 22
	if p := os.Getenv("SSH_TEST_PORT"); p != "" {
		var err error
		port, err = strconv.Atoi(p)
		if err != nil {
			t.Fatalf("invalid SSH_TEST_PORT: %s", p)
		}
	}

	return testEnv{host: host, port: port, user: user, password: password}
}

// expectAdminKeyFile は SSH_TEST_EXPECT_KEYFILE（admin / user）から、このアカウントで期待する
// 配置先を返す。期待値はテスト対象（配置スクリプトの判定）の外から与える必要がある。
// 同じ判定結果からファイルを選んで検証すると、判定が誤っていても検証が成功してしまうため（Issue #33 AUD-005）。
// 未設定は Skip ではなく Fatal にする（未設定のまま緑になると、どちらの判定でも通る元の状態に戻る）。
func expectAdminKeyFile(t *testing.T) bool {
	t.Helper()
	switch v := os.Getenv("SSH_TEST_EXPECT_KEYFILE"); v {
	case "admin":
		return true
	case "user":
		return false
	case "":
		t.Fatalf("SSH_TEST_EXPECT_KEYFILE is required: set it to admin (administrators_authorized_keys) or " +
			"user (%%USERPROFILE%%\\.ssh\\authorized_keys) in the env file, according to how sshd on the test host is configured for this account")
	default:
		t.Fatalf("SSH_TEST_EXPECT_KEYFILE must be admin or user, got %q", v)
	}
	return false
}

// resolveExpectedTarget は配置先を判定し、SSH_TEST_EXPECT_KEYFILE と一致することを確かめてから返す。
// 鍵ファイルを読み書きするテストは、配置先をすべてこの関数から得る。一致しなければ鍵ファイルに触る前に止まり、
// 一致した場合だけ返すので、以降のファイル検証の対象は期待値と同じファイルになる。
//
// 判定は配置と同じスクリプトの dry-run で行う（鍵ファイルには書かない）。
func resolveExpectedTarget(t *testing.T, conn *sshConn) (isAdmin bool) {
	t.Helper()
	want := expectAdminKeyFile(t)
	blob := newTestPubKeyBlob(t)
	out, err := conn.runPowerShell(buildDeployScript(blob+" x@y", blob, true))
	if err != nil {
		t.Fatalf("dry-run failed: %v\noutput:\n%s", err, out)
	}
	reason := markerValue(out, "TARGET_REASON:")
	got := strings.HasSuffix(markerValue(out, "DRY_RUN_TARGET:"), `\administrators_authorized_keys`)
	t.Logf("expected isAdmin=%v, resolved isAdmin=%v (%s)", want, got, reason)
	if got != want {
		t.Fatalf("the script chose isAdmin=%v (%s), but SSH_TEST_EXPECT_KEYFILE expects isAdmin=%v", got, reason, want)
	}
	return got
}

// sessionUserName は SSH_TEST_USER から、$env:USERNAME と比べられる素のアカウント名を取り出す
// （`HOST\user` や `user@domain` の形でもログインできるため）。
func sessionUserName(user string) string {
	if i := strings.LastIndex(user, `\`); i >= 0 {
		user = user[i+1:]
	}
	if i := strings.Index(user, "@"); i >= 0 {
		user = user[:i]
	}
	return user
}

// testConn はテスト用アカウントへの接続を返す。パスワードは SSH_ASKPASS で渡す（このテストの
// 実行ファイル自身が、askpassEnv を見てパスワードを答える）。利用者の ssh_config・agent・known_hosts は
// 使わず、結果が手元の設定に左右されないようにする。
func testConn(t *testing.T, env testEnv) *sshConn {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	conn := isolatedConn(t, env, "PreferredAuthentications=password,keyboard-interactive", "NumberOfPasswordPrompts=1")
	conn.env = append(os.Environ(), askpassEnv+"=1", "SSH_ASKPASS="+exe, "SSH_ASKPASS_REQUIRE=force")
	return conn
}

// keyOnlyConn は公開鍵認証だけで接続する（パスワードには戻らない）。配置した鍵が sshd に
// 実際に受け入れられるかを確かめるため。
func keyOnlyConn(t *testing.T, env testEnv, keyPath string) *sshConn {
	return isolatedConn(t, env, "IdentityFile="+keyPath, "PreferredAuthentications=publickey", "BatchMode=yes")
}

func isolatedConn(t *testing.T, env testEnv, options ...string) *sshConn {
	t.Helper()
	options = append(options, "IdentitiesOnly=yes", "IdentityAgent=none", "ConnectTimeout=15", "LogLevel=ERROR")
	conn, err := newSSHConn(sshOptions{dest: env.user + "@" + env.host, port: env.port, insecure: true, options: options})
	if err != nil {
		t.Fatal(err)
	}
	conn.args = append([]string{"-F", "none"}, conn.args...)
	return conn
}

// backupRemoteKeyFile はリモートの authorized_keys を排他付きで退避し、復元関数を返す。
// 別の実行がロック中、または中断の跡（退避ファイルやロック）が残っている場合は何も変えずに t.Fatalf する。
// 退避・復元は remote PowerShell 内で完結させ、ファイル内容を Go 側へ吸い上げない
// （標準出力には CLIXML 初期化ノイズが混ざるため）。詳細は integration_fixture_test.go。
func backupRemoteKeyFile(t *testing.T, conn *sshConn, keyFileExpr string) (restore func()) {
	t.Helper()
	id := newFixtureID(t)

	out, err := conn.runPowerShell(buildFixtureBackupScript(keyFileExpr, id))
	if err != nil {
		t.Fatalf("failed to back up authorized_keys: %v", err)
	}
	switch {
	case hasMarkerLine(out, fixtureMarkerLocked):
		t.Fatalf("another integration run holds %s, or a previous run was interrupted. "+
			"Make sure no other run is active, check that authorized_keys is intact, then delete the lock file.\noutput:\n%s",
			markerValue(out, fixtureMarkerLocked), out)
	case hasMarkerLine(out, fixtureMarkerLeftover):
		t.Fatalf("leftover files from an interrupted run were found next to authorized_keys: %s. "+
			"They may hold the original keys. Restore or delete them manually before re-running; nothing was changed.\noutput:\n%s",
			markerValue(out, fixtureMarkerLeftover), out)
	case !hasMarkerLine(out, fixtureMarkerReady):
		t.Fatalf("unexpected output while backing up authorized_keys\noutput:\n%s", out)
	}

	return func() {
		out, err := conn.runPowerShell(buildFixtureRestoreScript(keyFileExpr, id))
		if err != nil {
			t.Errorf("failed to restore authorized_keys (manual cleanup may be required, backup id %s): %v", id, err)
			return
		}
		switch {
		case hasMarkerLine(out, fixtureMarkerRestored):
		case hasMarkerLine(out, fixtureMarkerMissing):
			t.Errorf("backup for id %s was not found, so authorized_keys was left as is and the lock was kept. "+
				"Check authorized_keys manually.\noutput:\n%s", id, out)
		default:
			t.Errorf("unexpected output while restoring authorized_keys (backup id %s); the restore result is unknown. "+
				"Check authorized_keys and the .pushkey-test-* files manually.\noutput:\n%s", id, out)
		}
	}
}

func TestIntegration_RemotePowerShell(t *testing.T) {
	env := loadTestEnv(t)

	conn := testConn(t, env)

	// 変数展開が正しく動くことを確認（スクリプトの受け渡しの検証）
	output, err := conn.runPowerShell("$x = 'hello'; Write-Output $x")
	if err != nil {
		t.Fatalf("PowerShell execution failed: %v", err)
	}

	// PowerShellはモジュール初期化時にCLIXMLプログレスを出力することがある
	if !strings.Contains(output, "hello") {
		t.Errorf("output should contain %q, got %q", "hello", output)
	}
}

// TestIntegration_RemoteExitStatus は、リモートのスクリプトの失敗がエラーとして返ることを確かめる。
// 起動部の書き方しだいで、失敗が終了コード 0 になり成功と見分けられなくなる。
func TestIntegration_RemoteExitStatus(t *testing.T) {
	env := loadTestEnv(t)

	conn := testConn(t, env)

	tests := []struct {
		name    string
		script  string
		wantErr bool
	}{
		{"last statement succeeds", "Write-Output 'RAN'", false},
		{"exit 0", "Write-Output 'RAN'; exit 0", false},
		{"earlier cmdlet error is not fatal", "Get-Item C:\\nope\\nope; Write-Output 'RAN'", false},
		{"last cmdlet fails", "Write-Output 'RAN'; Get-Item C:\\nope\\nope", true},
		{"last native command fails", "Write-Output 'RAN'; cmd /c exit 3", true},
		{"exit 1", "Write-Output 'RAN'; exit 1", true},
		{"terminating error", "Write-Output 'RAN'; $ErrorActionPreference = 'Stop'; [IO.File]::ReadAllText('C:\\nope\\nope')", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := conn.runPowerShell(tt.script)
			if (err != nil) != tt.wantErr {
				t.Errorf("err = %v, wantErr %v\noutput:\n%s", err, tt.wantErr, out)
			}
			if !hasMarkerLine(out, "RAN") {
				t.Errorf("script did not run\noutput:\n%s", out)
			}
		})
	}
}

// TestIntegration_FixtureRestoresKeyFile は、テストの退避と復元で鍵ファイルが元の内容に戻ることを確かめる。
func TestIntegration_FixtureRestoresKeyFile(t *testing.T) {
	env := loadTestEnv(t)
	conn := testConn(t, env)
	keyFileExpr := remoteKeyFileExpr(resolveExpectedTarget(t, conn))
	hash := keyFileExpr + "\nif (Test-Path $keyFile) { Write-Output ('HASH:' + (Get-FileHash $keyFile).Hash) } else { Write-Output 'HASH:absent' }"
	before, err := conn.runPowerShell(hash)
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}

	restore := backupRemoteKeyFile(t, conn, keyFileExpr)
	if _, err := conn.runPowerShell(keyFileExpr + "\nAdd-Content $keyFile '# ssh-pushkey-itest'"); err != nil {
		t.Errorf("modify key file: %v", err)
	}
	restore()

	after, err := conn.runPowerShell(hash)
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}
	if b, a := markerValue(before, "HASH:"), markerValue(after, "HASH:"); a != b || b == "(unknown)" {
		t.Errorf("key file was not restored: before %s, after %s", b, a)
	}
}

// TestIntegration_KeyCommentIsNotExecuted は、鍵のコメントに PowerShell の引用符が入っていても、
// 文字列のまま扱われることを確かめる。dry-run なので鍵ファイルには書かない。
func TestIntegration_KeyCommentIsNotExecuted(t *testing.T) {
	env := loadTestEnv(t)

	conn := testConn(t, env)

	comment := "John"
	for _, q := range []string{"'", "\u2018", "\u2019", "\u201a", "\u201b"} {
		comment += q + "\nWrite-Output INJECTED\n" + q
	}
	// 実際のコメントに改行は入らないが、区切りを抜けたときに必ず行頭へマーカーが出るようにする。
	blob := newTestPubKeyBlob(t)
	out, err := conn.runPowerShell(buildDeployScript(blob+" "+comment, blob, true))
	if err != nil {
		t.Fatalf("dry-run with quotes in the comment failed: %v", err)
	}
	if hasMarkerLine(out, "INJECTED") {
		t.Errorf("the key comment was executed on the host\noutput:\n%s", out)
	}
	if !hasMarkerLine(out, "DRY_RUN_DUP:False") {
		t.Errorf("unexpected dry-run output:\n%s", out)
	}
}

func TestIntegration_AdminDetection(t *testing.T) {
	env := loadTestEnv(t)

	conn := testConn(t, env)

	// 判定結果は、テスト対象の外から与えた期待値（SSH_TEST_EXPECT_KEYFILE）と照合する。
	resolveExpectedTarget(t, conn)
}

// TestIntegration_KeyAuthAfterDeploy は、配置した鍵で実際にログインできることを確かめる。
// 配置先の判定は期待値と照合するが、期待値そのものが sshd の実際の設定とずれていても、ファイルの
// 中身を見る検証は通ってしまう。sshd による公開鍵認証の成否は、判定とも期待値とも独立した
// 検証になる（Issue #33 AUD-005）。
//
// 鍵はテストごとに生成し、秘密鍵は一時フォルダに置いてテストの終わりに消す。復元に失敗して公開鍵の
// 行が残っても、対応する秘密鍵はもう無いので何も認可しない。
//
// RSA 4096 は、スクリプトをコマンドラインに載せていた頃に、既定シェルが cmd.exe のホストで
// 「The command line is too long.」になり配置できなかった鍵。
func TestIntegration_KeyAuthAfterDeploy(t *testing.T) {
	t.Run("ed25519", func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate ephemeral key: %v", err)
		}
		testKeyAuthAfterDeploy(t, priv)
	})
	t.Run("rsa4096", func(t *testing.T) {
		priv, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			t.Fatalf("generate ephemeral key: %v", err)
		}
		testKeyAuthAfterDeploy(t, priv)
	})
}

// writeEphemeralKey は秘密鍵を一時フォルダに書き、authorized_keys の行と秘密鍵のパスを返す。
func writeEphemeralKey(t *testing.T, priv any) (pubLine, keyPath string) {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("create signer: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	keyPath = filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " ssh-pushkey-itest-ephemeral", keyPath
}

func testKeyAuthAfterDeploy(t *testing.T, priv any) {
	t.Helper()
	env := loadTestEnv(t)

	conn := testConn(t, env)

	// 期待する配置先と一致しなければ、鍵ファイルに触る前に止まる。
	isAdmin := resolveExpectedTarget(t, conn)

	pubLine, keyPath := writeEphemeralKey(t, priv)
	keyConn := keyOnlyConn(t, env, keyPath)

	restore := backupRemoteKeyFile(t, conn, remoteKeyFileExpr(isAdmin))
	defer restore()

	// 対照: 配置前はこの鍵で認証できないこと。接続断などを拒否と取り違えないよう、認証の拒否で
	// あることまで確かめる。sshd が publickey を提示しない設定では、ここで区別して止める。
	var stderr bytes.Buffer
	keyConn.stderr = &stderr
	if _, err := keyConn.runPowerShell("exit 0"); err == nil {
		t.Fatalf("precondition: the ephemeral key must not be accepted before deployment")
	} else if !errors.Is(err, errSSHFailed) || !strings.Contains(stderr.String(), "Permission denied (") {
		t.Fatalf("precondition: expected an authentication rejection before deployment, got: %v\n%s", err, stderr.String())
	} else if !strings.Contains(stderr.String(), "publickey") {
		t.Fatalf("precondition: sshd did not offer publickey authentication for this account, so a key login cannot be tested: %s", stderr.String())
	}
	keyConn.stderr = os.Stderr

	if err := DeployKey(conn, pubLine, false); err != nil {
		t.Fatalf("key deployment failed: %v", err)
	}

	// 鍵認証だけでログインでき、コマンドが動き、同じアカウントとしてログインしていること。
	out, err := keyConn.runPowerShell("Write-Output \"KEYAUTH_USER:$env:USERNAME\"")
	if err != nil {
		t.Fatalf("login with the deployed key failed (the key was likely written to a file sshd does not read): %v", err)
	}
	if got, want := markerValue(out, "KEYAUTH_USER:"), sessionUserName(env.user); !strings.EqualFold(got, want) {
		t.Errorf("key-authenticated session runs as %q, want %q\noutput:\n%s", got, want, out)
	}

	// administrators_authorized_keys の鍵は、管理者全員に効く。配置した管理者の ACE が付くと、本人は
	// ログインできても、他の管理者は拒否される（Issue #50）。
	if user2 := os.Getenv("SSH_TEST_USER2"); isAdmin && user2 != "" {
		env2 := env
		env2.user = user2
		if _, err := keyOnlyConn(t, env2, keyPath).runPowerShell("exit 0"); err != nil {
			t.Errorf("another administrator (%s) cannot log in with the deployed key: %v", user2, err)
		}
	} else if isAdmin {
		t.Log("SSH_TEST_USER2 is not set, so the login of another administrator was not checked")
	}
}

// keyFileStateExpr は、鍵ファイルの内容と、鍵ファイル・ディレクトリの所有者と ACL を 1 行で返す
// PowerShell 片。エラーのときに何も変わっていないことを比べるため。
const keyFileStateExpr = "; Write-Output ('STATE:' + (Get-FileHash $keyFile).Hash + ' ' + (Get-Acl $keyFile).Sddl + ' ' + (Get-Acl (Split-Path -Parent $keyFile)).Sddl)"

// TestIntegration_KeyFileEncoding は、UTF-16 の鍵ファイルには何も変えずに失敗し、案内したコマンドで
// 直ることと、UTF-8 の BOM は sshd が読めるので受け付けることを確かめる（Issue #51）。
func TestIntegration_KeyFileEncoding(t *testing.T) {
	env := loadTestEnv(t)
	conn := testConn(t, env)
	keyFileExpr := remoteKeyFileExpr(resolveExpectedTarget(t, conn))
	restore := backupRemoteKeyFile(t, conn, keyFileExpr)
	defer restore()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	existing, keyPath := writeEphemeralKey(t, priv)
	keyConn := keyOnlyConn(t, env, keyPath)
	// 内容だけを書き換えるので、ACL は正しいまま残る。
	if err := DeployKey(conn, existing, false); err != nil {
		t.Fatalf("key deployment failed: %v", err)
	}
	seed := func(encoding string) string {
		return keyFileExpr + "; [IO.File]::WriteAllText($keyFile, '" + existing + "' + \"`n\", (" + encoding + "))" + keyFileStateExpr
	}

	for _, tt := range []struct{ name, encoding string }{
		{"UTF-16LE", "[Text.Encoding]::Unicode"},
		{"UTF-16BE", "[Text.Encoding]::BigEndianUnicode"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before, err := conn.runPowerShell(seed(tt.encoding))
			if err != nil {
				t.Fatalf("failed to write the key file: %v", err)
			}
			var rejected error
			for _, run := range []struct {
				name, key string
				dryRun    bool
			}{
				{"new key", newTestPubKeyBlob(t) + " ssh-pushkey-itest-new", false},
				{"existing key", existing, false},
				{"dry-run", existing, true},
			} {
				rejected = DeployKey(conn, run.key, run.dryRun)
				if rejected == nil || !strings.Contains(rejected.Error(), "encoded in "+tt.name+",") {
					t.Fatalf("%s: err = %v, want an encoding error", run.name, rejected)
				}
			}
			after, err := conn.runPowerShell(keyFileExpr + keyFileStateExpr)
			if err != nil {
				t.Fatalf("read key file state: %v", err)
			}
			if b, a := markerValue(before, "STATE:"), markerValue(after, "STATE:"); a != b {
				t.Errorf("a rejected key file must not be changed\nbefore: %s\nafter:  %s", b, a)
			}

			// 案内したコマンドをエラー文から取り出して、そのまま動かす。
			_, fix, _ := strings.Cut(rejected.Error(), "$f = ")
			fix, _, _ = strings.Cut(fix, "\n")
			// 後片付けでは、このコマンドが作った控えだけを消す。元からある控えには触らない。
			out, err := conn.runPowerShell(keyFileExpr + "; $old = @(Get-ChildItem \"$keyFile.*.bak\" | ForEach-Object { $_.FullName })" +
				"; $f = " + fix +
				"; $new = @(Get-ChildItem \"$f.*.bak\" | Where-Object { $old -notcontains $_.FullName })" +
				"; Write-Output \"NEW_BACKUPS:$($new.Count)\"; $new | Remove-Item" + keyFileStateExpr)
			if err != nil {
				t.Fatalf("the suggested command failed: %v", err)
			}
			if !hasMarkerLine(out, "NEW_BACKUPS:1") {
				t.Errorf("the suggested command should create one backup\noutput:\n%s", out)
			}
			_, aclBefore, _ := strings.Cut(markerValue(before, "STATE:"), " ")
			_, aclAfter, _ := strings.Cut(markerValue(out, "STATE:"), " ")
			if aclBefore != aclAfter {
				t.Errorf("the suggested command must keep the ACL\nbefore: %s\nafter:  %s", aclBefore, aclAfter)
			}
			if err := DeployKey(conn, existing, false); err != nil {
				t.Errorf("deployment should succeed after the suggested command: %v", err)
			}
			if _, err := keyConn.runPowerShell("exit 0"); err != nil {
				t.Errorf("login with the converted key failed: %v", err)
			}
		})
	}

	t.Run("UTF-8 with BOM", func(t *testing.T) {
		if _, err := conn.runPowerShell(seed("New-Object Text.UTF8Encoding $true")); err != nil {
			t.Fatalf("failed to write the key file: %v", err)
		}
		if err := DeployKey(conn, newTestPubKeyBlob(t)+" ssh-pushkey-itest-new", false); err != nil {
			t.Errorf("a UTF-8 file with a BOM should be accepted: %v", err)
		}
		if _, err := keyConn.runPowerShell("exit 0"); err != nil {
			t.Errorf("login with the key on the first line failed: %v", err)
		}
	})
}

// TestIntegration_RejectedKeyFile は、sshd が無視する状態の鍵ファイルに対して、何も変えずに失敗し、
// 案内したコマンドで直ることを確かめる（Issue #52）。
func TestIntegration_RejectedKeyFile(t *testing.T) {
	env := loadTestEnv(t)
	conn := testConn(t, env)
	isAdmin := resolveExpectedTarget(t, conn)
	keyFileExpr := remoteKeyFileExpr(isAdmin)
	restore := backupRemoteKeyFile(t, conn, keyFileExpr)
	defer restore()

	existing := newTestPubKeyBlob(t) + " ssh-pushkey-itest"
	if err := DeployKey(conn, existing, false); err != nil {
		t.Fatalf("key deployment failed: %v", err)
	}

	// 余分な主体には、どの Windows にもある Guests グループを使う。
	const other = "S-1-5-32-546"
	// 削除されたアカウントの代わりに、どのアカウントにも割り当てられない SID を使う。
	const deleted = "S-1-5-21-1-2-3-4999"
	grantDeleted := "$a = Get-Acl $keyFile; $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(" +
		"[Security.Principal.SecurityIdentifier]'" + deleted + "', 'FullControl', 'Allow'))); Set-Acl $keyFile $a"
	purgeDeleted := "$a.PurgeAccessRules([Security.Principal.SecurityIdentifier]'" + deleted + "'); Set-Acl -LiteralPath $f $a"
	tests := []struct {
		name, breakCmd, inSDDL, fixCmd string
		adminOnly                      bool // 所有者の変更と、Windows PowerShell 5.1 の Set-Acl には管理者権限が要る
	}{
		{"writer", "icacls $keyFile /grant '*" + other + ":(W)'", "BG", `/remove:g "*` + other + `"`, false},
		{"delete only", "icacls $keyFile /grant '*" + other + ":(D)'", "BG", `/remove:g "*` + other + `"`, false},
		{"deleted account", grantDeleted, deleted, purgeDeleted, true},
		{"owner", "icacls $keyFile /setowner '*" + other + "'", "BG", `/setowner "*S-1-5-32-544"`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.adminOnly && !isAdmin {
				t.Skip("needs an administrator account")
			}
			fix := "; icacls $keyFile " + tt.fixCmd + " | Out-Null"
			if tt.inSDDL == deleted {
				fix = "; $f = $keyFile; $a = Get-Acl -LiteralPath $f; " + tt.fixCmd
			}
			defer func() {
				if _, err := conn.runPowerShell(keyFileExpr + fix); err != nil {
					t.Errorf("failed to restore the key file permissions (manual cleanup may be required): %v", err)
				}
			}()
			before, err := conn.runPowerShell(keyFileExpr + "; " + tt.breakCmd + " | Out-Null" + keyFileStateExpr)
			if err != nil || !strings.Contains(markerValue(before, "STATE:"), tt.inSDDL) { // BG は SDDL での Guests
				t.Fatalf("failed to change the key file permissions: %v\noutput:\n%s", err, before)
			}

			for _, run := range []struct {
				name, key string
				dryRun    bool
			}{
				{"new key", newTestPubKeyBlob(t) + " ssh-pushkey-itest-new", false},
				{"existing key", existing, false},
				{"dry-run", existing, true},
			} {
				if err := DeployKey(conn, run.key, run.dryRun); err == nil || !strings.Contains(err.Error(), tt.fixCmd) {
					t.Errorf("%s: err = %v, want it to suggest %s", run.name, err, tt.fixCmd)
				}
			}
			after, err := conn.runPowerShell(keyFileExpr + keyFileStateExpr)
			if err != nil {
				t.Fatalf("read key file state: %v", err)
			}
			if b, a := markerValue(before, "STATE:"), markerValue(after, "STATE:"); a != b {
				t.Errorf("a rejected key file must not be changed\nbefore: %s\nafter:  %s", b, a)
			}

			if _, err := conn.runPowerShell(keyFileExpr + fix); err != nil {
				t.Fatalf("the suggested command failed: %v", err)
			}
			if err := DeployKey(conn, existing, false); err != nil {
				t.Errorf("deployment should succeed after the suggested command: %v", err)
			}
		})
	}
}

func TestIntegration_DeployKey(t *testing.T) {
	env := loadTestEnv(t)

	pubKey, _, err := resolveKey(os.Getenv("SSH_TEST_PUBKEY"))
	if err != nil {
		t.Fatalf("failed to read public key: %v", err)
	}

	conn := testConn(t, env)

	// 鍵ファイルを書き換えるテストは、すべて排他付きで退避してから始め、終了時に元へ戻す。
	isAdmin := resolveExpectedTarget(t, conn)
	restore := backupRemoteKeyFile(t, conn, remoteKeyFileExpr(isAdmin))
	defer restore()

	if err := DeployKey(conn, pubKey, false); err != nil {
		t.Fatalf("key deployment failed: %v", err)
	}

	// 2回目は追記せず（重複判定）、ACL の再設定だけで成功することを確認
	if err := DeployKey(conn, pubKey, false); err != nil {
		t.Fatalf("second deployment failed: %v", err)
	}
}

// TestIntegration_ExistingFilesStayReadable は、鍵ファイルと同じディレクトリに元からあったファイル
// （known_hosts・config・秘密鍵など）が、配置後も持ち主に読めることを確かめる。
//
// 配置はディレクトリの継承を外す。ディレクトリが継承できる ACE を持たないと、中のファイルが継承して
// いた ACE がすべて消え、持ち主も読めなくなる（一般ユーザー側の .ssh で実際に起きた）。
// この不具合が表に出るのは、配置前のディレクトリが親から ACE を継承している場合だけ。一度でも
// 配置済みで継承が外れたディレクトリでは、新しいファイルは既定の ACL で作られるので、修正前でも通る。
// 意味のある検証にするには、.ssh が無いアカウント（検証用仮想マシンをチェックポイントに戻した直後など）で回す。
func TestIntegration_ExistingFilesStayReadable(t *testing.T) {
	env := loadTestEnv(t)

	pubKey, _, err := resolveKey(os.Getenv("SSH_TEST_PUBKEY"))
	if err != nil {
		t.Fatalf("failed to read public key: %v", err)
	}

	conn := testConn(t, env)

	isAdmin := resolveExpectedTarget(t, conn)
	keyFileExpr := remoteKeyFileExpr(isAdmin)
	restore := backupRemoteKeyFile(t, conn, keyFileExpr)
	defer restore()

	// 退避（ディレクトリが無ければ作る）の後に、鍵ファイルの隣へ既存ファイルの代わりを置く。
	// id は hex のみなので引用符のエスケープは不要。
	sibling := keyFileExpr + "\n" +
		fmt.Sprintf("$sibling = Join-Path (Split-Path -Parent $keyFile) 'pushkey-test-sibling-%s'\n", newFixtureID(t))
	out, err := conn.runPowerShell(sibling +
		"[System.IO.File]::WriteAllText($sibling, 'SIBLING_CONTENT')\n" +
		"Write-Output \"SIBLING_CREATED:$sibling\"\n")
	if err != nil || !hasMarkerLine(out, "SIBLING_CREATED:") {
		t.Fatalf("failed to create a sibling file next to the key file: %v\noutput:\n%s", err, out)
	}
	siblingPath := markerValue(out, "SIBLING_CREATED:")

	// restore より先に走らせる（defer は LIFO）。ACE が消えていても持ち主は ACL を付け直せるので、
	// 付け直してから消す。
	defer func() {
		out, err := conn.runPowerShell(sibling +
			"if (Test-Path -LiteralPath $sibling) {\n" +
			"  $sid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value\n" +
			"  icacls $sibling /grant \"*${sid}:(F)\" | Out-Null\n" +
			"  Remove-Item -LiteralPath $sibling -Force\n" +
			"}\n" +
			"if (Test-Path -LiteralPath $sibling) { Write-Output 'SIBLING_LEFT' } else { Write-Output 'SIBLING_REMOVED' }\n")
		if err != nil || !hasMarkerLine(out, "SIBLING_REMOVED") {
			t.Errorf("failed to remove the sibling file %s; delete it manually: %v\noutput:\n%s", siblingPath, err, out)
		}
	}()

	if err := DeployKey(conn, pubKey, false); err != nil {
		t.Fatalf("key deployment failed: %v", err)
	}

	out, err = conn.runPowerShell(sibling +
		"try { Write-Output (\"SIBLING_READ:\" + [System.IO.File]::ReadAllText($sibling)) }\n" +
		"catch { Write-Output (\"SIBLING_DENIED:\" + $_.Exception.Message) }\n")
	if err != nil {
		t.Fatalf("failed to read back the sibling file: %v", err)
	}
	if got := markerValue(out, "SIBLING_READ:"); got != "SIBLING_CONTENT" {
		t.Errorf("a file that already existed next to the key file became unreadable after deployment: %s\noutput:\n%s",
			siblingPath, out)
	}
}

// TestIntegration_DuplicateByBlob は blob 単位の重複判定（PowerShell 実行時挙動）を実機で検証する。
// ユニットテストは生成スクリプトの文字列一致しか見られないため、実際の
// Get-Content ループ / -split / -ceq 比較が意図通り動くかはここでしか確認できない。
func TestIntegration_DuplicateByBlob(t *testing.T) {
	env := loadTestEnv(t)

	pubKey, _, err := resolveKey(os.Getenv("SSH_TEST_PUBKEY"))
	if err != nil {
		t.Fatalf("failed to read public key: %v", err)
	}

	conn := testConn(t, env)

	isAdmin := resolveExpectedTarget(t, conn)
	// 鍵の配置から option 行での上書きまで、すべて排他付きの退避の内側で行う。
	keyFileExpr := remoteKeyFileExpr(isAdmin)
	restore := backupRemoteKeyFile(t, conn, keyFileExpr)
	defer restore()

	// 鍵を配置しておく（既にあれば idempotent にスキップされる）
	if err := DeployKey(conn, pubKey, false); err != nil {
		t.Fatalf("key deployment failed: %v", err)
	}

	blob, err := pubKeyBlob(pubKey)
	if err != nil {
		t.Fatalf("pubKeyBlob failed: %v", err)
	}

	// 核心: 同一 blob・別コメントでも重複と判定されること（dry-run の DRY_RUN_DUP を確認）
	variant := blob + " a-different-comment@elsewhere"
	out, err := conn.runPowerShell(buildDeployScript(variant, blob, true))
	if err != nil {
		t.Fatalf("dry-run (variant) failed: %v", err)
	}
	if !strings.Contains(out, "DRY_RUN_DUP:True") {
		t.Errorf("same blob with a different comment must be detected as duplicate\noutput:\n%s", out)
	}

	// false-positive 防止: 別の鍵は重複と誤判定されないこと
	otherBlob := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINOTAREALKEYforDedupFalsePositiveCheck00"
	out, err = conn.runPowerShell(buildDeployScript(otherBlob+" x@y", otherBlob, true))
	if err != nil {
		t.Fatalf("dry-run (other) failed: %v", err)
	}
	if !strings.Contains(out, "DRY_RUN_DUP:False") {
		t.Errorf("a distinct key must not be flagged as duplicate\noutput:\n%s", out)
	}

	// options 前置行（command="..." <type> <base64> ...）でも鍵本体を検知できること。
	// 冒頭で退避済みなので、option 行のみで上書き → dry-run スキャン → defer で必ず元へ復元する
	// （残置すると実ホスト上の有効な authorization になるため）。
	// 平文の鍵行も残すと壊れたスキャナでも True になり判別力が失われるので、敢えて option 行だけにする。

	// command="..." 付きで test 鍵 blob を唯一の行として書き込む（UTF-8 BOM なし、末尾改行付き）。
	optionLine := `command="echo hi" ` + blob + " injected-with-options"
	escapedLine := strings.ReplaceAll(optionLine, "'", "''")
	if _, err := conn.runPowerShell(keyFileExpr + fmt.Sprintf(
		"; $enc = New-Object System.Text.UTF8Encoding($false); [IO.File]::WriteAllText($keyFile, '%s' + \"`n\", $enc)",
		escapedLine)); err != nil {
		t.Fatalf("failed to inject option-bearing line: %v", err)
	}

	out, err = conn.runPowerShell(buildDeployScript(pubKey, blob, true))
	if err != nil {
		t.Fatalf("dry-run (option-bearing) failed: %v", err)
	}
	if !strings.Contains(out, "DRY_RUN_DUP:True") {
		t.Errorf("a key present on an options-prefixed line must be detected as duplicate\noutput:\n%s", out)
	}
}

// TestIntegration_AppendToFileWithoutTrailingNewline は、末尾改行なしで終わる既存の
// authorized_keys へ鍵を追記しても新旧の鍵が1行に連結しない（末尾改行ガードが実機で効く）
// ことを検証する。ユニットテストは生成スクリプトの文字列順序しか見られず、PowerShell の
// ReadAllBytes 判定 / AppendAllText の実挙動はここでしか確認できない。
func TestIntegration_AppendToFileWithoutTrailingNewline(t *testing.T) {
	env := loadTestEnv(t)

	pubKey, _, err := resolveKey(os.Getenv("SSH_TEST_PUBKEY"))
	if err != nil {
		t.Fatalf("failed to read public key: %v", err)
	}
	blob, err := pubKeyBlob(pubKey)
	if err != nil {
		t.Fatalf("pubKeyBlob failed: %v", err)
	}

	conn := testConn(t, env)

	isAdmin := resolveExpectedTarget(t, conn)

	// $keyFile の決定は buildDeployScript と同じ式に合わせる。退避は排他付き
	// （.ssh ディレクトリが無ければ退避スクリプトが作る。WriteAllText はディレクトリが無いと失敗する）。
	keyFileExpr := remoteKeyFileExpr(isAdmin)
	restore := backupRemoteKeyFile(t, conn, keyFileExpr)
	defer restore()

	// 配置する鍵とは別 blob の既存行を、末尾改行なし（核心条件）で書き込む。
	// 別 blob なので DeployKey は重複と判定せず必ず追記する。
	seedLine := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITRAILINGNEWLINESEEDKEY000000000000000 seed@host"
	escapedSeed := strings.ReplaceAll(seedLine, "'", "''")
	if _, err := conn.runPowerShell(keyFileExpr + fmt.Sprintf(
		"; $enc = New-Object System.Text.UTF8Encoding($false); [IO.File]::WriteAllText($keyFile, '%s', $enc)",
		escapedSeed)); err != nil {
		t.Fatalf("failed to seed file without trailing newline: %v", err)
	}

	// 実書き込み（dry-run でない）で鍵を追記する。
	if err := DeployKey(conn, pubKey, false); err != nil {
		t.Fatalf("key deployment failed: %v", err)
	}

	// 検証は remote 側で完結させ、行数と blob 存在のみをマーカー出力する
	// （ファイル内容を Go 側へ吸い上げると CLIXML 初期化ノイズが混ざるため）。
	escapedBlob := strings.ReplaceAll(blob, "'", "''")
	check := keyFileExpr + fmt.Sprintf(
		"; $lines = @(Get-Content $keyFile | Where-Object { $_.Trim() -ne '' })"+
			"; Write-Output \"LINECOUNT:$($lines.Count)\""+
			"; $hasNew = ($lines | Where-Object { $_ -like '*%s*' }).Count"+
			"; Write-Output \"HASNEW:$hasNew\"",
		escapedBlob)
	out, err := conn.runPowerShell(check)
	if err != nil {
		t.Fatalf("failed to inspect appended file: %v", err)
	}

	// 末尾改行なしファイルでも seed 行と新鍵が別行になり、合計2行であること。
	// 連結バグが再発すると1行になり LINECOUNT:1 となる。
	if !strings.Contains(out, "LINECOUNT:2") {
		t.Errorf("appending to a file without a trailing newline must keep keys on separate lines (want 2 lines)\noutput:\n%s", out)
	}
	if !strings.Contains(out, "HASNEW:1") {
		t.Errorf("the newly deployed key must be present on its own line\noutput:\n%s", out)
	}
}

// TestIntegration_ReapplyACLOnExistingKey は、鍵が既に配置済みでも DeployKey が ACL を
// 設定し直すことを検証する。前回の実行で追記後に icacls が失敗した状態を、継承の再有効化で
// 再現する（継承 ACE が残り、保護フラグが外れた状態）。修正前は重複判定で即終了していたため、
// 再実行しても ACL は崩れたままだった。
//
// 管理者側では、以前の版が残した状態（実行した管理者の ACE と所有権）も合わせて再現し、それが
// 取り除かれることと、C:\ProgramData\ssh の ACL が変わらないことを確かめる（Issue #50）。
func TestIntegration_ReapplyACLOnExistingKey(t *testing.T) {
	env := loadTestEnv(t)

	pubKey, _, err := resolveKey(os.Getenv("SSH_TEST_PUBKEY"))
	if err != nil {
		t.Fatalf("failed to read public key: %v", err)
	}

	conn := testConn(t, env)

	isAdmin := resolveExpectedTarget(t, conn)

	// $keyFile / $sshDir の決定は buildDeployScript と同じ式に合わせる（$sshDir は $keyFile の親）。
	keyFileExpr := remoteKeyFileExpr(isAdmin)
	pathExpr := keyFileExpr + "; $sshDir = Split-Path -Parent $keyFile" +
		"; $sid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value"

	// 鍵の配置から ACL の破壊・修復まで、すべて排他付きの退避の内側で行う。
	restore := backupRemoteKeyFile(t, conn, keyFileExpr)
	defer restore()

	// ACL を崩すコマンドと、DeployKey が修復できなかった場合の後始末。崩れたまま残すと、sshd が
	// 鍵ファイルを拒否し得る。付ける ACE は buildDeployScript と同じにする。
	// 後始末は退避（ロック取得）より後に登録する。defer は LIFO なので、ロックを持ったまま、鍵ファイルの
	// 内容の復元より先に走る。退避がロック中や中断の跡で t.Fatalf した場合は登録されず、他の実行の
	// ファイルに触らない。
	corrupt := "; icacls $sshDir /inheritance:e | Out-Null; icacls $keyFile /inheritance:e | Out-Null"
	repair := "; icacls $sshDir /inheritance:r /grant '*S-1-5-18:(OI)(CI)(F)' /grant '*S-1-5-32-544:(OI)(CI)(F)' /grant \"*${sid}:(OI)(CI)(F)\" | Out-Null" +
		"; icacls $keyFile /inheritance:r /grant '*S-1-5-18:(F)' /grant '*S-1-5-32-544:(F)' /grant \"*${sid}:(F)\" | Out-Null"
	if isAdmin {
		corrupt = "; icacls $keyFile /inheritance:e /grant \"*${sid}:(F)\" | Out-Null; icacls $keyFile /setowner \"*${sid}\" | Out-Null"
		repair = "; icacls $keyFile /inheritance:r /grant '*S-1-5-18:(F)' /grant '*S-1-5-32-544:(F)' | Out-Null" +
			"; icacls $keyFile /remove:g \"*${sid}\" | Out-Null; icacls $keyFile /setowner '*S-1-5-32-544' | Out-Null"
	}
	defer func() {
		if _, rerr := conn.runPowerShell(pathExpr + repair); rerr != nil {
			t.Errorf("failed to restore ACL (manual cleanup may be required): %v", rerr)
		}
	}()

	// 鍵を配置済みの状態にする（既にあれば重複扱い）
	if err := DeployKey(conn, pubKey, false); err != nil {
		t.Fatalf("key deployment failed: %v", err)
	}

	before, err := conn.runPowerShell(pathExpr + corrupt +
		"; if ((Get-Acl $keyFile).AreAccessRulesProtected) { Write-Output 'CORRUPT:False' } else { Write-Output 'CORRUPT:True' }" +
		"; Write-Output ('DIR_SDDL:' + (Get-Acl $sshDir).Sddl)")
	if err != nil {
		t.Fatalf("failed to corrupt ACL: %v", err)
	}
	if !hasMarkerLine(before, "CORRUPT:True") {
		t.Fatalf("precondition: key file ACL should be inheritable after corruption\noutput:\n%s", before)
	}

	// 再実行で修復されること
	if err := DeployKey(conn, pubKey, false); err != nil {
		t.Fatalf("redeployment failed: %v", err)
	}

	// 検証は remote 側で完結させ、マーカーだけを返す。継承が外れ（保護フラグ）、継承 ACE が無く、
	// 期待する主体の FullControl が揃っていること。期待しない主体の ACE は、読み取りだけなら
	// 数えない（icacls /grant は既存の明示 ACE を消さず、sshd も拒否しないため）。
	check := pathExpr +
		"; $allowed = @('S-1-5-18', 'S-1-5-32-544', $sid)" +
		"; foreach ($e in @(@('DIR', $sshDir), @('FILE', $keyFile))) {" +
		"  $acl = Get-Acl $e[1]" +
		"; $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))" +
		"; $inherited = @($rules | Where-Object { $_.IsInherited }).Count" +
		"; $full = @($rules | Where-Object { $allowed -contains $_.IdentityReference.Value -and $_.AccessControlType -eq 'Allow' -and $_.FileSystemRights -eq 'FullControl' }).Count" +
		"; $own = @($rules | Where-Object { $_.IdentityReference.Value -eq $sid }).Count" +
		"; Write-Output \"$($e[0])_PROTECTED:$($acl.AreAccessRulesProtected)\"" +
		"; Write-Output \"$($e[0])_INHERITED:$inherited\"" +
		"; Write-Output \"$($e[0])_FULL:$full\"" +
		"; Write-Output \"$($e[0])_OWN:$own\"" +
		" }" +
		"; Write-Output ('FILE_OWNER:' + (Get-Acl $keyFile).GetOwner([System.Security.Principal.SecurityIdentifier]).Value)" +
		"; Write-Output ('DIR_SDDL:' + (Get-Acl $sshDir).Sddl)"
	out, err := conn.runPowerShell(check)
	if err != nil {
		t.Fatalf("failed to inspect ACL: %v", err)
	}
	wants := []string{
		"DIR_PROTECTED:True", "DIR_INHERITED:0", "DIR_FULL:3",
		"FILE_PROTECTED:True", "FILE_INHERITED:0", "FILE_FULL:3", "FILE_OWN:1",
	}
	if isAdmin {
		wants = []string{
			"FILE_PROTECTED:True", "FILE_INHERITED:0", "FILE_FULL:2", "FILE_OWN:0", "FILE_OWNER:S-1-5-32-544",
			"DIR_SDDL:" + markerValue(before, "DIR_SDDL:"),
		}
	}
	for _, want := range wants {
		if !hasMarkerLine(out, want) {
			t.Errorf("ACL should be repaired on redeploy of an existing key (missing %q)\noutput:\n%s", want, out)
		}
	}
}

// TestIntegration_LeftoverAccessScript は、以前の版が残した個人の権限を調べるスクリプトが、それだけを
// 見つけて取り除くことを、一時フォルダーで確かめる。実際の C:\ProgramData\ssh には触らない。
func TestIntegration_LeftoverAccessScript(t *testing.T) {
	env := loadTestEnv(t)
	if !expectAdminKeyFile(t) {
		t.Skip("needs an administrator account")
	}
	conn := testConn(t, env)
	script, err := os.ReadFile("scripts/leftover-admin-access.ps1")
	if err != nil {
		t.Fatal(err)
	}

	// 以前の版が付けた「継承なしのフルコントロール」を、本人と削除されたアカウントに付ける。
	// Guests への読み取りなど、ほかの権限は残ること。
	// 消すときの確認は 1 件に 1 回なので、4 件に Y を 4 回だけ答える。
	out, err := conn.runPowerShell("$d = Join-Path $env:TEMP 'pushkey-test-leftover-" + newFixtureID(t) + "'\n" +
		"$s = \"$d.ps1\"; $k = Join-Path $d 'administrators_authorized_keys'\n" +
		"$sid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value\n" +
		"function Get-State { (Get-Acl $d).Sddl + ' ' + (Get-Acl $k).Sddl }\n" +
		"function Invoke-Script { $input | & powershell -NoProfile -ExecutionPolicy Bypass -Command \"& '$s' -SshDir '$d' $args; exit `$LASTEXITCODE\" | Out-Null; $LASTEXITCODE }\n" +
		"try {\n" +
		"  New-Item -ItemType Directory $d | Out-Null; Set-Content $k 'x'\n" +
		"  [IO.File]::WriteAllBytes($s, [Convert]::FromBase64String('" + base64.StdEncoding.EncodeToString(script) + "'))\n" +
		"  icacls $d /inheritance:r /grant '*S-1-5-18:(OI)(CI)(F)' /grant '*S-1-5-32-544:(OI)(CI)(F)' /grant '*S-1-5-32-546:(OI)(CI)(RX)' | Out-Null\n" +
		"  icacls $k /inheritance:r /grant '*S-1-5-18:(F)' /grant '*S-1-5-32-544:(F)' | Out-Null\n" +
		"  $clean = Get-State; Write-Output \"CLEAN_EXIT:$(Invoke-Script)\"\n" +
		"  foreach ($p in @($d, $k)) {\n" +
		"    $a = Get-Acl $p\n" +
		"    foreach ($who in @($sid, 'S-1-5-21-1-2-3-4999')) { $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$who, 'FullControl', 'Allow'))) }\n" +
		"    Set-Acl $p $a\n" +
		"  }\n" +
		"  $left = Get-State; Write-Output \"SEEDED:$($left -ne $clean)\"\n" +
		"  Write-Output \"REPORT_EXIT:$(Invoke-Script)\"; Write-Output \"REPORT_UNCHANGED:$((Get-State) -eq $left)\"\n" +
		"  Write-Output \"REMOVE_EXIT:$('Y', 'Y', 'Y', 'Y' | Invoke-Script '-Remove' '-Confirm')\"; Write-Output \"REMOVED:$((Get-State) -eq $clean)\"\n" +
		"} finally { Remove-Item -Recurse -Force $d, $s -ErrorAction SilentlyContinue }\n")
	if err != nil {
		t.Fatalf("failed to run the script: %v\noutput:\n%s", err, out)
	}
	for _, want := range []string{"CLEAN_EXIT:0", "SEEDED:True", "REPORT_EXIT:1", "REPORT_UNCHANGED:True", "REMOVE_EXIT:0", "REMOVED:True"} {
		if !hasMarkerLine(out, want) {
			t.Errorf("missing %q\noutput:\n%s", want, out)
		}
	}
}
