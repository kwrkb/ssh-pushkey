package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// テスト用に固定の正規 ed25519 公開鍵
const validEd25519PubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBwa4JTkbuiW41olDGfQiKbxFUH+2cU4Yqs1MWkyIAHX test@example"

func TestParseSshAddOutput(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		expect string
	}{
		{
			name:   "single key",
			input:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample user@host\n",
			expect: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample user@host",
		},
		{
			name:   "multiple keys returns first",
			input:  "ssh-rsa AAAAB3Nza first@host\nssh-ed25519 AAAAC3Nza second@host\n",
			expect: "ssh-rsa AAAAB3Nza first@host",
		},
		{
			name:   "empty output",
			input:  "",
			expect: "",
		},
		{
			name:   "whitespace only",
			input:  "  \n  \n",
			expect: "",
		},
		{
			name:   "sk-ssh-ed25519 FIDO key",
			input:  "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1 fido@host\n",
			expect: "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1 fido@host",
		},
		{
			name:   "sk-ecdsa FIDO key",
			input:  "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNr fido@host\n",
			expect: "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNr fido@host",
		},
		{
			name:   "agent has no identities message",
			input:  "The agent has no identities.\n",
			expect: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseSshAddOutput(tt.input)
			if got != tt.expect {
				t.Errorf("parseSshAddOutput(%q) = %q, want %q", tt.input, got, tt.expect)
			}
		})
	}
}

func TestFindNewestPubKey(t *testing.T) {
	dir := t.TempDir()

	// Create older key
	older := filepath.Join(dir, "id_rsa.pub")
	if err := os.WriteFile(older, []byte("ssh-rsa AAAAB3Nza old@host"), 0644); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-1 * time.Hour)
	os.Chtimes(older, oldTime, oldTime)

	// Create newer key
	newer := filepath.Join(dir, "id_ed25519.pub")
	if err := os.WriteFile(newer, []byte("ssh-ed25519 AAAAC3Nza new@host"), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := findNewestPubKeyIn(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != newer {
		t.Errorf("findNewestPubKeyIn() = %q, want %q", got, newer)
	}
}

func TestFindNewestPubKey_NoKeys(t *testing.T) {
	dir := t.TempDir()

	_, err := findNewestPubKeyIn(dir)
	if err == nil {
		t.Fatal("expected error for empty directory, got nil")
	}
}

func TestFindNewestPubKey_SingleKey(t *testing.T) {
	dir := t.TempDir()

	only := filepath.Join(dir, "id_ecdsa.pub")
	if err := os.WriteFile(only, []byte("ecdsa-sha2-nistp256 AAAAE2Vj key@host"), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := findNewestPubKeyIn(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != only {
		t.Errorf("findNewestPubKeyIn() = %q, want %q", got, only)
	}
}

func TestFindNewestPubKey_IgnoresNonIdFiles(t *testing.T) {
	dir := t.TempDir()

	// This should NOT match the id_*.pub pattern
	other := filepath.Join(dir, "authorized_keys.pub")
	if err := os.WriteFile(other, []byte("ssh-rsa AAAAB3Nza other@host"), 0644); err != nil {
		t.Fatal(err)
	}

	// Only id_*.pub should match
	key := filepath.Join(dir, "id_rsa.pub")
	if err := os.WriteFile(key, []byte("ssh-rsa AAAAB3Nza user@host"), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := findNewestPubKeyIn(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != key {
		t.Errorf("findNewestPubKeyIn() = %q, want %q", got, key)
	}
}

func writeTempPubKey(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "test.pub")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp pub key: %v", err)
	}
	return path
}

func TestReadPubKey_ValidSingleKey(t *testing.T) {
	path := writeTempPubKey(t, validEd25519PubKey+"\n")

	got, err := readPubKey(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != validEd25519PubKey {
		t.Errorf("readPubKey returned %q, want %q", got, validEd25519PubKey)
	}
}

func TestReadPubKey_TrailingBlankLines(t *testing.T) {
	path := writeTempPubKey(t, validEd25519PubKey+"\n\n   \n")

	got, err := readPubKey(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != validEd25519PubKey {
		t.Errorf("readPubKey returned %q, want %q", got, validEd25519PubKey)
	}
}

func TestReadPubKey_Empty(t *testing.T) {
	path := writeTempPubKey(t, "")

	if _, err := readPubKey(path); err == nil {
		t.Error("expected error for empty file, got nil")
	} else if !strings.Contains(err.Error(), "empty") {
		t.Errorf("error should mention empty, got %v", err)
	}
}

func TestReadPubKey_WhitespaceOnly(t *testing.T) {
	path := writeTempPubKey(t, "   \n\n\t\n")

	if _, err := readPubKey(path); err == nil {
		t.Error("expected error for whitespace-only file, got nil")
	} else if !strings.Contains(err.Error(), "empty") {
		t.Errorf("error should mention empty, got %v", err)
	}
}

func TestReadPubKey_MultipleKeys(t *testing.T) {
	path := writeTempPubKey(t, validEd25519PubKey+"\n"+validEd25519PubKey+"\n")

	if _, err := readPubKey(path); err == nil {
		t.Error("expected error for multiple keys, got nil")
	} else if !strings.Contains(err.Error(), "exactly one key") {
		t.Errorf("error should mention 'exactly one key', got %v", err)
	}
}

func TestReadPubKey_InvalidFormat(t *testing.T) {
	path := writeTempPubKey(t, "ssh-rsa GARBAGE comment\n")

	if _, err := readPubKey(path); err == nil {
		t.Error("expected error for invalid key format, got nil")
	} else if !strings.Contains(err.Error(), "invalid public key format") {
		t.Errorf("error should mention 'invalid public key format', got %v", err)
	}
}

func TestReadPubKey_TooFewFields(t *testing.T) {
	path := writeTempPubKey(t, "just-one-token\n")

	if _, err := readPubKey(path); err == nil {
		t.Error("expected error for malformed key, got nil")
	}
}

func TestValidatePubKeyLine_Valid(t *testing.T) {
	got, err := validatePubKeyLine(validEd25519PubKey + "\r\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != validEd25519PubKey {
		t.Errorf("validatePubKeyLine returned %q, want %q", got, validEd25519PubKey)
	}
}

func TestValidatePubKeyLine_TrimsLeadingAndTrailingSpaces(t *testing.T) {
	got, err := validatePubKeyLine("  \t" + validEd25519PubKey + " \t\r\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != validEd25519PubKey {
		t.Errorf("validatePubKeyLine returned %q, want %q (no leading/trailing spaces)", got, validEd25519PubKey)
	}
}

func TestValidatePubKeyLine_Invalid(t *testing.T) {
	if _, err := validatePubKeyLine("not a key"); err == nil {
		t.Error("expected error for invalid input, got nil")
	}
}

func TestPubKeyBlob(t *testing.T) {
	const blob = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBwa4JTkbuiW41olDGfQiKbxFUH+2cU4Yqs1MWkyIAHX"

	cases := []struct {
		name string
		in   string
	}{
		{"with comment", blob + " test@example"},
		{"no comment", blob},
		{"different comment same key", blob + " other-host"},
		{"trailing whitespace", blob + " test@example  "},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := pubKeyBlob(c.in)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != blob {
				t.Errorf("pubKeyBlob(%q) = %q, want %q", c.in, got, blob)
			}
		})
	}
}

func TestPubKeyBlob_Invalid(t *testing.T) {
	if _, err := pubKeyBlob("not a key"); err == nil {
		t.Error("expected error for invalid input, got nil")
	}
}

func TestLoginHint(t *testing.T) {
	tests := []struct {
		err  error
		dest string
		want bool
	}{
		{errSSHFailed, `CORP\admin@host`, true},
		{errSSHFailed, "admin@host", false},
		{errSSHFailed, "myserver", false},
		{errRemoteTimeout, `CORP\admin@host`, false},
	}
	for _, tt := range tests {
		got := loginHint(tt.err, &sshConn{dest: tt.dest})
		if (got != "") != tt.want {
			t.Errorf("loginHint(%v, %q) = %q, want a hint: %v", tt.err, tt.dest, got, tt.want)
		}
		if tt.want && !strings.Contains(got, `User CORP\admin`) {
			t.Errorf("hint does not show the User line: %q", got)
		}
	}
	if got := loginHint(errSSHFailed, &sshConn{dest: "admin@host", batch: true}); !strings.Contains(got, "not a terminal") {
		t.Errorf("no hint for a run without a terminal: %q", got)
	}
}

func TestExpandHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	want := filepath.Join(home, ".ssh", "id_rsa.pub")
	tests := map[string]string{
		"~/.ssh/id_rsa.pub": want,
		".ssh/id_rsa.pub":   ".ssh/id_rsa.pub",
		"./~/key.pub":       "./~/key.pub",
		"~other/key.pub":    "~other/key.pub",
		"~":                 "~",
	}
	// Windows 以外では、~\ で始まるのはただのファイル名。
	tests[`~\.ssh\id_rsa.pub`] = `~\.ssh\id_rsa.pub`
	if runtime.GOOS == "windows" {
		tests[`~\.ssh\id_rsa.pub`] = want
	}
	for in, want := range tests {
		got, err := expandHome(in)
		if err != nil || got != want {
			t.Errorf("expandHome(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
}

func TestResolveKey_ExpandsHome(t *testing.T) {
	path := writeTempPubKey(t, validEd25519PubKey+"\n")
	t.Setenv("HOME", filepath.Dir(path))
	t.Setenv("USERPROFILE", filepath.Dir(path))

	_, source, err := resolveKey("~/" + filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	if source != path {
		t.Errorf("source = %q, want %q", source, path)
	}
}

func TestExtraArgsError(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"u@h", "-p", "2222"}, "options must come before the host: put -p before u@h"},
		{[]string{"u@h", "u@h2"}, "unexpected argument after the host"},
	}
	for _, tt := range tests {
		if err := extraArgsError(tt.args); !strings.Contains(err.Error(), tt.want) {
			t.Errorf("extraArgsError(%q) = %v, want it to contain %q", tt.args, err, tt.want)
		}
	}
}

// testCertificate は validEd25519PubKey に対する SSH 証明書の行を返す。
func testCertificate(t *testing.T) string {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(validEd25519PubKey))
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
}

func TestCertificatesAreNotDeployed(t *testing.T) {
	cert := testCertificate(t)

	if _, err := readPubKey(writeTempPubKey(t, cert+"\n")); err == nil || !strings.Contains(err.Error(), "SSH certificate") {
		t.Errorf("-i with a certificate: err = %v", err)
	}
	if got := parseSshAddOutput(cert + "\n" + validEd25519PubKey + "\n"); got != validEd25519PubKey {
		t.Errorf("parseSshAddOutput picked %q", got)
	}

	dir := t.TempDir()
	key := filepath.Join(dir, "id_ed25519.pub")
	certPath := filepath.Join(dir, "id_ed25519-cert.pub")
	for path, age := range map[string]time.Duration{key: time.Hour, certPath: 0} {
		if err := os.WriteFile(path, nil, 0644); err != nil {
			t.Fatal(err)
		}
		mtime := time.Now().Add(-age)
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := findNewestPubKeyIn(dir); err != nil || got != key {
		t.Errorf("findNewestPubKeyIn = %q, %v, want %q", got, err, key)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, err := findNewestPubKeyIn(dir); err == nil {
		t.Error("a directory with only a certificate must be reported as having no public key")
	}
}

func TestReadPubKey_WrongFiles(t *testing.T) {
	if got, err := readPubKey(writeTempPubKey(t, "\ufeff"+validEd25519PubKey+"\r\n")); err != nil || got != validEd25519PubKey {
		t.Errorf("UTF-8 with BOM: %q, %v", got, err)
	}
	if _, err := readPubKey(writeTempPubKey(t, "\xff\xfes\x00s\x00h\x00")); err == nil || !strings.Contains(err.Error(), "UTF-16") {
		t.Errorf("UTF-16: err = %v", err)
	}
	// 秘密鍵に見える行を、ソースにそのまま書かない。
	private := "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nAAAA\n-----END OPENSSH " + "PRIVATE KEY-----\n"
	if _, err := readPubKey(writeTempPubKey(t, private)); err == nil || !strings.Contains(err.Error(), "is a private key") {
		t.Errorf("private key: err = %v", err)
	}
}

func TestQuoteForAnyShell(t *testing.T) {
	tests := []struct {
		in, want string // want が空なら、囲めないと判断すること
	}{
		{"user@192.168.1.10", "user@192.168.1.10"},
		{"C:/Users/me/.ssh/id_ed25519", "C:/Users/me/.ssh/id_ed25519"},
		{"C:/Users/John Smith/.ssh/id", `"C:/Users/John Smith/.ssh/id"`},
		{`DOMAIN\user@host`, `"DOMAIN\user@host"`},
		{"a,b", `"a,b"`}, // PowerShell では配列になる
		{"~/x", `"~/x"`},
		{"山田/id", `"山田/id"`},
		{"O'Neil", `"O'Neil"`},
		{"a&b;c|d", `"a&b;c|d"`},
		{"@x", `"@x"`}, // PowerShell では変数の展開になる
		{"", `""`},
		{`a"b`, ""}, {"a$b", ""}, {"a`b", ""}, {"a!b", ""}, {"%h:%p", ""}, {"a\u201cb", ""}, {"a\nb", ""},
		{`//server\\share`, ""}, {`dir\`, ""},
	}
	for _, tt := range tests {
		if got, ok := quoteForAnyShell(tt.in); got != tt.want || ok != (tt.want != "") {
			t.Errorf("quoteForAnyShell(%q) = %q, %v; want %q", tt.in, got, ok, tt.want)
		}
	}
}

func TestVerifyHint(t *testing.T) {
	dir := t.TempDir()
	withPrivate, pubOnly := filepath.Join(dir, "id_a"), filepath.Join(dir, "id_b.pub")
	for _, f := range []string{withPrivate, withPrivate + ".pub", pubOnly} {
		if err := os.WriteFile(f, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	key := newTestPubKeyBlob(t) + " x@y"
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	quoted := func(p string) string {
		q, ok := quoteForAnyShell(filepath.ToSlash(p))
		if !ok {
			t.Skipf("the temporary folder %s cannot be shown in a command", p)
		}
		return q
	}
	const fixed = ` -o IdentitiesOnly=yes -o IdentityAgent=none -o PubkeyAuthentication=yes` +
		` -o "PreferredAuthentications=publickey,keyboard-interactive,password" -o ControlPath=none -o FingerprintHash=sha256` +
		` -o "PubkeyAcceptedKeyTypes=-*-cert-v01@openssh.com" -o PKCS11Provider=none`
	const noPrivate, hostKey = "private key was not found", "verifies the host key"
	overrides := []string{"RemoteCommand=none", "SessionType=default", "StdinNull=no", "ForkAfterAuthentication=no"}
	const overridden = " -o RemoteCommand=none -o SessionType=default"

	tests := []struct {
		name, source string
		o            sshOptions
		overrides    []string
		want         []string
		banned       []string
	}{
		{"private key next to .pub", withPrivate + ".pub", sshOptions{}, overrides,
			[]string{"ssh -v -i " + quoted(withPrivate) + fixed + overridden + " u@h exit\n"}, []string{noPrivate, hostKey, " -p ", "StdinNull"}},
		{"old ssh", withPrivate + ".pub", sshOptions{}, nil, []string{fixed + " u@h exit\n"}, []string{"RemoteCommand"}},
		{"only .pub", pubOnly, sshOptions{}, nil, []string{"ssh -v -i " + quoted(pubOnly) + fixed + " u@h exit\n", noPrivate}, nil},
		{"port and options", withPrivate + ".pub", sshOptions{port: 2222, options: []string{"ProxyJump=bastion", "IdentityFile=~/.ssh/old",
			"identitiesonly yes", " PreferredAuthentications = password", "LogLevel=ERROR", "PubkeyAcceptedAlgorithms=ssh-rsa", "PKCS11Provider=/x.so", "FingerprintHash=md5", "ConnectTimeout 5"}}, nil,
			[]string{fixed + ` -p 2222 -o ProxyJump=bastion -o "ConnectTimeout 5" u@h exit` + "\n"},
			[]string{"old", "= password", "LogLevel", "identitiesonly yes", "ssh-rsa", "x.so", "md5"}},
		{"from ssh-agent", agentKeySource, sshOptions{port: 2222}, nil, []string{"ssh -v -i KEY.pub" + fixed + " -p 2222 u@h exit\n", "save this line as KEY.pub", "     " + strings.TrimSuffix(key, " x@y") + "\n"}, []string{agentKeySource}},
		{"option no shell agrees on", withPrivate + ".pub", sshOptions{options: []string{"ProxyCommand=nc %h %p", "ConnectTimeout=5"}}, nil,
			[]string{fixed + " -o ConnectTimeout=5 u@h exit\n", "add your option -o ProxyCommand=nc %h %p,"}, nil},
		{"path no shell agrees on", "/a$b/id.pub", sshOptions{}, nil, []string{"ssh -v -i KEY -o", "Replace KEY with /a$b/id.pub,"}, nil},
		{"destination no shell agrees on", withPrivate + ".pub", sshOptions{dest: "sales$account@h"}, nil,
			[]string{fixed + " HOST exit\n", "Replace HOST with sales$account@h,"}, []string{"sales$account@h exit"}},
		{"insecure", withPrivate + ".pub", sshOptions{insecure: true}, nil, []string{hostKey}, []string{"StrictHostKeyChecking"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.o.dest == "" {
				tt.o.dest = "u@h"
			}
			got := verifyHint(key, tt.source, tt.o, tt.overrides)
			for _, want := range append(tt.want, "     ED25519 "+ssh.FingerprintSHA256(pk)+"\n", "Offering public key:", "Server accepts key:") {
				if !strings.Contains(got, want) {
					t.Errorf("hint should contain %q, got:\n%s", want, got)
				}
			}
			// 一時フォルダーのパスは環境で変わる（macOS の /var/folders など）ので、調べる対象から外す。
			rest := strings.ReplaceAll(got, filepath.ToSlash(dir), "")
			for _, banned := range tt.banned {
				if strings.Contains(rest, banned) {
					t.Errorf("hint must not contain %q, got:\n%s", banned, got)
				}
			}
		})
	}
}
