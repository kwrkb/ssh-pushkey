package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// cmdExeMaxCommandLine は cmd.exe が受け付けるコマンドラインの上限（文字数）。
// https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/command-line-string-limitation
const cmdExeMaxCommandLine = 8191

// このテストの実行ファイルは、環境変数しだいで ssh や SSH_ASKPASS の代わりとしても動く。
const (
	fakeSSHEnv = "PUSHKEY_TEST_FAKE_SSH"
	askpassEnv = "PUSHKEY_TEST_ASKPASS"
)

// fakeSSH は、ssh の代わりに動くときのふるまい。
type fakeSSH struct {
	Output  string // 標準出力に返す内容
	Exit    int
	Hang    bool     // 出力の後、終わらずに待ち続ける
	Release string   // このファイルができたら、Hang をやめて終わる
	Record  string   // 受け取った引数と標準入力を書くファイル
	Unknown []string // 知らない設定の名前。渡されたら、古い ssh と同じく 255 で終わる
}

type fakeSSHCall struct {
	Args  []string
	Stdin string
}

func TestMain(m *testing.M) {
	if spec := os.Getenv(fakeSSHEnv); spec != "" {
		runFakeSSH(spec)
	}
	if os.Getenv(askpassEnv) != "" {
		fmt.Println(os.Getenv("SSH_TEST_PASSWORD"))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runFakeSSH(spec string) {
	var f fakeSSH
	if err := json.Unmarshal([]byte(spec), &f); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(99)
	}
	for _, name := range f.Unknown {
		if strings.Contains(strings.Join(os.Args[1:], " "), name+"=") {
			os.Exit(255)
		}
	}
	stdin, _ := io.ReadAll(os.Stdin)
	if f.Record != "" {
		data, _ := json.Marshal(fakeSSHCall{os.Args[1:], string(stdin)})
		os.WriteFile(f.Record, data, 0600)
	}
	io.WriteString(os.Stdout, f.Output)
	if f.Hang {
		for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if _, err := os.Stat(f.Release); err == nil {
				break
			}
		}
	}
	os.Exit(f.Exit)
}

// fakeConn は f のとおりにふるまう ssh を使う接続と、受け取った内容を読む関数を返す。
func fakeConn(t *testing.T, f fakeSSH) (*sshConn, func() fakeSSHCall) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f.Record = filepath.Join(t.TempDir(), "call.json")
	spec, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	conn := &sshConn{
		path:   exe,
		args:   sshArgs(sshOptions{dest: "user@host"}, false, nil),
		dest:   "user@host",
		env:    append(os.Environ(), fakeSSHEnv+"="+string(spec)),
		stderr: io.Discard,
	}
	return conn, func() fakeSSHCall {
		t.Helper()
		data, err := os.ReadFile(f.Record)
		if err != nil {
			t.Fatalf("ssh was not called: %v", err)
		}
		var call fakeSSHCall
		if err := json.Unmarshal(data, &call); err != nil {
			t.Fatal(err)
		}
		return call
	}
}

func setRemoteTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	prev := remoteCommandTimeout
	remoteCommandTimeout = d
	t.Cleanup(func() { remoteCommandTimeout = prev })
}

const loginLine = loginMarker + "\r\n"

// スクリプトの長さに関わらずコマンドラインは短いまま変わらず、本体は標準入力で欠けずに届くこと。
func TestRunPowerShell_SendsScriptOverStdin(t *testing.T) {
	// RSA 16384（ssh-keygen の上限）の公開鍵は base64 で約 2,750 文字。
	longKey := "ssh-rsa " + strings.Repeat("A", 2800)
	scripts := map[string]string{
		"short":        "Write-Output 'x'",
		"non-ascii":    "Write-Output '鍵のコメント'",
		"longest key":  buildDeployScript(longKey+" user@host", longKey, false),
		"longer 100KB": "# " + strings.Repeat("x", 100_000),
	}
	commands := map[string]bool{}
	for name, script := range scripts {
		t.Run(name, func(t *testing.T) {
			conn, call := fakeConn(t, fakeSSH{Output: loginLine + "KEY_DEPLOYED:x\r\n"})
			out, err := conn.runPowerShell(script)
			if err != nil {
				t.Fatalf("runPowerShell: %v", err)
			}
			if !hasMarkerLine(out, "KEY_DEPLOYED:") {
				t.Errorf("remote output was not returned: %q", out)
			}

			got := call()
			command := got.Args[len(got.Args)-1]
			commands[command] = true
			if want := []string{"--", "user@host"}; !slices.Equal(got.Args[len(got.Args)-3:len(got.Args)-1], want) {
				t.Errorf("args = %q, want the command right after %q", got.Args, want)
			}
			// sshd は `"c:\windows\system32\cmd.exe" /c "<command>"` の形で起動するので、その分の余裕を見る。
			if limit := cmdExeMaxCommandLine - 200; len(command) > limit {
				t.Errorf("command line is %d chars, want <= %d", len(command), limit)
			}

			line, ok := strings.CutSuffix(got.Stdin, ".\n")
			if !ok || strings.ContainsAny(line, "\r\n.") {
				t.Fatalf("stdin must be exactly one line ending in %q", ".")
			}
			decoded, err := base64.StdEncoding.DecodeString(line)
			if err != nil {
				t.Fatalf("decode stdin: %v", err)
			}
			if string(decoded) != script {
				t.Errorf("script did not survive the round trip")
			}
		})
	}
	if len(commands) != 1 {
		t.Errorf("command line must not depend on the script, got %d variants", len(commands))
	}
}

// ssh の終わり方から、接続・ログインの失敗、PowerShell が無いホスト、スクリプトの失敗を見分けること。
func TestRunPowerShell_ClassifiesExit(t *testing.T) {
	tests := []struct {
		name      string
		ssh       fakeSSH
		want      error  // nil かつ wantText も空なら成功
		wantText  string // エラー文に含まれる文字列
		wantLogin bool
	}{
		{"success", fakeSSH{Output: loginLine + "OK\r\n"}, nil, "", true},
		{"login failed", fakeSSH{Exit: 255}, errSSHFailed, "", false},
		{"no powershell", fakeSSH{Exit: 127}, errNoRemotePowerShell, "", false},
		{"forced command", fakeSSH{Output: "welcome\r\n"}, errNoRemotePowerShell, "", false},
		{"script failed", fakeSSH{Output: loginLine + "ACL|x\r\n", Exit: 1}, nil, "remote script failed", true},
		{"connection lost", fakeSSH{Output: loginLine, Exit: 255}, nil, "connection was lost", true},
		// 目印が行頭に無ければ、ログイン済みとみなさない（バナーなどに同じ文字列があっても）。
		{"marker in the middle of a line", fakeSSH{Output: "x " + loginLine}, errNoRemotePowerShell, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, _ := fakeConn(t, tt.ssh)
			logins := 0
			conn.onLogin = func() { logins++ }
			out, err := conn.runPowerShell("x")
			switch {
			case tt.want != nil && !errors.Is(err, tt.want):
				t.Errorf("err = %v, want %v", err, tt.want)
			case tt.wantText != "" && (err == nil || !strings.Contains(err.Error(), tt.wantText)):
				t.Errorf("err = %v, want it to contain %q", err, tt.wantText)
			case tt.want == nil && tt.wantText == "" && err != nil:
				t.Errorf("err = %v, want success", err)
			}
			if out != tt.ssh.Output {
				t.Errorf("output = %q, want %q (returned together with any error)", out, tt.ssh.Output)
			}
			if want := map[bool]int{true: 1, false: 0}[tt.wantLogin]; logins != want {
				t.Errorf("onLogin was called %d times, want %d", logins, want)
			}
		})
	}
}

// 上限は、ログインが済んでから数えること。パスワードを入力している間に打ち切ってはいけない。
func TestRunPowerShell_TimeoutStartsAfterLogin(t *testing.T) {
	setRemoteTimeout(t, 300*time.Millisecond)

	t.Run("after login", func(t *testing.T) {
		conn, _ := fakeConn(t, fakeSSH{Output: loginLine + "PARTIAL\r\n", Hang: true})
		start := time.Now()
		out, err := conn.runPowerShell("x")
		if !errors.Is(err, errRemoteTimeout) {
			t.Errorf("err = %v, want errRemoteTimeout", err)
		}
		if !hasMarkerLine(out, "PARTIAL") {
			t.Errorf("output received before the timeout must be returned, got %q", out)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("took %v", d)
		}
	})
	t.Run("before login", func(t *testing.T) {
		release := filepath.Join(t.TempDir(), "release")
		conn, _ := fakeConn(t, fakeSSH{Hang: true, Release: release})
		done := make(chan struct{})
		go func() { conn.runPowerShell("x"); close(done) }()
		select {
		case <-done:
			t.Error("ssh was stopped while waiting for the user to log in")
		case <-time.After(4 * remoteCommandTimeout):
		}
		// 待っている ssh を、Ctrl+C と同じ経路で終わらせる。
		self, _ := os.FindProcess(os.Getpid())
		if err := self.Signal(os.Interrupt); err != nil {
			// Windows では送れない。偽の ssh を残すと、go test が実行ファイルを消せずに失敗する。
			if err := os.WriteFile(release, nil, 0600); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the fake ssh did not exit after it was released")
			}
			t.Skipf("cannot send an interrupt on this OS: %v", err)
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("ssh was not stopped after an interrupt")
		}
	})
}

func TestSSHArgs(t *testing.T) {
	join := func(o sshOptions, batch bool) string {
		return " " + strings.Join(sshArgs(o, batch, []string{"RemoteCommand=none"}), " ") + " "
	}

	plain := join(sshOptions{dest: "myserver"}, false)
	if !strings.HasSuffix(plain, " -- myserver ") {
		t.Errorf("destination must come last, after --: %q", plain)
	}
	for _, unwanted := range []string{" -p ", "StrictHostKeyChecking", "KnownHosts", "BatchMode", "ControlPath"} {
		if strings.Contains(plain, unwanted) {
			t.Errorf("%q must be left to ssh_config by default: %q", unwanted, plain)
		}
	}

	full := join(sshOptions{dest: "u@h", port: 2222, insecure: true,
		options: []string{"IdentityFile=~/.ssh/old", "BatchMode=no", "RemoteCommand=evil", "ControlPath=/tmp/x"}}, true)
	// ssh は最初の値を使う。必須の指定 → 利用者の -o → 既定値の順を守ること。
	order := []string{"RemoteCommand=none", "ControlPath=none", " -p 2222 ", "IdentityFile=~/.ssh/old", "BatchMode=no", "RemoteCommand=evil", "ControlPath=/tmp/x",
		"StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null", "GlobalKnownHostsFile=/dev/null", "BatchMode=yes", " -- u@h "}
	pos := -1
	for _, s := range order {
		i := strings.Index(full, s)
		if i <= pos {
			t.Errorf("%q is missing or out of order in %q", s, full)
		}
		pos = i
	}
}

// 古い ssh に、知らない設定を渡さないこと。渡すと、接続する前に失敗する。
func TestSupportedOverrides_OldVersions(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	newer := []string{"SessionType", "StdinNull", "ForkAfterAuthentication"} // 8.7 以降
	tests := []struct {
		name    string
		unknown []string
		want    int // 付ける設定の数
	}{
		{"8.7 or later", nil, 4},
		{"7.6 to 8.6", newer, 1},
		{"older than 7.6", append([]string{"RemoteCommand"}, newer...), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := json.Marshal(fakeSSH{Unknown: tt.unknown})
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv(fakeSSHEnv, string(spec))
			got := supportedOverrides(exe)
			if len(got) != tt.want {
				t.Errorf("supportedOverrides = %q, want %d options", got, tt.want)
			}
			args := strings.Join(sshArgs(sshOptions{dest: "h", insecure: true}, true, got), " ")
			for _, name := range tt.unknown {
				if strings.Contains(args, name) {
					t.Errorf("%s must not be passed to this version: %s", name, args)
				}
			}
		})
	}
}

// 利用者の ssh_config に何が書かれていても、スクリプトを送って結果を受け取れる設定になること。
// 実際の ssh に設定を解釈させて（-G。接続はしない）確かめる。
func TestSSHArgs_OverrideUserConfig(t *testing.T) {
	path, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh on this machine")
	}
	overrides := supportedOverrides(path)
	if !slices.Contains(overrides, "SessionType=default") {
		t.Skip("this ssh is older than 8.7")
	}
	config := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(config, []byte(`IgnoreUnknown OptionFromAnotherOS
Host tunnel
  OptionFromAnotherOS yes
  SessionType none
  StdinNull yes
  ForkAfterAuthentication yes
  RemoteCommand top
  RequestTTY force
  LocalForward 8080 localhost:80
  PermitLocalCommand yes
  LocalCommand echo x
  ForwardAgent yes
  ControlMaster auto
  ControlPersist 10m
  ControlPath /tmp/pushkey-test-%C
`), 0600); err != nil {
		t.Fatal(err)
	}
	resolve := func(insecure bool) string {
		t.Helper()
		args := append([]string{"-G", "-F", config}, sshArgs(sshOptions{dest: "tunnel", insecure: insecure}, false, overrides)...)
		out, err := exec.Command(path, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ssh -G: %v\n%s", err, out)
		}
		return "\n" + strings.ReplaceAll(strings.ToLower(string(out)), "\r\n", "\n")
	}

	got := resolve(false)
	for _, want := range []string{"sessiontype default", "stdinnull no", "forkafterauthentication no",
		"requesttty false", "permitlocalcommand no", "forwardagent no", "clearallforwardings yes"} {
		if !strings.Contains(got, "\n"+want+"\n") {
			t.Errorf("want %q in the resolved configuration:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"\nremotecommand top", "\nlocalforward "} {
		if strings.Contains(got, unwanted) {
			t.Errorf("unwanted %q in the resolved configuration:\n%s", unwanted, got)
		}
	}
	if !strings.Contains(got, "\ncontrolpath /tmp/pushkey-test-") {
		t.Errorf("connection sharing must be left to the user:\n%s", got)
	}
	if got := resolve(true); strings.Contains(got, "\ncontrolpath /") {
		t.Errorf("an unverified connection must not be shared:\n%s", got)
	}
}

func TestParseDestination(t *testing.T) {
	tests := []struct {
		in, want string // want が空ならエラー
	}{
		{"admin@host", "admin@host"},
		{"myserver", "myserver"},
		{"admin@192.168.1.10", "admin@192.168.1.10"},
		{"admin@::1", "admin@::1"},
		{"admin@[::1]", "admin@::1"},
		{"[fe80::1%eth0]", "fe80::1%eth0"},
		{"user@example.com@host", "user@example.com@host"},
		{`CORP\admin@host`, `CORP\admin@host`},
		{"", ""},
		{"user@", ""},
		{"@host", ""},
	}
	for _, tt := range tests {
		got, err := parseDestination(tt.in)
		if got != tt.want || (err != nil) != (tt.want == "") {
			t.Errorf("parseDestination(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
}

// 起動部が守るべき条件。どれも、欠けると実機でだけ、しかも時々しか失敗しない。
func TestPowerShellBootstrap_Invariants(t *testing.T) {
	if !strings.Contains(powerShellCommandPrefix, "-InputFormat None ") {
		t.Error("PowerShell itself must not read stdin")
	}
	if !strings.HasPrefix(powerShellBootstrap, "$ProgressPreference = 'SilentlyContinue'\n") {
		t.Error("bootstrap must silence progress output before anything else")
	}
	read := strings.Index(powerShellBootstrap, "[Console]::In.ReadLine()")
	if read < 0 {
		t.Error("bootstrap must read a single line")
	}
	if login := strings.Index(powerShellBootstrap, "WriteLine()\n[Console]::Out.WriteLine('"+loginMarker+"')"); login < 0 || login > read {
		t.Error("bootstrap must report the login, on a line of its own, before it waits for the script")
	}
	for _, s := range []string{"ReadToEnd", "$input"} {
		if strings.Contains(powerShellBootstrap, s) {
			t.Errorf("bootstrap must not wait for EOF, found %q", s)
		}
	}
	lines := strings.Split(powerShellBootstrap, "\n")
	last := lines[len(lines)-1]
	// 成否はスクリプトブロックの中の $? で決め、例外でも catch から exit すること。
	if !strings.HasPrefix(last, "try { ") || !strings.Contains(last, "`nexit [int](-not `$?)") || !strings.HasSuffix(last, "exit 1 }") {
		t.Errorf("bootstrap must exit explicitly on every path, last line = %q", last)
	}
}

// findPowerShell は手元の PowerShell を返す。Windows PowerShell 5.1 を優先する（リモートで使うため）。
func findPowerShell(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"powershell", "powershell.exe", "pwsh"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	// GitHub Actions の実行環境には pwsh がある。見つからないのに飛ばすと、判定部分が
	// どこでも検証されないまま通ってしまう。
	if os.Getenv("GITHUB_ACTIONS") != "" {
		t.Fatal("PowerShell is required in GitHub Actions")
	}
	t.Skip("no PowerShell on this machine")
	return ""
}

// runLocalPowerShell は、リモートと同じ起動部と標準入力でスクリプトを手元で動かす。
func runLocalPowerShell(t *testing.T, script string) (string, error) {
	t.Helper()
	args := strings.Fields(powerShellCommandPrefix + encodePowerShellCommand(powerShellBootstrap))[1:]
	cmd := exec.Command(findPowerShell(t), args...)
	cmd.Stdin = strings.NewReader(powerShellStdin(script))
	out, err := cmd.Output()
	return strings.ReplaceAll(string(out), "\r\n", "\n"), err
}
