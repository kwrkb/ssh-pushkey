package main

import (
	"encoding/base64"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// cmdExeMaxCommandLine は cmd.exe が受け付けるコマンドラインの上限（文字数）。
// https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/command-line-string-limitation
const cmdExeMaxCommandLine = 8191

type execRequest struct {
	command string
	stdin   string
}

// startExecSSHServer は exec を 1 回だけ受け、受け取ったコマンドと標準入力を記録して
// reply と exitStatus を返す SSH サーバーを立て、接続済みのクライアントを返す。
func startExecSSHServer(t *testing.T, reply string, exitStatus uint32) (*ssh.Client, <-chan execRequest) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(generateHostKey(t))
	got := make(chan execRequest, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, chans, reqs, err := ssh.NewServerConn(conn, config)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for newCh := range chans {
			ch, chReqs, err := newCh.Accept()
			if err != nil {
				return
			}
			for req := range chReqs {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				var payload struct{ Command string }
				if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
					req.Reply(false, nil)
					continue
				}
				req.Reply(true, nil)
				stdin, _ := io.ReadAll(ch)
				got <- execRequest{payload.Command, string(stdin)}
				io.WriteString(ch, reply)
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exitStatus}))
				ch.Close()
			}
		}
	}()

	client, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client, got
}

// スクリプトの長さに関わらずコマンドラインは短いまま変わらず、本体は標準入力で欠けずに届くこと。
// 以前は本体をコマンドラインに載せていたため、RSA 3072 以上の鍵が cmd.exe の上限を超えていた。
func TestRunRemotePowerShell_SendsScriptOverStdin(t *testing.T) {
	// RSA 16384（ssh-keygen の上限）の公開鍵は base64 で約 2,750 文字。
	longKey := "ssh-rsa " + strings.Repeat("A", 2800)
	scripts := map[string]string{
		"short":        "Write-Output 'x'",
		"non-ascii":    "Write-Output '鍵のコメント'",
		"longest key":  buildDeployScript(longKey+" user@host", longKey, false, false),
		"longer 100KB": "# " + strings.Repeat("x", 100_000),
	}

	commands := map[string]bool{}
	for name, script := range scripts {
		t.Run(name, func(t *testing.T) {
			client, got := startExecSSHServer(t, "KEY_DEPLOYED:x\r\n", 0)
			out, err := runRemotePowerShell(client, script)
			if err != nil {
				t.Fatalf("runRemotePowerShell: %v", err)
			}
			if !hasMarkerLine(out, "KEY_DEPLOYED:") {
				t.Errorf("remote output was not returned: %q", out)
			}

			req := <-got
			commands[req.command] = true
			// sshd は `"c:\windows\system32\cmd.exe" /c "<command>"` の形で起動するので、その分の余裕を見る。
			if limit := cmdExeMaxCommandLine - 200; len(req.command) > limit {
				t.Errorf("command line is %d chars, want <= %d", len(req.command), limit)
			}

			line, ok := strings.CutSuffix(req.stdin, ".\n")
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

func TestRunRemotePowerShell_ReportsFailureWithOutput(t *testing.T) {
	client, _ := startExecSSHServer(t, "ACL_SET_FAILED_DIR|denied\r\n", 1)
	out, err := runRemotePowerShell(client, "exit 1")
	if err == nil {
		t.Fatal("expected an error for a non-zero exit status")
	}
	if !hasMarkerLine(out, "ACL_SET_FAILED_DIR") {
		t.Errorf("output must be returned together with the error, got %q", out)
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
	if !strings.Contains(powerShellBootstrap, "[Console]::In.ReadLine()") {
		t.Error("bootstrap must read a single line")
	}
	for _, s := range []string{"ReadToEnd", "$input"} {
		if strings.Contains(powerShellBootstrap, s) {
			t.Errorf("bootstrap must not wait for EOF, found %q", s)
		}
	}
	lines := strings.Split(powerShellBootstrap, "\n")
	last := lines[len(lines)-1]
	if !strings.Contains(last, "($s + \"`nexit [int](-not `$?)\")") {
		t.Errorf("the exit code must be taken from $? inside the script block, got %q", last)
	}
	if !strings.HasPrefix(last, "try { ") || !strings.HasSuffix(last, "; exit 1 }") {
		t.Errorf("bootstrap must also exit explicitly when the script throws, got %q", last)
	}
}
