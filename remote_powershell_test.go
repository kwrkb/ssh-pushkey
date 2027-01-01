package main

import (
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// cmdExeMaxCommandLine は cmd.exe が受け付けるコマンドラインの上限（文字数）。
// https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/command-line-string-limitation
const cmdExeMaxCommandLine = 8191

type execRequest struct {
	command string
	stdin   string
}

type execReply struct {
	output string
	status uint32
	hang   bool // 出力だけ返し、終了を知らせない
}

// startExecSSHServer は、n 回目の exec に replies[n] を返す SSH サーバーを立て、接続済みの
// クライアントを返す。受け取ったコマンドと標準入力は記録する。replies を使い切った後の exec には
// 何も返さず、応答しないサーバーを模す。
func startExecSSHServer(t *testing.T, replies ...execReply) (*ssh.Client, <-chan execRequest) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(generateHostKey(t))
	got := make(chan execRequest, len(replies)+1)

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
				if len(replies) == 0 {
					continue
				}
				reply := replies[0]
				replies = replies[1:]
				io.WriteString(ch, reply.output)
				if reply.hang {
					continue
				}
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{reply.status}))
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
			client, got := startExecSSHServer(t, execReply{output: "KEY_DEPLOYED:x\r\n"})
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
	client, _ := startExecSSHServer(t, execReply{output: "ACL_SET_FAILED_DIR|denied\r\n", status: 1})
	out, err := runRemotePowerShell(client, "exit 1")
	if err == nil {
		t.Fatal("expected an error for a non-zero exit status")
	}
	if !hasMarkerLine(out, "ACL_SET_FAILED_DIR") {
		t.Errorf("output must be returned together with the error, got %q", out)
	}
}

// 応答しないホストで待ち続けず、DeployKey がエラーで終わること。配置先の確認の途中で応答が
// 無くなったときも、ユーザー側への配置などの代わりの手段に進まず、そこで止まること。
func TestDeployKey_StopsWhenRemoteDoesNotRespond(t *testing.T) {
	prev := remoteCommandTimeout
	remoteCommandTimeout = 300 * time.Millisecond
	t.Cleanup(func() { remoteCommandTimeout = prev })

	replies := []execReply{
		{output: "True\r\n"},
		{output: "192.0.2.10 50000 192.0.2.20 22\r\n"},
		{output: "SSHD_T_FAILED\r\n"},
		{output: "ADMIN_KEYS_ENABLED\r\n"},
	}
	stages := []string{"admin check", "SSH_CONNECTION", "sshd -T", "sshd_config", "deploy"}
	for n, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			client, got := startExecSSHServer(t, replies[:n]...)
			start := time.Now()
			err := DeployKey(client, newTestPubKeyBlob(t)+" x@y", false)
			if !errors.Is(err, errRemoteTimeout) {
				t.Fatalf("err = %v, want errRemoteTimeout", err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
			if len(got) != n+1 {
				t.Errorf("server received %d commands, want %d (nothing after the timeout)", len(got), n+1)
			}
		})
	}
}

// 結果が届いた後にセッションだけが閉じない場合は、上限を超えても届いた結果に従うこと。
func TestDeployKey_HonorsResultReceivedBeforeTimeout(t *testing.T) {
	prev := remoteCommandTimeout
	remoteCommandTimeout = 300 * time.Millisecond
	t.Cleanup(func() { remoteCommandTimeout = prev })

	tests := []struct {
		name    string
		output  string
		dryRun  bool
		wantErr string // 空なら成功
	}{
		{"deployed", "KEY_DEPLOYED:C:\\x\r\n", false, ""},
		{"already exists", "KEY_ALREADY_EXISTS:C:\\x\r\n", false, ""},
		{"dry-run", "DRY_RUN_TARGET:C:\\x\r\nDRY_RUN_DUP:False\r\n", true, ""},
		{"dry-run cut short", "DRY_RUN_TARGET:C:\\x\r\n", true, errRemoteTimeout.Error()},
		{"ACL failure", "ACL_SET_FAILED_DIR|denied\r\n", false, "denied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := startExecSSHServer(t, execReply{output: "False\r\n"}, execReply{output: tt.output, hang: true})
			err := DeployKey(client, newTestPubKeyBlob(t)+" x@y", tt.dryRun)
			if tt.wantErr == "" && err != nil {
				t.Errorf("err = %v, want success", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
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
