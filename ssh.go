package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"

	"golang.org/x/term"
)

// sshConn は、外部の ssh コマンドで 1 つの接続先にスクリプトを送る。接続・認証・ホスト鍵の検証は
// すべて ssh に任せる。スクリプト 1 本ごとに接続（とログイン）が 1 回起きるので、1 回の配置で
// 送るスクリプトは 1 本にまとめること。
type sshConn struct {
	path      string    // ssh の実行ファイル
	args      []string  // 接続先までの引数（この後ろにリモートのコマンドが付く）
	dest      string    // 表示用の接続先
	batch     bool      // 端末が無いので、ssh に入力を求めさせない
	overrides []string  // commandOverrides のうち、ssh が知っているもの
	env       []string  // nil なら自分の環境を引き継ぐ
	stderr    io.Writer // ssh とリモートの標準エラーの出力先
	onLogin   func()    // ログインが済み、リモートの PowerShell が動き始めたときに 1 度呼ぶ
}

// sshOptions は接続の指定。port は明示されたときだけ 0 以外にし、それ以外は ssh_config に任せる。
type sshOptions struct {
	dest     string
	port     int
	options  []string // -o の値。そのまま ssh に渡す
	insecure bool
}

var errSSHNotFound = errors.New("the ssh command was not found; install the OpenSSH client " +
	"(on Windows: Settings > System > Optional features > OpenSSH Client), or use ssh-pushkey v1, which does not need it")

func newSSHConn(o sshOptions) (*sshConn, error) {
	path, err := exec.LookPath("ssh")
	if err != nil {
		return nil, errSSHNotFound
	}
	// Windows の ssh は、使えるコンソールが無いと、何も表示しないまま入力を待ち続ける。
	// 他の OS では ssh 自身がエラーで終わる。
	batch := runtime.GOOS == "windows" && !term.IsTerminal(int(os.Stdin.Fd()))
	overrides := supportedOverrides(path)
	return &sshConn{path: path, args: sshArgs(o, batch, overrides), dest: o.dest, batch: batch, overrides: overrides, stderr: os.Stderr}, nil
}

// commandOverrides は、コマンドの実行と標準入力を妨げる ssh_config の設定を打ち消す。トンネル専用の
// 接続先に書かれることが多い。追加された版ごとに分けてある。
//
//   - RemoteCommand があると、コマンドを渡す実行は拒否される。（OpenSSH 7.6 以降）
//   - SessionType=none だとコマンドが実行されないまま止まり、StdinNull=yes だとスクリプトが届かず、
//     ForkAfterAuthentication=yes だと結果の前に ssh が終わる。（OpenSSH 8.7 以降）
var commandOverrides = [][]string{
	{"RemoteCommand=none"},
	{"SessionType=default", "StdinNull=no", "ForkAfterAuthentication=no"},
}

// supportedOverrides は、commandOverrides のうち ssh が知っているものを返す。知らない設定があると
// ssh は起動に失敗するので、付けてはいけない（その版では ssh_config にも書けないので、打ち消す必要も無い）。
// IgnoreUnknown を付けて渡す手は使えない。利用者の ssh_config の IgnoreUnknown を打ち消してしまう。
// -G は設定を表示するだけで、接続はしない。
func supportedOverrides(path string) []string {
	var supported []string
	for _, group := range commandOverrides {
		args := []string{"-F", "none", "-G"}
		for _, v := range group {
			args = append(args, "-o", v)
		}
		if exec.Command(path, append(args, "localhost")...).Run() == nil {
			supported = append(supported, group...)
		}
	}
	return supported
}

// sshArgs は接続先までの引数を組み立てる。ssh は同じ設定が複数あると最初の値を使うので、
// 譲れない指定、利用者の -o、既定値の順に並べる。
func sshArgs(o sshOptions, batch bool, overrides []string) []string {
	args := []string{
		"-T", // 端末を割り当てない（出力を解析するため）
		"-a", // agent と X11 の転送はリモートで使わない
		"-x",
		// 転送の設定があると、ポートの競合で警告や失敗が起きる。
		"-o", "ClearAllForwardings=yes",
		// LocalCommand は標準入力と標準出力を共有するので、スクリプトを読んだり、出力に混ざったりする。
		"-o", "PermitLocalCommand=no",
	}
	for _, v := range overrides {
		args = append(args, "-o", v)
	}
	if o.insecure {
		// 接続の共有が設定されていると、ホスト鍵を検証していない接続が残り、後の普通の ssh が
		// 警告なしでそれを使ってしまう。
		args = append(args, "-o", "ControlPath=none")
	}
	if o.port != 0 {
		args = append(args, "-p", strconv.Itoa(o.port))
	}
	for _, v := range o.options {
		args = append(args, "-o", v)
	}
	if o.insecure {
		args = append(args,
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "GlobalKnownHostsFile=/dev/null")
	}
	if batch {
		args = append(args, "-o", "BatchMode=yes")
	}
	return append(args, "--", o.dest)
}

// parseDestination は [user@]host を検証し、IPv6 リテラルの括弧（user@[::1]）を外す。
// ssh は括弧付きの形を受け付けない。user に "@" が入っていてもよいよう、ssh と同じく最後の "@" で分ける。
func parseDestination(raw string) (string, error) {
	i := strings.LastIndexByte(raw, '@')
	user, host := raw[:i+1], raw[i+1:]
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	if host == "" || user == "@" {
		return "", fmt.Errorf("invalid target: %q (expected [user@]host)", raw)
	}
	return user + host, nil
}

// encodePowerShellCommand はPowerShellスクリプトをUTF-16LEのBase64にエンコードする。
// -EncodedCommand で使用することで、シェルエスケープ問題を完全に回避する。
func encodePowerShellCommand(script string) string {
	runes := utf16.Encode([]rune(script))
	bytes := make([]byte, len(runes)*2)
	for i, r := range runes {
		bytes[i*2] = byte(r)
		bytes[i*2+1] = byte(r >> 8)
	}
	return base64.StdEncoding.EncodeToString(bytes)
}

// powerShellCommandPrefix の -InputFormat None は、PowerShell 本体に標準入力を読ませない指定。
// 無いと、本体も標準入力の終わりを待つため、スクリプトが終わっても応答が返らないことがある。
const powerShellCommandPrefix = "powershell -NoProfile -InputFormat None -EncodedCommand "

// loginMarker は、起動部が最初に出す行。届いた時点で、ログインが済みリモートの PowerShell が
// 動いていると分かる。
const loginMarker = "SSH_PUSHKEY_LOGIN_OK"

// powerShellBootstrap は、標準入力の 1 行で受け取ったスクリプトを実行する PowerShell。
// スクリプト本体をコマンドラインに載せると、既定シェルが cmd.exe のホストでは 8,191 文字の上限を
// 超え、RSA 3072 以上の鍵を配置できない。そのため、コマンドラインに載せるのはこの固定長の部分だけにする。
//
//   - 進捗表示を止める。標準エラーに出る進捗の CLIXML が画面に混ざるのを防ぐ。
//   - loginMarker を、スクリプトを待つ前に出す。既定シェルのプロファイルなどが改行なしで何かを
//     出していても行頭に来るよう、先に改行を出す。
//   - 読むのは 1 行だけにする。ReadToEnd や $input のように標準入力の終わり（EOF）を待つ読み方では、
//     応答が返らなくなった例がある。
//   - どう終わっても必ず exit する。無いと、-InputFormat None を付けていても止まることがある。
//     例外は catch で受け、内容を標準エラーに書いて 1 で終わる。try の中なので、.NET の例外は
//     $ErrorActionPreference に関わらずそこで打ち切りになる。
//   - 終了コードは、-EncodedCommand と同じく最後の文の成否から決める。$? はスクリプトブロックの中で
//     見る。外で見ると、中の最後の文が失敗していても常に真になり、失敗を成功と取り違える。
//   - 行末の "." は、途中で切れたスクリプトを実行しないための終端。Base64 には現れない。
//   - ドットソースで実行し、スクリプトを直接渡したときと同じスコープで動かす。
const powerShellBootstrap = `$ProgressPreference = 'SilentlyContinue'
[Console]::Out.WriteLine()
[Console]::Out.WriteLine('` + loginMarker + `')
$l = [Console]::In.ReadLine()
if ($null -eq $l -or -not $l.EndsWith('.')) { Write-Output 'incomplete script received on stdin'; exit 1 }
$s = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($l.TrimEnd('.')))
try { . ([scriptblock]::Create($s + "` + "`" + `nexit [int](-not ` + "`" + `$?)")) } catch { [Console]::Error.WriteLine("$_"); exit 1 }`

// powerShellStdin はスクリプトを powerShellBootstrap が読む 1 行に変換する。
// Base64 なので、リモートのコードページに左右されない。
func powerShellStdin(script string) string {
	return base64.StdEncoding.EncodeToString([]byte(script)) + ".\n"
}

// remoteCommandTimeout は、ログインが済んでからスクリプトが終わるまでを待つ上限。人がパスワードを
// 入力している時間は含めない。実測では通常 3〜5 秒、負荷をかけても 13 秒ほどで終わる。無限に待つのを
// 防ぐためのものなので、遅いホストを打ち切らないよう長めに取る。テストで短くするため変数にしている。
var remoteCommandTimeout = 180 * time.Second

// interruptGrace は、中断の後に ssh が自分で終わるのを待つ時間。
const interruptGrace = 2 * time.Second

var (
	// errRemoteTimeout は、リモートの処理が remoteCommandTimeout 以内に終わらなかったことを示す。
	// 処理がどこまで進んだかは分からない。
	errRemoteTimeout = errors.New("no response from the remote host; its state is unknown, so run ssh-pushkey again to finish (a key that is already there is not added twice)")

	// errSSHFailed は、ssh が接続かログインに失敗したことを示す。理由は ssh 自身が表示している。
	errSSHFailed = errors.New("ssh could not connect or log in (see the message from ssh above)")

	// errNoRemotePowerShell は、ログインはできたが PowerShell が動かなかったことを示す。
	errNoRemotePowerShell = errors.New("could not start Windows PowerShell on the remote host; ssh-pushkey targets Windows OpenSSH servers")

	errInterrupted = errors.New("interrupted")
)

// loginWatcher は出力をためながら loginMarker を探し、見つけたら loggedIn を閉じる。
// 書き込みの途中でも読み出せる（上限を超えたとき、それまでに届いた出力を取り出すため）。
type loginWatcher struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	seen     bool
	loggedIn chan struct{}
}

func (w *loginWatcher) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.buf.Write(p)
	if !w.seen && hasMarkerLine(w.buf.String(), loginMarker) {
		w.seen = true
		close(w.loggedIn)
	}
	return n, err
}

func (w *loginWatcher) result() (output string, loggedIn bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String(), w.seen
}

// runPowerShell はスクリプトをリモートで実行し、標準出力を返す。失敗したときも、それまでに届いた
// 出力をエラーと一緒に返す。標準エラーは画面にそのまま流す。ssh の案内（ログインの失敗など）も
// そこに出るため、取り込んで隠してはいけない。パスワードなどの入力は、ssh が端末から直接読む。
func (c *sshConn) runPowerShell(script string) (string, error) {
	out := &loginWatcher{loggedIn: make(chan struct{})}
	args := append(append([]string{}, c.args...), powerShellCommandPrefix+encodePowerShellCommand(powerShellBootstrap))
	cmd := exec.Command(c.path, args...)
	cmd.Env = c.env
	cmd.Stdin = strings.NewReader(powerShellStdin(script))
	cmd.Stdout = out
	cmd.Stderr = c.stderr
	// ssh が残した子プロセス（ProxyCommand や ControlPersist）が出力を握っていても、待ち続けない。
	cmd.WaitDelay = interruptGrace

	// Ctrl+C は ssh にも届く。先に自分だけが終わると ssh が端末に残るので、終わるのを待つ。
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("cannot start ssh: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var stopErr error // 自分から止めた理由
	var timeout, kill <-chan time.Time
	loggedIn := out.loggedIn
	for {
		select {
		case <-loggedIn:
			loggedIn = nil
			timeout = time.After(remoteCommandTimeout)
			if c.onLogin != nil {
				c.onLogin()
			}
		case sig := <-sigs:
			if stopErr == nil {
				stopErr = errInterrupted
				kill = time.After(interruptGrace)
			}
			if sig != os.Interrupt {
				cmd.Process.Signal(sig)
			}
		case <-timeout:
			if stopErr == nil {
				stopErr = fmt.Errorf("timed out after %s: %w", remoteCommandTimeout, errRemoteTimeout)
			}
			cmd.Process.Kill()
		case <-kill:
			cmd.Process.Kill()
		case err := <-done:
			output, ready := out.result()
			if ready && loggedIn != nil && c.onLogin != nil {
				c.onLogin()
			}
			if stopErr == errInterrupted && ready {
				return output, fmt.Errorf("%w; the remote state is unknown, so run ssh-pushkey again to finish", errInterrupted)
			}
			if stopErr != nil {
				return output, stopErr
			}
			return output, sshExitError(err, ready)
		}
	}
}

// sshExitError は ssh の終わり方を、利用者に分かる失敗の理由に変える。ssh は自分の失敗を 255 で
// 知らせるが、リモートのコマンドも 255 を返し得るので、ログイン済みかどうかと合わせて判断する。
func sshExitError(err error, loggedIn bool) error {
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return fmt.Errorf("ssh: %w", err)
	}
	switch {
	case loggedIn && err == nil:
		return nil
	case loggedIn && exit.ExitCode() == 255:
		return fmt.Errorf("the connection was lost or the remote script failed (ssh: %w)", err)
	case loggedIn:
		return fmt.Errorf("the remote script failed (%w)", err)
	case err != nil && (exit.ExitCode() == 255 || !exit.Exited()):
		return errSSHFailed
	case err != nil:
		return fmt.Errorf("%w (%v)", errNoRemotePowerShell, err)
	default:
		return errNoRemotePowerShell
	}
}
