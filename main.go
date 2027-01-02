package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"

	"golang.org/x/crypto/ssh"
)

var version = "dev"

const usageText = `ssh-pushkey - deploy an SSH public key to a Windows OpenSSH server (ssh-copy-id for Windows)

Usage: ssh-pushkey [options] <[user@]host>

Logs in with your ssh command, then deploys the key handling Windows specifics
automatically (BOM-less UTF-8, Administrators branching, icacls ACL).

Login works the way it does when you run ssh yourself: ~/.ssh/config, keys,
ssh-agent, passwords, ProxyJump and known_hosts all apply. Note: -i is the
public key to DEPLOY, not the key to log in with. To choose that one, use
-o IdentityFile=<path>.

Arguments:
  <[user@]host>          target Windows SSH server or ~/.ssh/config Host alias
                         (e.g., admin@192.168.1.10, or just myserver)

Options:
  -i <path>              public key file to deploy (default: first key from ssh-agent,
                         then newest ~/.ssh/id_*.pub)
  -p <port>              SSH port number (default: decided by ssh)
  -o <option>            option passed to ssh as is, e.g. -o IdentityFile=~/.ssh/old
                         (repeatable)
  -n, --dry-run          preview the deployment target without writing the key
                         (still logs in)
  --insecure             skip host key verification (vulnerable to MITM)
  -h, --help             print this help
  --version              print version

Examples:
  ssh-pushkey admin@192.168.1.10                       # auto-discover key and deploy
  ssh-pushkey -i ~/.ssh/id_rsa.pub -p 2222 user@host   # explicit key and port
  ssh-pushkey myserver                                 # Host alias from ~/.ssh/config
  ssh-pushkey -i new.pub -o IdentityFile=~/.ssh/old -o IdentitiesOnly=yes user@host
                                                       # log in with an existing key
`

func init() {
	if version != "dev" {
		return
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		version = info.Main.Version
	}
}

func main() {
	keyPath := flag.String("i", "", "public key file to deploy")
	port := flag.Int("p", 22, "SSH port number")
	insecure := flag.Bool("insecure", false, "skip host key verification (vulnerable to MITM)")
	var options optionList
	flag.Var(&options, "o", "ssh option, passed to ssh as is (repeatable)")
	dryRun := flag.Bool("dry-run", false, "preview deployment without writing")
	flag.BoolVar(dryRun, "n", false, "preview deployment without writing")
	showVersion := flag.Bool("version", false, "print version")
	showHelp := flag.Bool("help", false, "print help")
	flag.BoolVar(showHelp, "h", false, "print help")
	flag.Usage = func() {
		fmt.Fprint(os.Stderr, usageText)
	}
	flag.Parse()

	if *showHelp {
		fmt.Print(usageText)
		os.Exit(0)
	}

	if *showVersion {
		fmt.Printf("ssh-pushkey %s\n", version)
		os.Exit(0)
	}

	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(1)
	}
	if flag.NArg() > 1 {
		fmt.Fprintf(os.Stderr, "Error: %v\n", extraArgsError(flag.Args()))
		os.Exit(1)
	}

	dest, err := parseDestination(flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	// -p は明示されたときだけ ssh に渡し、それ以外は ssh_config に任せる。
	sshPort := 0
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "p" {
			sshPort = *port
		}
	})
	if *port < 1 || *port > 65535 {
		fmt.Fprintf(os.Stderr, "Error: invalid port: %d\n", *port)
		os.Exit(1)
	}

	pubKey, keySource, err := resolveKey(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("=> Public key loaded: %s\n", keySource)

	opts := sshOptions{dest: dest, port: sshPort, options: options, insecure: *insecure}
	conn, err := newSSHConn(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	conn.onLogin = func() {
		fmt.Println("=> Logged in")
		if *dryRun {
			fmt.Println("=> [DRY-RUN] Previewing deployment (no changes will be made)...")
		} else {
			fmt.Println("=> Deploying public key...")
		}
	}

	if *insecure {
		fmt.Println("=> WARNING: Host key verification is disabled. This is vulnerable to MITM attacks.")
	}
	fmt.Printf("=> Connecting to %s with ssh...\n", dest)
	if runtime.GOOS == "windows" {
		// Windows の ssh は、標準入力が端末でないと、入力した文字を表示しない。
		fmt.Println("=> Note: your answers to ssh prompts (such as yes) may not be shown, but they are read")
	}

	if err := DeployKey(conn, pubKey, *dryRun); err != nil {
		if errors.Is(err, errInterrupted) {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(130)
		}
		fmt.Fprintf(os.Stderr, "Error: key deployment failed: %v\n", err)
		if hint := loginHint(err, conn); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
		os.Exit(1)
	}

	if *dryRun {
		fmt.Println("=> [DRY-RUN] Preview complete; no changes were made")
	} else {
		fmt.Println("=> Key deployment completed!")
		fmt.Print(verifyHint(pubKey, keySource, opts, conn.overrides))
	}
}

// loginOptions は、確認用のコマンドに引き継がない -o。ログインに使う鍵や認証方式を変えたり、
// 確かめる行を消したりする。
var loginOptions = map[string]bool{
	"identityfile": true, "certificatefile": true, "identitiesonly": true, "identityagent": true, "pkcs11provider": true,
	"preferredauthentications": true, "pubkeyauthentication": true,
	"pubkeyacceptedalgorithms": true, "pubkeyacceptedkeytypes": true, // 後者は前者の古い名前
	"controlpath": true, "controlmaster": true, "loglevel": true, "fingerprinthash": true,
	"remotecommand": true, "sessiontype": true,
}

// verifyArgs は、利用者の ssh_config に関わらず、-i の鍵を最初に試させる指定。
//
//   - IdentityAgent=none が無いと、ssh_config の IdentityFile の鍵が agent にあるとき、その鍵が先に使われる。
//   - ControlPath=none が無いと、既存の接続が使われて認証が行われないことがある。
//   - パスワードなども許すのは、鍵より先にそれを求めるサーバー（AuthenticationMethods password,publickey）で、
//     鍵を試す段階まで進めるため。
//   - FingerprintHash=sha256 が無いと、ssh_config で md5 にしている場合に、案内する指紋と形式が合わない。
//   - 証明書とトークンの鍵は、IdentitiesOnly=yes でも -i の鍵より先に使われるので外す。PubkeyAcceptedKeyTypes は
//     PubkeyAcceptedAlgorithms の古い名前で、8.5 より前の ssh にも通じる。
var verifyArgs = []string{"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "PubkeyAuthentication=yes",
	"-o", "PreferredAuthentications=publickey,keyboard-interactive,password", "-o", "ControlPath=none", "-o", "FingerprintHash=sha256",
	"-o", "PubkeyAcceptedKeyTypes=-*-cert-v01@openssh.com", "-o", "PKCS11Provider=none"}

// verboseKeyTypes は、ssh -v が鍵の種類として表示する名前。証明書は同じ指紋で "ED25519-CERT" のように
// 表示されるので、指紋と並べて示し、鍵そのものが受け付けられたことを見分けられるようにする。
var verboseKeyTypes = map[string]string{
	ssh.KeyAlgoED25519: "ED25519", ssh.KeyAlgoRSA: "RSA", ssh.KeyAlgoSKED25519: "ED25519-SK", ssh.KeyAlgoSKECDSA256: "ECDSA-SK",
	ssh.KeyAlgoECDSA256: "ECDSA", ssh.KeyAlgoECDSA384: "ECDSA", ssh.KeyAlgoECDSA521: "ECDSA",
}

// verifyHint は、配置した鍵を sshd が受け付けるかを、利用者が確かめるための案内を返す。
// overrides は、コマンドの実行を妨げる設定を打ち消す指定のうち、利用者の ssh が知っているもの。
//
// ログインできたかどうかでは、別の鍵で通った場合と見分けられない。sshd は鍵を受け付ける時点で
// 「Server accepts key:」を返すので、その行で確かめてもらう。秘密鍵が無くても、ここまでは進む。
// 7.9 より前の ssh はこの行に指紋を出さないので、指紋は直前の「Offering public key:」の行で見てもらう。
// 踏み台の ssh も同じ -v の出力に混ざるので、接続先の認証が始まった後の行だけを見てもらう。
func verifyHint(pubKey, keySource string, o sshOptions, overrides []string) string {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubKey))
	if err != nil {
		return ""
	}
	want := strings.TrimSpace(verboseKeyTypes[pk.Type()] + " " + ssh.FingerprintSHA256(pk))
	var notes []string

	keyPath, hasPrivate := strings.CutSuffix(keySource, ".pub")
	if hasPrivate {
		info, err := os.Stat(keyPath)
		hasPrivate = err == nil && info.Mode().IsRegular()
	}
	if !hasPrivate {
		keyPath = keySource
	}
	key, ok := quoteForAnyShell(filepath.ToSlash(keyPath))
	switch {
	case keySource == agentKeySource:
		key = "KEY.pub"
		// Windows PowerShell 5.1 の > は UTF-16 で書き、ssh が読めないので、リダイレクトは勧めない。
		notes = append(notes, "First save this line as KEY.pub with a text editor:\n     "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))))
	case !ok:
		key = "KEY"
		notes = append(notes, "Replace KEY with "+keyPath+", quoted for your shell.")
	}

	args := append([]string{"-i", key}, verifyArgs...)
	for _, v := range overrides {
		if name := optionName(v); name == "remotecommand" || name == "sessiontype" {
			args = append(args, "-o", v)
		}
	}
	if o.port != 0 {
		args = append(args, "-p", fmt.Sprint(o.port))
	}
	for _, v := range o.options {
		if loginOptions[optionName(v)] {
			continue
		}
		if _, ok := quoteForAnyShell(v); !ok {
			notes = append(notes, "Also add your option -o "+v+", quoted for your shell.")
			continue
		}
		args = append(args, "-o", v)
	}
	dest := o.dest
	if _, ok := quoteForAnyShell(dest); !ok {
		notes = append(notes, "Replace HOST with "+dest+", quoted for your shell.")
		dest = "HOST"
	}
	args = append(args, dest, "exit")
	for i, a := range args {
		if quoted, ok := quoteForAnyShell(a); ok && i != 1 { // 1 は key で、もう囲んである
			args[i] = quoted
		}
	}

	if !hasPrivate {
		notes = append(notes, "The private key was not found next to a .pub file, so the login itself may fail. The two lines still tell.")
	}
	if o.insecure {
		notes = append(notes, "Unlike --insecure, this command verifies the host key. If it stops there, the key was not checked.")
	}
	var sb strings.Builder
	sb.WriteString("=> To check that the server accepts this key, run:\n     ssh -v " + strings.Join(args, " ") + "\n")
	sb.WriteString("   Below the last \"Authenticating to\" line, find the \"Offering public key:\" line with this key:\n     " + want + "\n")
	sb.WriteString("   The server accepts the key if the next line is \"Server accepts key:\". The login itself does not tell:\n")
	sb.WriteString("   it can succeed with another key or a password.\n")
	for _, n := range notes {
		sb.WriteString("   " + n + "\n")
	}
	return sb.String()
}

// optionName は -o の値（"Name=value" か "Name value"）から、設定の名前を小文字で返す。
func optionName(o string) string {
	o = strings.TrimSpace(o)
	if i := strings.IndexAny(o, "= \t"); i >= 0 {
		o = o[:i]
	}
	return strings.ToLower(o)
}

// quoteForAnyShell は s を、cmd.exe・PowerShell・bash のどれに貼り付けても同じ 1 つの引数になる形にする。
// 二重引用符で囲んでも、どれかのシェルが解釈する文字があれば false を返す。PowerShell は曲がった
// 二重引用符も区切りとみなし、bash は連続した \ と末尾の \ を変える。
func quoteForAnyShell(s string) (string, bool) {
	plain := s != ""
	for _, r := range s {
		if r < ' ' || r == 0x7f || strings.ContainsRune("\"$`!%\u201c\u201d\u201e", r) {
			return "", false
		}
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./:=@+-", r)) {
			plain = false
		}
	}
	if plain && s[0] != '@' {
		return s, true
	}
	if strings.Contains(s, `\\`) || strings.HasSuffix(s, `\`) {
		return "", false
	}
	return `"` + s + `"`, true
}

// extraArgsError は、接続先の後ろに引数が続いたときのエラーを返す。flag は接続先で解析をやめるので、
// 後ろに書いたオプションもここに来る。
func extraArgsError(args []string) error {
	if strings.HasPrefix(args[1], "-") {
		return fmt.Errorf("options must come before the host: put %s before %s", args[1], args[0])
	}
	return fmt.Errorf("unexpected argument after the host: %q (only one host can be given)", args[1])
}

// optionList は繰り返し指定できる -o の値を、順番どおりにためる。
type optionList []string

func (l *optionList) String() string { return strings.Join(*l, " ") }

func (l *optionList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

// loginHint は、ログインの失敗のうち ssh の案内だけでは直し方が分かりにくいものに、手がかりを返す。
func loginHint(err error, conn *sshConn) string {
	if !errors.Is(err, errSSHFailed) {
		return ""
	}
	if conn.batch {
		return "Hint: standard input is not a terminal, so ssh was not allowed to ask for a password or a host key confirmation. " +
			"Run ssh-pushkey directly in Windows Terminal, PowerShell or cmd"
	}
	user, _, _ := strings.Cut(conn.dest, "@")
	if user != conn.dest && strings.Contains(user, `\`) {
		return fmt.Sprintf("Hint: some versions of ssh reject DOMAIN\\user on the command line. "+
			"Put it in ~/.ssh/config instead (Host <alias>, HostName <host>, User %s) and run: ssh-pushkey <alias>", user)
	}
	return ""
}

// agentKeySource は、鍵を ssh-agent から選んだときに resolveKey が返す source。
const agentKeySource = "(ssh-agent)"

// resolveKey returns the public key content and a human-readable source.
// If explicitPath is non-empty, it reads from that file.
// Otherwise it tries ssh-agent first, then falls back to the newest
// ~/.ssh/id_*.pub file.
func resolveKey(explicitPath string) (key, source string, err error) {
	if explicitPath != "" {
		explicitPath, err = expandHome(explicitPath)
		if err != nil {
			return "", "", err
		}
		k, err := readPubKey(explicitPath)
		return k, explicitPath, err
	}

	if k, ok := keyFromAgent(); ok {
		return k, agentKeySource, nil
	}

	path, err := findNewestPubKey()
	if err != nil {
		return "", "", err
	}
	k, err := readPubKey(path)
	if err != nil {
		return "", "", err
	}
	return k, path, nil
}

// expandHome は先頭の ~/ をホームディレクトリに置き換える。cmd.exe と Windows PowerShell 5.1 は
// ~ を展開せずに渡してくる。~\ を区切りとみなすのは Windows だけ。
func expandHome(path string) (string, error) {
	if len(path) < 2 || path[0] != '~' || !os.IsPathSeparator(path[1]) {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return filepath.Join(home, path[2:]), nil
}

// parseSshAddOutput extracts the first key line from ssh-add -L output.
// Returns empty string if the output contains no valid keys.
func parseSshAddOutput(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && looksLikeKeyType(fields[0]) {
			return line
		}
	}
	return ""
}

// looksLikeKeyType は証明書（ssh-ed25519-cert-v01@openssh.com など）を含めない。ssh-add -L は、鍵と証明書を並べて出す。
func looksLikeKeyType(s string) bool {
	if strings.Contains(s, "-cert-v") {
		return false
	}
	return strings.HasPrefix(s, "ssh-") ||
		strings.HasPrefix(s, "ecdsa-") ||
		strings.HasPrefix(s, "sk-ssh-") ||
		strings.HasPrefix(s, "sk-ecdsa-")
}

func keyFromAgent() (string, bool) {
	out, err := exec.Command("ssh-add", "-L").Output()
	if err != nil {
		return "", false
	}
	key := parseSshAddOutput(string(out))
	if key == "" {
		return "", false
	}
	validated, err := validatePubKeyLine(key)
	if err != nil {
		return "", false
	}
	return validated, true
}

// validatePubKeyLine は単一行の公開鍵文字列を ssh.ParseAuthorizedKey で検証し、
// 前後の空白を除去した値を返す。フォーマット不正時はエラーを返す。
func validatePubKeyLine(line string) (string, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", fmt.Errorf("public key line is empty")
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil {
		return "", fmt.Errorf("invalid public key format: %w", err)
	}
	// authorized_keys に証明書を書いても、sshd は鍵でも証明書でもログインさせない。
	if _, ok := pk.(*ssh.Certificate); ok {
		return "", fmt.Errorf("this is an SSH certificate, which does not work in authorized_keys; use the public key it was issued for")
	}
	return trimmed, nil
}

// pubKeyBlob は公開鍵行から重複判定用の blob（type + base64、コメント除去）を抽出する。
// ssh.MarshalAuthorizedKey は "type base64\n" を返すため、末尾改行を除去して返す。
func pubKeyBlob(line string) (string, error) {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return "", fmt.Errorf("invalid public key format: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))), nil
}

// findNewestPubKey returns the path to the newest ~/.ssh/id_*.pub file by mtime,
// ignoring certificates (id_*-cert.pub).
func findNewestPubKey() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return findNewestPubKeyIn(filepath.Join(home, ".ssh"))
}

func findNewestPubKeyIn(sshDir string) (string, error) {
	matches, err := filepath.Glob(filepath.Join(sshDir, "id_*.pub"))
	if err != nil {
		return "", fmt.Errorf("failed to search for public keys: %w", err)
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("no public key found; specify one with -i or generate a key with ssh-keygen")
	}

	var newest string
	var newestTime int64
	for _, m := range matches {
		if strings.HasSuffix(m, "-cert.pub") {
			continue
		}
		info, err := os.Stat(m)
		if err != nil {
			continue
		}
		if t := info.ModTime().UnixNano(); t > newestTime {
			newestTime = t
			newest = m
		}
	}
	if newest == "" {
		return "", fmt.Errorf("no readable public key found in %s", sshDir)
	}
	return newest, nil
}

func readPubKey(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("cannot read public key file: %w", err)
	}

	// Windows PowerShell 5.1 の > は UTF-16 で、一部のエディターは BOM 付きの UTF-8 で保存する。
	if bytes.HasPrefix(data, []byte("\xff\xfe")) || bytes.HasPrefix(data, []byte("\xfe\xff")) {
		return "", fmt.Errorf("public key file is encoded in UTF-16; save it as UTF-8: %s", path)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if bytes.Contains(data, []byte("PRIVATE KEY-----")) {
		return "", fmt.Errorf("%s is a private key; specify the public key, usually %s.pub", path, path)
	}

	var nonEmpty []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			nonEmpty = append(nonEmpty, line)
		}
	}
	if len(nonEmpty) == 0 {
		return "", fmt.Errorf("public key file is empty: %s", path)
	}
	if len(nonEmpty) > 1 {
		return "", fmt.Errorf("public key file must contain exactly one key: %s", path)
	}

	key, err := validatePubKeyLine(nonEmpty[0])
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}
