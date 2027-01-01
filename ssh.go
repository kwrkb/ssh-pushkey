package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func dialSSH(user, host string, port int, password string, insecure bool) (*ssh.Client, error) {
	var hostKeyCallback ssh.HostKeyCallback
	var hostKeyAlgorithms []string

	if insecure {
		fmt.Println("=> WARNING: Host key verification is disabled. This is vulnerable to MITM attacks.")
		hostKeyCallback = ssh.InsecureIgnoreHostKey()
	} else {
		var err error
		hostKeyCallback, hostKeyAlgorithms, err = createHostKeyCallback(host, port)
		if err != nil {
			return nil, fmt.Errorf("host key setup failed: %w", err)
		}
	}

	config := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
		},
		HostKeyCallback:   hostKeyCallback,
		HostKeyAlgorithms: hostKeyAlgorithms,
		// Timeout は TCP dial 段階のみを縛る（ssh.Dial -> net.DialTimeout）。
		// ハンドシェイク/認証段階は対象外だが、到達不能ホストの長時間ハングを防ぐ主目的には十分。
		Timeout: 30 * time.Second,
	}

	addr := sshAddr(host, port)
	client, err := ssh.Dial("tcp", addr, config)
	if err != nil && len(hostKeyAlgorithms) > 0 && shouldRetryWithoutHostKeyAlgorithms(err) {
		// HostKeyAlgorithmsの制限でハンドシェイクが失敗した場合のみ、
		// 制限を外してリトライし、HostKeyCallbackのインタラクティブ更新に委ねる。
		// 認証失敗等の場合は再試行せず、パスワードの再送によるロックアウトを避ける。
		config.HostKeyAlgorithms = nil
		return ssh.Dial("tcp", addr, config)
	}
	return client, err
}

// sshAddr は接続先の "host:port" を組み立てる。IPv6 リテラルは "[::1]:22" の形に括弧で囲む。
// fmt.Sprintf("%s:%d") だと "::1:22" になり、ssh.Dial が "too many colons" で失敗するうえ、
// knownhosts.Normalize もポートを分離できず known_hosts の照合先がずれる。
func sshAddr(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// shouldRetryWithoutHostKeyAlgorithms はhost key algorithm制限を外して
// 再試行すべきエラーかを判定する。
// Go の x/crypto/ssh は鍵アルゴリズム交渉失敗時に sentinel error を返さず
// fmt.Errorf 由来の文字列を返すため、文字列ベースで判定する。
func shouldRetryWithoutHostKeyAlgorithms(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "unable to authenticate") {
		return false
	}
	return strings.Contains(msg, "no common algorithm") && strings.Contains(msg, "host key")
}

// createHostKeyCallback はknown_hostsファイルを使用したホスト鍵検証コールバックを作成する。
// 未知のホストに対してはTOFU（Trust on First Use）でフィンガープリントを表示し、
// ユーザーの承認後にknown_hostsに追記する。
// 戻り値のhostKeyAlgorithmsは、known_hostsに登録済みの鍵アルゴリズム一覧。
// Go SSHクライアントのネゴシエーションをOpenSSHと同じ挙動に制限するために使用する。
func createHostKeyCallback(host string, port int) (ssh.HostKeyCallback, []string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil, fmt.Errorf("cannot determine home directory: %w", err)
	}

	knownHostsPath := filepath.Join(home, ".ssh", "known_hosts")

	// known_hostsファイルが存在しない場合は空ファイルを作成
	if _, err := os.Stat(knownHostsPath); os.IsNotExist(err) {
		sshDir := filepath.Dir(knownHostsPath)
		if err := os.MkdirAll(sshDir, 0700); err != nil {
			return nil, nil, fmt.Errorf("cannot create .ssh directory: %w", err)
		}
		if err := os.WriteFile(knownHostsPath, nil, 0600); err != nil {
			return nil, nil, fmt.Errorf("cannot create known_hosts file: %w", err)
		}
	}

	cb, err := knownhosts.New(knownHostsPath)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read known_hosts: %w", err)
	}

	addr := knownhosts.Normalize(sshAddr(host, port))

	// known_hostsから対象ホストの鍵アルゴリズムを取得。
	// OpenSSHはknown_hostsにあるアルゴリズムだけをネゴシエーションするが、
	// Goのknownhostsライブラリはこれを行わないため、自前で制限する。
	hostKeyAlgorithms := hostKeyAlgorithmsFromKnownHosts(knownHostsPath, addr)

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := cb(hostname, remote, key)
		if err == nil {
			return nil
		}

		var keyErr *knownhosts.KeyError
		if !errors.As(err, &keyErr) {
			return err
		}

		if len(keyErr.Want) > 0 {
			// ホスト鍵が変更されている — MITM攻撃の可能性
			fmt.Println("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@")
			fmt.Println("@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @")
			fmt.Println("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@")
			fmt.Println("IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!")
			fmt.Println("Someone could be eavesdropping on you right now (man-in-the-middle attack)!")
			fmt.Println("It is also possible that a host key has just been changed.")
			fmt.Printf("The fingerprint for the %s key sent by the remote host is\n%s.\n",
				key.Type(), ssh.FingerprintSHA256(key))
			fmt.Printf("Do you want to update your known_hosts file (%s)? (yes/no) ", knownHostsPath)

			answer, err := readLineFromTerminal()
			if err != nil {
				return fmt.Errorf("failed to read response: %w", err)
			}
			if answer != "yes" {
				return fmt.Errorf("host key verification failed")
			}

			// known_hostsから古いエントリを除去して新しい鍵を追記
			if err := replaceHostKeyInKnownHosts(knownHostsPath, addr, key); err != nil {
				return fmt.Errorf("failed to update known_hosts: %w", err)
			}

			fmt.Printf("Warning: Updated host key for '%s' in known_hosts.\n", addr)
			return nil
		}

		// 未知のホスト — TOFUプロンプト
		fmt.Printf("The authenticity of host '%s (%s)' can't be established.\n",
			hostname, remote.String())
		fmt.Printf("%s key fingerprint is %s.\n", key.Type(), ssh.FingerprintSHA256(key))
		fmt.Print("Are you sure you want to continue connecting (yes/no)? ")

		// 端末から直接読み取る（パイプ入力と分離）
		answer, err := readLineFromTerminal()
		if err != nil {
			return fmt.Errorf("failed to read response: %w", err)
		}

		if answer != "yes" {
			return fmt.Errorf("host key verification failed")
		}

		// known_hostsに追記（既存ファイルがハッシュ形式ならハッシュ化して追記）
		hostEntry := addr
		if knownHostsHasHashedEntries(knownHostsPath) {
			hostEntry = knownhosts.HashHostname(addr)
		}
		line := knownhosts.Line([]string{hostEntry}, key)
		if err := appendKnownHostsLine(knownHostsPath, line); err != nil {
			return err
		}

		fmt.Printf("Warning: Permanently added '%s' to the list of known hosts.\n", addr)
		return nil
	}, hostKeyAlgorithms, nil
}

// knownHostsHasHashedEntries はknown_hostsファイルにハッシュ化エントリが存在するかを返す。
func knownHostsHasHashedEntries(knownHostsPath string) bool {
	data, err := os.ReadFile(knownHostsPath)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && strings.HasPrefix(trimmed, "|1|") {
			return true
		}
	}
	return false
}

// matchHashedHost はハッシュ化されたknown_hostsエントリ（|1|<salt>|<hash>）が
// 指定アドレスにマッチするかをHMAC-SHA1で検証する。
func matchHashedHost(pattern, addr string) bool {
	// フォーマット: |1|<base64-salt>|<base64-hash>
	parts := strings.Split(pattern, "|")
	if len(parts) != 4 || parts[0] != "" || parts[1] != "1" {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	expectedHash, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(addr))
	return hmac.Equal(mac.Sum(nil), expectedHash)
}

// hostMatchesAddr はknown_hostsのホストフィールド（plain-textまたはハッシュ形式）が
// 指定アドレスに**完全一致**するかを判定する。
//
// ワイルドカードは意図的に解釈しない。この関数の利用者は
// replaceHostKeyInKnownHosts（＝マッチした行を known_hosts から削除する経路）であり、
// ここでパターンを展開すると `192.168.1.*` のような 1 行が他ホストの鍵も巻き添えに消える。
// 読み取り専用の照合（hostKeyAlgorithmsFromKnownHosts）は
// knownHostsLineMatchesAddr を使い、OpenSSH と同じパターン解釈を行う。
//
// 大文字小文字も畳まない（hostPatternMatch とは非対称）。この関数が走るのは
// x/crypto/ssh/knownhosts のコールバックが「鍵が変わった」と判定した後だけで、
// そのコールバック自身がバイト完全一致（同パッケージに大小文字を畳む処理は無い）。
// ここだけ広げると、コールバックが一致させていない行まで削除対象になる。
func hostMatchesAddr(host, addr string) bool {
	if strings.HasPrefix(host, "|") {
		return matchHashedHost(host, addr)
	}
	return host == addr
}

// lowerASCII は ASCII 大文字 1 バイトを小文字に畳む。
// known_hosts のホストフィールドは ASCII（ホスト名 / IP / `[addr]:port`）なので
// Unicode 対応（strings.EqualFold）は不要で、バイト単位で足りる。
func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// hostPatternMatch は OpenSSH の known_hosts ホストパターン（`*` = 0 文字以上、
// `?` = 任意の 1 文字）が addr にマッチするかを判定する。
// known_hosts のホストフィールドは ASCII（ホスト名 / IP / `[addr]:port`）なので
// バイト単位で比較する。バックトラックは `*` の位置を 1 つ覚えるだけの線形スキャンで足りる。
//
// 比較は**大文字小文字を区別しない**。OpenSSH の match_hostname() はホスト名と
// パターンの両方を lowercase してから照合するため、区別するとパターン行が
// 取りこぼされる（`*.Example.COM` が win.example.com に当たらない）か、
// 否定が効かなくなる（`!WIN.example.com` が win.example.com を除外できない）。
// どちらもこの関数が解決しようとしているワイルドカード誤警告をそのまま残してしまう。
func hostPatternMatch(pattern, addr string) bool {
	pi, ai := 0, 0
	star, starMatch := -1, 0
	for ai < len(addr) {
		switch {
		case pi < len(pattern) && (pattern[pi] == '?' || lowerASCII(pattern[pi]) == lowerASCII(addr[ai])):
			pi++
			ai++
		case pi < len(pattern) && pattern[pi] == '*':
			star, starMatch = pi, ai
			pi++
		case star >= 0:
			// 直前の `*` に 1 文字余計に食わせてやり直す
			starMatch++
			pi, ai = star+1, starMatch
		default:
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

// knownHostsLineMatchesAddr は known_hosts 行のホストフィールド（カンマ区切り）が
// addr に適用されるかを OpenSSH と同じ規則で判定する。
//   - ハッシュ化エントリ（|1|salt|hash）は HMAC で照合する（ワイルドカードは持てない）
//   - plain-text エントリは `*` / `?` のワイルドカードを解釈する
//   - `!pattern` の否定が 1 つでもマッチしたら、その行は addr に適用されない
//     （順序に関係なく否定が勝つため、肯定一致で早期 return してはならない）
func knownHostsLineMatchesAddr(hostField, addr string) bool {
	matched := false
	for _, h := range strings.Split(hostField, ",") {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if negated, ok := strings.CutPrefix(h, "!"); ok {
			if hostPatternMatch(negated, addr) {
				return false
			}
			continue
		}
		if strings.HasPrefix(h, "|") {
			if matchHashedHost(h, addr) {
				matched = true
			}
			continue
		}
		if hostPatternMatch(h, addr) {
			matched = true
		}
	}
	return matched
}

// hostKeyAlgorithmsFromKnownHosts はknown_hostsファイルから対象ホストの鍵アルゴリズム一覧を返す。
// ホストが未登録の場合はnilを返し、SSHクライアントのデフォルト動作に委ねる。
//
// ホスト照合は knownHostsLineMatchesAddr（OpenSSH 準拠のワイルドカード＋否定）で行う。
// 完全一致だけで見ていると `192.168.1.*` のようなパターン行が「未登録」と判定され、
// 制限なしでネゴシエーションした結果 known_hosts に載っていない種別の鍵が選ばれ、
// 実際には何も変わっていないホストに対して「HOST IDENTIFICATION HAS CHANGED」を
// 誤表示する（knownhosts コールバック側はパターンを解釈するため食い違う）。
//
// `@cert-authority` / `@revoked` のマーカー行は対象外にする。前者が持つのは CA 鍵の種別で
// あってホスト鍵の種別ではなく、これを制限リストに混ぜると証明書ホストへの接続を壊す。
// マーカー行しか無いホストでは nil（＝制限なし）を返すのが安全側。
func hostKeyAlgorithmsFromKnownHosts(knownHostsPath string, addr string) []string {
	data, err := os.ReadFile(knownHostsPath)
	if err != nil {
		return nil
	}

	var algorithms []string
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "@") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}
		if knownHostsLineMatchesAddr(fields[0], addr) {
			for _, algo := range hostKeyAlgorithmsForKeyType(fields[1]) {
				if !slices.Contains(algorithms, algo) {
					algorithms = append(algorithms, algo)
				}
			}
		}
	}
	return algorithms
}

// hostKeyAlgorithmsForKeyType は known_hosts に書かれた公開鍵形式を、交渉に使う
// ホスト鍵署名アルゴリズムの一覧へ展開する。
//
// RSA だけは公開鍵形式と署名アルゴリズムが一致しない。RFC 8332 §3 により rsa-sha2-512 /
// rsa-sha2-256 で署名する場合も公開鍵形式は "ssh-rsa" のまま記録される。"ssh-rsa" を
// そのまま HostKeyAlgorithms に入れると SHA-1 署名しか要求しないことになり、SHA-1 を
// 無効にしたサーバとは交渉が失敗する。dialSSH は失敗時に制限を外して再試行するため
// known_hosts に無い種別（ECDSA 等）が選ばれ、変わっていないホストで鍵変更警告が出ていた。
// OpenSSH と同じく SHA-2 を優先し、古いサーバ向けに ssh-rsa も残す。
func hostKeyAlgorithmsForKeyType(keyType string) []string {
	switch keyType {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	case ssh.CertAlgoRSAv01:
		return []string{ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSAv01}
	default:
		return []string{keyType}
	}
}

// replaceHostKeyInKnownHosts はknown_hostsファイルから指定ホストの古いエントリを除去し、
// 新しいホスト鍵を追記する。
func replaceHostKeyInKnownHosts(knownHostsPath string, addr string, newKey ssh.PublicKey) error {
	data, err := os.ReadFile(knownHostsPath)
	if err != nil {
		return fmt.Errorf("cannot read known_hosts: %w", err)
	}

	var kept []string
	hasHashed := false
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			kept = append(kept, line)
			continue
		}
		// 行の先頭フィールド（カンマ区切りのホスト一覧）をチェック
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			kept = append(kept, line)
			continue
		}
		hosts := strings.Split(fields[0], ",")
		var remaining []string
		matched := false
		for _, h := range hosts {
			if strings.HasPrefix(h, "|") {
				hasHashed = true
			}
			if hostMatchesAddr(h, addr) {
				matched = true
			} else {
				remaining = append(remaining, h)
			}
		}
		if !matched {
			// addrにマッチしない行 — そのまま保持
			kept = append(kept, line)
		} else if len(remaining) > 0 {
			// 他のエイリアスが残っている — addrだけ除去してフィールドから再構成
			fields[0] = strings.Join(remaining, ",")
			kept = append(kept, strings.Join(fields, " "))
		}
		// remaining が空の場合は行ごと削除（対象ホストのみの行）
	}

	// 末尾の空行を整理して書き戻す
	content := strings.Join(kept, "\n")
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}

	// 新しいエントリを追記（ファイル内にハッシュ形式エントリがあればハッシュ化して追記）
	var hostEntry []string
	if hasHashed {
		hostEntry = []string{knownhosts.HashHostname(addr)}
	} else {
		hostEntry = []string{addr}
	}
	line := knownhosts.Line(hostEntry, newKey)
	content += line + "\n"

	// truncate+write は部分書き込みで known_hosts を破損させ得るため、
	// 同一ディレクトリの temp に書いて rename する（OpenSSH 自身の known_hosts 更新と同方式）。
	// 読み手は常に「旧 or 新の完全なファイル」のみを見る。
	// 残る race は同時 yes 時の lost-update（片方の追記が消える）だが、これは破損ではなく
	// 次回 TOFU で自己修復する良性のため受容する。TOFU の追記経路は O_APPEND で原子的。
	if err := atomicWriteFile(knownHostsPath, []byte(content), 0600); err != nil {
		return fmt.Errorf("cannot write known_hosts: %w", err)
	}
	return nil
}

// atomicWriteFile は同一ディレクトリの一時ファイルに書き込んでから rename することで、
// 書き込み途中のクラッシュや同時アクセスによるファイル破損を防ぐ。
// temp は必ず宛先と同じディレクトリに作る（別ファイルシステムだと rename が非原子になる）。
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".known_hosts-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // rename 成功後は no-op、失敗時は後始末
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// appendKnownHostsLine は known_hosts に1エントリを追記する。
// 既存ファイルが末尾改行で終わっていない場合は先に改行を補い、新エントリが
// 直前の行に連結して known_hosts が破損するのを防ぐ（authorized_keys 追記と同じ不変条件）。
func appendKnownHostsLine(path, line string) error {
	var leadingNL string
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 && data[len(data)-1] != '\n' {
		leadingNL = "\n"
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("cannot write to known_hosts: %w", err)
	}
	defer f.Close()
	if _, err := fmt.Fprintf(f, "%s%s\n", leadingNL, line); err != nil {
		return fmt.Errorf("cannot write to known_hosts: %w", err)
	}
	return nil
}

// readLineFromTerminal は端末から1行読み取る。
// パスワード入力後にStdinがパイプ化されている場合でも/dev/ttyから直接読み取る。
// rawモードは使用せず、行バッファリングを利用してバックスペース等の行編集を有効にする。
//
// テストからホスト鍵検証のプロンプト応答を注入できるよう var にしている。
// 差し替えるテストは t.Parallel() を使わず、defer で必ず元へ戻すこと。
var readLineFromTerminal = func() (string, error) {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		// /dev/ttyが使えない場合（Windows等）はStdinにフォールバック
		return readLine(os.Stdin)
	}
	defer tty.Close()
	return readLine(tty)
}

// readLine はリーダーから改行までの1行を読み取る。
func readLine(r *os.File) (string, error) {
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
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

// powerShellBootstrap は、標準入力の 1 行で受け取ったスクリプトを実行する PowerShell。
// スクリプト本体をコマンドラインに載せると、既定シェルが cmd.exe のホストでは 8,191 文字の上限を
// 超え、RSA 3072 以上の鍵を配置できない。そのため、コマンドラインに載せるのはこの固定長の部分だけにする。
//
//   - 進捗表示を止める。標準エラーに出る進捗の CLIXML は改行で終わらず、結果マーカーの行頭に
//     くっついて、行頭一致の判定（hasMarkerLine など）が外れることがある。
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
$l = [Console]::In.ReadLine()
if ($null -eq $l -or -not $l.EndsWith('.')) { Write-Output 'incomplete script received on stdin'; exit 1 }
$s = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($l.TrimEnd('.')))
try { . ([scriptblock]::Create($s + "` + "`" + `nexit [int](-not ` + "`" + `$?)")) } catch { [Console]::Error.WriteLine("$_"); exit 1 }`

// powerShellStdin はスクリプトを powerShellBootstrap が読む 1 行に変換する。
// Base64 なので、リモートのコードページに左右されない。
func powerShellStdin(script string) string {
	return base64.StdEncoding.EncodeToString([]byte(script)) + ".\n"
}

// runRemotePowerShell はPowerShellスクリプトをリモートで安全に実行する。
// 起動部を -EncodedCommand で、スクリプト本体を標準入力で渡す。
// 1 本の接続で並行に呼ばないこと。並行に呼ぶと、まれに（実測で 100 回に 1 回ほど）応答が返らなくなる。
func runRemotePowerShell(client *ssh.Client, script string) (string, error) {
	return runRemoteCommand(client, powerShellCommandPrefix+encodePowerShellCommand(powerShellBootstrap), powerShellStdin(script))
}

// remoteCommandTimeout は、リモートのスクリプト 1 本を待つ上限。実測では通常 3〜5 秒、負荷を
// かけても 13 秒ほどで終わる。無限に待つのを防ぐためのものなので、遅いホストを打ち切らないよう
// 長めに取る。テストで短くするため変数にしている。
var remoteCommandTimeout = 180 * time.Second

// errRemoteTimeout は、リモートの処理が remoteCommandTimeout 以内に終わらなかったことを示す。
// 処理がどこまで進んだかは分からないので、呼び出し側は別の手段で続けずに中断すること。
var errRemoteTimeout = errors.New("no response from the remote host; its state is unknown, so run ssh-pushkey again to finish (a key that is already there is not added twice)")

// syncBuffer は、書き込みの途中でも読み出せるバッファ。上限を超えたとき、まだ動いている
// セッションからそれまでに届いた出力を取り出すために使う。
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runRemoteCommand はコマンドを実行して出力（標準出力と標準エラー）を返す。remoteCommandTimeout を
// 超えたら接続ごと閉じ、それまでに届いた出力と errRemoteTimeout を返す（以後、この client は使えない）。
func runRemoteCommand(client *ssh.Client, command, stdin string) (string, error) {
	var output syncBuffer
	done := make(chan error, 1)
	go func() { done <- runSession(client, command, stdin, &output) }()

	timer := time.NewTimer(remoteCommandTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return output.String(), err
	case <-timer.C:
		client.Close()
		return output.String(), fmt.Errorf("timed out after %s: %w", remoteCommandTimeout, errRemoteTimeout)
	}
}

func runSession(client *ssh.Client, command, stdin string, output *syncBuffer) error {
	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("failed to create session: %w", err)
	}
	defer session.Close()

	session.Stdin = strings.NewReader(stdin)
	session.Stdout = output
	session.Stderr = output
	if err := session.Run(command); err != nil {
		return fmt.Errorf("command execution failed: %w\noutput: %s", err, output.String())
	}
	return nil
}
