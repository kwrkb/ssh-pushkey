package main

import (
	"errors"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// powerShellSingleQuotes は、PowerShell が単一引用符として扱う文字をすべて 2 つ重ねる。
// PowerShell は ASCII の ' だけでなく U+2018 / U+2019 / U+201A / U+201B も文字列の区切りとみなす。
var powerShellSingleQuotes = strings.NewReplacer(
	"'", "''",
	"\u2018", "\u2018\u2018",
	"\u2019", "\u2019\u2019",
	"\u201a", "\u201a\u201a",
	"\u201b", "\u201b\u201b",
)

// escapePowerShellSingleQuoted は s を PowerShell の単一引用符文字列に埋め込める形にする。
// 公開鍵のコメントは他人が書いた文字列でもあり得るため、漏れがあるとサーバー上で
// 任意のコマンドが動く。
func escapePowerShellSingleQuoted(s string) string {
	return powerShellSingleQuotes.Replace(s)
}

// writeMarkerFunction は、パスやアカウント名を含む行を UTF-8 で出す PowerShell 関数。Write-Output は
// サーバーのコードページで出力するので、日本語のユーザー名などが化け、表示した直し方のコマンドも
// 動かなくなる。[Console]::OutputEncoding を途中で変えても、すでに出力を始めていると効かない。
const writeMarkerFunction = `function Write-Marker([string]$s) {
  $b = [System.Text.Encoding]::UTF8.GetBytes($s + "` + "`n" + `")
  $o = [System.Console]::OpenStandardOutput()
  $o.Write($b, 0, $b.Length)
  $o.Flush()
}
`

// keyFileCheckFunction は、sshd が鍵ファイルごと無視する原因になる所有者と ACE を返す PowerShell 関数。
// sshd（Win32-OpenSSH の check_secure_file_permission）と同じく、信頼する主体以外が所有しているか、
// 変更を許可されていれば拒否の対象とする。0xD0116 は sshd が見る権限（FILE_WRITE_DATA,
// FILE_APPEND_DATA, FILE_WRITE_EA, FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER）。
// $aces は許可 ACE を "<SID>|<アクセスマスク>" で並べたもの。
const keyFileCheckFunction = `function Get-KeyFileProblems([string]$owner, [string[]]$aces, [string[]]$trusted) {
  if ($trusted -notcontains $owner) { Write-Output "KEYFILE_OWNER:$owner" }
  $seen = @()
  foreach ($ace in $aces) {
    $sid, $mask = $ace -split '\|'
    if (([int]$mask -band 0xD0116) -eq 0 -or $trusted -contains $sid -or $seen -contains $sid) { continue }
    $seen += $sid
    Write-Output "KEYFILE_WRITER:$sid"
  }
}
`

// keyFileCheck は、管理者用の鍵ファイルに他の個人の ACE や所有権があれば、何も変更せずに終了する。
// 以前の版は、配置した管理者それぞれに書き込みを許していた。他の個人の分が残っている間は、鍵を
// 配置してもログインできない（Issue #50）。意図して付けた ACE かもしれないので、取り除かずに知らせる。
// 継承した ACE は、後の /inheritance:r で外れるので数えない。S-1-5-80-... は TrustedInstaller。
const keyFileCheck = `$userSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
if (Test-Path $keyFile) {
  $sidType = [System.Security.Principal.SecurityIdentifier]
  $acl = Get-Acl -LiteralPath $keyFile
  $aces = @($acl.GetAccessRules($true, $false, $sidType) | Where-Object { $_.AccessControlType -eq 'Allow' } |
    ForEach-Object { $_.IdentityReference.Value + '|' + [int]$_.FileSystemRights })
  $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', $userSid)
  $problems = @(Get-KeyFileProblems $acl.GetOwner($sidType).Value $aces $trusted)
  if ($problems.Count -gt 0) {
    foreach ($p in $problems) {
      $name = ''
      try { $name = $sidType::new(($p -split ':', 2)[1]).Translate([System.Security.Principal.NTAccount]).Value } catch { }
      Write-Marker "$p|$name"
    }
    Write-Marker "KEYFILE_REJECTED:$keyFile"
    exit 1
  }
}
`

// buildDeployScript は鍵配置の PowerShell スクリプトを生成する。
// keyBlob は重複判定用の鍵本体（type + base64、コメント除去済み）。
// dryRun=true の場合は配置先パスと重複判定だけを出力し、書き込み・ACL 設定・
// ディレクトリ作成は一切行わない（本番と同じパス決定・重複ロジックを共有してドリフトを防ぐ）。
func buildDeployScript(pubKey, keyBlob string, isAdmin bool, dryRun bool) string {
	escapedKey := escapePowerShellSingleQuoted(pubKey)
	escapedBlob := escapePowerShellSingleQuoted(keyBlob)

	var sb strings.Builder

	sb.WriteString("$ErrorActionPreference = 'Stop'\n")
	sb.WriteString(fmt.Sprintf("$pubKey = '%s'\n", escapedKey))
	sb.WriteString(fmt.Sprintf("$keyBlob = '%s'\n", escapedBlob))
	sb.WriteString(fmt.Sprintf("$dryRun = $%t\n", dryRun))

	if isAdmin {
		sb.WriteString("$keyFile = 'C:\\ProgramData\\ssh\\administrators_authorized_keys'\n")
		sb.WriteString("$sshDir = 'C:\\ProgramData\\ssh'\n")
		sb.WriteString(writeMarkerFunction)
		sb.WriteString(keyFileCheckFunction)
		sb.WriteString(keyFileCheck)
	} else {
		sb.WriteString("$keyFile = Join-Path $env:USERPROFILE '.ssh\\authorized_keys'\n")
		sb.WriteString("$sshDir = Join-Path $env:USERPROFILE '.ssh'\n")
	}

	// 重複チェック（読み取りのみ。dry-run でも本番でも先に評価する）。
	// 鍵 blob（type + base64）のみで比較し、コメント差異があっても同一鍵を検知する。
	// base64 は大小区別が必要なため -ceq（case-sensitive）で比較する。
	//
	// 比較するのは各行の「鍵本体」の位置だけにする（OpenSSH の authorized_keys 解析と同じ）。
	//   1. 行頭の2トークンが鍵ならそれが鍵本体（options なし）
	//   2. そうでなければ先頭を options とみなし、sshkey_advance_past_options と同じく
	//      引用符内の空白と \" を読み飛ばしてから、続く2トークンを鍵本体とする
	// 以前は行内の全トークンを2つずつスライドさせて比較していたため、別の鍵の行のコメントや
	// 引用 options（command="..."）の中に対象鍵の文字列があるだけで「既存」と誤判定し、
	// 鍵を配置しないまま成功扱いにしていた（Issue #33 AUD-001）。
	// 区切り文字のタブは [char]9 で書く（Go の raw string に PowerShell のバッククォートを置けないため）。
	sb.WriteString(`$exists = $false
if (Test-Path $keyFile) {
  foreach ($line in (Get-Content $keyFile)) {
    $t = $line.Trim()
    if ($t -eq '' -or $t.StartsWith('#')) { continue }
    $parts = $t -split '\s+'
    if ($parts.Count -ge 2 -and ($parts[0] + ' ' + $parts[1]) -ceq $keyBlob) { $exists = $true; break }
    $quoted = $false
    $j = 0
    while ($j -lt $t.Length) {
      $c = $t[$j]
      if (-not $quoted -and ($c -eq [char]32 -or $c -eq [char]9)) { break }
      if ($c -eq [char]92 -and ($j + 1) -lt $t.Length -and $t[$j + 1] -eq [char]34) { $j += 2; continue }
      if ($c -eq [char]34) { $quoted = -not $quoted }
      $j++
    }
    $rest = $t.Substring($j).Trim()
    $restParts = $rest -split '\s+'
    if ($restParts.Count -ge 2 -and ($restParts[0] + ' ' + $restParts[1]) -ceq $keyBlob) { $exists = $true; break }
  }
}
`)

	// dry-run: 配置先と重複状態だけを報告して終了（書き込み・ディレクトリ作成なし）
	sb.WriteString("if ($dryRun) {\n")
	sb.WriteString("  Write-Output \"DRY_RUN_TARGET:$keyFile\"\n")
	sb.WriteString("  if ($exists) { Write-Output 'DRY_RUN_DUP:True' } else { Write-Output 'DRY_RUN_DUP:False' }\n")
	sb.WriteString("  exit 0\n")
	sb.WriteString("}\n")

	// 既に存在すれば追記だけをスキップし、ACL 設定には進む。ここで exit すると、前回の実行で
	// 追記後に icacls が失敗した場合に、再実行しても ACL が未修復のまま成功扱いになる。
	// 結果マーカー（KEY_ALREADY_EXISTS / KEY_DEPLOYED）は ACL 設定の成功後に出す。
	sb.WriteString("if (-not $exists) {\n")

	// ディレクトリ作成
	sb.WriteString("  if (-not (Test-Path $sshDir)) { New-Item -ItemType Directory -Path $sshDir -Force | Out-Null }\n")

	// 既存ファイルが末尾改行で終わらない場合、追記前に改行を補い行連結による鍵破損を防ぐ。
	// 手動・他ツール・MS 公式手順のスニペットで作られた authorized_keys は末尾改行なしのことが
	// あり、そのまま追記すると新旧の鍵が1行に連結して両方とも認証不能になる（ssh-copy-id 本家準拠）。
	// $ErrorActionPreference='Stop' 区間内のため読み取り失敗時は throw（追記も失敗するので整合的）。
	sb.WriteString("  $nl = ''\n")
	sb.WriteString("  if (Test-Path $keyFile) {\n")
	sb.WriteString("    $existing = [System.IO.File]::ReadAllBytes($keyFile)\n")
	sb.WriteString("    if ($existing.Length -gt 0 -and $existing[$existing.Length - 1] -ne 10) { $nl = \"`n\" }\n")
	sb.WriteString("  }\n")

	// BOMなしUTF-8で追記
	sb.WriteString("  [System.IO.File]::AppendAllText($keyFile, $nl + $pubKey + \"`n\", (New-Object System.Text.UTF8Encoding $false))\n")
	sb.WriteString("}\n")

	// ACL設定（SIDベース：言語非依存）
	// S-1-5-18 = NT AUTHORITY\SYSTEM
	// S-1-5-32-544 = BUILTIN\Administrators
	// ユーザーSIDは動的に取得
	// icacls の出力は 2>&1 で捕捉し、失敗時にマーカーへ付加して Go 側へ実エラーを伝搬する。
	// Windows PowerShell 5.1 では ErrorActionPreference='Stop' のまま native コマンドの stderr を
	// 2>&1 でリダイレクトすると、icacls が stderr に書いた瞬間に NativeCommandError が終端エラーとして
	// throw され、後続の $LASTEXITCODE チェック（マーカー出力）に到達しない。$LASTEXITCODE を明示的に
	// 検査しているため Stop は不要。icacls 区間だけ Continue に落とし、マーカー出力を保証する。
	//
	// ディレクトリの継承を外すと、中の既存ファイルが継承していた ACE は、ディレクトリが持つ
	// 「継承できる ACE」で置き換わる。一般ユーザー側で継承しない ACE だけを付けると、.ssh に
	// 元からあった known_hosts・config・秘密鍵などの ACE が空になり、持ち主も読めなくなる。
	// そのため一般ユーザー側の .ssh には (OI)(CI) を付け、同じ 3 主体を中のファイルにも継承させる。
	//
	// 管理者側の鍵ファイルは管理者全員で共有する。sshd は、ログインする本人以外の個人に書き込みを
	// 許す ACE があるとファイルごと無視するので、実行した管理者の ACE を付けると他の管理者が鍵で
	// ログインできなくなる（Issue #50）。SYSTEM と Administrators だけに許可し、以前の版が付けた
	// 本人の ACE と、本人の所有権は取り除く。C:\ProgramData\ssh 自体の ACL は OpenSSH の
	// インストール時に設定されるので、変更しない。
	sb.WriteString("$ErrorActionPreference = 'Continue'\n")
	sb.WriteString("$userSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value\n")
	if isAdmin {
		sb.WriteString(`$fileAclOut = & icacls $keyFile /inheritance:r /grant '*S-1-5-18:(F)' /grant '*S-1-5-32-544:(F)' 2>&1
if ($LASTEXITCODE -ne 0) { Write-Output "ACL_SET_FAILED_FILE|$fileAclOut"; exit 1 }
$fileAclOut = & icacls $keyFile /remove:g "*${userSid}" 2>&1
if ($LASTEXITCODE -ne 0) { Write-Output "ACL_SET_FAILED_FILE|$fileAclOut"; exit 1 }
if ((Get-Acl -LiteralPath $keyFile).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -eq $userSid) {
  $fileAclOut = & icacls $keyFile /setowner '*S-1-5-32-544' 2>&1
  if ($LASTEXITCODE -ne 0) { Write-Output "ACL_SET_FAILED_FILE|$fileAclOut"; exit 1 }
}
`)
	} else {
		sb.WriteString(`$aclOut = & icacls $sshDir /inheritance:r /grant '*S-1-5-18:(OI)(CI)(F)' /grant '*S-1-5-32-544:(OI)(CI)(F)' /grant "*${userSid}:(OI)(CI)(F)" 2>&1
if ($LASTEXITCODE -ne 0) { Write-Output "ACL_SET_FAILED_DIR|$aclOut"; exit 1 }
$fileAclOut = & icacls $keyFile /inheritance:r /grant '*S-1-5-18:(F)' /grant '*S-1-5-32-544:(F)' /grant "*${userSid}:(F)" 2>&1
if ($LASTEXITCODE -ne 0) { Write-Output "ACL_SET_FAILED_FILE|$fileAclOut"; exit 1 }
`)
	}

	// dry-run と同様、実際の配置先パスをマーカーに付けて返す
	// （非 Admin 時の $env:USERPROFILE 展開結果は Go 側では分からないため）。
	sb.WriteString("if ($exists) { Write-Output \"KEY_ALREADY_EXISTS:$keyFile\" } else { Write-Output \"KEY_DEPLOYED:$keyFile\" }\n")

	return sb.String()
}

// extractAclErrorDetail は ACL 失敗マーカー行（"<marker>|<icacls 実エラー>"）から
// パイプ以降の実エラーメッセージを抽出する。見つからなければ "(unknown error)" を返す。
func extractAclErrorDetail(output, marker string) string {
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, marker) {
			if _, detail, ok := strings.Cut(line, "|"); ok {
				if d := strings.TrimSpace(detail); d != "" {
					return d
				}
			}
		}
	}
	return "(unknown error)"
}

// markerValue はマーカー行（"<marker><値>"）から値を抽出する。
// PowerShell がモジュール初期化時に CLIXML 行を混入させるため、printDryRunResult と
// 同じく行単位で走査し、かつ**行頭一致**を要求する。
// 部分一致にすると、マーカーに載せた配置先パスが別マーカーの文字列を含む場合
// （例: KEY_DEPLOYED:C:\Users\KEY_ALREADY_EXISTS\.ssh\authorized_keys）に誤検知する。
// 値が無い / 該当行が無ければ "(unknown)" を返す。
func markerValue(output, marker string) string {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, marker) {
			continue
		}
		if v := strings.TrimSpace(trimmed[len(marker):]); v != "" {
			return v
		}
	}
	return "(unknown)"
}

// hasMarkerLine は出力に marker で始まる行があるかを返す。
// DeployKey の結果判定はこれを使い、出力全体への部分一致（strings.Contains）は使わない。
// マーカーが配置先パスを載せるようになったため、部分一致だと分岐を取り違える。
func hasMarkerLine(output, marker string) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), marker) {
			return true
		}
	}
	return false
}

// keyFileRejectedError は、sshd が受け付けない鍵ファイルについて、原因ごとに直し方を示すエラーを返す。
func keyFileRejectedError(output string) error {
	path := markerValue(output, "KEYFILE_REJECTED:")
	var sb strings.Builder
	fmt.Fprintf(&sb, "sshd would not accept your key from %s. Nothing was changed.\n", path)
	sb.WriteString("Fix the following on the server, then try again:")
	for _, line := range strings.Split(output, "\n") {
		marker, value, _ := strings.Cut(strings.TrimSpace(line), ":")
		sid, name, _ := strings.Cut(value, "|")
		unknown := name == ""
		if unknown {
			name = "unknown account"
		}
		switch marker {
		case "KEYFILE_OWNER":
			fmt.Fprintf(&sb, "\n  - %s (%s) owns the file. As an administrator, run:\n      icacls \"%s\" /setowner \"*S-1-5-32-544\"", name, sid, path)
		case "KEYFILE_WRITER":
			fmt.Fprintf(&sb, "\n  - %s (%s) can change the file. As an administrator, run", name, sid)
			if unknown {
				// 削除されたアカウントなど、名前に解決できない SID の ACE を icacls は取り除けない（1332 で失敗する）。
				fmt.Fprintf(&sb, " in PowerShell:\n      $f = '%s'; $a = Get-Acl -LiteralPath $f; "+
					"$a.PurgeAccessRules([Security.Principal.SecurityIdentifier]'%s'); Set-Acl -LiteralPath $f $a",
					escapePowerShellSingleQuoted(path), sid)
			} else {
				fmt.Fprintf(&sb, ":\n      icacls \"%s\" /remove:g \"*%s\"", path, sid)
			}
		}
	}
	sb.WriteString("\nEarlier versions of ssh-pushkey gave write access to each administrator who deployed a key. " +
		"If you did so too, run ssh-pushkey again after the fix: it removes your own entry, which locks out the others.")
	return errors.New(sb.String())
}

// printDryRunResult は dry-run スクリプト出力から配置先と重複状態を表示する。
func printDryRunResult(output string) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "DRY_RUN_TARGET:"):
			fmt.Printf("=> [DRY-RUN] Deployment target: %s\n", strings.TrimPrefix(line, "DRY_RUN_TARGET:"))
		case line == "DRY_RUN_DUP:True":
			fmt.Println("=> [DRY-RUN] Key already exists, would re-apply permissions only")
		case line == "DRY_RUN_DUP:False":
			fmt.Println("=> [DRY-RUN] Key would be newly deployed")
		}
	}
}

// keyFileTarget は鍵の配置先と判定理由を表す。
type keyFileTarget struct {
	isAdmin bool   // true => administrators_authorized_keys に配置
	reason  string // 判定理由（ログ表示用）
}

// effectiveAdminKeysFromSshdT は sshd -T 出力から authorizedkeysfile の実効値を解析する。
// SSHD_T_OK マーカーより後の行を対象にし、ok=false は行が見つからなかったことを示す。
func effectiveAdminKeysFromSshdT(output string) (isAdmin bool, ok bool) {
	const marker = "SSHD_T_OK"
	idx := strings.Index(output, marker)
	if idx < 0 {
		return false, false
	}
	rest := output[idx+len(marker):]
	for _, line := range strings.Split(rest, "\n") {
		trimmed := strings.TrimSpace(line) // CRLF 対応
		lower := strings.ToLower(trimmed)
		const prefix = "authorizedkeysfile "
		if strings.HasPrefix(lower, prefix) {
			val := strings.TrimSpace(trimmed[len(prefix):])
			return strings.Contains(strings.ToLower(val), "administrators_authorized_keys"), true
		}
	}
	return false, false
}

// nonWindowsMessageSignatures は「非 Windows ホスト」を示すメッセージ断片。
// いずれも十分に特徴的なので出力のどこに出ても判定に使える。
var nonWindowsMessageSignatures = []string{
	"command not found",
	"not recognized as",
	"unknown command",
	"no such file or directory",
	"not supported on this platform",
	"platformnotsupported",
}

// nonWindowsShellPrefixes は Unix シェルがコマンド不在を報告するときの行頭。
// これらは**行頭一致**、または行頭が `/` の場合にかぎり**絶対パスの basename 一致**
// でしか見ない。無条件の部分一致にすると "ssh:" や "…finish:" のような
// 無関係な文字列が "sh:" を含むだけで非 Windows と誤判定され、graceful degradation では
// なく「Windows ではない」と即座に中断してしまう（markerValue / hasMarkerLine と同じ方針）。
// `env:` は入れない。PowerShell 自身の `$env:VAR` 名前空間と衝突し、
// `Write-Output $env:SSH_CONNECTION` を含むこのツールの出力を非 Windows と誤判定し得る。
// `env: 'powershell': No such file or directory` は message 側の断片で拾える。
var nonWindowsShellPrefixes = []string{
	"bash:", "sh:", "zsh:", "ksh:", "csh:", "tcsh:", "dash:", "ash:", "fish:",
	"powershell:",
}

// hasNonWindowsShellPrefix は小文字化済みの 1 行が Unix シェルの自己申告で始まるか判定する。
// シェルは自分の名前（`sh:`）でも絶対パス（`/bin/sh: 1: powershell: not found`）でも
// 名乗るため、行頭が `/` のときにかぎり最初の `:` までを basename に落として照合する。
// `/` 始まりに限定しているのは "ssh: handshake failed" のような行を巻き込まないため。
func hasNonWindowsShellPrefix(line string) bool {
	for _, prefix := range nonWindowsShellPrefixes {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	if !strings.HasPrefix(line, "/") {
		return false
	}
	colon := strings.Index(line, ":")
	if colon <= 0 {
		return false
	}
	base := path.Base(line[:colon]) + ":"
	for _, prefix := range nonWindowsShellPrefixes {
		if base == prefix {
			return true
		}
	}
	return false
}

// looksLikeNonWindows は PowerShell 実行エラー出力が Linux/非 Windows ホストを示すか判定する。
func looksLikeNonWindows(output string) bool {
	lower := strings.ToLower(output)
	for _, sig := range nonWindowsMessageSignatures {
		if strings.Contains(lower, sig) {
			return true
		}
	}
	for _, line := range strings.Split(lower, "\n") {
		if hasNonWindowsShellPrefix(strings.TrimSpace(line)) {
			return true
		}
	}
	return false
}

// sshdMatchSpecFallback は SSH_CONNECTION が取得できない/不正な場合の `sshd -T -C` スペック断片。
// 従来動作（loopback クライアント）へ安全に退避する。user= は含まない。
const sshdMatchSpecFallback = "host=localhost,addr=127.0.0.1"

// sshdMatchSpecSuffixFromOutput は runRemotePowerShell の出力から `sshd -T -C` のスペック断片
// （user= を含まない）を生成する。PowerShell はモジュール初期化時に CLIXML プログレス
// （"#< CLIXML" ヘッダや <Objs> XML）を出力に混入させるため、SSH_CONNECTION 形状に一致する
// 最初の行を抽出する（effectiveAdminKeysFromSshdT と同じ「行スキャン」方針）。
// 一致行が無ければ sshdMatchSpecFallback を返す。
func sshdMatchSpecSuffixFromOutput(output string) string {
	for _, line := range strings.Split(output, "\n") {
		if suffix, ok := parseSSHConnectionSpec(strings.TrimSpace(line)); ok {
			return suffix
		}
	}
	return sshdMatchSpecFallback
}

// parseSSHConnectionSpec は単一の SSH_CONNECTION 値を検証し、`sshd -T -C` のスペック断片
// （user= を含まない）を返す。形式不正なら ok=false。
//
// SSH_CONNECTION の形式は "<client_ip> <client_port> <server_ip> <server_port>"。
//   - field[0] = client_ip   → addr / host（接続元アドレス。Match Address 評価の基準）
//   - field[1] = client_port → 破棄（sshd -T -C に client-port キーは無い）
//   - field[2] = server_ip   → laddr
//   - field[3] = server_port → lport
//
// host も addr と同じ実 IP を設定する（loopback 偽装を避け、古い sshd の host 必須要件も満たす）。
// 注入対策として各フィールドを IP / port 形式で検証し、1 つでも不正なら ok=false を返す。
func parseSSHConnectionSpec(sshConnection string) (string, bool) {
	fields := strings.Fields(sshConnection) // IPv6 もそのまま扱える
	if len(fields) != 4 {
		return "", false
	}
	clientIP, serverIP := fields[0], fields[2]
	if net.ParseIP(clientIP) == nil || net.ParseIP(serverIP) == nil {
		return "", false
	}
	serverPort, err := strconv.Atoi(fields[3])
	if err != nil || serverPort < 1 || serverPort > 65535 {
		return "", false
	}
	return fmt.Sprintf("host=%s,addr=%s,laddr=%s,lport=%d", clientIP, clientIP, serverIP, serverPort), true
}

// resolveKeyFileTarget は鍵の配置先を決定する。
// sshd -T による Match 評価済み実効値を優先し、失敗時は sshd_config テキストパースにフォールバックする。
// 応答が無いとき（errRemoteTimeout）はフォールバックせずに中断する。接続はもう閉じており、続けても
// 後の処理が別のエラーで失敗して、本当の原因が見えなくなる。
func resolveKeyFileTarget(client *ssh.Client) (keyFileTarget, error) {
	// Step 1: Administrators グループ判定
	fmt.Println("=> Checking Administrators group...")
	checkScript := "$id = [System.Security.Principal.WindowsIdentity]::GetCurrent(); $principal = New-Object System.Security.Principal.WindowsPrincipal($id); $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)"
	output, err := runRemotePowerShell(client, checkScript)
	if errors.Is(err, errRemoteTimeout) {
		return keyFileTarget{}, err
	}
	if err != nil {
		if looksLikeNonWindows(output) {
			return keyFileTarget{}, fmt.Errorf("remote host does not appear to be Windows; ssh-pushkey targets Windows OpenSSH servers")
		}
		fmt.Printf("=> Skipping admin check (error: %v)\n", err)
		return keyFileTarget{isAdmin: false, reason: "admin check failed, deploying to user directory"}, nil
	}

	if !strings.Contains(output, "True") {
		fmt.Println("=> Standard user detected")
		return keyFileTarget{isAdmin: false, reason: "standard user"}, nil
	}
	fmt.Println("=> User is in Administrators group")

	// Step 2: sshd -T で Match 評価済み実効値を取得
	fmt.Println("=> Checking effective sshd configuration (sshd -T)...")

	// 実際の接続元/先アドレスを SSH_CONNECTION から導出し、Match ルール（Match Address/Host 等）が
	// loopback ではなく実接続に対して評価されるようにする。取得失敗時は localhost にフォールバック。
	connOut, connErr := runRemotePowerShell(client, "Write-Output $env:SSH_CONNECTION")
	if errors.Is(connErr, errRemoteTimeout) {
		return keyFileTarget{}, connErr
	}
	specSuffix := sshdMatchSpecFallback
	if connErr == nil {
		specSuffix = sshdMatchSpecSuffixFromOutput(connOut)
	}

	sshdTScript := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$u = $env:USERNAME
try {
    $out = & sshd -T -C "user=$u,%s" 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Output 'SSHD_T_OK'
        $out | Write-Output
    } else {
        Write-Output 'SSHD_T_FAILED'
    }
} catch {
    Write-Output 'SSHD_T_FAILED'
}`, specSuffix)
	sshdTOut, sshdTErr := runRemotePowerShell(client, sshdTScript)
	if errors.Is(sshdTErr, errRemoteTimeout) {
		return keyFileTarget{}, sshdTErr
	}
	if sshdTErr == nil && strings.Contains(sshdTOut, "SSHD_T_OK") {
		isAdmin, ok := effectiveAdminKeysFromSshdT(sshdTOut)
		if ok {
			if isAdmin {
				fmt.Println("=> administrators_authorized_keys is enabled (sshd -T)")
				return keyFileTarget{isAdmin: true, reason: "sshd -T: administrators_authorized_keys"}, nil
			}
			fmt.Println("=> sshd -T: AuthorizedKeysFile does not point to administrators_authorized_keys")
			return keyFileTarget{isAdmin: false, reason: "sshd -T: user AuthorizedKeysFile"}, nil
		}
		// authorizedkeysfile 行が出力になかった場合はフォールバックへ
	}

	// Step 3: フォールバック — sshd_config テキストパース（Match Group administrators ブロック）
	fmt.Println("=> Falling back to sshd_config parsing...")
	sshdScript := `
$configPath = 'C:\ProgramData\ssh\sshd_config'
if (-not (Test-Path $configPath)) { Write-Output 'NO_CONFIG'; exit 0 }
$lines = Get-Content $configPath
$inMatchBlock = $false
$foundAuthKeysFile = $false
foreach ($line in $lines) {
    $trimmed = $line.Trim()
    if ($trimmed -match '(?i)^\s*Match\s+Group\s+administrators\s*(#.*)?$') {
        $inMatchBlock = $true
        continue
    }
    if ($inMatchBlock) {
        if ($trimmed -match '(?i)^\s*Match\s') { break }
        if ($trimmed -match '(?i)^\s*AuthorizedKeysFile\s+(.+)') {
            $val = $Matches[1].Trim()
            if ($val -like '*administrators_authorized_keys*') {
                $foundAuthKeysFile = $true
            }
            break
        }
    }
}
if ($inMatchBlock -and $foundAuthKeysFile) {
    Write-Output 'ADMIN_KEYS_ENABLED'
} elseif ($inMatchBlock) {
    Write-Output 'MATCH_BLOCK_NO_ADMIN_KEYS'
} else {
    Write-Output 'NO_MATCH_BLOCK'
}`
	configOut, configErr := runRemotePowerShell(client, sshdScript)
	if errors.Is(configErr, errRemoteTimeout) {
		return keyFileTarget{}, configErr
	}
	if configErr != nil {
		fmt.Println("=> Skipping sshd_config check, deploying to user directory")
		return keyFileTarget{isAdmin: false, reason: "sshd_config check failed, deploying to user directory"}, nil
	}

	if strings.Contains(configOut, "ADMIN_KEYS_ENABLED") {
		fmt.Println("=> administrators_authorized_keys is enabled")
		return keyFileTarget{isAdmin: true, reason: "sshd_config: administrators_authorized_keys"}, nil
	}

	if strings.Contains(configOut, "MATCH_BLOCK_NO_ADMIN_KEYS") {
		fmt.Println("=> [WARNING] Match Group administrators block exists but AuthorizedKeysFile")
		fmt.Println("=>           does not point to administrators_authorized_keys")
		fmt.Println("=>           Deploying to user directory instead")
		return keyFileTarget{isAdmin: false, reason: "sshd_config: Match block present but no admin key file"}, nil
	}

	fmt.Println("=> [WARNING] User is in Administrators group but administrators_authorized_keys is disabled")
	fmt.Println("=>           If 'Match Group administrators' is not set in sshd_config,")
	fmt.Println("=>           user directory keys may not be used for authentication")
	return keyFileTarget{isAdmin: false, reason: "sshd_config: no Match Group administrators block"}, nil
}

func DeployKey(client *ssh.Client, pubKey string, dryRun bool) error {
	target, err := resolveKeyFileTarget(client)
	if err != nil {
		return err
	}
	fmt.Printf("=> Target: %s\n", target.reason)

	blob, err := pubKeyBlob(pubKey)
	if err != nil {
		return fmt.Errorf("cannot parse public key: %w", err)
	}

	if dryRun {
		fmt.Println("=> [DRY-RUN] Previewing deployment (no changes will be made)...")
	} else {
		fmt.Println("=> Deploying public key...")
	}
	script := buildDeployScript(pubKey, blob, target.isAdmin, dryRun)
	output, err := runRemotePowerShell(client, script)
	result := strings.TrimSpace(output)

	// 結果マーカーはスクリプトの最後に出すので、届いていれば処理は終わっている。その後に
	// セッションが閉じず上限を超えただけなら、届いた結果に従う。
	if errors.Is(err, errRemoteTimeout) &&
		(hasMarkerLine(result, "KEY_DEPLOYED:") || hasMarkerLine(result, "KEY_ALREADY_EXISTS:") || hasMarkerLine(result, "DRY_RUN_DUP:")) {
		err = nil
	}

	// exit 1 でエラーが返る場合もマーカーを優先チェック
	switch {
	case hasMarkerLine(result, "KEYFILE_REJECTED:"):
		return keyFileRejectedError(result)
	case hasMarkerLine(result, "ACL_SET_FAILED_DIR"):
		return fmt.Errorf("failed to set directory ACL: %s", extractAclErrorDetail(result, "ACL_SET_FAILED_DIR"))
	case hasMarkerLine(result, "ACL_SET_FAILED_FILE"):
		return fmt.Errorf("failed to set key file ACL: %s", extractAclErrorDetail(result, "ACL_SET_FAILED_FILE"))
	case err != nil:
		return fmt.Errorf("key deployment failed: %w", err)
	case hasMarkerLine(result, "DRY_RUN_TARGET:"):
		printDryRunResult(result)
	case hasMarkerLine(result, "KEY_ALREADY_EXISTS:"):
		fmt.Printf("=> Key already exists in %s, permissions re-applied\n", markerValue(result, "KEY_ALREADY_EXISTS:"))
	case hasMarkerLine(result, "KEY_DEPLOYED:"):
		fmt.Printf("=> Key deployed to %s\n", markerValue(result, "KEY_DEPLOYED:"))
	default:
		fmt.Printf("=> Output: %s\n", result)
	}

	return nil
}
