package main

import (
	"errors"
	"fmt"
	"strings"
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

// targetFunctions は、配置先の判定のうち文字列の解釈だけを行う PowerShell 関数。ホストの状態に
// 触らないので、targetFunctions だけを手元の PowerShell で動かしてテストできる。
//
// Get-MatchSpec は SSH_CONNECTION（"<client_ip> <client_port> <server_ip> <server_port>"）から
// `sshd -T -C` に渡す接続の条件を作る。Match Address などを、loopback ではなく実際の接続に対して
// 評価させるため。host も addr と同じ実 IP にする（loopback を装わず、host を必須とする古い sshd にも
// 対応する）。形式が違えば loopback 相当に戻す。IP の形は正規表現でも確かめる。IPAddress::TryParse は
// "1" のような数字だけの値や、ゾーン付きの値も受け付けるため。
//
// Get-SshdTTarget は `sshd -T` の出力から、実際に使われる AuthorizedKeysFile を見る。
// 該当する行が無ければ空を返す。
//
// Get-ConfigTarget は `sshd -T` が使えないときの代わりに、sshd_config の
// Match Group administrators ブロックを読む。
const targetFunctions = `function Get-MatchSpec([string]$conn) {
  $f = @($conn -split '\s+' | Where-Object { $_ -ne '' })
  $ok = $f.Count -eq 4
  if ($ok) {
    foreach ($a in @($f[0], $f[2])) {
      $ip = $null
      if ($a -notmatch '^[0-9a-f:.]*[:.][0-9a-f:.]*$' -or -not [System.Net.IPAddress]::TryParse($a, [ref]$ip)) { $ok = $false }
    }
  }
  if ($ok) { $ok = $f[3] -match '^[0-9]{1,5}$' -and [int]$f[3] -ge 1 -and [int]$f[3] -le 65535 }
  if (-not $ok) { return 'host=localhost,addr=127.0.0.1' }
  return ('host={0},addr={0},laddr={1},lport={2}' -f $f[0], $f[2], $f[3])
}
function Get-SshdTTarget([string[]]$lines) {
  foreach ($line in $lines) {
    if ($line -match '^\s*authorizedkeysfile\s+(.+)$') {
      if ($Matches[1] -like '*administrators_authorized_keys*') { return 'sshd-t-admin' }
      return 'sshd-t-user'
    }
  }
  return ''
}
function Get-ConfigTarget([string[]]$lines) {
  $inMatchBlock = $false
  foreach ($line in $lines) {
    if ($line -match '^\s*Match\s+Group\s+administrators\s*(#.*)?$') { $inMatchBlock = $true; continue }
    if (-not $inMatchBlock) { continue }
    if ($line -match '^\s*Match\s') { break }
    if ($line -match '^\s*AuthorizedKeysFile\s+(.+)$') {
      if ($Matches[1] -like '*administrators_authorized_keys*') { return 'config-admin' }
      break
    }
  }
  if ($inMatchBlock) { return 'config-other-file' }
  return 'config-no-block'
}
`

// targetDecision は配置先を決め、$isAdmin と TARGET_REASON マーカーで結果を示す。
// Administrators に属するだけでは決めず、sshd が実際に administrators_authorized_keys を見るかで判定する。
// `sshd -T` による Match 評価済みの実効値を優先し、使えなければ sshd_config を読む。
// どちらでも確かめられなければ、ユーザー側に置く。
const targetDecision = `$reason = 'standard-user'
$inAdmins = $false
try {
  $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
  $inAdmins = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $reason = 'admin-check-failed' }
if ($inAdmins) {
  $reason = ''
  try {
    $spec = "user=$env:USERNAME," + (Get-MatchSpec $env:SSH_CONNECTION)
    $effective = & sshd -T -C $spec 2>$null
    if ($LASTEXITCODE -eq 0) { $reason = Get-SshdTTarget $effective }
  } catch { }
  if (-not $reason) {
    try {
      $configPath = 'C:\ProgramData\ssh\sshd_config'
      $config = @()
      if (Test-Path $configPath) { $config = @(Get-Content $configPath) }
      $reason = Get-ConfigTarget $config
    } catch { $reason = 'config-unreadable' }
  }
}
$isAdmin = @('sshd-t-admin', 'config-admin') -contains $reason
Write-Output "TARGET_REASON:$reason"
`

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

// keyFileCheckFunctions は、sshd が鍵を受け付けない原因を鍵ファイルから探す PowerShell 関数。
//
// Get-KeyFileProblems は、sshd が鍵ファイルごと無視する原因になる所有者と ACE を返す。
// sshd（Win32-OpenSSH の check_secure_file_permission）と同じく、信頼する主体以外が所有しているか、
// 変更を許可されていれば拒否の対象とする。0xD0116 は sshd が見る権限（FILE_WRITE_DATA,
// FILE_APPEND_DATA, FILE_WRITE_EA, FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER）。
// 後の 3 つを見るのは OpenSSH 10.4 からだが、版に関わらず対象にする。サーバーの更新でログインできなく
// なるうえ、その権限があれば結局ファイルを変えられる。ホストの状態に触らないので、手元の
// PowerShell で動かしてテストできる。$aces は許可 ACE を "<SID>|<アクセスマスク>" で並べたもの。
//
// Get-KeyFileEncodingProblem は、先頭のバイトから UTF-16 を見分ける（Windows PowerShell 5.1 の > が
// 作る）。sshd は UTF-16 を読めないが、Get-Content は読めるので、重複判定では登録済みに見える。
// UTF-8 の BOM は sshd が読み飛ばすので、問題にしない。
const keyFileCheckFunctions = `function Get-KeyFileProblems([string]$owner, [string[]]$aces, [string[]]$trusted) {
  if ($trusted -notcontains $owner) { Write-Output "KEYFILE_OWNER:$owner" }
  $seen = @()
  foreach ($ace in $aces) {
    $sid, $mask = $ace -split '\|'
    if (([int]$mask -band 0xD0116) -eq 0 -or $trusted -contains $sid -or $seen -contains $sid) { continue }
    $seen += $sid
    Write-Output "KEYFILE_WRITER:$sid"
  }
}
function Get-KeyFileEncodingProblem([byte[]]$bytes) {
  if ($bytes.Length -lt 2) { return }
  if ($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { Write-Output 'KEYFILE_ENCODING:UTF-16LE' }
  if ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) { Write-Output 'KEYFILE_ENCODING:UTF-16BE' }
}
`

// keyFileCheck は、既存の鍵ファイルの鍵を sshd が受け付けない状態なら、何も変更せずに終了する。
// 鍵を足しても登録済みでも、成功と表示したのにログインできないことになるため。
// 管理者が意図して付けた ACE かもしれないので、取り除かずに知らせる。
//
// 継承した ACE は、後の /inheritance:r で外れるので数えない。実行したユーザー本人は、管理者用の
// ファイルでも数えない。本人の ACE と所有権は後で取り除く。S-1-5-80-... は TrustedInstaller。
const keyFileCheck = `$userSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
if (Test-Path $keyFile) {
  $sidType = [System.Security.Principal.SecurityIdentifier]
  $acl = Get-Acl -LiteralPath $keyFile
  $aces = @($acl.GetAccessRules($true, $false, $sidType) | Where-Object { $_.AccessControlType -eq 'Allow' } |
    ForEach-Object { $_.IdentityReference.Value + '|' + [int]$_.FileSystemRights })
  $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', $userSid)
  $problems = @(Get-KeyFileEncodingProblem ([System.IO.File]::ReadAllBytes($keyFile))) +
    @(Get-KeyFileProblems $acl.GetOwner($sidType).Value $aces $trusted)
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

// buildDeployScript は、配置先の判定から鍵の配置までを行う PowerShell スクリプトを生成する。
// keyBlob は重複判定用の鍵本体（type + base64、コメント除去済み）。
// dryRun=true の場合は配置先パスと重複判定だけを出力し、書き込み・ACL 設定・
// ディレクトリ作成は一切行わない（本番と同じパス決定・重複ロジックを共有してドリフトを防ぐ）。
func buildDeployScript(pubKey, keyBlob string, dryRun bool) string {
	escapedKey := escapePowerShellSingleQuoted(pubKey)
	escapedBlob := escapePowerShellSingleQuoted(keyBlob)

	var sb strings.Builder

	sb.WriteString("$ErrorActionPreference = 'Stop'\n")
	sb.WriteString(fmt.Sprintf("$pubKey = '%s'\n", escapedKey))
	sb.WriteString(fmt.Sprintf("$keyBlob = '%s'\n", escapedBlob))
	sb.WriteString(fmt.Sprintf("$dryRun = $%t\n", dryRun))

	// 他の OS の PowerShell に "powershell" の名前でつながった場合に、何も変えずに止まる。
	sb.WriteString("if ($env:OS -ne 'Windows_NT') { Write-Output 'NOT_WINDOWS'; exit 1 }\n")

	sb.WriteString(writeMarkerFunction)
	sb.WriteString(targetFunctions)
	sb.WriteString(targetDecision)
	sb.WriteString(keyFileCheckFunctions)
	sb.WriteString(`if ($isAdmin) {
  $keyFile = 'C:\ProgramData\ssh\administrators_authorized_keys'
  $sshDir = 'C:\ProgramData\ssh'
} else {
  $keyFile = Join-Path $env:USERPROFILE '.ssh\authorized_keys'
  $sshDir = Join-Path $env:USERPROFILE '.ssh'
}
`)

	sb.WriteString(keyFileCheck)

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
	sb.WriteString("  Write-Marker \"DRY_RUN_TARGET:$keyFile\"\n")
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
	sb.WriteString(`$ErrorActionPreference = 'Continue'
if ($isAdmin) {
  $fileAclOut = & icacls $keyFile /inheritance:r /grant '*S-1-5-18:(F)' /grant '*S-1-5-32-544:(F)' 2>&1
  if ($LASTEXITCODE -ne 0) { Write-Output "ACL_SET_FAILED_FILE|$fileAclOut"; exit 1 }
  $fileAclOut = & icacls $keyFile /remove:g "*${userSid}" 2>&1
  if ($LASTEXITCODE -ne 0) { Write-Output "ACL_SET_FAILED_FILE|$fileAclOut"; exit 1 }
  if ((Get-Acl -LiteralPath $keyFile).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -eq $userSid) {
    $fileAclOut = & icacls $keyFile /setowner '*S-1-5-32-544' 2>&1
    if ($LASTEXITCODE -ne 0) { Write-Output "ACL_SET_FAILED_FILE|$fileAclOut"; exit 1 }
  }
} else {
  $aclOut = & icacls $sshDir /inheritance:r /grant '*S-1-5-18:(OI)(CI)(F)' /grant '*S-1-5-32-544:(OI)(CI)(F)' /grant "*${userSid}:(OI)(CI)(F)" 2>&1
  if ($LASTEXITCODE -ne 0) { Write-Output "ACL_SET_FAILED_DIR|$aclOut"; exit 1 }
  $fileAclOut = & icacls $keyFile /inheritance:r /grant '*S-1-5-18:(F)' /grant '*S-1-5-32-544:(F)' /grant "*${userSid}:(F)" 2>&1
  if ($LASTEXITCODE -ne 0) { Write-Output "ACL_SET_FAILED_FILE|$fileAclOut"; exit 1 }
}
`)

	// dry-run と同様、実際の配置先パスをマーカーに付けて返す
	// （非 Admin 時の $env:USERPROFILE 展開結果は Go 側では分からないため）。
	sb.WriteString("if ($exists) { Write-Marker \"KEY_ALREADY_EXISTS:$keyFile\" } else { Write-Marker \"KEY_DEPLOYED:$keyFile\" }\n")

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
	byAccount := false
	for _, line := range strings.Split(output, "\n") {
		marker, value, _ := strings.Cut(strings.TrimSpace(line), ":")
		sid, name, _ := strings.Cut(value, "|") // KEYFILE_ENCODING では、SID の代わりに文字コードが入る
		unknown := name == ""
		if unknown {
			name = "unknown account"
		}
		switch marker {
		case "KEYFILE_ENCODING":
			// 変換で壊れる行があり得るので、以前の控えを上書きせず、控えを作れなければ変換しない。
			fmt.Fprintf(&sb, "\n  - the file is encoded in %s, which sshd cannot read. In PowerShell, back it up and convert it to UTF-8:\n"+
				"      $f = '%s'; Copy-Item -LiteralPath $f \"$f.$(Get-Date -Format yyyyMMddHHmmss).bak\" -ErrorAction Stop; [IO.File]::WriteAllText($f, [IO.File]::ReadAllText($f))\n"+
				"    Then check the keys in the file: lines added in another encoding do not survive the conversion.",
				sid, escapePowerShellSingleQuoted(path))
		case "KEYFILE_OWNER":
			byAccount = true
			fmt.Fprintf(&sb, "\n  - %s (%s) owns the file. As an administrator, run:\n      icacls \"%s\" /setowner \"*S-1-5-32-544\"", name, sid, path)
		case "KEYFILE_WRITER":
			byAccount = true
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
	if byAccount && strings.HasSuffix(path, `\administrators_authorized_keys`) {
		sb.WriteString("\nssh-pushkey 2.0.1 and earlier gave write access to each administrator who deployed a key. " +
			"If you did so too, run ssh-pushkey again after the fix: it removes your own entry, which locks out the others.")
	}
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

// targetReasons は、スクリプトが TARGET_REASON: で返す配置先の判定理由と、その表示。
// ここに無い理由が返ったら、配置先を説明できないので失敗として扱う。
var targetReasons = map[string][]string{
	"standard-user":      {"=> Standard user detected"},
	"admin-check-failed": {"=> [WARNING] Could not check the Administrators group; using the user directory"},
	"sshd-t-admin":       {"=> User is in Administrators group", "=> administrators_authorized_keys is enabled (sshd -T)"},
	"sshd-t-user":        {"=> User is in Administrators group", "=> sshd -T: AuthorizedKeysFile does not point to administrators_authorized_keys"},
	"config-admin":       {"=> User is in Administrators group", "=> administrators_authorized_keys is enabled (sshd_config)"},
	"config-other-file": {
		"=> User is in Administrators group",
		"=> [WARNING] Match Group administrators block exists but AuthorizedKeysFile",
		"=>           does not point to administrators_authorized_keys",
		"=>           Using the user directory instead",
	},
	"config-no-block": {
		"=> [WARNING] User is in Administrators group but administrators_authorized_keys is disabled",
		"=>           If 'Match Group administrators' is not set in sshd_config,",
		"=>           user directory keys may not be used for authentication",
	},
	"config-unreadable": {"=> User is in Administrators group", "=> [WARNING] Could not read sshd_config; using the user directory"},
}

// DeployKey は鍵を配置する（dryRun なら配置先と重複の有無だけを調べる）。ログインが 1 回で済むよう、
// 配置先の判定から権限の設定までを 1 本のスクリプトで行う。
func DeployKey(conn *sshConn, pubKey string, dryRun bool) error {
	blob, err := pubKeyBlob(pubKey)
	if err != nil {
		return fmt.Errorf("cannot parse public key: %w", err)
	}

	output, err := conn.runPowerShell(buildDeployScript(pubKey, blob, dryRun))
	result := strings.TrimSpace(output)

	// 結果マーカーはスクリプトの最後に出すので、届いていれば処理は終わっている。その後に
	// セッションが閉じず上限を超えただけなら、届いた結果に従う。
	if errors.Is(err, errRemoteTimeout) &&
		(hasMarkerLine(result, "KEY_DEPLOYED:") || hasMarkerLine(result, "KEY_ALREADY_EXISTS:") || hasMarkerLine(result, "DRY_RUN_DUP:")) {
		err = nil
	}

	if hasMarkerLine(result, "NOT_WINDOWS") {
		return errNoRemotePowerShell
	}
	if reason := markerValue(result, "TARGET_REASON:"); targetReasons[reason] != nil {
		for _, line := range targetReasons[reason] {
			fmt.Println(line)
		}
	} else if err == nil {
		return fmt.Errorf("unexpected output from the remote host (target %s):\n%s", reason, result)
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
		return err
	case hasMarkerLine(result, "DRY_RUN_TARGET:"):
		printDryRunResult(result)
	case hasMarkerLine(result, "KEY_ALREADY_EXISTS:"):
		fmt.Printf("=> Key already exists in %s, permissions re-applied\n", markerValue(result, "KEY_ALREADY_EXISTS:"))
	case hasMarkerLine(result, "KEY_DEPLOYED:"):
		fmt.Printf("=> Key deployed to %s\n", markerValue(result, "KEY_DEPLOYED:"))
	default:
		return fmt.Errorf("unexpected output from the remote host:\n%s", result)
	}
	return nil
}
