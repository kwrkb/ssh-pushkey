# 認証方式と SSH 接続の設計レビュー

> **状態:** v2 で `ssh` を必須とする方針が決まった（2027-01-01）。2027-01-02 に実装した（未リリース）。本文は決定前に書いた提案のまま残す。有効な設計判断は `VISION.md` と `LESSONS.md` を見る。
> **対象:** `83464d1`（v1.9.4）。行番号はこの版のもの。
> **実施日:** 2027-01-01
> **追記（同日）:** RSA 3072 以上の鍵の問題は、既定シェルが `cmd.exe` の仮想マシンで再現し、スクリプトを標準入力で送る修正を別に行った。「再現はまだ」とした箇所は更新済み。それ以外の本文は修正前のコードについての記述。
> **追記（2027-01-02）:** 採用前の関門だった Windows の `ssh.exe` の対話入力は、試作で通ることを確認した（[付録](#windows-の-sshexe-の対話入力2027-01-02)）。「未検証」とした箇所は決定前の記述のまま残す。
> **きっかけ:** パスワード認証を前提にしているため、公開鍵認証だけを許すサーバーへ鍵を追加できない。

表記は **【事実】**＝コード・一次資料・実測、**【推測】**、**【提案】** とする。
実測の条件と結果は[付録](#付録-実測の記録)にまとめた。Windows ホストに対しては dry-run と状態の読み取りだけを行った。

---

## 1. エグゼクティブサマリー

**【提案】SSH 接続と認証は外部の `ssh` に全面委任し、1 回の接続で 1 本の PowerShell スクリプトを標準入力から一括送信する方式を勧めます**（B 案の変形。以下 E 案）。

- **自前で持つ範囲**: SSH クライアント機能は持たない方がよいです。独自の価値は `deploy.go` の Windows 固有処理にあり、`ssh.go` の大半は OpenSSH の再実装です。
- **必須条件**: 接続は 1 回にまとめます。現行は 1 接続で 4〜5 本のスクリプトを流すため、そのまま `ssh` に置き換えると認証も 4〜5 回になります。
- **追加オプション**: `-o` だけです。`--identity`、`--agent`、`--backend` は不要です。
- **採用前の関門**: Windows の `ssh.exe` を Go から起動したときの対話入力は未検証です。ここが通らなければ、A 案の縮小版（agent 対応のみ）に切り替えます。

**認証方式とは別に、現行版の不具合が見つかりました。** RSA 3072 以上の鍵は、既定シェルが `cmd.exe` のサーバーで配置に失敗します。

| 鍵 | 配置コマンドの長さ | `cmd.exe` の上限 8,191 文字 |
|---|---|---|
| ed25519 | 6,422〜6,514 | 収まる |
| RSA 3072 | 8,938〜9,030 | 超過 |
| RSA 4096 | 9,854〜9,950 | 超過 |

- 【事実】実機の `cmd.exe /c` では 8,146 文字が成功し、8,254 文字は `The command line is too long.` で失敗しました。
- 【事実】既定シェルが `cmd.exe` の仮想マシン（`OpenSSH_for_Windows_9.5`）で、v1.9.4 相当のバイナリを dry-run で動かしました。ed25519 と RSA 2048 は成功し、RSA 3072 と 4096 は同じエラーで失敗しました。

## 2. 現行実装の分析

| 項目 | 実装（事実） |
|---|---|
| 接続 | `ssh.Dial`。TCP 接続のタイムアウトは 30 秒（`ssh.go:23`） |
| 認証 | `ssh.Password` のみ。keyboard-interactive も非対応。パスワードは接続前に端末から読む（`main.go:374`） |
| 鍵の選択 | `-i` → `ssh-add -L` の先頭 1 本 → 最新の `id_*.pub`（`main.go:143`） |
| agent | 登録する公開鍵の取得だけに使い、認証には使わない |
| ssh_config | `HostName`/`User`/`Port` のみ。依存ライブラリが `Match` 非対応 |
| ホスト鍵 | 初回確認、ハッシュ形式、ワイルドカード、鍵変更時の対話更新まで自前（`ssh.go:89-500`） |
| リモート実行 | `powershell -EncodedCommand` をスクリプトごとに別セッションで実行 |
| 外部コマンド | `ssh-add`（任意） |

**採用の背景**: LESSONS の記録では、`IdentityFile` の非対応は「`-i` は配置する鍵」という意味を守るための意図的な判断です。初回登録に特化した道具としては合理的でした。

**負担の偏り**
- `ssh.go` の変更 21 件の半数以上が、known_hosts とホスト鍵交渉の修正・追随です。
- 初期実装より後に `go.mod` の `x/crypto` の行を変えたコミットは 7 件あります。

**調査中に見つけた小さな点**
- README は鍵の探索を「ssh-copy-id と同じ」としていますが、ssh-copy-id は agent の**全鍵**を登録します。
- `id_*.pub` は証明書（`*-cert.pub`）も拾います。ssh-copy-id は除外しています。
- 管理者判定の通信に失敗しても、ユーザー側への配置に進みます（`deploy.go:341-347`）。
- 接続先を最初の `@` で分けるため、`me@example.com@host` を正しく扱えません。OpenSSH は最後の `@` で分けます。

## 3. ssh-copy-id との設計比較

【事実】最終更新は `2fd0945`（2025-10-06）です。

| 論点 | ssh-copy-id | ssh-pushkey への示唆 |
|---|---|---|
| 接続 | `ssh -a -x` に委任。`-o`/`-F` は素通し | **参考にする** |
| `-i` | 登録する公開鍵。秘密鍵は登録済み判定にだけ使う | 現行の意味と両立する |
| `-f` | 判定を省く。秘密鍵は不要 | 不要 |
| 重複判定 | 新しい鍵で**ログインできるか**で判定 | **踏襲しない** |
| 接続回数 | 版の確認、鍵ごとの判定、登録で複数回 | **踏襲しない** |
| 登録処理 | `exec sh -c`。Windows では動かない | 本ツールの存在理由 |

**重複判定の罠を実物で再現しました。** 古い鍵だけを登録したサーバーに `ssh-copy-id -n -i new.pub -o IdentityFile=old` を実行すると、未登録の新しい鍵が「既に存在する」として飛ばされます。

`IdentitiesOnly=yes` でも、明示した `IdentityFile` は使われるためです。今回の目的である「既存鍵で新しい鍵を登録する」場面そのものです。ファイルの中身を比べる現行方式の方が優れています。

## 4. 各設計案の詳細

行数は概算です。現行は本体 1,429 行、ホスト鍵と接続のテスト 1,009 行です。

| 案 | 削除 | 追加 | 主な影響 |
|---|---|---|---|
| A 完全版 | 0 | 400〜700 | `main.go` `ssh.go` と新規ファイル |
| A 縮小版（agent のみ） | 0 | 80〜120 | `ssh.go` |
| B / **E** | 本体 約600、テスト 約1,100 | 本体 150〜250 | `ssh.go` `main.go` `deploy.go`、統合テスト |
| C | 0 | 250〜400 | 全体。テストは 2 系統 |
| D | 0 | 0 | README のみ |

- **A 案**: 縮小版は魅力的ですが、広がりやすい設計です。
  - Windows の ssh-agent サービスは既定で無効です。
  - macOS の 1Password は `IdentityAgent` で設定するため、ssh_config の対応拡張が要ります。
  - その先に `IdentityFile`、パスフレーズ、ProxyJump の要望が続きます。
- **B 案**: 認証と接続の問題をまとめて OpenSSH に任せられます。素朴に実装すると認証が繰り返されます。Windows は ControlMaster に非対応で、接続の共有では回避できません。
- **C 案**: どの切り替え方でも 2 系統の保守が残ります。
  - Go を既定: 鍵認証の利用者が毎回オプションを要します。
  - OpenSSH を既定: 予備の Go 側がほとんど試されなくなります。
  - 自動選択: どの認証が使われたか分かりにくく、不具合の再現も難しくなります。
  - 明示切替: 内部の都合を利用者に選ばせます。
- **D 案**: 保守費は最小です。ただし、パスワード認証を切った安全なサーバーほど使えません。
- **E 案**: B 案に「1 接続・一括送信」を加えたものです。

**E 案の実測（Windows 実機、パスワード認証、dry-run）**

| 方式 | 結果 |
|---|---|
| 現行（4 セッション） | 13.4 秒（1 回、認証後） |
| 外部 `ssh` + 一括送信 13KB、RSA 4096 | 3.4〜4.0 秒（3 回とも成功、認証込み） |
| 標準入力を EOF まで読む（`x/crypto` 経由、10KB 以上） | 応答なし（3 回とも） |
| 終端マーカーまで読む（40KB） | 成功 |
| 1 接続でスクリプトを順に対話実行 | 応答が遅いか停止。**不採用** |

EOF 方式は、外部 `ssh` 経由の 9KB では成功しました。その後の確認でも、EOF を待つ方式には応答が返らない例がありました（付録）。終端マーカー方式を必須とします。

## 5. 利用シナリオ別の対応比較

○対応、△条件付き、×不可。未検証の環境は、仕様に基づく見込みです。

| シナリオ | 現行/D | A 縮小 | A 完全 | E | C |
|---|---|---|---|---|---|
| 初回のパスワード登録 | ○ | ○ | ○ | ○ | ○ |
| パスワード無効 / 既存鍵で追加 | × | △ agent | ○ | ○ | ○ |
| パスフレーズ付き鍵 | × | △ agent | ○ | ○ | ○ |
| agent に多数の鍵 | − | △ | △ 要実装 | ○ 設定で限定 | ○ |
| 1Password（Win/macOS/Linux） | × | △ | ○ | ○ | ○ |
| Windows OpenSSH Agent | × | ○ | ○ | ○ | ○ |
| WSL2 | ○ | △ | △ | △ Windows 側 agent は工夫が必要 | △ |
| macOS / Linux | ○ | ○ | ○ | ○ | ○ |
| Host エイリアス | △ 3 項目 | △ | △ `Match` 不可 | ○ | ○ |
| ProxyJump | × | × | △ 要実装 | ○ | ○ |
| FIDO2 | × | △ agent | △ agent | ○ | ○ |
| 多要素認証 | × | × | △ 要実装 | ○ | ○ |
| `ssh` がない環境 | ○ | ○ | ○ | **×** | △ |
| 認証手段が一切ない PC | × | × | × | × | × |

**仕様上解決できないもの**: 最後の行です。有効な認証手段がなければ、どの実装でも入れません。既存の鍵を持つ PC から新しい公開鍵を登録するか、コンソールで作業します。

**サーバー側の制約**: 試行回数の上限（`MaxAuthTries`、既定 6）です。無関係な鍵 7 本と正しい鍵 1 本を agent に入れると、OpenSSH でも Go でも `Too many authentication failures` で切断されました。Go ではパスワード認証を併用しても到達しません。`IdentityFile=old.pub` と `IdentitiesOnly=yes` で回避できました。

**実装で解決できるもの**: それ以外のすべてです。

## 6. 技術的課題とセキュリティ上のリスク

### 外部 OpenSSH への委任

| 論点 | 確認結果と対策 |
|---|---|
| 対話入力と標準入力の競合 | Unix 版は `/dev/tty`、Windows 版はコンソールから直接読む（ソースで確認）。**`ssh.exe` の実動作は未検証** |
| 出力の分離 | `-T` を付け、標準出力だけを解析する。PowerShell の進捗 XML は標準エラー側に出て、`$ProgressPreference` の設定で消えた |
| 引用符 | 起動部だけを `-EncodedCommand` にし、本体は標準入力へ送る。長さの上限も解消する |
| 利用者の設定との衝突 | `RemoteCommand` があると失敗する。`RemoteCommand=none` と `ClearAllForwardings=yes` で解消を確認 |
| 終了コード | `ssh` 自身の失敗は 255。リモート側の 7 が `pwsh` 経由で 1 に変わったため、結果はマーカーで判定する |
| タイムアウト | `ConnectTimeout=30` を渡し、Ctrl+C は子プロセスにも届かせる |
| エラー表示 | `ssh` の標準エラーはそのまま見せ、255 のときだけ短い助言を添える |
| `ssh` の検出 | PATH の `ssh` を使い、見つからなければ導入方法を示す。Git 付属版は Windows の agent を使えない可能性がある【推測】 |

### Go ネイティブ実装

- `x/crypto` は公開鍵、keyboard-interactive、agent プロトコルに対応します。ssh_config、ProxyJump、FIDO2 の直接操作は範囲外です。
- Unix ソケットは標準ライブラリで足ります。Windows の Named Pipe は追加ライブラリか独自コードが必要になる見込みです【推測】。
- 秘密鍵とパスフレーズを自プロセスで扱う責任が新たに生じます。

### セキュリティの増減（E 案）

| 変化 | 内容 |
|---|---|
| 向上 | 本ツールがパスワードも秘密鍵も扱わない |
| 向上 | ホスト鍵の変更時は接続を拒否する。現行は `yes` で更新できる |
| **低下** | PATH 上の偽の `ssh` を実行しうる。普段の `ssh` と同じ信頼範囲で、使用したパスを表示して緩和する |
| **低下** | ssh_config の `ProxyCommand` や `Match exec` が動く。これも普段の `ssh` と同じ |
| 注意 | 公開鍵からパスワードへ自動で切り替わる。禁止したい場合は `-o PasswordAuthentication=no` |

- **コマンド注入**: シェルを介さず引数配列で起動し、接続先の前に `--` を置きます。
- **鍵の取り違え**: 登録する鍵の指紋を接続前に表示します。
- **既存鍵の保護**: 現行の追記のみの方式を保ちます。

### 後方互換の後退

【事実】手元の OpenSSH 10.2 は、コマンドラインの `DOMAIN\user@host` を不正な文字として拒否しました。Windows 版のソースにも同じ制限があります。ssh_config の `User DOMAIN\user` なら通ります。Windows 向けのツールとしては軽視できない点です。

## 7. 総合評価

5 が最良です。点数はレビュー時の判断で、合計より保守コストと独自性を重く見ています。

| 評価軸 | A 完全 | E | C | D | 根拠 |
|---|---|---|---|---|---|
| 利便性 | 4 | 5 | 4 | 2 | E は普段の SSH 設定がそのまま効く |
| 初心者の使いやすさ | 4 | 4 | 3 | 4 | C は方式の選択が混乱を生む |
| OpenSSH 互換 | 3 | 5 | 4 | 2 | A は追従が続く |
| クロスプラットフォーム | 3 | 4 | 3 | 5 | E は `ssh.exe` の検証待ち |
| セキュリティ | 3 | 4 | 3 | 4 | A は秘密鍵を扱う |
| 外部依存 | 5 | 2 | 3 | 5 | E は `ssh` が必須 |
| 単一バイナリの価値 | 5 | 3 | 4 | 5 | E も配布は 1 ファイル |
| 実装の単純さ | 2 | 4 | 1 | 5 | 第 4 章の行数 |
| テストの容易さ | 3 | 3 | 1 | 4 | E は偽の `ssh` と実機が必要 |
| 後方互換性 | 5 | 3 | 4 | 5 | 第 6 章の後退 |
| 保守コスト | 2 | 5 | 1 | 3 | D も known_hosts の保守は残る |
| 拡張性 | 3 | 5 | 3 | 1 | 新しい認証方式は OpenSSH が担う |
| 独自性 | 2 | 5 | 3 | 3 | E は Windows 固有処理に集中 |

## 8. 推奨アーキテクチャとその理由

```
ssh-pushkey
 ├ 鍵の選択・検証・指紋表示（Go）
 ├ スクリプト生成（Go）
 ├ ssh -T -a -x … -- host "powershell -EncodedCommand <起動部>"
 │    └ 標準入力: 判定 + 重複確認 + 追記 + ACL + 終端マーカー
 └ マーカー付き出力の解析（Go）
```

**「SSH クライアント機能をどこまで持つべきか」**
持たないのが妥当です。認証、ホスト鍵、経路選択は OpenSSH が保守しています。同じものを個人で追い続ける利点は「`ssh` がない環境でも動く」ことだけです。Windows にも追加機能として OpenSSH クライアントがあります。

**「Windows 固有の問題に集中すれば、より小さく堅牢にできるか」**
できます。本体の約 4 割を削りながら、対応できる場面は増えます。

**代償**
- `SSH_CONNECTION` の解釈と `sshd -T` の判定が、Go から PowerShell へ移ります。
- これは `LESSONS.md` の「パースを PowerShell ではなく Go 側に置いた」という判断を覆します。
- 判定部分を関数に分け、CI の `pwsh` で直接テストして補います。Windows PowerShell 5.1 との差は統合テストで確かめます。

## 9. 推奨する CLI 仕様

```
ssh-pushkey [-i pubkey] [-p port] [-n] [-o ssh_option]... [--insecure] [user@]host

ssh-pushkey user@server                               # 従来どおり
ssh-pushkey -i new.pub user@server                    # 認証は普段の ssh と同じ
ssh-pushkey -o IdentityFile=~/.ssh/old -o IdentitiesOnly=yes -i new.pub user@server
```

- `-i` は「登録する公開鍵」のままです。ssh-copy-id とも一致します。
- `-o` は複数指定でき、`ssh` にそのまま渡します。
- `-p` は明示されたときだけ渡し、それ以外は ssh_config に任せます。
- `--insecure` は検証を無効にする `-o` へ変換し、警告を残します。
- `user@[::1]` の角括弧は、引き続き本ツールで外します。

## 10. 段階的な移行計画

| 段階 | 内容 | 進む条件 |
|---|---|---|
| 0（v1.10） | 接続は Go のまま、スクリプトを一括送信へ変更。RSA の問題を解消し、時間も短縮 | 既定シェルが `cmd.exe` の仮想マシンで、RSA 4096 の配置とログインに成功 |
| 1 | `ssh.exe` の対話入力を試作で確認 | 第 11 章の関門を通過 |
| 2（v2.0.0-rc） | 接続を `ssh` に置き換え、`-o` を追加 | 両アカウントの統合テストが通過 |
| 3（v2.0.0） | 旧接続コードを削除。`ssh` がない環境には v1 系を案内 | rc で重大な問題なし |

段階 0 は、どの案を選んでも無駄になりません。段階 1 で失敗したら、A 案の縮小版へ切り替えます。

## 11. 必要なテストと検証項目

**関門（Windows クライアント）**
- [x] 標準入力をパイプにした `ssh.exe` で、パスワード、パスフレーズ、ホスト鍵確認を入力できる（2027-01-02）
- [ ] 1Password と Windows agent の承認が 1 回で済む
- [x] Ctrl+C で子プロセスが残らない（2027-01-02）

**サーバー側**
- [ ] 既定シェルが `cmd.exe`、PowerShell 5.1、`pwsh` の各場合
- [ ] 一括送信で実際の書き込みと `icacls` が動く（今回は dry-run のみ）
- [ ] 管理者側と一般側の両方に配置し、その鍵でログインできる

**自動テスト**
- [ ] 偽の `ssh` で引数の組み立て、終了コード 255、途中切断を確認
- [ ] 生成コマンドが 8,191 文字未満であることを、RSA 8192 でも固定
- [ ] 既存鍵で接続しても、新しい鍵を登録済みと誤判定しない

**手動確認**: ProxyJump（Linux の sshd では動作確認済み）、FIDO2、多要素認証、macOS

## 12. 対応しない方がよい機能

- 秘密鍵の読み込みとパスフレーズ処理
- Go と OpenSSH の恒久的な併用、`--backend`
- ssh_config の独自解析の拡張、ProxyJump の自前実装
- 鍵の生成・削除・ローテーション、複数ホストへの一括配布
- SFTP 方式、Linux サーバーへの配置（ssh-copy-id で足りる）
- `sshd_config` の変更やサービスの再起動
- 配置後の自動ログイン確認（新しい秘密鍵が手元にあるとは限らない）

## 13. メンテナーが判断すべき未決事項

1. **`ssh` を必須にしてよいか。** 推奨の前提です。認められなければ A 案の縮小版が次善です。→ **決定（2027-01-01）: v2 で必須とする。**
2. **VISION の更新。** 「パスワードを入力したら、あとは全自動」と「依存最小限」の解釈が変わります。
3. **`DOMAIN\user@host` の後退を許すか。** ssh_config での回避を案内すれば足りる、というのがレビュー時の見立てです。利用者が多いなら再考が必要です。
4. **RSA の問題を先に単独で直すか。** 影響が現行利用者に及ぶため、段階 0 の先行を勧めます。
5. **WSL から `ssh.exe` を使う手段。** 当面は Windows 版の ssh-pushkey を案内し、要望が出たら環境変数を検討します。
6. **agent の鍵を先頭 1 本だけ登録する現行動作。** 意図しない鍵の登録を避けられるため、維持して README の説明を直す案を勧めます。

## 調査に使った一次資料

- ssh-pushkey: `main.go` `ssh.go` `deploy.go`、各テスト、VISION / PLAN / LESSONS / README、Issue と PR の一覧（本文は PR #2・#7、Issue #28 を確認）
- [ssh-copy-id](https://github.com/openssh/openssh-portable/blob/master/contrib/ssh-copy-id) と[マニュアル](https://github.com/openssh/openssh-portable/blob/master/contrib/ssh-copy-id.1)、同リポジトリの `ssh.c` `readpass.c` `auth2.c` `ssh_config.5`（master `af99465`）
- [Win32-OpenSSH のソース](https://github.com/PowerShell/openssh-portable/tree/latestw_all)、[対象外機能の一覧](https://github.com/PowerShell/Win32-OpenSSH/wiki/Project-Scope)、[ControlMaster の Issue #1328](https://github.com/PowerShell/Win32-OpenSSH/issues/1328)
- `golang.org/x/crypto` v0.58.0、`kevinburke/ssh_config` v1.6.0 のソース
- [cmd.exe の文字数上限](https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/command-line-string-limitation)、[Windows の OpenSSH 導入手順](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)
- 1Password: [設定手順](https://developer.1password.com/docs/ssh/get-started/)、[鍵 6 本の制限](https://developer.1password.com/docs/ssh/agent/advanced/)、[WSL 連携](https://developer.1password.com/docs/ssh/integrations/wsl/)

## 付録: 実測の記録

### 環境

- クライアント: WSL2（Linux）。OpenSSH 10.2、`golang.org/x/crypto` v0.58.0
- Windows サーバー: `OpenSSH_for_Windows_10.4`、Windows PowerShell 5.1、既定シェルは `pwsh` 7、管理者アカウント、loopback 接続
- ローカルサーバー: 検証用に一時的に立てた Linux の sshd

### Windows サーバーに対して

| 確かめたこと | 結果 |
|---|---|
| `cmd.exe /c` に渡せる長さ | 8,146 文字は成功、8,254 文字は `The command line is too long.` |
| 現行の配置コマンドの長さ | ed25519 6,422〜6,514、RSA 3072 8,938〜9,030、RSA 4096 9,854〜9,950、RSA 8192 は 13,482 以上 |
| 既定シェルが `pwsh` のときの RSA 3072 / 4096 の dry-run | 成功（`cmd.exe` の上限を通らない） |
| 現行の `DeployKey` の dry-run | 13.4 秒（4 セッション） |
| 同じ情報の取得を 1 セッションにまとめた場合 | 約 3.7 秒（`x/crypto` 経由） |
| 標準入力を EOF まで読む方式 | `x/crypto` 経由は 3.7KB 以下で成功、10KB・20KB・40KB で応答なし。外部 `ssh` 経由の 9KB は成功（1 回） |
| 終端マーカーの行まで読む方式 | `x/crypto` 経由の 40KB、外部 `ssh` 経由の 13KB（3 回）とも成功 |
| 1 接続でスクリプトを順に対話実行する方式 | `sshd -T` の段階で停止。単純な文字列の出力でも 13 秒以内に返らないことがあった |
| CLIXML の出力先 | 標準エラー側。`$ProgressPreference='SilentlyContinue'` で消えた |
| `exit 7` の終了コード | クライアントには 1 として届いた |

### RSA の不具合の再現と、標準入力で渡す方式の追加確認

v1.9.4 相当のバイナリを、既定シェルが `cmd.exe` の仮想マシン（`OpenSSH_for_Windows_9.5`）に dry-run で実行した。
ed25519 と RSA 2048 は成功し、RSA 3072 と 4096 は `The command line is too long.` で失敗した。

標準入力で渡す方式は、既定シェルが `pwsh` のホストで、応答が返らなくなる回数を比べた。

| 起動のしかた | 1 接続で順番に実行 | 1 接続で 4 セッション同時 |
|---|---|---|
| 修正前（標準入力を使わない） | 42 回中 0 回 | 48 回中 0 回 |
| 1 行だけ読む + 末尾の `exit` | 42 回中 0 回 | 31 回中 3 回 |
| 上に `-InputFormat None` を追加 | 未計測 | 44 回中 0 回 |
| さらに進捗表示を抑止（採用した形） | 106 回中 0 回 | 86 回中 1 回 |
| 採用した形から末尾の `exit` を除く | 未計測 | 38 回中 1 回 |

- その後、例外で終わる場合も必ず `exit` を通り、`$?` をスクリプトブロックの中で見る形に直した。この最終形は、順次・同時とも 52 回中 0 回だった。
- 同時実行で停止が残るのは、外側の既定シェル（`pwsh`）も標準入力を待つためと考えられる【推測】。ツールは順番にしか実行しない。
- 進捗表示を抑止しないと、標準エラーの CLIXML が結果マーカーの行頭にくっつき、判定できない回があった（同時実行で 44 回中 1 回）。

### ローカルの sshd に対して

| 確かめたこと | 結果 |
|---|---|
| `-o IdentityFile=old -o IdentitiesOnly=yes` と標準入力の併用 | 成功 |
| agent に無関係な鍵 7 本と正しい鍵 1 本 | OpenSSH、`x/crypto` とも `Too many authentication failures` |
| 同じ agent で `IdentityFile=old.pub` と `IdentitiesOnly=yes` | 成功 |
| ssh_config に `RemoteCommand` がある場合 | `Cannot execute command-line and remote command.`。`-T -o RemoteCommand=none -o ClearAllForwardings=yes` で成功 |
| ProxyJump と標準入力の併用 | 成功 |
| 終了コード | リモートの 7 はそのまま届き、接続失敗は 255 |
| ホスト鍵の変更 | `Host key verification failed.` で拒否 |
| `ssh-copy-id -n -i new.pub -o IdentityFile=old`（old だけ登録済み） | 未登録の new を既存と誤判定。`-f` を付けるか `IdentityFile` を外すと正しく判定 |
| `DOMAIN\user@host`、`-l`、`-o User=` | `remote username contains invalid characters` で拒否。ssh_config の `User` なら通る |

### Windows の `ssh.exe` の対話入力（2027-01-02）

Go の試作から `ssh.exe` を子プロセスとして起動した。標準入力はパイプ（約 27KB のスクリプト）、標準出力は取り込み、
標準エラーは画面にそのまま出す。クライアントは Windows 11 の `OpenSSH_for_Windows_9.5`（標準）、同 10.4、Git 付属の `ssh.exe`。
接続先は偽の SSH サーバーで、入力は擬似コンソールから自動で行った。

| 確かめたこと | 結果 |
|---|---|
| パスワード、誤入力後の再入力、パスフレーズ、追加の認証コード | 3 種類とも成功。送ったスクリプトは欠けずに届いた |
| ホスト鍵の確認に yes / no、登録済みの鍵と違う場合 | 3 種類とも、yes で続行、no と鍵の変更は 255 で終了 |
| ホスト鍵の確認中・パスワード入力中・実行中の Ctrl+C | 3 種類とも `ssh.exe` は残らない。親が Ctrl+C を受けて待つ場合も、すぐ終わる場合も同じ |
| Ctrl+C の後の画面 | `cmd` と PowerShell で、文字の表示と実行が戻る（9.5 と 10.4。Git 付属は未確認） |
| 応答がない場合に子プロセスを止める | 3 種類とも残らない |

実際の画面（PowerShell 系のシェル）からの手入力でも確かめた。標準の 9.5 で実機の sshd（既定シェルは `pwsh`）に一般アカウントでつなぎ、
ホスト鍵の確認とパスワードを入力して、読み取りだけのスクリプトが終了コード 0 で終わった。日本語の出力も崩れない。
パスワード入力中の Ctrl+C でもプロンプトに戻った。

実装で考慮すること:

- 標準入力がパイプだと、`OpenSSH_for_Windows` は入力した `yes` を画面に出さない（入力は効く）。端末を直接つないだ場合と Git 付属の `ssh.exe` は出す。
- 使えるコンソールがないと、`ssh.exe` は何も表示せずに入力を待ち続ける（6 回中 6 回）。
- `ssh` の起動から数えると、待ち時間の上限に人の入力時間も入る。手入力の 1 回は全体で 68.6 秒だった。
- 失敗や中断を短時間に重ねると、sshd が接続元を一時的に拒否し、`Not allowed at this time` を返す。

### macOS のクライアント（2027-01-02）

配布した v2.0.0-rc.1 の darwin/arm64 バイナリを、macOS 26.6.2 標準の `ssh`（OpenSSH 10.3p1）で実行した。

手元に一時的に立てた sshd に dry-run でつなぎ、入力は擬似端末から自動で行った。

| 確かめたこと | 結果 |
|---|---|
| ホスト鍵の確認に yes、パスフレーズの入力 | 成功。リモートの PowerShell（`pwsh`）にスクリプトが届いた |
| パスフレーズ入力中の Ctrl+C | 終了コード 130。`ssh` は残らない |
| ホスト鍵の変更、接続の拒否 | `ssh` の案内が画面に出て、終了コード 1 |
| 相手が Windows でない、`powershell` が無い | 何も変えずに、理由を表示して終了コード 1 |
| ssh_config に `UseKeychain`、`RemoteCommand`、`SessionType none`、`StdinNull yes` がある場合 | 止まらずにスクリプトが動く |
| 端末なしでパスフレーズが必要な場合 | 待ち続けず、すぐに失敗する |

Windows の実機（`OpenSSH_for_Windows_10.4`）にも、鍵でログインして使い捨ての RSA 4096 の鍵を配置した。アカウントは管理者だが、
`sshd_config` の `Match Group administrators` はコメントアウトされている。

| 確かめたこと | 結果 |
|---|---|
| 配置先 | 設定どおり `%USERPROFILE%\.ssh\authorized_keys` を選んだ |
| 配置した鍵だけでのログイン | 成功 |
| 同じ鍵での再実行 | 登録済みと判定し、行は増えない |
| `.ssh` と鍵ファイルの ACL | 配置の前後で同じ |

#### v2.1.0 の確認用コマンド（2027-01-02）

配布した v2.1.0 の darwin/arm64 バイナリ（macOS 26.6.2、OpenSSH 10.3p1）で、同じ実機に同じアカウントで使い捨ての ED25519 の鍵を配置し、
最後に表示された `ssh -v` のコマンドをそのまま zsh で実行した。ログインは鍵で行い、`-o BatchMode=yes -o ConnectTimeout=10` を付けた。

| 確かめたこと | 結果 |
|---|---|
| 配置した後 | `Offering public key:` の次の行に `Server accepts key:` が出て、指紋は案内と同じ |
| 鍵の行を消した後 | `Offering public key:` は出るが `Server accepts key:` は出ず、`Permission denied` で終わる |
| `.ssh` と鍵ファイルの ACL | 配置し、鍵の行を消した後も、配置前と同じ |

### Windows のクライアント（2027-01-02）

Scoop で入れた v2.0.1 を、Windows 11 の各シェルから手で実行した。接続先は同じ PC の sshd（`OpenSSH_for_Windows_10.4`）で、
パスワードでログインし、dry-run だけを行った。

| シェル | 結果 |
|---|---|
| PowerShell 7.6 | 成功。1 回目のパスワードを間違えても、入れ直してログインできる |
| Windows PowerShell 5.1 | 同上。`-i ~/…` をツール側でホームディレクトリに置き換える |
| Git Bash（Git 2.56.1、MinTTY） | 成功。パスワードの入力もそのまま受け付ける |
| `cmd.exe` | `-i ~/…` の置き換えだけを確認（ログインはしていない） |

PowerShell では `OpenSSH_for_Windows_10.4` の `ssh.exe`、Git Bash では Git 付属の `ssh`（OpenSSH 10.6p2）が PATH の先頭にある。
実際に使われた `ssh` は、実行中には記録していない。

Scoop での更新（`scoop update ssh-pushkey`）も成功した。Windows のクライアントからの実際の配置は、
`windows11-vm-test-env.md` の検証記録にある。

### 確かめていないこと

- macOS のクライアントでのパスワード入力と、`administrators_authorized_keys` 側への配置
- 1Password と Windows agent の承認の回数、FIDO2
- EOF を待つ方式が止まる理由（sshd と PowerShell のどちら側の挙動か）

検証に使った試作コードは残していない。
