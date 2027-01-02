# ssh-pushkey 実装計画

## Context

Windows OpenSSH サーバー向けの `ssh-copy-id` 代替 CLI ツール。
Linux/macOS の `ssh-copy-id` が Windows OpenSSH 特有の仕様（BOM なし UTF-8、Administrators 問題、ACL 設定）に
対応していないため、これらを自動処理する Go ツールを実装する。目的・スコープの正典は [VISION.md](VISION.md)。

## ファイル構成

```
ssh-pushkey/
├── main.go              # CLI 引数パース、デフォルト鍵探索
├── ssh.go               # ssh コマンドの起動、リモートでのスクリプト実行
├── deploy.go            # 鍵配置ロジック（Admin 判定、ACL、重複チェック）
├── *_test.go            # ユニットテスト
├── integration_test.go  # 統合テスト（build tag: integration）
├── integration_fixture_test.go  # 統合テスト用の鍵ファイル退避・復元（ロック付き）
└── docs/                # 検証記録（match-address-verification.md）、検証用仮想マシンの構築手順（windows11-vm-test-env.md）、
                         # 認証方式の設計レビュー（auth-design-review.md）
```

## 現在地

**v2.1.0 と、v1 系の修正版 v1.9.6 をリリース済み（2027-01-02）。v2 は接続と認証を `ssh` に任せ、公開鍵認証だけのサーバーにも鍵を追加できる。
2.1.0 では、配置に成功してもログインできない問題（管理者が複数いる場合など）を直し、確認用のコマンドを案内するようにした。
v1 系は重大な不具合とセキュリティの修正だけを、長くて 2028 年 1 月まで続ける。次のフェーズは未定。**

Step 1〜12（初期実装 / ACL 準拠 / ホスト鍵検証 / 全体レビュー対応 / 信頼性向上）および
Issue #4・#16・#17 は完了。`CHANGELOG.md` に各リリースの内容、`LESSONS.md` に判断の記録がある。
完了ステップの詳細な手順履歴は git 履歴に残っているため本ファイルからは削除した（2026-08-10）。

開発環境も整備済み: `Makefile` が正規の入口、統合テストは 2 アカウント（管理者 / 一般）で実行可能、
GitHub Actions の CI が PR / master push で `make check` 相当を実行する。

### 品質監査 Issue #33（AUD-001〜007）— 2026-11-14 クローズ、v1.9.2 でリリース

修正（PR #34〜#36）は v1.9.2 に含まれる。項目ごとの最終状態と
開き直す条件は #33 のクローズ時コメント、判断の経緯は `LESSONS.md` にある。

- 確かめていないまま閉じたもの: `sshd -T` がグループを解決できない条件（AUD-003。OpenSSH 10.0p2 では再現せず）
- `administrators_authorized_keys` 側への配置と鍵ログイン（AUD-005）は、2026-11-14 に検証用仮想マシン
  （Windows 11 Pro、OpenSSH_for_Windows_9.5、既定の `sshd_config`）で統合テストが全件 PASS し、確認済み。
  構築手順と記録は `docs/windows11-vm-test-env.md`

### 一般ユーザー側の `.ssh` の ACL 不具合（2026-11-14 発見、PR #40 で修正、v1.9.3 でリリース）（完了）

配置処理は `.ssh` に `icacls /inheritance:r` と継承しない ACE を付ける。`.ssh` が親から ACE を継承していた場合、
中の既存ファイル（`known_hosts`・`config`・秘密鍵など）の ACE がすべて消え、持ち主も読めなくなる。
検証用仮想マシンで、テストが触れないダミーの `known_hosts` を置いて再現した。
`C:\ProgramData\ssh` は最初から継承できる ACE を明示的に持つため、管理者側では起きない。

一般ユーザー側の `.ssh` に付ける ACE だけを `(OI)(CI)` 付きにした。判断の経緯は `LESSONS.md`。
以前の版で壊れたファイルの復旧手順（第一は v1.9.3 の再実行）は、2026-11-15 に仮想マシンで確認し、`CHANGELOG.md` の 1.9.3 に書いた。

- [x] 一般ユーザー側で、`.ssh` の既存ファイルが配置後も持ち主に読めること
      （`TestIntegration_ExistingFilesStayReadable`。修正前のコードでは失敗することも確認）
- [x] 管理者側の `C:\ProgramData\ssh`（ホスト鍵・`sshd_config`）の ACL と sshd の動作が変わらないこと
      （チェックポイントに戻した状態の ACL と比べ、中のファイルは一致。ディレクトリ自体に継承しない ACE が付くのは修正前から同じ）
- [x] 検証用仮想マシンで、`.ssh` が無い状態から両アカウントの統合テストが通ること（9 件ずつ全件 PASS）

### 配置に成功してもログインできない問題（Issue #50〜#53、2027-01-02 に v2.1.0 でリリース）

どれも検証用仮想マシンで v2.0.1 の不具合を再現してから直した。判断の経緯は `LESSONS.md`。

- [x] 管理者用の共有ファイルに個人の ACE を付けず、複数の管理者が鍵でログインできること（#50）
- [x] sshd が無視する権限・所有者の鍵ファイル（#52）と、UTF-16 の鍵ファイル（#51）では、何も変えずに直し方を示してエラーにすること
- [x] 配置後に、サーバーが鍵を受け付けるか確かめるコマンドを案内すること（#53）
- [x] PR #54〜#56 / MR !46〜!48 のマージ
- [x] v2.1.0 リリース（v2.0.2 と分ける予定だったが、同時に揃ったので 1 回にまとめた）
- [x] v1 系にも #50 の修正を入れ、v1.9.6 としてリリース（PR #57 / MR !49、`release/v1`）

## 次のフェーズ候補

### v1.9.5: 鍵の配置の不具合とセキュリティの修正（2027-01-02 リリース）（完了）

内容は `CHANGELOG.md` の 1.9.5、判断の経緯は `LESSONS.md`。スクリプト本体を標準入力で渡す形は、v2 でもそのまま使う。

- [x] 既定シェルが `cmd.exe` のホストへ RSA 4096 の鍵を配置し、その鍵でログインできること（両アカウント）
- [x] 鍵のコメントに含まれる引用符で、サーバー上のコマンドが動かないこと
- [x] PR #43 / MR !39 のマージ
- [x] v1.9.5 リリース

### v2: 接続と認証を `ssh` に任せる（2027-01-01 方針決定、2027-01-02 リリース）（完了）

公開鍵認証だけを許すサーバーへも鍵を追加できるようにする。v2 は OpenSSH クライアント（`ssh`）を必須とし、
自前の SSH 接続は残さない。`ssh` の無い環境には v1 系を案内する。
設計と実測の記録は `docs/auth-design-review.md`、判断の経緯は `LESSONS.md`。

- [x] Windows の `ssh.exe` で、標準入力をスクリプトの送信に使いながら、パスワード・パスフレーズ・ホスト鍵の確認を
      入力でき、Ctrl+C でプロセスが残らないこと（2027-01-02 に試作で確認。記録は `docs/auth-design-review.md` の付録）
- [x] `VISION.md` の改訂（2027-01-02）
- [x] v2.0.0-rc で、両アカウントの統合テストが `ssh` 経由で通ること
      （2027-01-02、rc.1 のコードで検証用仮想マシンに対して 11 件ずつ全件 PASS）
- [x] v2.0.0 リリース

v1 系の修正版の出し方は `.claude/CLAUDE.md` の Git Workflow にある。

コマンドラインの `DOMAIN\user@host` は、そのまま渡し、拒否されたときだけ ssh_config での書き方を案内する（2027-01-02 決定。
Windows の `ssh.exe` 9.5 と 10.4 は受け付け、Git 付属版と Linux の新しい版は拒否する）。

### 配布チャネルの追加 — Scoop を採用（2026-08-12。WinGet から切替）（完了）

GoReleaser によるアーカイブ + checksums 配布は導入済み（v1.7.1〜）で、導線は
GitHub Releases（正本）+ `go install` に整理済み。その後段として **Scoop** を追加する。

クライアント環境で切ると、`ssh-copy-id` が**存在しない**のは Windows だけ（WSL/Linux/macOS には
あり、Windows 非対応なだけ）。代替不在の層に届けるのが目的なので Windows 向けチャネルを選ぶ。

当初は発見性（素の `winget search` に載る）を理由に WinGet を採ったが、v1.8.0 の manifest PR が
`microsoft/winget-pkgs` の検証で Defender 誤検知に止められた。本ツールの挙動は
ヒューリスティックにはバックドア設置と区別がつかず再発が見込まれ、毎リリースが外部の審査に
依存する。発見性より**リリースが他者の審査で止まらないこと**を優先し Scoop に切り替えた。
判断の詳細は `LESSONS.md`。

- [x] `kwrkb/scoop-bucket`（public）作成と PAT の secret 登録
- [x] `.goreleaser.yaml` を `winget:` から `scoops:` へ差し替え、`release.yml` のトークンを配線
- [x] README / README_ja のインストール導線を Scoop に差し替え
- [x] v1.8.1 で bucket に manifest が push されることを確認
      （`kwrkb/scoop-bucket` の `ssh-pushkey.json`。hash がリリースの `checksums.txt` と
      実ダウンロードの sha256 の両方に一致することも確認済み）
- [x] README / README_ja の暫定注記を削除
- [x] manifest の出力先を bucket リポジトリ直下から `bucket/` へ移動（2026-08-16、
      `scoops.directory: bucket`）。scoop は `bucket/` が存在するとそこだけを見るため、
      `kwrkb/scoop-bucket` と publish 側 3 リポジトリ（本リポジトリ / taskctl /
      rdp-host-info）を同時に移行した。根拠は `LESSONS.md`

不採用: WinGet（上記。誤検知が解消し、かつ再発しないと確認できたら再検討）、
Homebrew（`brews:` は GoReleaser v2.16 で hard deprecation ＝ `goreleaser check` が失敗し
formula は選べない。`homebrew_casks:` は確実に効くのが macOS のみで、そこは既に `go install` /
tarball がある層）。

## リポジトリ

- モジュールパス: `github.com/kwrkb/ssh-pushkey/v2`
- デュアルリモート: `origin` = GitHub（プライマリ・canonical な配布元）、`gitlab` = GitLab（サブ）
