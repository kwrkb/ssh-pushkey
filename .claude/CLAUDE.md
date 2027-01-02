# ssh-pushkey Project Settings

## プロジェクト概要

Windows OpenSSH サーバーへ SSH 公開鍵を配置する CLI ツール（`ssh-copy-id` の Windows 対応版）。

## ファイル構成

- `main.go` — CLI エントリポイント（引数パース、配置する鍵の選択）
- `ssh.go` — `ssh` コマンドの起動とリモートでのスクリプト実行（起動部は EncodedCommand、本体は標準入力）。認証・known_hosts・ssh_config の解釈は持たない
- `deploy.go` — 鍵配置ロジック（Admin 判定、スクリプト生成、ACL 設定）
- `*_test.go` — ユニットテスト（`main_test.go` / `ssh_test.go` / `deploy_test.go`）。`ssh` の代わりはテストの実行ファイル自身が務める（`fakeConn`）
- `integration_test.go` — 統合テスト（`//go:build integration`、実機 Windows SSH 必要）
- `integration_fixture_test.go` — 統合テストが鍵ファイルを退避・復元するスクリプトの生成（ロック・実行ごとの退避名）と、そのユニットテスト（build tag なし）
- `scripts/leftover-admin-access.ps1` — 以前の版が残した管理者個人の権限を調べて消す、サーバー上で使うスクリプト。Windows PowerShell 5.1 が BOM なしで読めるよう ASCII だけで書く
- `docs/` — 検証記録（`match-address-verification.md`）と、管理者用の配置先を通す Windows 11 仮想マシンの構築手順（`windows11-vm-test-env.md`）

## 開発コマンド

正規の入口は **`Makefile`**（env ファイルを自動ロードする）。生 `go` コマンドは下記に等価。

```bash
make build         # go build -ldflags "-X main.version=dev" ./...
make test          # go test ./...
make vet           # go vet ./...
make check         # build + vet + test + `go test -tags=integration -run '^$' ./...`（PR 前必須）
make itest-admin   # 統合テスト（管理者アカウント / .env.integration）
make itest-user    # 統合テスト（一般アカウント / .env.integration.user）
make itest-all     # admin → user の順で両方
# 特定テストのみ: make itest-admin RUN=TestIntegration_AdminDetection
```

- 依存更新は `go get <mod>@latest && go mod tidy` をセットで実行し、`govulncheck ./...` で到達可能な脆弱性 0 件を確認する（CI では GitLab のスケジュール実行と、両 CI の `v*` タグ時のリリース前ゲートで走る。PR / master push では走らない）

## Git Workflow

- デュアルリモート: `origin`=GitHub（プライマリ）、`gitlab`=GitLab（サブ）
- push は `git push origin && git push gitlab` の順
- MR/PR も両方に作成: `gh pr create` + `glab mr create`
- マージはローカルで `git merge --no-ff <branch>`（件名は `Merge: <要約> (PR #N / MR !M)`）→ `git push origin master && git push gitlab master`。同一履歴が両方に流れ、PR/MR は merged として自動クローズされる
- プラットフォーム側で個別にマージするとマージコミット SHA が割れる。次回 master push が非 fast-forward で reject されたら `git merge gitlab/master` で reconcile してから両方に push する
- リリースは両方とも CI/CD で自動化済み:
  - **GitLab**: `.gitlab-ci.yml`。`test` / `vet` は毎パイプライン、`vulncheck` はスケジュール実行時と `v*` タグ時（失敗すると `build` 以降に進まない）、`v*` タグで `build`（5 プラットフォーム）→ `release`（CHANGELOG.md からノート抽出）
  - **GitHub**: `.github/workflows/release.yml` が `v*` タグで test → `govulncheck` → GoReleaser（`.goreleaser.yaml`）を実行 → バイナリ付きリリース + Scoop manifest を別リポジトリ `kwrkb/scoop-bucket` へ push（PAT は 1Password から取得）。本文は公開後に CHANGELOG.md 抽出で `gh release edit` する
- リリース手順: `CHANGELOG.md` 更新 → タグ作成 → 両リモートに push → 両 CI が自動でリリース作成
- リリース後は `gh api repos/kwrkb/ssh-pushkey/releases/tags/<tag> --jq '(.body|length)'` で本文が入ったか確認する（アセットの有無だけで判断しない）
- v1 系の修正版（v2.0.0 の公開後に出す場合。`master` は v2）:
  - 対象は、セキュリティの問題と、鍵を配置できない・サーバーの設定を壊すような重大な不具合だけ。機能追加はしない
  - 最新の v1 タグから `release/v1` を切り、PR/MR もそこへ向ける。`master` へはマージしない
  - v2 とはコードが大きく違うので、同じ問題が v2 にもあるかを確かめ、あれば別々に直す
  - タグを打つ前に、そのブランチの `.goreleaser.yaml` を `make_latest: false` と `skip_upload: true` にする。既定のままだと、GitHub の Latest と Scoop が v1 に戻る
  - `CHANGELOG.md` の項目は `master` にも載せる
  - 修正を続けるのは、v2.0.0 の公開（2027-01-02）から長くて 1 年。需要が無さそうなら、ユーザーの判断でそれより早くやめる。やめるときは、README の v1 系の案内に「修正は終了」と書き、この項目を消す
- `.goreleaser.yaml` を変えたらマージ前に `goreleaser check` → `goreleaser release --snapshot --clean` でローカル検証する（CI と同じ v2 系を使う）
- CI: `.github/workflows/ci.yml` が PR / master push で build + vet + test + integration テストのコンパイル検査を実行（Go は `go.mod` 準拠）。`make check` とほぼ同内容なのでローカルで通れば CI も通る

## テスト方針

- ユニットテスト: 生成スクリプトの内容は `strings.Contains` で検証する。配置先の判定（`targetFunctions`）は手元の PowerShell で実際に動かす（GitHub Actions では `pwsh`、WSL では `powershell.exe`。無ければスキップ）
- リモート出力の解析は行単位の行頭一致で行う（`hasMarkerLine` / `markerValue`）。PowerShell が CLIXML を混入させるうえ、マーカーの値に配置先パスが入るため、出力全体への `strings.Contains` では分岐を取り違える。解析系のユニットテストには CLIXML 混入ケースを 1 つ含める
- 統合テスト: build tag `integration` で分離。認証情報は 2 つの env ファイルから読む（いずれも gitignore 済み、Makefile が自動ロードするので手動 `source` 不要）:
  - `.env.integration` — 管理者アカウント（例: `pushadmin`）
  - `.env.integration.user` — 一般アカウント（例: `pushuser`）
  - 各ファイルは `export SSH_TEST_HOST=... / SSH_TEST_USER=... / SSH_TEST_PASSWORD=... / SSH_TEST_EXPECT_KEYFILE=admin|user` を定義
  - `SSH_TEST_EXPECT_KEYFILE` は配置先の期待値。テスト対象（配置スクリプト）の判定から決めず、ホストの `sshd_config` から決める。未設定だと配置先を照合するテストが失敗する
  - 値に 1Password の `op://<vault>/<item>/<field>` 参照を書ける。その場合 Makefile は `source` ではなく `op run --env-file` に委譲して解決する（`op` CLI とサインインが必要）
- PR 前は `make check` を必ず実行（build + vet + test + integration テストのコンパイル検査で build tag 付きファイルの崩れを検知。`go build` は `_test.go` をコンパイルしないので使わない）

## Windows OpenSSH 固有ルール

- SSH 経由の PowerShell 実行は `sshConn.runPowerShell` を通す。1 本ごとにログインが 1 回起きるので、1 回の配置で送るスクリプトは 1 本にまとめる。標準エラーは `ssh` の案内も出るので、取り込まずに画面へ流す。コマンドラインに載せるのは固定長の起動部（`-EncodedCommand`、UTF-16LE Base64）だけで、スクリプト本体は標準入力で渡す（既定シェルの `cmd.exe` は 8,191 文字が上限）。応答が返らなくなるのを避けるため、起動部の `-InputFormat None`・1 行だけの読み取り・必ず通る `exit` は外さない。最初に出す `loginMarker` で、ログインの完了を知る（経緯は `LESSONS.md` 2027-01-01）
- 外から来た文字列（鍵のコメントなど）を PowerShell の単一引用符文字列に埋め込むときは `escapePowerShellSingleQuoted` を通す（PowerShell は曲がった引用符も区切りとみなす）
- ACL は、一般ユーザー側では `.ssh` ディレクトリと鍵ファイルの両方に設定する。管理者側では鍵ファイルだけに設定し、`C:\ProgramData\ssh` の ACL は変えない
- ACE は**必ず SID で指定**（言語非依存のため名前指定にしない）: `*S-1-5-18`（SYSTEM）/ `*S-1-5-32-544`（Administrators）/ `*${userSid}`（実行ユーザー、実行時に取得）の 3 つ。`administrators_authorized_keys` には SYSTEM と Administrators だけを付ける（個人の ACE があると、sshd は他の管理者のログインでファイルごと無視する）
- 既存の鍵ファイルは、何かを変更する前に `keyFileCheck` で調べる。sshd が無視する状態（信頼する主体以外が所有しているか書き込める、または UTF-16）なら、直し方を示してエラーで終わる。余分な ACE は黙って取り除かない
- `authorized_keys` は BOM なし UTF-8 で書き込む
- 配置先は2択で分岐（`buildDeployScript` が生成するスクリプトの中で決める）: Admin 判定が真なら `C:\ProgramData\ssh\administrators_authorized_keys`、それ以外は `%USERPROFILE%\.ssh\authorized_keys`
- Admin 判定（`targetDecision`。スクリプトの中で行う）は Administrators グループ所属だけでは決めない。`sshd -T -C <spec>` の `AuthorizedKeysFile` 出力（フォールバックで `sshd_config` の `Match Group administrators` ブロック）を見て、実際に administrators_authorized_keys が有効かどうかで判定する
- `sshd -T` には `SSH_CONNECTION` から組み立てた `-C` スペックを渡し、`Match Address` まで評価させる（`Get-MatchSpec`。取得失敗時は loopback 相当にフォールバック）
