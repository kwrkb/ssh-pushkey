# ssh-pushkey

[English](README.md)

Windows OpenSSH サーバー向けの `ssh-copy-id` 代替ツール。

パスワード認証で接続し、公開鍵を自動配置する。Windows 特有の罠（BOM、Admin 分岐、ACL）をすべて処理する。`.ssh` ディレクトリと鍵ファイルの両方に Well-known SID を使った言語非依存の ACL を設定する。

## デモ

![ssh-pushkey demo](demo/demo.gif)

## インストール

Windows の場合は [Scoop](https://scoop.sh/) を使う:

```powershell
scoop bucket add kwrkb https://github.com/kwrkb/scoop-bucket
scoop install ssh-pushkey
```

全プラットフォーム共通の正本は **[GitHub Releases](https://github.com/kwrkb/ssh-pushkey/releases)**。各リリースは `ssh-pushkey_<os>_<arch>.tar.gz`（Windows は `.zip`）のアーカイブと、検証用の `checksums.txt` を配布している。

ソースから入れる場合（Go 1.27.5 以降が必要）:

```bash
go install github.com/kwrkb/ssh-pushkey@latest
```

[GitLab Releases](https://gitlab.com/kwrkb/ssh-pushkey/-/releases) はミラー。同じプラットフォーム構成をビルドしているが、生バイナリのみで checksums ファイルは無い。特に理由が無ければ GitHub を使う。

## 使い方

```bash
ssh-pushkey user@host
```

パスワードを入力すれば、あとは全自動。

### SSH config（`~/.ssh/config`）

`<host>` には `~/.ssh/config` の `Host` エイリアスを指定できる。一致するブロックから
`HostName` / `User` / `Port` を解決する:

```bash
ssh-pushkey myserver        # ~/.ssh/config から User/HostName/Port を解決
```

優先順位は **CLI > ssh_config > 組込デフォルト**。明示的な `user@` や `-p` は常に config より優先される。
`known_hosts` は解決後の `HostName` でキーイングする（OpenSSH の既定挙動）。

非対応: `ProxyJump` / `HostKeyAlias` / `Match` / `IdentityFile`。`-i` は**配置する公開鍵**であり
`IdentityFile` とは無関係（ssh-pushkey はパスワード認証）。config が無い・壊れている場合は無視して続行する。

### デフォルト鍵の自動探索

`-i` 未指定時、公開鍵を 1 本だけ自動で選ぶ（agent の鍵をすべて登録する `ssh-copy-id` とは異なる）:

1. **ssh-agent** — `ssh-add -L` を実行し、鍵があれば最初の鍵を使用
2. **ファイルフォールバック** — `~/.ssh/id_*.pub` を glob し、更新日時が最新のものを選択
3. どちらにも鍵がなければエラー終了

対応鍵タイプ: `ed25519`, `rsa`, `ecdsa`, FIDO/U2F (`sk-ssh-ed25519`, `sk-ecdsa-sha2-nistp256`)

### オプション

| フラグ | デフォルト | 説明 |
|--------|-----------|------|
| `-i` | *（自動探索）* | 公開鍵ファイルのパス |
| `-p` | `22` | SSH ポート番号（または `~/.ssh/config` の `Port`） |
| `-n`, `--dry-run` | `false` | 書き込まずに配置先だけをプレビュー |
| `--insecure` | `false` | ホスト鍵検証をスキップ（非推奨） |
| `--help` | - | ヘルプ表示 |
| `--version` | - | バージョン表示 |

`--dry-run` は「どのファイルに配置されるか」と「既に登録済みか」だけを報告し、書き込みも
ACL 設定も行わない（`ssh-copy-id -n` 相当）。配置先はリモート側で判定するため、接続と
パスワード入力は発生する。通常実行でも配置先パスを出力するので、どのファイルに書かれたかは
事後にも確認できる。

### 例

```bash
# 鍵を自動探索して配置
ssh-pushkey admin@192.168.1.10

# 鍵とポートを指定
ssh-pushkey -i ~/.ssh/id_rsa.pub -p 2222 user@server

# ~/.ssh/config の Host エイリアスを使う
ssh-pushkey myserver
```

## 何をしてくれるのか

1. パスワード認証で SSH 接続
2. Administrators グループかどうかを判定
3. `sshd_config` で `administrators_authorized_keys` が有効か確認
4. 適切なファイルに公開鍵を BOM なし UTF-8 で書き込み
5. `icacls` で Well-known SID ベースの ACL を設定。自分の `.ssh` ディレクトリと鍵ファイルには `SYSTEM`・`Administrators`・現在のユーザー、`administrators_authorized_keys` には `SYSTEM` と `Administrators` だけを許可する

| ユーザー種別 | 配置先 |
|-------------|--------|
| Admin（`administrators_authorized_keys` 有効） | `C:\ProgramData\ssh\administrators_authorized_keys` |
| Admin（無効）/ 一般ユーザー | `~\.ssh\authorized_keys` |

## ビルド

```bash
go build -ldflags "-X main.version=$(git describe --tags --abbrev=0)" -o ssh-pushkey
```

## セキュリティ

### ホスト鍵検証

デフォルトで `~/.ssh/known_hosts` を使ってリモートホストの鍵を検証する（OpenSSH と同じ挙動）。初回接続時はフィンガープリントを表示して確認を求め（Trust on First Use）、承認すると `known_hosts` に自動追記する。

ホスト鍵が前回と異なる場合はプロンプトで更新を確認する。正当な鍵ローテーションに対応しつつ、MITM 攻撃の可能性も警告する。

ハッシュ化 known_hosts エントリ（`HashKnownHosts yes`）にも完全対応 — マッチングも書き込みもハッシュ形式を維持する。

`--insecure` でホスト鍵検証をスキップできるが、パスワードが中間者攻撃で漏洩するリスクがあるため **非推奨**。

### ACL 設定

ACL エントリはローカライズされたグループ名ではなく Well-known SID（`S-1-5-18`: SYSTEM、`S-1-5-32-544`: Administrators）を使用する。非英語版 Windows やドメイン環境でも正しく動作する。

**1 台のサーバーに管理者が複数いる場合:** 1.9.5 までの版は、共有の `administrators_authorized_keys` に、配置した管理者個人の書き込み権限を付けていた。これがあると、**他の**管理者は鍵でログインできない。この版でもう一度配置する。他の管理者の権限が残っていれば、何も変更せずに、該当する人と取り除くコマンドが表示される。それを取り除いてから**もう一度配置する**と、自分の権限が取り除かれる。同じ権限は `C:\ProgramData\ssh` にも残っている。ログインの妨げにはならないが、そのアカウントは、管理者から外れた後も、`sshd_config` とホスト鍵のあるこのディレクトリを変更できる。ツールはこのディレクトリに触れないので、手動で消す。管理者として `icacls "C:\ProgramData\ssh" /remove:g "<ドメイン名か PC 名>\<ユーザー名>"` を実行する。削除されたアカウントの権限は `icacls` では消せないので、フォルダーのプロパティの「セキュリティ」タブで消す。

## テスト

### ユニットテスト

```bash
go test ./...
```

### インテグレーションテスト

インテグレーションテストは実際の Windows OpenSSH サーバーに接続する。`integration` ビルドタグで分離されており、環境変数が未設定の場合はスキップされる。

**セットアップ:**

1. env ファイルをコピーして編集:
   ```bash
   cp .env.integration.example .env.integration
   # .env.integration のホスト名・ユーザー名を編集
   ```

2. パスワードを設定（ファイルに保存しない）:
   ```bash
   read -rs SSH_TEST_PASSWORD && export SSH_TEST_PASSWORD
   ```

3. 実行:
   ```bash
   source .env.integration && go test -tags=integration -count=1 -v ./...
   ```

   `-count=1` でテストキャッシュを無効にする。付けないと、同じソースと環境変数で再実行したときにホストへ接続しないままキャッシュ済みの `ok` が表示され、Windows 側（ACL や `sshd_config`）の変更を確かめられない。`make itest-admin` / `make itest-user` は env ファイルを読み込み、`-count=1` も付けて実行する。

**環境変数:**

| 変数 | 必須 | 説明 |
|------|------|------|
| `SSH_TEST_HOST` | Yes | Windows SSH サーバーの IP またはホスト名 |
| `SSH_TEST_USER` | Yes | SSH ユーザー名 |
| `SSH_TEST_PASSWORD` | Yes | SSH パスワード（`read -rs` で設定推奨） |
| `SSH_TEST_EXPECT_KEYFILE` | Yes | テストホストの sshd がこのアカウントに使う鍵ファイル。`admin`（`administrators_authorized_keys`）か `user`（`%USERPROFILE%\.ssh\authorized_keys`）。ツール自身の判定をこの値と照合するので、ツールの出力ではなくホストの `sshd_config` から決める |
| `SSH_TEST_PORT` | No | SSH ポート（デフォルト: 22） |
| `SSH_TEST_PUBKEY` | No | 公開鍵パス（デフォルト: `~/.ssh/id_ed25519.pub`） |

## 変更履歴

[CHANGELOG.md](CHANGELOG.md) を参照。

## License

MIT
