# ssh-pushkey

[English](README.md)

Windows OpenSSH サーバー向けの `ssh-copy-id` 代替ツール。

普段の `ssh` コマンドでログインし、公開鍵を自動配置する。既存の鍵、ssh-agent、パスワード、`ProxyJump` など、`ssh` で使えるログイン方法はそのまま使える。Windows 特有の罠（BOM、Admin 分岐、ACL）をすべて処理する。`.ssh` ディレクトリと鍵ファイルの両方に Well-known SID を使った言語非依存の ACL を設定する。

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
go install github.com/kwrkb/ssh-pushkey/v2@latest
```

[GitLab Releases](https://gitlab.com/kwrkb/ssh-pushkey/-/releases) はミラー。同じプラットフォーム構成をビルドしているが、生バイナリのみで checksums ファイルは無い。特に理由が無ければ GitHub を使う。

### 必要なもの

ssh-pushkey v2 は OpenSSH クライアント（`ssh`）を呼び出すので、`PATH` に `ssh` が必要。Linux と macOS には標準で入っている。Windows 10/11 では **設定 > システム > オプション機能 > OpenSSH クライアント** から追加できる。入れられない環境では [v1.9.6](https://github.com/kwrkb/ssh-pushkey/releases/tag/v1.9.6) を使う（SSH 接続を内蔵しているが、パスワード認証だけに対応）。v1 は重大な不具合とセキュリティの修正だけを、長くて 2028 年 1 月まで続ける。

## 使い方

```bash
ssh-pushkey user@host
```

普段の `ssh` と同じようにログインすれば、あとは全自動。ログインは 1 回で済む。

### SSH config（`~/.ssh/config`）

設定は `ssh` が読むので、`Host` エイリアス、`User`、`Port`、`IdentityFile`、`ProxyJump`、`Match` がすべて効く:

```bash
ssh-pushkey myserver        # ~/.ssh/config の Host エイリアス
```

`-i` は**配置する公開鍵**で、ログインに使う鍵ではない。ログインに使う鍵は `~/.ssh/config` か `-o IdentityFile=<path>` で選ぶ。

配置の妨げになる設定（ポート転送、`RemoteCommand`、`LocalCommand`、`SessionType none` など）は、配置の間だけ無効にする。

`ssh` の版によっては、コマンドラインの Windows ドメインアカウント（`DOMAIN\user@host`）を受け付けない。その場合は、`Host` エイリアスの下に `User DOMAIN\user` と書く。

### デフォルト鍵の自動探索

`-i` 未指定時、公開鍵を 1 本だけ自動で選ぶ（agent の鍵をすべて登録する `ssh-copy-id` とは異なる）:

1. **ssh-agent** — `ssh-add -L` を実行し、鍵があれば最初の鍵を使用
2. **ファイルフォールバック** — `~/.ssh/id_*.pub` を glob し、更新日時が最新のものを選択（証明書 `*-cert.pub` は除く）
3. どちらにも鍵がなければエラー終了

対応鍵タイプ: `ed25519`, `rsa`, `ecdsa`, FIDO/U2F (`sk-ssh-ed25519`, `sk-ecdsa-sha2-nistp256`)

### オプション

| フラグ | デフォルト | 説明 |
|--------|-----------|------|
| `-i` | *（自動探索）* | 公開鍵ファイルのパス |
| `-p` | *（`ssh` が決める）* | SSH ポート番号 |
| `-o` | - | `ssh` にそのまま渡すオプション。例: `-o IdentityFile=~/.ssh/old`。複数指定できる |
| `-n`, `--dry-run` | `false` | 書き込まずに配置先だけをプレビュー |
| `--insecure` | `false` | ホスト鍵検証をスキップ（非推奨） |
| `-h`, `--help` | - | ヘルプ表示 |
| `--version` | - | バージョン表示 |

`--dry-run` は「どのファイルに配置されるか」と「既に登録済みか」だけを報告し、書き込みも
ACL 設定も行わない（`ssh-copy-id -n` 相当）。配置先はリモート側で判定するため、
ログインは必要。通常実行でも配置先パスを出力するので、どのファイルに書かれたかは
事後にも確認できる。

通常実行の後には、サーバーがその鍵を受け付けるかを確かめる `ssh -v` のコマンドと、
探す行を表示する。別の鍵やパスワードでもログインは成功し得るので、ログインの成否ではなくその行で確かめる。
踏み台を使うと踏み台の行も混ざるので、最後の `Authenticating to` より後を見る。

### 例

```bash
# 鍵を自動探索して配置
ssh-pushkey admin@192.168.1.10

# 鍵とポートを指定
ssh-pushkey -i ~/.ssh/id_rsa.pub -p 2222 user@server

# ~/.ssh/config の Host エイリアスを使う
ssh-pushkey myserver

# 既存の鍵でログインして、新しい鍵を追加
ssh-pushkey -i ~/.ssh/new.pub -o IdentityFile=~/.ssh/old -o IdentitiesOnly=yes user@server
```

## 何をしてくれるのか

1. 普段の `ssh` コマンドでログイン
2. Administrators グループかどうかを判定
3. この接続で sshd が `administrators_authorized_keys` を使うか確認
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

ホスト鍵は `ssh` が `known_hosts` と照合する。未知のホストでは、フィンガープリントの確認を求められる。

ホスト鍵が前回と違う場合、`ssh` は接続を拒否する。正当な変更だと分かっているときは、`ssh-keygen -R <host>` で古い鍵を消してから、もう一度実行する。

`--insecure` でホスト鍵検証をスキップできるが、パスワードが中間者攻撃で漏洩するリスクがあるため **非推奨**。

### ACL 設定

ACL エントリはローカライズされたグループ名ではなく Well-known SID（`S-1-5-18`: SYSTEM、`S-1-5-32-544`: Administrators）を使用する。非英語版 Windows やドメイン環境でも正しく動作する。

自分・`SYSTEM`・`Administrators`・`TrustedInstaller` 以外のアカウントが所有しているか、変更できるファイルの鍵は、sshd が受け付けない。鍵ファイルがその状態なら、何も変更せずに、該当するアカウントと直すためのコマンドを表示し、エラーで終了する。sshd が読めない UTF-16 の鍵ファイルでも、同じように変換方法を表示して終了する。

**1 台のサーバーに管理者が複数いる場合:** 2.0.1 までの版は、共有の `administrators_authorized_keys` に、配置した管理者個人の書き込み権限を付けていた。これがあると、**他の**管理者は鍵でログインできない。新しい版でもう一度配置する。他の管理者の権限が残っていれば、何も変更せずに、該当する人と取り除くコマンドが表示される。それを取り除いてから**もう一度配置する**と、自分の権限が取り除かれる。同じ権限は `C:\ProgramData\ssh` にも残っている。ログインの妨げにはならないが、そのアカウントは、管理者から外れた後も、`sshd_config` とホスト鍵のあるこのディレクトリを変更できる。ツールはこのディレクトリに触れないので、手動で消す。管理者として `icacls "C:\ProgramData\ssh" /remove:g "<ドメイン名か PC 名>\<ユーザー名>"` を実行する。削除されたアカウントの権限は `icacls` では消せないので、フォルダーのプロパティの「セキュリティ」タブで消す。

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
| `SSH_TEST_USER2` | No | テストホストの別の管理者。設定すると、`administrators_authorized_keys` に配置した鍵で、このアカウントもログインできることを確かめる |
| `SSH_TEST_PORT` | No | SSH ポート（デフォルト: 22） |
| `SSH_TEST_PUBKEY` | No | 公開鍵パス（デフォルト: `~/.ssh/id_ed25519.pub`） |

## 変更履歴

[CHANGELOG.md](CHANGELOG.md) を参照。

## License

MIT
