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

## 以前の版を使っていた場合

過去の版の不具合には、更新しただけでは直らず、サーバー側に影響が残るものがある。**最新版に更新し、同じ鍵をもう一度配置する**と、多くはそれで直る。直らないものは、表の「対応」に従う。

```bash
scoop update; scoop update ssh-pushkey                   # Scoop で入れた場合
go install github.com/kwrkb/ssh-pushkey/v2@latest        # go install で入れた場合
```

| 影響のある版 | 起きていたこと | 対応 |
|---|---|---|
| 2.0.1 まで（v1 系は 1.9.5 まで） | 管理者用の鍵を配置すると、その管理者個人のフルコントロールが `administrators_authorized_keys` と `C:\ProgramData\ssh` に付いた。**他の管理者は鍵でログインできなくなる。** 管理者から外した後も権限が残る | [下の手順](#管理者個人の権限が残っていないか調べる)で調べて消す |
| 2.0.1 まで（v1 系はすべて） | 鍵ファイルが UTF-16 だったり、別のアカウントが変更できたりすると、ログインできないのに成功と表示した | 配置し直す。直し方が表示されたら、それに従う |
| 2.0.0 まで（v1 系はすべて） | SSH 証明書を公開鍵として配置し、成功と表示した。その行ではログインできない | 公開鍵を配置し直す。鍵の種類が `-cert-v01@openssh.com` で終わる行は消してよい |
| 1.9.4 まで | 公開鍵のコメントに細工があると、サーバー上でコマンドが動いた（**セキュリティ**） | 更新する。他人から受け取った鍵を配置したことがあれば、コメントに引用符やコマンドが無かったかを確かめる |
| 1.9.2 まで | 一般ユーザーの `.ssh` にもとからあった `known_hosts`・`config`・秘密鍵などが、持ち主にも読めなくなった | 配置し直す。内容は失われていない |
| 1.9.1 まで | 別の行のコメントなどに同じ鍵の文字列があると、登録済みと誤って判断し、鍵を追加しなかった | 配置し直す |
| 1.9.0 まで | 権限の設定に途中で失敗すると、配置し直しても直らないまま成功と表示した | 配置し直す |
| 1.7.1 まで | `sshd_config` で `Match Address` を使っていると、sshd が読まない方のファイルに配置することがあった | 配置し直す |
| 1.7.0 まで | 末尾に改行の無い鍵ファイルに追記すると、最後の鍵と新しい鍵が 1 行につながり、どちらも使えなくなった | 鍵ファイルを開き、つながった行を 2 行に分ける |

各版の詳細は [CHANGELOG.md](CHANGELOG.md) にある。

### 管理者個人の権限が残っていないか調べる

管理者が 1 人だけのサーバーでも残っている。サーバー上の、管理者として開いた PowerShell で[スクリプト](scripts/leftover-admin-access.ps1)を実行する。調べて表示するだけで、何も変更しない。

```powershell
Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/kwrkb/ssh-pushkey/master/scripts/leftover-admin-access.ps1 -OutFile leftover-admin-access.ps1
powershell -ExecutionPolicy Bypass -File .\leftover-admin-access.ps1
```

`found` と表示された権限を消すには、`-Remove` を付ける。1 件ずつ確認してから消す。以前の版が残した形の権限だけが対象で、`SYSTEM`・`Administrators`・`Authenticated Users` には触れない。会社などで意図して付けた権限が表示されたら、`N` と答えて残す。

```powershell
powershell -ExecutionPolicy Bypass -File .\leftover-admin-access.ps1 -Remove
```

#### スクリプトを使わない場合

1. 今の権限を表示する。

   ```powershell
   icacls "C:\ProgramData\ssh\administrators_authorized_keys"
   icacls "C:\ProgramData\ssh"
   ```

   次の `SERVER\alice` のように、個人のアカウントに `(F)` が付いていれば該当する。

   ```
   C:\ProgramData\ssh SERVER\alice:(F)
                      BUILTIN\Administrators:(F)
                      NT AUTHORITY\SYSTEM:(F)
                      NT AUTHORITY\SYSTEM:(OI)(CI)(F)
                      BUILTIN\Administrators:(OI)(CI)(F)
                      NT AUTHORITY\Authenticated Users:(OI)(CI)(RX)
   ```

2. その個人の権限だけを消す。

   ```powershell
   icacls "C:\ProgramData\ssh\administrators_authorized_keys" /remove:g "SERVER\alice"
   icacls "C:\ProgramData\ssh" /remove:g "SERVER\alice"
   ```

   **`SYSTEM`・`Administrators`・`Authenticated Users` は消さない。** sshd が動くために必要な権限まで消える。`SYSTEM` と `Administrators` が 2 行ずつあるのも以前の版の跡だが、害は無いので、そのままでよい。

3. 手順 1 をもう一度実行し、個人のアカウントが消えたことを確かめる。

`S-1-5-21-…` と表示されるのは削除されたアカウントで、`icacls` では消せない。ファイルやフォルダーのプロパティの「セキュリティ」タブで消す。

鍵ファイルの方は、最新版で配置し直しても直る。他の管理者の権限が残っている間は、何も変更せずに、該当する人と消すためのコマンドを表示する。それを消してから**もう一度配置する**と、自分の権限も取り除かれる。`C:\ProgramData\ssh` の方は、ツールが触れないので、手動で消すしかない。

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

2.0.1 までの版は、管理者用の鍵ファイルなどに、配置した管理者個人の権限を残していた。直し方は「[以前の版を使っていた場合](#以前の版を使っていた場合)」を参照。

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
