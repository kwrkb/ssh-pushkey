# LESSONS

## known_hosts のワイルドカード照合と、読み取り経路 / 削除経路の非対称性 (2026-09-18)

### ホストパターンの展開は「読み取り専用の照合」にだけ入れる
- `hostKeyAlgorithmsFromKnownHosts`（ネゴシエーション制限用の読み取り）と
  `replaceHostKeyInKnownHosts`（鍵変更を承認したときの行削除）が同じ照合関数を共有していた。
  照合が完全一致だったためパターン行が「未登録」扱いになり、制限なしでネゴシエートした結果、
  known_hosts に無い種別の鍵が選ばれて正常なホストに MITM 警告が出ていた
- **却下した案**: 共有している照合関数自体をワイルドカード対応にする — 1 行で直るが、削除経路が
  同じ関数を使っているため `192.168.1.*` のような 1 行が「マッチした」と判定されて丸ごと消え、
  同じパターンに覆われていた他ホストの鍵まで巻き添えになる。読み取りの誤警告を直すために
  破壊的な削除を招き入れる交換になる
- **決め手**: 照合を用途で 2 つに割った。読み取りは OpenSSH 準拠（`*` / `?` / カンマ列 / `!` 否定）、
  削除は完全一致のまま据え置き。修正前のコードで回帰テストが
  `REMOTE HOST IDENTIFICATION HAS CHANGED` を出して落ち、修正後に通ることを確認した
  （サーバに rsa と ed25519 を両方持たせ、known_hosts にはワイルドカードで ed25519 だけを登録する
  構成で再現。単一鍵のテストサーバでは種別のズレが起きないため再現しない）
- `@cert-authority` 行が持つのは CA 鍵の種別でホスト鍵の種別ではない。パターン対応を入れると
  この行が拾われて制限リストに混ざり、証明書ベースのホストへの接続を壊す。マーカー行は明示的に
  スキップし、該当ホストが他に無ければ nil（＝制限なし）へ落とす
- **副作用の確認**: 照合を広げると、これまで「未登録＝制限なし」で通っていた構成に制限が付く。
  パターン行が実サーバと別種別の鍵を指していると `no common algorithm for host key` で
  ハンドシェイクが落ちるため、回復は `shouldRetryWithoutHostKeyAlgorithms` の再試行頼みになる。
  この判定は sentinel error が無く文字列一致なので、実ハンドシェイク由来のエラーで再試行が
  発火することをテストで固定した（判定を潰すと実際に落ちることも確認）。予測文字列だけの
  ユニットテストでは、依存を上げたときに文言が変わっても気付けない
- **覆す条件**: 削除経路をパターン対応にする必要が出たら、行を消すのではなく「マッチしたホスト名
  だけをホストフィールドから除く」形にできるか先に検討する（パターン行では表現できないので、
  OpenSSH 自身も `ssh-keygen -R` でパターン行を消さない）

### 部分一致でシェル名を探すと無関係な出力に当たる
- 非 Windows ホスト判定が `strings.Contains(output, "sh:")` を使っており、`ssh: …` や `Publish: …`
  のような文字列でも真になった。判定が真のときは graceful degradation ではなく即中断するため、
  誤検知のコストが大きい
- **決め手**: シェル名は**行頭一致**に限定し、`command not found` のような十分に特徴的な
  メッセージ断片だけを部分一致で残した。マーカー解析（`markerValue` / `hasMarkerLine`）で
  既に同じ結論に達していたので、そのルールに揃えただけとも言える
- 行頭一致へ移す際に `env:` を候補に入れかけたが外した。PowerShell の `$env:VAR` 名前空間と
  衝突し、このツール自身が実行する `Write-Output $env:SSH_CONNECTION` の出力を非 Windows と
  誤判定し得る。緩い matcher を 1 つ外して別の緩い matcher を足しては意味がない
- **覆す条件**: なし（部分一致に戻す理由が見当たらない）

## Scoop の manifest は bucket リポジトリ直下ではなく `bucket/` に置く (2026-08-16)

### 直下レイアウトは scoop から「見えていない」

- `.goreleaser.yaml` の `scoops` は `directory` を指定せず、manifest を `kwrkb/scoop-bucket` の直下に
  出力していた。同じ bucket へ 3 本目（rdp-host-info）を足すときに `scoop bucket list` を見て発覚した
- **却下した案**: 直下レイアウトのまま維持する — `scoop install` / `scoop info` は直下でも動くので
  実害は表示上だけに見えた。`Find-BucketDirectory`（`lib/buckets.ps1:23-25`）が `bucket/` の非存在時に
  リポジトリルートへフォールバックするため
- **決め手**: `scoop bucket list` の Manifests 列が kwrkb だけ **0**（main 1628 / extras 2366 /
  java 336 は非0）だった。`lib/buckets.ps1:116` が `Get-ChildItem "$path\bucket"` しか数えないため。
  加えて同ファイルの `apps_in_bucket` は `Get-ChildItem $dir -Filter '*.json' -Recurse` で、直下
  レイアウトだとリポジトリ内の**無関係な JSON**（将来 `renovate.json` 等を置いた場合）まで
  パッケージとして拾う。表示だけの問題ではない
- `Find-BucketDirectory` は `bucket/` が存在すればそこ**だけ**を見る。つまり直下と `bucket/` は混在
  できず、bucket リポジトリの `git mv` と publish 側 3 リポジトリ（ssh-pushkey / taskctl /
  rdp-host-info）の設定変更を同時に入れる必要があった。本リポジトリの対応は `scoops.directory: bucket`
  の 1 行。移行後 `scoop bucket list` が `kwrkb 3`、`scoop info ssh-pushkey` が 1.8.2 を解決すること
  を確認した
- **覆す条件**: scoop 本体が直下レイアウトも Manifests 列に数え、かつ `apps_in_bucket` の走査対象を
  manifest 相当ファイルに限定するようになった場合

### 自分が書いたコメントを、他プロジェクトが一次情報として複製する

- 本リポジトリの `.goreleaser.yaml` には「directory は指定しない。サブディレクトリに置くと
  `scoop bucket list` が 0 manifests と表示されるため、GoReleaser 公式もリポジトリ直下を推奨している」
  というコメントが付いていた。**事実と逆**で、実測では直下の kwrkb が 0 manifests、`bucket/` を使う
  公式バケットが正しく数えられていた
- **決め手**: このコメントは taskctl と rdp-host-info の設定にもそのまま複製されており、誤った前提が
  3 リポジトリへ伝播していた。ソース（`lib/buckets.ps1`）を読めば 5 分で否定できる内容だった
- **ルール**: 外部ツールの挙動を根拠にコメントを書くときは、実装か実測のどちらかを併記する。逆に他
  プロジェクトのコメントを設定の根拠にするときは、そこに実装・実測への参照が無ければ検証してから写す
- **覆す条件**: なし

## 定期メンテナンス: stdlib 脆弱性は toolchain 行で追従する (2026-08-15)

### `go` ディレクティブは据え置き、`toolchain` 行だけを上げる
- `govulncheck` が stdlib 1.26.5 の脆弱性を複数報告した（いずれもこのツールからは到達不能）。修正は
  Go 1.26.6 で、`go.mod` の何を上げるかが問題になった
- **却下した案**: (A) `go 1.26.6` に上げる — 過去に Termux（toolchain の自動ダウンロード不可）で
  `go install` が失敗し 1.26.0 まで下げた経緯がある（CHANGELOG 1.x）。(B) `go.mod` を触らず CI の
  `setup-go` に版を直書き — ローカルと CI で版がずれ、`go.mod` を見ても実際のビルド版が分からない
- **決め手**: `go get toolchain@go1.26.6` で `toolchain` 行を足した。`toolchain` 行は main module
  としてビルドするとき（ローカル / CI）だけ効き、`go install pkg@version` の利用者には適用されない
  ので Termux 互換を壊さない。ローカルは `GOTOOLCHAIN=auto` が 1.26.6 を自動取得し、`sudo` で
  `/usr/local/go` を更新しなくても `make check` と `govulncheck` が新版で通った（`go version` が
  モジュール内で go1.26.6 を返すことで確認）
- **実機確認（2026-08-15）**: Termux の go1.26.5 android/arm64（toolchain 行の 1.26.6 より古い）で
  `gup update` 経由の `go install github.com/kwrkb/ssh-pushkey@latest` が v1.8.2 をダウンロードなしで
  ビルドした。公式ドキュメント（go.dev/doc/toolchain）のとおり `go install pkg@version` は空の main
  module で動き `go` 行しか見ないため、`toolchain` 行は波及しない
- **覆す条件**: `go` 行の最小版を上げる別の理由（言語機能）が出た場合は `go` 行を上げて CHANGELOG に
  互換性影響を明記する

## Scoop 用 PAT を 1Password 管理へ移行 (2026-08-15)

### CI シークレットの「移行先」は vault 単位の到達範囲で選ぶ
- 1Password サービスアカウントのアクセス権は **vault 単位**で付き、個々の item に絞れない。手元の
  `Dev` vault を GitHub Actions 用 SA にそのまま与えると、Actions 環境が漏れた際の到達範囲が Scoop
  PAT だけでなく `Dev` の全 item に広がる。実際、無関係な複数プロジェクトの本番シークレットが同居して
  いた
- **却下した案**: (A) `actions/create-github-app-token` — installation token は 1 時間で失効し
  `scoop-bucket` にスコープできるため長期 PAT を完全に廃止できるが、SA と `gh` vault は作成済みで
  PAT 格納済みだった。(B) 既存 `Dev` vault を GitHub 用 SA に付与 — 追加作業ゼロだが上記の到達範囲
  問題がある。(C) `secrets.SCOOP_GITHUB_TOKEN` の行を残したまま 1Password 読み出しを併存 — step
  レベルの `env:` が job env より優先されるため、GitHub 側の secret を削除した時点で空文字が渡り、
  goreleaser の scoop push が認証エラーで落ちる
- **決め手**: `gh` 専用 vault を切って Scoop PAT だけを入れ、GitHub 用 SA には read-only でその vault
  のみ付与した。これで移行後に GitHub 側に残る長期シークレットは `OP_SERVICE_ACCOUNT_TOKEN` 1 つに
  なる。**シークレットの数は減っていない**（1 個が 1 個に置き換わっただけ）。得られるのはローテーション
  の一元化と 1Password 側の監査ログで、そこを理由に採る限り妥当
- **覆す条件**: SA トークンの失効でリリースが黙って壊れた場合、または GitHub 側に長期シークレットを
  一切置かない要件が出た場合は GitHub App 方式（案 A）へ移す

### `skip_upload: auto` のせいでプレリリースタグは検証にならない
- 配布チャネルのトークンを差し替えたら普通はプレリリースタグで試したくなるが、`.goreleaser.yaml` の
  `scoops.skip_upload: auto` はプレリリース時に bucket アップロードごとスキップする。`v*-rc1` を打っても
  **ジョブは緑になるがトークンを一切試していない**。release.yml のコメントが警告している「リリースは
  公開済みだが bucket 未更新」という半端な状態を、本番タグで初めて踏むことになる
- **決め手**: ブランチ限定（`on: push: branches: [...]`）の一時ジョブ `op-check.yml` を置き、1Password
  から PAT を読んで `gh api repos/kwrkb/scoop-bucket -q .permissions.push` を確認する方式で検証した。
  run 31868231450 で `push permission: true` を得てからファイルを削除している。本番リリースを 1 回も
  消費せずに「op 参照が解決するか」「SA が vault に届くか」「PAT に push 権限があるか」を分離して潰せる
- **ルール**: fine-grained PAT が対象リポジトリをリソースに含まない場合、GitHub API は 403 ではなく
  **404** を返す。権限確認では API 呼び出しの成否を見ず、`permissions.push` の値を明示的に判定する
- 併せて `gh api repos/kwrkb/scoop-bucket/branches/main -q .protected` が `false` であることも確認した。
  collaborator 権限があっても branch protection があれば goreleaser の直接 push は弾かれるため、
  push 権限の確認だけでは経路が通る保証にならない
- **覆す条件**: `skip_upload` を外してプレリリースでも bucket を更新する運用に変えたら、プレリリース
  タグ自体が経路の検証になるため一時ジョブは不要になる

## WinGet から Scoop へ切替: Defender 誤検知 (2026-08-12)

**「WinGet 採用」の結論を差し替える。** 覆す条件として書いた「WinGet の PR が未署名バイナリ等で
継続的に落ちるなら Scoop へ退避」が、1回目のリリースで現実になった。

### 「ツールの正当な機能」がそのままマルウェア検知のヒューリスティックに一致する
- v1.8.0 の manifest PR（`microsoft/winget-pkgs#415368`）は 01〜07 を通過したあと `08. Installation Validation` で `Validation-Defender-Error` + `Needs-Author-Feedback` が付いて停止した。同じ `07. Installers Scan` は**直前の実行では SUCCESS** だったので、定義更新で新たにヒットした典型的なヒューリスティック誤検知
- 見落としていたのは、誤検知の原因が「未署名 Go バイナリ」だけではないこと。本ツールは **SSH で接続し `authorized_keys` に鍵を追記し `icacls` で ACL を書き換える**。これはバックドア設置の手順そのもので、スキャナから見て正規の用途と区別する材料が無い。つまり**将来のリリースでも再発する前提で設計すべき**性質だった
- **決め手**: 単発の事故なら誤検知申請（WDSI）で通せばよいが、再発が見込まれるなら「毎リリースが外部審査の通過に依存する」構造そのものが問題になる。配布チャネル選定時にはコストを「リポジトリ数とトークン」でしか見積もっておらず、**審査を通る難易度**を勘定に入れていなかった
- **ルール**: 配布チャネルのコストを見積もるときは、リポジトリ／トークン／CI 設定に加えて「**そのチャネルが第三者の審査を伴うか**」と「**自分のツールがその審査を安定して通る性質か**」を評価する。セキュリティツールや、権限・認証情報・システム設定を書き換えるツールは、審査付きチャネルと相性が悪い

### 発見性より「リリースが自分で完結すること」を優先した
- **却下した案**: (A) WDSI に誤検知申請を出して WinGet を維持 — 今回は通る見込みだが、再発するたびに申請と再検証依頼が要り、リリースのリードタイムが他者依存になる。(B) Authenticode 証明書でコード署名 — 検知率は下がるが OV/EV で年間数百ドル、EV はハードウェアトークンも必要で、単一バイナリの小規模ツールに対する恒久コストとして見合わない。VISION の「シンプル」とも衝突する。(C) WinGet と Scoop の併用 — 誤検知が解消するまで毎リリース winget パイプが失敗し、ワークフローが赤くなり続ける
- **決め手**: Scoop の個人 bucket は発見性がゼロ（`scoop bucket add` を先に踏ませる必要がある）で、そこは WinGet に劣る。それでも、**自分の bucket に push するだけで完結し、他者の審査でリリースが止まらない**ことを優先した。GitHub Releases と `go install` という既存導線は無傷で残っており、Windows 層に届く手段がゼロになるわけではない
- **覆す条件**: Defender の誤検知が解消し、かつ複数リリースにわたって再発しないと確認できたら WinGet を再検討する。あるいはコード署名を導入する動機（SmartScreen 警告への苦情など）が別途生じた場合

## WinGet 配布の実装 (2026-08-11)

### cross-fork の PR を作るトークンは classic PAT でなければならない
- WinGet は fork（`kwrkb/winget-pkgs`）へ push して upstream（`microsoft/winget-pkgs`）へ PR を出す構成になる。最小権限のつもりで fine-grained PAT を選ぶと**動かない**: PR 作成にはトークンの resource owner が **base（ターゲット）側**である必要があり、自分が所有もメンバーでもない `microsoft` を resource owner にした PAT は作成できない。実行すると `Resource not accessible by personal access token`（403）になる
- **却下した案**: (A) fine-grained PAT — 上記の理由で cross-fork PR が作れない。GitHub 公式の解決策は提供されていない。(B) workflow 既定の `secrets.GITHUB_TOKEN` — 当該リポジトリにしか権限が無く、fork への push すら届かない
- **決め手**: classic PAT の `public_repo` スコープを採用。必要な動作は「public な fork への write」と「public な base への PR 作成」の2つだけで、`repo`（フル）だと private リポジトリ全体まで渡すことになり不要に広い
- **覆す条件**: GitHub が fine-grained PAT で cross-fork PR をサポートしたら移行する（roadmap #600 で言及あり、時期未定）

### winget の manifest は `--snapshot` で生成まで検証できる
- `.goreleaser.yaml` の不備はタグ push でしか発火せず、失敗すると「実タグ上に半端なリリース」が残る。winget パイプも同じ危険があるが、`goreleaser release --snapshot --clean` は publish 段階ごとスキップするため、**アップロードせず manifest 生成だけ**を実行して `dist/winget/manifests/.../*.yaml` を目視できる。`WINGET_GITHUB_TOKEN` を渡さなくても exit 0 になることで、publish が試みられていないと確認できる（`skip_upload: auto` は無関係。あれはプレリリース時のアップロードを抑止する設定で、snapshot の挙動には効かない）
- 実際に検証すべきは `InstallerType: zip` + `NestedInstallerFiles.RelativeFilePath` が**アーカイブ内の実パスと一致しているか**。`unzip -l` で zip 直下に `ssh-pushkey.exe` があることを確認して突き合わせた。ここがずれると winget 側の検証で落ちる
- **ルール**: winget / scoop / homebrew のパイプを足したら、タグを打つ前に `--snapshot` で manifest を生成し、アーカイブの実レイアウトと突き合わせる。スキーマ検証（`goreleaser check`）だけでは、アーカイブ内のパス不一致は検出できない

## 配布チャネル再判断: WinGet 採用 / Homebrew・Scoop 不採用 (2026-08-11)

**同日の「改善候補の取捨選択」エントリで tap / bucket を見送りとした結論を、実測に基づき差し替える。**
見送り時の未検証項目を潰したところ、前提が2つ崩れた。

### `goreleaser check` で潰したら Homebrew は選択肢から消えた
- 見送り時は「Homebrew は別リポジトリ + PAT が必要だから高い」というコスト論で判断していたが、実際に検証すると**そもそも formula を選べない**。`brews:` は GoReleaser v2.16 で hard deprecation となり、ローカル v2.17.1 で `goreleaser check` が失敗する: `DEPRECATED: brews should not be used anymore` → `check failed  error=1 out of 1 configuration file(s) have issues`
- 残る `homebrew_casks:` は check を通るが、Cask は長らく macOS 専用（Homebrew maintainer, 2022: "Casks are only for macOS."）。Homebrew 6.0.0（2026-06-11）で Linux cask 要件の明示化・Linux checksum variations・AppImage 対応が入っており単一バイナリなら通る可能性はあるが、ローカルに brew が無く**実地検証できていない**
- **却下した案**: `homebrew_casks:` を入れる — 確実に効くのは macOS のみで、そこは既に `go install` / tarball がある層。代替不在の層ではない
- **ルール**: 「コストが高いから見送り」と書きそうになったら、先に `goreleaser check` を回す。コストを論じる前に**そもそも選べるか**が決まっていることがある

### ターゲット OS とクライアント OS を混同して配布チャネルを選びかけた
- 「Windows OpenSSH がターゲットのツールだから Windows のパッケージマネージャ（Scoop）」と考えたが、これは**ツールが何を操作するか**と**誰がどこで実行するか**の混同。クライアント環境で切り直すと像が変わる: WSL/Linux・macOS には `ssh-copy-id` が存在する（Windows 非対応なだけ）のに対し、**Windows OpenSSH には `ssh-copy-id` がそもそも実装されていない**（Win32-OpenSSH の要望 issue #341 / #1467 / #2301 が長年オープン、野良 PowerShell スクリプトが流通している）
- 同時に、最大セグメントであろう WSL/Linux は**どのチャネルを足しても既存導線（`go install` / tarball）のまま**で改善しないことも判明した
- **決め手**: 代替が完全に存在しないのは Windows→Windows のみ。届ける価値が最も高いのはそこなので Windows 向けチャネルを選ぶ、という結論自体は維持しつつ、選ぶ理由を「ターゲットが Windows だから」から「その層にだけ代替が無いから」に置き換えた
- **ルール**: 配布チャネルは「ツールが何を対象にするか」ではなく「**実行する人がどの OS にいて、そこに代替が有るか**」で選ぶ

### 個人 bucket / tap は発見性がゼロなので、WinGet を採った
- **却下した案**: (A) Scoop 個人 bucket — `scoop bucket add` を先に踏ませる必要があり、README を読んだ人にしか届かない。コストは WinGet と同額（新規リポジトリ + PAT）なのに発見性だけが無い。(B) Scoop を同一リポジトリで運用して PAT を回避 — GoReleaser 公式が `directory:` について「サブディレクトリだと `scoop bucket list` が 0 manifests になるので空推奨」と明記しており、manifest が**リポジトリルート**に出る。`scoop bucket add` でソースツリー全体が clone される形になり、PAT 1本を避ける対価としては割に合わない
- **決め手**: 別リポジトリへの publish は GoReleaser 公式が「default action token は使えない、contents write 権限を持つ別トークンが必要」と明記しており、Scoop / Homebrew / WinGet のいずれも PAT 必須でコストが同額。同額なら**素の `winget search` に載り Windows 11 に標準搭載されている** WinGet が優位。`winget:` セクションも `goreleaser check` パスを確認済み
- **覆す条件**: (1) WinGet の PR が未署名バイナリ等で継続的に落ちるなら、外部依存ゼロで自己完結する Scoop bucket に退避する。(2) macOS 向けの要望が実際に来たら `homebrew_casks:` を追加する（Linux で cask が動くかは要実地検証）

## 改善候補の取捨選択: 配布導線 / tap・bucket / --verbose (2026-08-11)

### Homebrew tap / Scoop bucket は「別リポジトリが構造上必須か」で切り分ける
- 配布チャネル追加の可否を運用コストの多寡で論じようとしたが、この案件はそれ以前の構造的制約で決まった。Homebrew の tap は `brew tap kwrkb/<name>` が `github.com/kwrkb/homebrew-<name>` に解決される命名規約のため、**第2のリポジトリと、そこへの write 権限を持つ PAT の secret 登録が必須**になる。一方 Scoop の bucket は manifest の置き場所に規約上の制約がなく、同一リポジトリの `bucket/` ディレクトリで成立し得る
- **却下した案**: (A) Homebrew tap を今回入れる — 「いきなり別リポジトリ作成や外部公開はしない」という今回の明示制約に正面から抵触する。(B) Scoop bucket だけ今回入れる — 同一リポジトリ経路なら安いが、GoReleaser が manifest を commit するのに workflow 既存の `GITHUB_TOKEN`（contents:write）で足りるか PAT が要るかが未検証で、安いかどうかが確定していない。(C) 運用コストを見積もって総合判断 — 制約と未検証項目で既に決まるため、見積もりは判断に寄与しない
- **決め手**: `LESSONS.md` の「配布チャネルは段階導入し、土台と tap/bucket を分ける」（2026-06-20）に既に段階分離のルールが記録済みで、今回やるべきは「今がその段階か」の判定だけだった。外部からの要望は観測されておらず、`GITHUB_TOKEN` で足りるかも未検証 → 両方とも見送り、`PLAN.md` に覆す条件として記録
- **覆す条件**: (1) 外部から tap / bucket の要望が実際に来る、または (2) GoReleaser が同一リポジトリへ Scoop manifest を commit するのに `GITHUB_TOKEN` で足りる（PAT 不要）と検証できた場合、Scoop から再検討する

### 診断フラグを足す前に「既に出ている出力」と実際の欠落を突き合わせる
- `--verbose` で出したい候補として resolved host/port/user・public key source・administrator 判定・effective AuthorizedKeysFile・host key verification path・ACL 適用対象・deploy result が挙がったが、コードを当たると大半は既に通常実行で stdout に出ていた（`main.go` の `=> Public key loaded:` / `=> Connecting to %s@%s:%d`、`deploy.go` の `=> Checking Administrators group...` / `=> administrators_authorized_keys is enabled (sshd -T)` / `=> Target: %s`）。「静かな UX に診断を足す」という前提自体が実態と合っていなかった
- **却下した案**: (A) `--verbose` を実装する — 新規フラグ1本と出力の二重系統を持ち込む対価が、既出力との重複でほぼ相殺される。(B) known_hosts パスや `sshd -T` の生の `AuthorizedKeysFile` 値も出す — 「非スコープ」と明示されている `doctor` 的診断機能への入口になる
- **決め手**: 突き合わせで残った実際の欠落は1点だけだった。**dry-run は `DRY_RUN_TARGET:` で配置先パスを出すのに、通常実行の `KEY_DEPLOYED` はパスを持たない**という非対称。非 Admin 時の配置先は `$env:USERPROFILE` 展開後にしか確定せず Go 側で組み立てられないため、既存の `DRY_RUN_TARGET:` と同じ方式でマーカーに `$keyFile` を載せる（`KEY_DEPLOYED:<path>` / `KEY_ALREADY_EXISTS:<path>`）形にした。フラグ追加ゼロで欠落が埋まる
- **覆す条件**: 「どこで失敗したか分からない」という報告が実際に来て、かつ既存の stdout と `--dry-run` の組み合わせでは切り分けられないケースが具体的に示された場合

### 「既存機能で足りる」を不採用の論拠にするなら、その機能が発見可能かを先に確認する
- `--verbose` 不採用の論拠を「`--dry-run` で足りる」と書こうとした時点で、その `--dry-run` が README の Options 表に載っていないことに気づいた。`CHANGELOG.md` を確認すると v1.6.0（2026-06-20）で追加済み、README の最終更新も同日なのに表だけ更新漏れしていた（`--help` も同様）
- **ルール**: 新機能を「既存機能で代替できる」と言って却下するときは、その既存機能がドキュメント上で発見可能かを必ず確認する。発見できない機能は存在しないのと同じで、却下の論拠が成立しない。ドキュメント整備が却下の前提条件になる

## env ファイルの 1Password 参照は source では解決できない (2026-08-10)

### `op://` 参照を含む env ファイルは `.`（source）ではなく `op run --env-file` に渡す
- `Makefile` の itest ターゲットは `set -a; . ./.env.integration` で認証情報を読んでいたが、値が `op://<vault>/<item>/<field>` 参照になった時点で `sh` がパースに失敗し `export: は: bad variable name` で起動しなくなった。シェルにとって `op://` 参照はただの文字列で、解決する主体がいない
- **却下した案**: (A) env ファイルを平文パスワードに戻す — 平文の常設を避けたいという元の動機に反する。(B) itest を常に `op run` 経由にする — op 未導入の環境（CI コンテナなど）で無条件に落ちる
- **決め手**: env ファイルに `op://` が含まれるかを `grep` で判定し、含む時だけ `op run --env-file` に委譲、含まなければ従来の source にフォールバックする分岐を採用。`make itest-all` で管理者・一般とも全 6 テスト PASS を実機確認した
- **覆す条件**: 認証情報の供給元が 1Password 以外（direnv、OS キーチェーン等）に変わった場合、または CI で統合テストを回すようになり op 前提を置けなくなった場合

### Makefile のレシピ内 `echo "..."` にバッククォートを書くとコマンド置換される
- エラーメッセージに `` `op signin` `` と書いたところ、`sh` が二重引用符内のバッククォートをコマンド置換として解釈し、意図せず `op signin` が実行される状態になっていた
- **ルール**: Makefile のレシピ内でコード片を示すときはシングルクォートの `echo` を使うか、バッククォートを書かない

## 非 loopback での Match Address 検証 (Issue #17) (2026-06-21)

### 既存鍵が残った状態ではバグも修正も観測できない（最大のハマりどころ）
- 修正バイナリと旧バイナリの差を観測しようとして、何度実行しても挙動が変わらない症状にはまった。原因は配置先（user 側 / admin 側両方）に過去の検証で残った鍵があり、`buildDeployScript` の重複判定（blob 単位）が deploy 自体をスキップしていたこと。バグ再現も修正検証も「実際に書き込みが起きる」前提なので、書き込み前にショートサーキットされるとどちらの分岐に行ったかさえ分からなくなる
- **ルール**: 配置ロジックを差し替えた前後で挙動差を比較する実機検証では、必ず**配置先候補すべて**（admin 側 `administrators_authorized_keys` と user 側 `~/.ssh/authorized_keys` の両方）の既存鍵を削除してクリーンな状態から始める。重複検知が成功扱いで早期終了するため、ログ上は正常完了に見えて「何が起きたか」が一切残らない

### Windows OpenSSH の `sshd -T -C user=...` ではグループ解決が効かない
- 検証台で `Match Group administrators` を使ったら、`sshd -T -C user=pushadmin,addr=...` 経由のオフライン評価で `ga_init, unable to resolve user pushadmin` 警告が出てブロックが**発火しなかった**。`sshd_config` 上は通る構成だが、オフラインの実効値プローブではグループ解決ができないため、harness としては機能しない
- **ルール**: `sshd -T -C` ベースの検証 harness を作るときは `Match Group` を避け、**`Match User <username>`**（文字列マッチでグループ解決不要）で組む。`Match Group administrators` を前提にしたテストは「実機 SSH 接続では効くが `sshd -T` では発火しない」という非対称を生む

### Windows OpenSSH の Match 評価は first-wins、Match Address を先に置く
- `Match Address 192.0.2.10` と `Match User pushadmin` を後者→前者の順で書いたところ、実IP（`192.0.2.10`）からの `sshd -T` でも admin パスが返ってきて Address ブロックが効いていなかった。順序を入れ替えて Address を先頭に置いたら期待どおり割れた。Windows OpenSSH の `AuthorizedKeysFile` は実測で **first-wins**（最初にマッチした Match ブロックが勝つ）挙動
- **ルール**: addr 依存の差を観測したい検証台では `Match Address` を必ず**先頭**に置き、baseline（`Match User ...`）はその後に置く。loopback で baseline を踏ませ、実IPでだけ Address ブロックに入れる順序が「差が出る harness」の鍵

### `go install` 済みの旧バイナリが PATH 経由で実行されて自爆する
- 修正後の master をビルドしたつもりが、Mac の `$GOPATH/bin/ssh-pushkey`（旧 `go install` の遺物）が PATH で勝っていて、いつまでも旧挙動が出続けた
- **ルール**: バイナリ差し替え検証では `go install` ではなく `go build -o <別名>` で明示的に成果物を作り、`./別名` 相対パスで実行する。`which ssh-pushkey` で何が走っているかを毎回確認する習慣をつける

## ホストキー検証パスのテスト整備 (Issue #16) (2026-06-21)

### OS 非依存のクライアント側処理は「実機統合テスト」ではなくローカルサーバで CI 化する
- ホストキー検証（TOFU / 不一致拒否 / 鍵更新 / HashKnownHosts）は `dialSSH → createHostKeyCallback → knownhosts` の**純粋なクライアント側 Go SSH 処理**で、リモートが Windows か否かに一切依存しない。Issue は実 Windows ホスト向け integration-tag テスト＋手動手順を想定していたが、その切り分け自体が不要だった
- **ルール**: 「実機が要る」と書かれた検証要求を鵜呑みにせず、まず *どの層の挙動か* を切り分ける。検証対象がクライアント側で完結するなら、`127.0.0.1:0` に標準ライブラリ製の `ssh.ServerConfig`（password 認証のみ・チャネルは Reject で十分。`ssh.Dial` は認証完了で返りチャネルを開かない）を立て、実コードパスをそのまま exercise する tag なしテスト（`go test ./...` で走る）に昇格させる

### 端末入力は `var` 関数にして応答を注入可能にする
- `readLineFromTerminal` は `/dev/tty` を直接読むためテストから制御できなかった。`func` 宣言を `var readLineFromTerminal = func() ...` に変えるだけで、テストが固定応答（yes/no）や「呼ばれたら失敗」スパイを注入できる。本体変更は1行
- **ルール**: 対話プロンプトを伴う関数はパッケージ変数 `var fn = func(){...}` にしておく。テストでは `prev := fn; t.Cleanup(func(){ fn = prev })` で必ず復元する。`t.Setenv("HOME", tmp)` で known_hosts の探索先を temp に振るのと併せ、これらのテストは**非並列前提**（`t.Parallel()` 禁止）

### known_hosts 不一致テストは同一鍵種別の別鍵を使う
- 不一致（REMOTE HOST IDENTIFICATION HAS CHANGED）経路を検証する際、登録済みの「誤った鍵」をサーバ鍵と**別種別**（例: ecdsa vs ed25519）にすると、`HostKeyAlgorithms` 制限でハンドシェイクが失敗し `shouldRetryWithoutHostKeyAlgorithms` の再試行経路に逸れて、本来 assert したい `KeyError.Want` の不一致経路に到達しない
- **ルール**: 鍵不一致／更新の経路をテストするときは、シードする旧鍵とサーバ鍵を**同一種別（ed25519）の別鍵**にする。`crypto/ed25519.GenerateKey` を2回呼べばよい

## GoReleaser: changelog.disable は --release-notes も無効化する (2026-06-21)

### `changelog.disable: true` と `--release-notes` は併用不可

- GoReleaser の `--release-notes=FILE` は **changelog パイプ内**で読み込まれる。`.goreleaser.yaml` で `changelog: { disable: true }` にするとパイプごとスキップ（ログ `skipped generating changelog`）され、`--release-notes` が**サイレントに無視**されてリリース本文が空（GitHub API 上は `"\n"`、length 1）になる
- 症状の切り分け: 全ステップ `success`・全アセット upload 成功なのに本文だけ空。フォールバック文字列（`Release vX`）ですらないなら、抽出ファイルは非空なのに goreleaser が読んでいない＝この罠。**Node 20 deprecation 警告は無関係**（JS ラッパーの実行時警告で本文だけを選択的に空にはできない。証拠で否定すること）
- 根本原因の確定: ローカルと CI で goreleaser バージョンを揃え（`goreleaser --version`）、`--verbose` で `skipped generating changelog` を確認。本文はディスクに出ないので publish を伴わないと直接は見えない → パイプ挙動の差分で判定する
- **対処**: 配布物生成は goreleaser に任せ、本文だけ publish 後に別ステップ `gh release edit "$GITHUB_REF_NAME" --notes-file /tmp/release-notes.md` で明示設定。`changelog.disable: true` は維持（git ログ由来ノートは不要）。goreleaser 引数から `--release-notes` は外す。代替案「disable を外す」は goreleaser の precedence 挙動に依存し実リリースまで目視検証できないため不採用
- **GitLab は無影響**: `release-cli create --description "$(cat notes)"` で本文を直接渡すため同じ CHANGELOG 抽出でも空にならない。GitHub 固有の罠
- **リリース後検証**: タグ push 後に `gh api repos/<o>/<r>/releases/tags/<tag> --jq '(.body|length)'` で本文長を必ず確認する（アセットの有無だけ見て満足しない）

## 既存ファイルへの追記は末尾改行を保証する (2026-06-20)

### 追記する前に既存ファイルの末尾改行を確認する

- 既存ファイルへ単純に1行追記すると、そのファイルが**末尾改行なし**で終わっている場合、新しい行が直前の行に連結する。`authorized_keys` ではこれで新旧の鍵が両方とも認証不能になり、`known_hosts` ではエントリが破損する
- 本ツール自身が書いたファイルは常に `\n` 終端なので安全だが、`administrators_authorized_keys` は MS 公式手順・他ツール・手動編集で作られることが多く、末尾改行なしが現実的に起こる。本家 `ssh-copy-id` はこのケースを明示的にガードしている
- **ルール**: 既存ファイルへ追記する前にバイト単位で末尾を検査し、最後のバイトが LF(10) でなければ改行を1つ補ってから追記する。対象は `authorized_keys` 追記（`deploy.go` の PowerShell `$existing[$existing.Length - 1] -ne 10`）と `known_hosts` の TOFU 追記（`ssh.go` の `appendKnownHostsLine`）の両方
- **注意**: 判定するのは LF(10) のみ。**CR(13) を「改行終端」に含めてはいけない**。CRLF でも末尾バイトは LF なので 10 判定で足り、`\r` のみで終わるファイルは「不完全な終端」として `\n` を補い CRLF へ正規化すべき。13 を改行扱いすると `keyA\rNEW` が sshd から1行に見えて連結バグが再発する
- ファイル全体を読み直して書き戻す経路（`replaceHostKeyInKnownHosts` → `atomicWriteFile`）は末尾改行を再構成済みなので対象外。漏れやすいのは **O_APPEND / AppendAllText の単純追記**の方
- **テスト**: 純粋な Go ヘルパー（`appendKnownHostsLine`）はユニットで末尾改行3パターンを検証。PowerShell 側は生成スクリプトの順序検証にとどまるため、末尾改行なしファイルへ追記して行数が増える（連結しない）ことを integration テスト（`TestIntegration_AppendToFileWithoutTrailingNewline`）で実機検証する

## 信頼性向上: dry-run / icacls エラー伝搬 (2026-06-20)

### native コマンドの `2>&1` は `$ErrorActionPreference='Stop'` と相性が悪い（PS 5.1）
- icacls 等の native コマンドの stderr を `$out = & icacls ... 2>&1` で捕捉する際、`ErrorActionPreference='Stop'` のままだと、コマンドが stderr に書いた瞬間に PowerShell が `NativeCommandError` を**終端エラーとして throw** し、後続の `if ($LASTEXITCODE -ne 0) { Write-Output 'MARKER' }` に到達しない。結果、失敗時にマーカーが出力されず Go 側で原因不明エラーになる
- **ルール**: `$LASTEXITCODE` を明示チェックしている native コマンド区間では `Stop` は不要。`2>&1` で出力捕捉する直前に `$ErrorActionPreference = 'Continue'` に落とす。.NET メソッド（`AppendAllText` 等）の例外は ErrorActionPreference に依存せず throw するので、そちらの保護は別途維持される
- マーカーには実エラーを `"ACL_SET_FAILED_DIR|$out"` の形で付加し、Go 側は `|` 以降を抽出してエラーメッセージに含める（トラブルシュート性向上）

### dry-run は別スクリプトを作らず本番スクリプトにフラグ注入する
- dry-run 用に `buildDryRunScript` を別途作ると、配置先パス決定・重複チェックのロジックが本番と二重化し、片方だけ修正してドリフトする危険がある
- **ルール**: `buildDeployScript(pubKey, isAdmin, dryRun)` のように本番スクリプトに `$dryRun` を注入し、書き込み・ACL・ディレクトリ作成の**前**に `if ($dryRun) { ...; exit 0 }` ガードを置く。共通部分（パス決定・重複判定）は1経路に統一。静的テストは「副作用文が exit 0 ガードより後にある（実行時到達不能）」ことを順序で検証する

### dry-run でも SSH 接続・パスワード入力は発生する
- 配置先（admin/user 分岐）と重複判定はリモートの状態に依存するため、正確なプレビューには SSH 接続が必須。完全ローカルな dry-run は不正確になる
- **ルール**: dry-run の仕様として「接続・パスワード入力は行うが書き込みはしない」ことを usage / README / CHANGELOG に明記する

## ~/.ssh/config 解決 (2026-06-20)

### kevinburke/ssh_config は package-level Get と *Config.Get でセマンティクスが違う
- package-level `ssh_config.Get(alias, key)` は OpenSSH 既定値を補完する（未設定でも `Port`→"22" 等を返す）。一方 `Decode` で得た `*Config.Get` は**未設定キーは ""** を返す（実測で確認）。優先順位ロジックで「config に値があるか」を空文字判定する場合、既定補完されると判定が壊れる
- **ルール**: 「設定されているか」を空文字で判定したいときは、`~/.ssh/config` を自前で `os.Open`→`ssh_config.Decode`→`cfg.Get` する。package-level `Get`/`GetStrict`（DefaultUserSettings 経由・既定補完あり・/etc/ssh も読む）に依存しない。これでテストの fake getter と本番のセマンティクスも一致する

### ssh_config は alias だけでなく任意の一致 Host パターンに適用される
- `Host *` のようなワイルドカードブロックがあると、`ssh-pushkey admin@1.2.3.4` のような素のホスト指定でも `Port`/`HostName`/`User` が解決される。「エイリアスを使ったときだけ」という思い込みは誤り
- **ルール**: config 解決を入れたら CLI 明示（`user@` / `-p`）を常に優先させ（`flag.Visit` で `-p` 明示を検出）、ワイルドカード一致でも CLI が勝つことをテストで固定する。CHANGELOG/README にも「任意の一致 Host に適用」と明記する

### `-i`（配置する公開鍵）は ssh_config の IdentityFile と無関係
- 本ツールはパスワード認証で、`-i` は**リモートへ配置する公開鍵**。ssh_config の `IdentityFile`（認証鍵）とは意味が違う。安易に紐付けると将来「親切な修正」で壊される
- **ルール**: `IdentityFile` は意図的に非対応とし、その旨をコード comment・README 両方に残す（片方だけだと見落とされる）

## レビュー対応・デュアルリモートマージ (2026-06-20)

### AI/bot の「コンパイルエラー」「API挙動」指摘は pin したバージョンの実ソースで検証する
- Gemini が PR#6 で「`ssh.ClientConfig.Timeout` はハンドシェイクにも適用される（コメントが不正確）」、PR#7 で「`(*Config).Get` の戻り値は string のみでコンパイルエラーになる（critical）」と指摘したが、いずれも本リポジトリが pin した `golang.org/x/crypto v0.53.0` / `kevinburke/ssh_config v1.6.0` の実装には当てはまらなかった（前者は `config.Timeout` の参照が `net.DialTimeout` のみ、後者は `Get` が `(string, error)` を返しビルドも通過済み）。bot は別バージョンの実装を前提にしていた
- **ルール**: bot の「コンパイルエラー」「この API はこう動く」系の指摘は、`grep -rn` で `$(go env GOMODCACHE)/<module>@<pinned-version>/` の実ソースを確認してから採否を決める。既にビルド/テストが通っている事実も有力な反証。検証結果（根拠付き）を PR にインライン返信して記録する

### nil ガードは呼び出し元が制御できる非公開関数には足さない
- Gemini が `resolveConnection` に `get == nil` ガードを提案したが、`get` は全呼び出し元（`loadUserSSHConfig` は常に非 nil getter を返す／テストも非 nil）で nil になり得なかった。内部関数の事前条件違反を空 getter にフォールバックして黙殺すると「config が無いように見える」挙動でバグを隠す
- **ルール**: 非公開ヘルパーの nil ガードは、呼び出し元が nil を渡し得る場合のみ足す。制御された内部呼び出しのみなら fail-fast(panic) の方がバグを早く露見させる。「防御的だから」と一律に足さない

### デュアルリモートはローカル `--no-ff` マージ → 両リモート push で SHA 割れを防ぐ
- GitHub(origin)/GitLab(gitlab) 両方に PR/MR がある状態で、各プラットフォーム UI から独立にマージするとマージコミット SHA が割れて master 履歴が分岐する
- **ルール**: デュアルリモートのマージは「ローカル master で `git merge --no-ff <branch>` → `git push origin master && git push gitlab master`」で同一履歴を両方に流す。ブランチ HEAD が master の祖先になるため PR/MR は merged として自動クローズされる。複数 PR を順に取り込む際は usageText/CHANGELOG 等で必ず衝突するので、解決後に diff を確認し、意図的に除いた行（例: 別ブランチの dry-run 行）を取りこぼさない

## blob 単位重複判定 / known_hosts アトミック書き込み (2026-06-20)

### authorized_keys の鍵照合はトークンのスライド窓で `(type, base64)` を探す
- 重複判定を blob 単位にする際、各行を `\s+` 分割して先頭2フィールド `$parts[0] + ' ' + $parts[1]` だけ比較すると、`command="..." ssh-ed25519 AAAA...` のような options 前置行で先頭が type にならず検知漏れする。旧 `Select-String` 全行一致からのデグレで、毎回重複追記される（Codex P2）
- **ルール**: authorized_keys の行から鍵本体を取り出すときは、行頭固定でなく**トークンを2つずつスライドさせて `(type, base64)` ペアを `-ceq`（base64 は大小区別必須）で照合**する。options やコメントが前後に付いても鍵ペアはトークン2連として残るため、これで options 行も正しく検知できる。`for` の内側 `break` は for だけ抜けるので、外側 `foreach` 用に `if ($exists) { break }` を別途置く
- `$i -lt $parts.Count - 1` は PowerShell では `$i -lt ($parts.Count - 1)`（加算が比較より優先）と解釈されるので境界は正しい
- **2026-11-11 追記（このルールは置き換え済み）**: スライド窓は行内のどこにでも一致するため、別の鍵の行のコメントや引用 options（`command="echo <type> <base64>"`）に対象鍵の文字列があるだけで既存扱いになり、鍵を配置しないまま成功していた（Issue #33 AUD-001）。現在は OpenSSH と同じく「行頭の2トークン」か「options（引用符内の空白と `\"` を読み飛ばす）の直後の2トークン」だけを比較する。末尾の 2026-11-11 の記録を参照

### 「テストが通る」が修正を証明しない場合がある — 判別力のある経路で検証する
- ユニットテストが生成スクリプトに `-ceq $keyBlob` 文字列が**含まれること**だけを検証していると、バグ版でも修正版でも同じ部分文字列が存在するため `go test ./...` は両方で green になる。options 行を実際に検知できるかは PowerShell 実行時にしか分からず、ユニットテストはこの修正に対し**ゼロ検証**だった（advisor 指摘）
- **ルール**: 修正の正否を本当に分けるのが実行時挙動（PowerShell ランタイム等）なら、証明はその経路（統合テスト）に置く。「ユニットが green」を修正済みの根拠として報告しない。判別力テストは「バグ版なら False / 修正版だけ True」になる入力を用意する（例: 平文鍵行を残すと壊れたスキャナでも True になるので、敢えて option 行のみにする）

### runRemotePowerShell の出力で**ファイル内容を Go 側に往復させない**
- 統合テストで authorized_keys を base64 退避→Go で保持→復元しようとしたら、`runRemotePowerShell` の出力に CLIXML 初期化ノイズ（`Preparing modules for first use.`）が混ざり、退避 base64 が汚染されて `FromBase64String` が落ち、復元失敗で**実ホストの authorized_keys が注入した option 行のまま残った**
- **ルール**: リモートのファイル内容を退避・復元する処理は、データを Go 側へ吸い上げず**remote PowerShell 内で完結**させる（`Copy-Item`/`Move-Item` で `.bak` 兄弟ファイルに退避→復元）。CLIXML 混入の影響を受けるのは「出力をデータとして取り込む」場面なので、検証は `strings.Contains` で済む一方、データ往復は別経路にする

### 実ホストを破壊する統合テストは復元を堅牢にし、自己修復不能性も想定する
- 上記の復元失敗で残った option 行は、修正後の重複判定が blob を検知して**スキップするため、ただ再デプロイしても平文鍵が復活しない**（先に削除が必要）。「とりあえず再実行」では直らない状態に陥った
- **ルール**: 実ホスト状態を書き換える統合テストは (1) `defer` で必ず復元し、(2) 復元失敗は `t.Fatalf` でなく `t.Errorf` にして他の cleanup を妨げず、(3) 復元手順自体が壊れにくい方式（remote 内完結）を採る。破壊系テストを足すときは「復元が失敗したらホストはどう壊れ、どう戻すか」まで設計に含める

### known_hosts の安全な書き換えは flock でなく temp+rename
- truncate+write は部分書き込みで known_hosts を破損し得るが、flock 導入は新依存／build-tag のプラットフォーム別コードを招き、非ロックの書き手（実 `ssh`）も防げず過剰。破損経路は truncate のみで、TOFU 追記は既に `O_APPEND` で原子的
- **ルール**: 単一ファイルの破損防止は、まず**同一ディレクトリの temp に書いて `os.Rename`**（OpenSSH 自身の known_hosts 更新と同方式）で足りないか検討する。読み手は常に旧 or 新の完全なファイルだけを見る。残る同時 yes の lost-update は次回 TOFU で自己修復する良性として受容してよい。temp は必ず宛先と同ディレクトリに作る（別 FS だと rename が非原子）

## GoReleaser 採用（配布基盤）(2026-06-20)

### GoReleaser 設定はタグを打つ前にローカルで検証する
- `.goreleaser.yaml` の不備はタグ（`v*`）push でしか発火せず、失敗すると「実タグ上に半端なリリース」が残る高コストな失敗モードになる。`formats:`（複数形）か `format:`（単数）かといったスキーマ差はバージョン依存で、記憶で断定すると壊れる（v2.16 では `formats:` が正、`goreleaser check` が判定してくれた）
- **ルール**: GoReleaser 導入・変更時はマージ前に必ずローカル検証する。(1) **CI と同じメジャー版を入れる**（`go install github.com/goreleaser/goreleaser/v2@latest`。無印パスは v1 を引く恐れ）、(2) `goreleaser check` で構文・スキーマ、(3) `goreleaser release --snapshot --clean` + `ls dist/` で**実際にアーカイブ・checksums が生成されるか**まで確認、(4) 生成バイナリの `--version` で ldflags 注入を確認。タグはこのゲートを通してから打つ

### デュアルリモートの GoReleaser は「canonical 一本化」で複雑さを避ける
- GoReleaser の1実行は1ホスト（`release.github` 等）にしか公開できない。GitHub/GitLab 両方にアーカイブを出すには host 判定・トークン・設定分岐が要り複雑化する
- **ルール**: 配布の正本を片方（GitHub）に寄せ、もう片方の CI は据え置く。生じる成果物の非対称（GitHub=アーカイブ / GitLab=生バイナリ）は許容しつつ、PR 説明に「意図的な非対称」と**明記**して後年の誤読を防ぐ。既存挙動の保持（リリースノートは `CHANGELOG.md` から `--release-notes`、バージョンは `-X main.version={{ .Tag }}`）も確認する

### 配布チャネルは段階導入し、土台と tap/bucket を分ける
- 「配布を考えて」と Homebrew/Scoop まで一気に入れると、tap/bucket リポジトリ作成・トークン・README 導線更新が absorb され、スコープが膨らむ
- **ルール**: まず archives + checksums の土台だけを入れ、Homebrew tap / Scoop bucket は別段階に切る。ユーザーが明示的に後回しにした配布チャネルを `.goreleaser.yaml` に先回りで足さない

## PowerShellリモート実行の修正 (2026-03-09)

### Windows SSH経由のPowerShellコマンドは-EncodedCommandを使う
- Windows OpenSSHのデフォルトシェルがPowerShellの場合、`powershell -Command "$var = ..."` で送信すると外側のPowerShellが `$var` を変数展開してしまい、コマンドが壊れる。セミコロン区切りの複合文も正しくパースされない
- **ルール**: SSH経由でPowerShellスクリプトを実行する際は、スクリプトをUTF-16LEエンコード→Base64化し、`powershell -NoProfile -EncodedCommand <base64>` で実行する。`-Command` に直接文字列を渡さない

### シェルのネスト問題を意識する
- `runRemoteCommand` で送信するコマンドは、リモートのログインシェルによって一度解釈される。Windows OpenSSHではログインシェルがPowerShellの場合があり、`powershell -Command "..."` はPowerShell→PowerShellの二重解釈になる
- **ルール**: リモートコマンド実行時は「ログインシェルが何か」を意識し、変数展開・クォート・特殊文字の二重解釈が起きないエンコード手法を使う

### Select-Stringの-SimpleMatchと[regex]::Escape()を併用しない
- `Select-String -SimpleMatch -Pattern ([regex]::Escape($pubKey))` で重複チェックしたところ、`[regex]::Escape` が `-` を `\-` に変換し、`-SimpleMatch` がそれをリテラル `\-` として検索するため一致しなかった。結果、鍵が何度も重複登録された
- **ルール**: `-SimpleMatch` はリテラル検索なのでエスケープ不要。`$pubKey` をそのまま渡す。正規表現モードを使うなら `-SimpleMatch` を外して `[regex]::Escape()` を使う。両方同時に使わない

### PowerShellのCLIXML出力がstdoutに混入する
- `-EncodedCommand` 経由でもPowerShellのモジュール初期化時にCLIXMLプログレスメッセージ（`#< CLIXML`）がstdoutに出力される。出力の完全一致比較が失敗する原因になる
- **ルール**: リモートPowerShellの出力を検証する際は、完全一致ではなく `strings.Contains` で判定する。または `$ProgressPreference = 'SilentlyContinue'` をスクリプト先頭に追加してプログレス出力を抑制する

## Admin判定のCLIXML問題 (2026-03-09)

### CLIXML混入ルールはすべての出力判定に一貫して適用する
- テストの出力比較は `strings.Contains` に修正済みだったが、`useAdminKeyFile` 内の `IsInRole` / `sshd_config` 判定は `strings.TrimSpace(output) == "True"` のままだった。結果、Adminユーザーが一般ユーザーと誤判定された
- **ルール**: PowerShellの出力を判定するコードを書く・修正する際は、プロジェクト内の全箇所を検索し、同じパターンの出力比較が残っていないか確認する。1箇所直したら他も直す

### 単一値を取得する場合も CLIXML 混入を前提に「行スキャン」で抽出する (Issue #4, 2026-06-21)
- `Write-Output $env:SSH_CONNECTION` のように単一値を取得しても、出力には `#< CLIXML` ヘッダや末尾の `<Objs>` プログレス XML が混入する（実機 Windows OpenSSH で確認: `"#< CLIXML\r\n127.0.0.1 48542 127.0.0.1 22\r\n<Objs ...></Objs>"`）。これを `strings.TrimSpace` + `strings.Fields` で丸ごとトークン化するとフィールド数が4を超えて常にフォールバックに落ち、修正が silent no-op になっていた
- ユニットテスト（クリーンな値を渡す）では気付けず、実機プローブで初めて発覚した
- **ルール**: リモート PowerShell の出力から値を取り出すときは出力全体を1値として扱わない。`effectiveAdminKeysFromSshdT` と同様に行ごとに走査し、期待する形状（例: SSH_CONNECTION の「4フィールド = IP/port/IP/port」）に一致する行だけを抽出する。`strings.Contains` での有無判定だけでなくトークン抽出にも CLIXML 耐性を持たせる。ユニットテストには実機出力を写した CLIXML 混入ケースを必ず1つ含める

## Windows OpenSSH ACL準拠 (2026-03-10)

### ACLはディレクトリとファイルの両方に設定する
- Windows OpenSSHは `.ssh` ディレクトリと `authorized_keys` ファイルの両方に正しいACLを要求する。ファイルのみに `icacls /inheritance:r` を適用しても、親ディレクトリのACLが不正だと認証に失敗する
- **ルール**: Windows OpenSSHの鍵配置時は、親ディレクトリ（`$sshDir`）と鍵ファイル（`$keyFile`）の両方に `icacls /inheritance:r` + ACE付与を行う

### ACEはisAdminに関わらず統一する
- 以前はAdmin時に `SYSTEM:(F)` + `Administrators:(F)` のみ、一般ユーザー時に `SYSTEM:(F)` + `${env:USERNAME}:(F)` のみを付与していた。しかしAdminユーザーでもユーザー個別のACEが必要で、一般ユーザーでもAdministratorsグループのACEが必要
- **ルール**: ACEは常に `SYSTEM:(F)` / `Administrators:(F)` / `${env:USERNAME}:(F)` の3つを付与する。isAdminで分岐しない

### icacls等の外部コマンドは成否を検証する
- icaclsの実行結果を検証していなかったため、ACL設定が失敗してもサイレントに成功扱いになっていた
- **ルール**: PowerShellスクリプト内で外部コマンド（icacls等）を実行した後は `$LASTEXITCODE` をチェックし、失敗時はマーカー文字列を出力してGo側でハンドリングする

## Go SSH クライアントと known_hosts の互換性 (2026-03-10)

### Go の SSH クライアントは HostKeyAlgorithms を known_hosts に合わせる
- Go の `x/crypto/ssh` は known_hosts に登録済みのアルゴリズムを無視して任意のアルゴリズムでネゴシエーションする。known_hosts に `ssh-ed25519` しかないのに `ecdsa-sha2-nistp384` でネゴシエーションすると「ホスト鍵が変更された」と誤検知する
- OpenSSH は known_hosts のアルゴリズムだけをネゴシエーション対象にする
- **ルール**: Go で SSH 接続する際は known_hosts をパースして `config.HostKeyAlgorithms` を制限する。ただし鍵ローテーション時にハンドシェイクが失敗するため、制限を外してリトライするフォールバックも必要

### known_hosts の自前パースではハッシュ形式を考慮する
- `knownhosts.New()` のコールバックはハッシュ化エントリ（`|1|<salt>|<hash>`）を内部で処理するが、マッチングロジックは private で外部利用不可
- 自前で known_hosts をパースする場合、plain-text マッチング（`h == addr`）だけではハッシュ形式に対応できない
- **ルール**: known_hosts を自前パースする場合は `|1|` プレフィックスを検出し、HMAC-SHA1(salt, addr) で比較するロジックを実装する

### マルチエイリアス行の書き換えはフィールド再構成で行う
- `host,ip ssh-ed25519 AAAA...` のような行から特定ホストだけ除去する際、`strings.Replace` で行内テキスト置換すると Base64 部分に偶然一致するリスクがある
- **ルール**: known_hosts の行を書き換える際は `fields` に分割してから `fields[0]` を再構成し、`strings.Join(fields, " ")` で行を組み立てる

### ハッシュ形式の判定ロジックは全コードパスで統一する
- TOFU（初回接続）パスでは「ファイル内にハッシュエントリがあればハッシュ化」、鍵更新パスでは「置換対象がハッシュならハッシュ化」と判定基準がズレていた。Gemini レビューで発見
- **ルール**: known_hosts へのエントリ追加時、ハッシュ形式の判定基準は「ファイル内に任意のハッシュエントリが存在するか」で統一する。コードパスごとに異なる判定を入れない

## デフォルト公開鍵の探索強化 (2026-03-10)

### 関数を削除する前に全 build tag のビルドを確認する
- `defaultPubKeyPath()` を削除したが、`integration_test.go`（`//go:build integration`）がまだ参照しており、`go test -tags=integration ./...` がコンパイルエラーになった。通常の `go test ./...` では build tag 付きファイルがビルドされないため見逃した。Codex レビューで発見
- **ルール**: 関数を削除・リネームする際は `go build -tags=integration ./...` など全 build tag でビルドを確認する。`go test ./...` だけでは不十分

### ssh-add -L の出力パースでは鍵タイプのプレフィックスで判定する
- `ssh-add -L` は鍵がない場合 `The agent has no identities.` を返す。`len(fields) >= 2` だけでは誤って有効な鍵と判定してしまう。また FIDO/U2F キーは `sk-ssh-ed25519`, `sk-ecdsa-sha2-nistp256` で始まるため `ssh-` と `ecdsa-` だけでは不十分
- **ルール**: ssh 公開鍵の判定は鍵タイプ文字列のプレフィックス（`ssh-`, `ecdsa-`, `sk-ssh-`, `sk-ecdsa-`）で行う。フィールド数だけで判定しない

## 公開鍵入力の厳格化と SSH 再試行の絞り込み (2026-04-29)

### 公開鍵検証は ssh.ParseAuthorizedKey で行う
- 旧 `readPubKey` は `len(strings.Fields(key)) >= 2` のみで検証しており、複数行ファイルや base64 が壊れた `.pub` をそのまま `authorized_keys` に追記してしまう。鍵が壊れると SSH ログイン不能になる
- **ルール**: ローカルファイル・ssh-agent 出力など外部由来の公開鍵を扱う際は `golang.org/x/crypto/ssh.ParseAuthorizedKey` で必ず検証する。フィールド数チェックや自前 base64 検証で済ませない

### .pub ファイルは「非空行 1 行」を強制する
- `.pub` ファイルに複数鍵が並んでいたり、コピペ事故で別鍵が連結されていても、旧実装は無音で先頭部分だけ取り出して使ってしまう。意図しない鍵が配備される温床になる
- **ルール**: `.pub` ファイルから鍵を読み込む際は、空白除去後の非空行を数え、0 行 → 空エラー、2 行以上 → reject エラー、1 行 → `ssh.ParseAuthorizedKey` で検証、の 3 段階を必ず通す。複数鍵を黙殺せず明示拒否する

### 検証ヘルパーは入力経路をまたいで共有する
- ファイル読込（`readPubKey`）と ssh-agent 取得（`keyFromAgent`）で別々の検証パスがあると、片方だけ厳密化しても agent 経路で壊れた鍵が抜ける
- **ルール**: 同じ意味の検証を複数の入力経路で行うときは `validatePubKeyLine` のような共通ヘルパーに集約し、すべての経路から呼ぶ。経路ごとに検証を書き分けない

### TrimRight ではなく TrimSpace で正規化する
- `validatePubKeyLine` を最初 `strings.TrimRight(line, " \t\r\n")` で実装したところ、行頭スペース付き入力（`"  ssh-ed25519 ..."`）の先頭スペースが残り、`authorized_keys` に書き込まれて PowerShell の `Select-String -SimpleMatch` 重複チェックが破綻する潜在回帰になった。自己レビューで発見
- **ルール**: 公開鍵 1 行の正規化は `strings.TrimSpace` を使い、前後両方の空白を除去する。末尾だけ trim する関数を選ばない

### x/crypto/ssh のエラーは sentinel ではなく文字列で判定する
- `golang.org/x/crypto/ssh` は鍵アルゴリズム交渉失敗・認証失敗時に sentinel error を公開しておらず、`fmt.Errorf` 由来の文字列でしか区別できない。`errors.Is` / `errors.As` は使えない
- **ルール**: x/crypto/ssh のエラー分類が必要なときは `strings.ToLower(err.Error())` 後にキーワード（`"no common algorithm"`, `"unable to authenticate"` 等）を含むかで判定する。アップストリーム文言変更で破綻し得るためテストでカバーし、フォールバック挙動は保守的に「再試行しない」側に倒す

### SSH 再試行は失敗種別を絞り込む
- 旧 `dialSSH` は `HostKeyAlgorithms` 制限有時の任意の失敗で制限を外して再試行していた。認証失敗でもパスワードを再送するため、サーバー側ロックアウトと監査ログ汚染のリスクがあった
- **ルール**: SSH 再試行は「成功する見込みのある失敗」だけに絞る。`shouldRetryWithoutHostKeyAlgorithms(err)` のように判定をヘルパー関数に切り出してユニットテストで網羅する。`unable to authenticate` を含むエラーでは絶対に再試行しない

### Go ユニットテストで実鍵を使うときは固定値を const 化する
- `ssh.ParseAuthorizedKey` を通すには実 base64 で構成された正規の公開鍵が必要。テストごとに `ssh-keygen` 生成すると再現性がなく CI で揺れる
- **ルール**: フォーマット検証を伴う Go テストでは正規データを `const` で固定化し、複数テストで共有する。生成スクリプトに依存させない

## bot レビューコメント対応 (2026-05-30)

### bot 提案の「エッジケース改善」は実装前に検証可能性を確認する
- codex から sshd -T -C の `addr=127.0.0.1` 固定を実クライアントアドレスに変えるよう提案された。`Match Address` ルールが存在する環境では正しいが、(a) 実機テスト環境がloopback接続のため実シナリオを検証不可、(b) 実装に `SSH_CONNECTION` の populated 有無と `sshd -T -C` の host 省略可否の事前検証が必要、(c) `buildDeployScript` は2固定パスにしか書き込まないため改善インパクトが限定的、という3点が重なった
- **ルール**: bot 提案の改善を採用する前に「テスト環境でエンドツーエンド検証できるか」を確認する。できない場合は実装前提条件をまとめて follow-up Issue 化し、コード変更なしでスキップする

### `sshd -T -C` でアドレスを修正するとき addr と host は一貫させる
- `addr` だけ実クライアント値にして `host=localhost` を残すと、`Match Host localhost` ルールが意図せず発火し別の誤判定を引き起こす（正しい `addr` で接続中なのに `localhost` 向け設定が適用される）
- **ルール**: `sshd -T -C` のコンテキストを修正するときは `addr`/`host`/`laddr`/`lport` を同一ソース（例: `$env:SSH_CONNECTION`）から統一して派生させる。片方だけ変えない。env 未設定時は現状の `localhost`/`127.0.0.1` にフォールバック

## CLI help 改善 (2026-06-04)

### Go `flag` パッケージで `-h` ショートハンドを使うには明示的に定義する
- `flag.Bool("help", ...)` を定義すると `flag` は `-help` を処理するが `-h` は未定義扱いのまま残る。そのため `-h` を渡すと `flag: help requested` で stderr + exit 2 になる。Gemini レビューで発見
- **ルール**: `-h` も有効にする場合は `flag.BoolVar(showHelp, "h", false, "print help")` で同じポインタに紐付ける。別変数を用意して `||` で判定するより簡潔でバグが少ない

### `flag.PrintDefaults()` は `<value-name>` を出せないため help に使わない
- `flag.PrintDefaults()` は `-i string` / `-p int` のように Go の型名を出力するだけで、`-i <path>` のような意味のある value 名を表示できない。エージェント向け help として情報が不足する
- **ルール**: エージェントが読める help を作る場合は `flag.PrintDefaults()` を廃止して手書きの `const usageText` に一本化する。`flag.Usage` と明示 `--help` フラグの両方から同じ定数を参照することで二重管理を避ける

### PowerShell の新規セッションでは `$LASTEXITCODE` は `$null`（`0` ではない）
- `runRemotePowerShell` は毎回独立したセッションを開く。そこでは `$LASTEXITCODE` は `$null` から始まり、PowerShell では `$null -eq 0` が false になる。「前のコマンドが成功のまま残った `$LASTEXITCODE` が 0 だから誤動作」というシナリオは発火しない
- **ルール**: リモート PowerShell スクリプトの `$LASTEXITCODE` 依存ロジックを評価するときは、セッションが新規かどうかを確認する。新規セッションでは `$LASTEXITCODE` は `$null` なので「前コマンドの残り値」問題は起きない。`$ErrorActionPreference = 'Stop'` の追加は defense-in-depth であり、この前提を理解した上で採用する

## 依存脆弱性対応とリリース (2026-06-04)

### govulncheck は PR 前・リリース前に必ず実行する
- `golang.org/x/crypto@v0.48.0` に到達可能な脆弱性が 7 件含まれており、knownhosts の `@revoked` バイパス（GO-2026-5021）など本ツールの中核機能に直撃するものもあった。通常の `go test` / `go vet` では検出できない
- **ルール**: セキュリティ修正・依存更新・リリース前に `govulncheck ./...` を実行する。exit 0（到達可能な脆弱性 0 件）を確認してからタグを打つ

### x/crypto を上げると x/sys / x/term も連動して上がる
- `go get golang.org/x/crypto@latest` 単体では `go.sum` の他モジュールが古い状態になる場合がある。`go mod tidy` を続けて実行することで x/sys・x/term が正しいバージョンに揃う
- **ルール**: `go get <module>@latest && go mod tidy` をセットで実行する。`go get` だけで終わらない

### GitHub Actions のアクションバージョンは Node.js ランタイムに依存する
- `actions/checkout@v4` / `actions/setup-go@v5` は Node.js 20 ベースで動作し、2026-06-16 以降 Node.js 24 が強制されると動作しなくなる警告が出た。メジャーバージョン（v5→v6）で Node.js バージョンが切り替わる
- **ルール**: GitHub Actions ワークフローを触った際に deprecation 警告があれば、同じタイミングでアクションのメジャーバージョンも上げる。`gh api repos/actions/<name>/releases/latest --jq .tag_name` で最新バージョンを確認できる

---

## 設計判断ログ（旧 implementation-notes.md より統合 / 2026-07-26）

実装中に下した判断と、その理由（採用しなかった代替案を含む）。以降の節は旧 `implementation-notes.md` の内容をそのまま移設したもの。

### Issue #4: sshd -T -C の client address を SSH_CONNECTION から導出 (2026-06-21)

#### パースを PowerShell ではなく Go 側に置いた
- 候補: (A) PowerShell ネイティブで `$env:SSH_CONNECTION` を分解してスペック生成（1ラウンドトリップ）、(B) SSH_CONNECTION を取得して Go でスペック生成（ラウンドトリップ追加）。
- (B) を採用。Issue が「パースロジックのユニットテスト」を明示要求しており、Match ルールは非 loopback ホストが必要で e2e 検証不能。Go の純粋関数なら CI で検証できる。ラウンドトリップ1回の追加コストは許容。

#### host も addr と同じ実 client IP に設定した（省略しない）
- Issue 制約「real addr と fake host=localhost を混ぜるな」「古い sshd は user/host/addr 必須」の両方を満たす。
- host を実 IP で供給することで sshd バージョン依存（host 必須要件）を回避。`Match Host <exact-ip>` 誤発火リスクは実質ゼロ（IP には通常 `Match Address` を使う）。
- `laddr`/`lport` も SSH_CONNECTION の server 側から導出し、Match LocalAddress/LocalPort にも対応。

#### 実機検証で CLIXML 汚染を発見し、行スキャン方式へ修正（当初実装のバグ）
- 当初は `strings.TrimSpace(connOut)` を `strings.Fields` で分解していたが、実機プローブで `Write-Output $env:SSH_CONNECTION` の出力に CLIXML（`#< CLIXML` ヘッダ + `<Objs>` XML）が混入することが判明。フィールド数が4超になり常にフォールバック＝ silent no-op だった。
- `parseSSHConnectionSpec`（単一値の検証・スペック生成）と `sshdMatchSpecSuffixFromOutput`（出力を行スキャンして一致行を抽出）に分割。`effectiveAdminKeysFromSshdT` と同じ行スキャン方針に揃えた。詳細は LESSONS.md。

#### 実機検証で確認できたこと / できなかったこと
- 確認済み（loopback 実機 127.0.0.1）: SSH_CONNECTION は EncodedCommand セッションで populate される / CLIXML 混入下でも実スペックを抽出できる / 実機 sshd が `laddr`/`lport` 込みスペックを exit 0 で受理する（フォールバックに落ちない）。
- 未確認（loopback では不可能）: `Match Address`/`Match Host` ルール下での誤判定の実際の解消。loopback クライアントでは新スペックの `addr=127.0.0.1` が旧固定値と機能的に同一のため、本来のバグシナリオは exercise されない。修正は correct-by-construction。非 loopback クライアントでの検証は今後の課題。

---

## 2026-09-06: 作業クローンの remote が GitLab 単一に退化しており、GitHub master が 3 コミット先行していた

- 却下した案: (A) remote 構成をそのままにし、GitLab を指す `origin` に対して依存更新のブランチを push する。(B) GitHub remote を追加するだけに留め、master の fast-forward と GitLab への push は保留する。
- 決め手: `git remote -v` の出力が `origin git@gitlab.com:kwrkb/ssh-pushkey.git` の 1 件のみで、GitHub remote が存在しなかった。`gh api` で取得した GitHub の master は `6a567fb`、ローカルと `gitlab/master` は `8b91f5f`（乖離ではなく fast-forward 可能）。先行分 3 件には `574daf5 fix: write the Scoop manifest into bucket/` が含まれ、これは Scoop manifest の出力先修正。PLAN.md は GitHub Releases を配布の正本、Scoop manifest はそこから GoReleaser が生成すると定めているため、(A) のまま `v*` タグを push すると GitLab の release ジョブだけが走り、正本のリリースと bucket 更新が沈黙して欠落する。(B) では GitLab が 3 コミット遅れたままになり、次回 master push で非 fast-forward reject を招く。よって `origin` を `gitlab` にリネーム → `origin`=GitHub を追加 → master を `6a567fb` へ fast-forward → GitLab にも push、で 3 者を揃えた。CI・GoReleaser・Makefile は `origin` を参照していないことを grep で確認済み（参照は `.claude/CLAUDE.md` の記述のみ）。
- 覆す条件: 配布の正本が GitHub Releases でなくなる、または Scoop bucket の manifest 生成が GitHub リリースに依存しなくなった場合。その時は remote の主従を再定義してよい。

---

## 2026-09-18: known_hosts のパターン照合を大文字小文字非依存にする際、畳む場所を 1 関数に閉じた

- 却下した案: (A) パターン照合を呼ぶ側（カンマ区切りを分解する関数）で `addr` をまとめて lowercase してから各パターンに渡す。(B) 接続先ホスト名を CLI/config 解決の時点で lowercase し、以降すべて正規化済みとして扱う（OpenSSH クライアント本体と同じ方針）。(C) 照合を広げるついでに、鍵変更時の**削除**経路の完全一致比較も同様に畳んで左右対称にする。
- 決め手: (A) は同じ `addr` がハッシュ化エントリの HMAC 照合にも渡っており、HMAC は入力バイトに厳密なので、呼び出し側で正規化すると混合ケースのホストでハッシュ行が一切引けなくなる（実際、畳まないことを固定する回帰テストを追加した）。(B) と (C) を退けた根拠は同じで、下回りのホスト鍵検証ライブラリのソースに大文字小文字を畳む処理が 1 箇所も無く、アドレス正規化関数も lowercase しないことを確認したこと。削除経路が走るのはそのライブラリのコールバックが「鍵が変わった」と判定した後だけなので、こちら側だけ照合を広げると、ライブラリが一致させていない行まで削除対象に入る。読み取り専用の照合を上流仕様（パターンもホスト名も lowercase してから比較）に合わせるのは安全だが、破壊的操作の範囲は下回りが一致させた範囲を超えてはいけない。
- 覆す条件: 下回りのライブラリ自身が大文字小文字を畳むようになった場合、または接続先ホスト名を入口で正規化する方針に切り替えた場合。その時は削除経路とハッシュ照合の前提を洗い直す。

## 2026-09-18: シェルの自己申告は「行頭一致」だけでは足りず、絶対パスの basename も見る必要があった

- 却下した案: (A) 以前に削除した「コマンド名 + not found」という固定文字列を部分一致の判定断片として復活させる。(B) シェル名の部分一致を出力全体に戻す。
- 決め手: 一部の軽量シェルは絶対パスで名乗り（`<絶対パス>: <行番号>: <コマンド>: not found`）、この形は「コマンドが無い」ことを示す既存のメッセージ断片のどれにも一致せず、行頭もシェル名では始まらないため素通りしていた。素通りすると「対象 OS が違う」と報告せずに配置処理へ進む。(B) は直前のコミットで直したばかりの誤検知（無関係な語が `sh:` を部分文字列として含むだけで発火する）をそのまま戻すので不可。(A) は 1 つのシェルにしか効かず、他の絶対パス形を次に踏む。行頭が `/` のときにかぎり最初のコロンまでを basename に落として既存リストと突き合わせる形にすると、誤検知耐性（`/` 始まりでない行は従来どおり行頭一致のみ）を保ったまま全シェルに効いた。
- 覆す条件: 判定対象の出力に `/` で始まりコロンを含む正常行が現れるようになった場合。その時は basename 照合の発火条件を狭める。

## 2026-10-18: `go` 行を Termux の現行版まで上げ、`toolchain` 行による分離をやめた

- 却下した案: (A) 2026-08-15 の判断どおり `go 1.26.0` を据え置き、`toolchain` 行だけを go1.26.9 へ上げる。(B) `go` 行を 1.27.0 に上げ、`toolchain go1.27.2` を併記して最小要求に余裕を残す。
- 決め手: 2026-08-15 の据え置きは Termux が toolchain を自動取得できないことだけが理由だった。今回 termux-packages の `packages/golang/build.sh` を確認すると `TERMUX_PKG_VERSION="3:1.27.2"`（2026-10-14 更新）で、Termux が配布している版自体が最新パッチに追いついており、据え置く理由が無くなった。(A) では `toolchain` 行が `go install` 利用者に効かないため、彼らは手元の古い Go（1.26.6 を含む）の未修正 stdlib でビルドし続ける。(B) も 1.27.0/1.27.1 でのビルドを許してしまう。`go 1.27.2` にすると古い Go は自動取得するか版エラーで止まるかのどちらかになり、未修正 stdlib のバイナリが出来なくなる。`go get go@1.27.2` が冗長になった `toolchain` 行を自動で削除した。公式 golang イメージは `GOTOOLCHAIN=local` なので、GitLab CI の `golang:1.26` も同時に `golang:1.27` へ上げる必要があった。
- 覆す条件: Termux の `golang` パッケージが Go の最新パッチより遅れるようになった場合。その時は `go` 行を Termux の版に合わせて止め、差分の stdlib 修正は `toolchain` 行で追う（2026-08-15 の方式に戻す）。

## 2026-10-18: ローカルの Go が `toolchain` 行より新しいと、素の `govulncheck` はリリース版の stdlib 脆弱性を報告しない

- 却下した案: 前回同様、ローカルで素の `govulncheck ./...` を実行して「到達可能 0 件・stdlib 指摘なし」をもってリリース版も問題なしとみなす。
- 決め手: ローカルの `/usr/local/go` が go1.27.2、`go.mod` が `toolchain go1.26.6` の状態で素の `govulncheck` は stdlib の指摘を 1 件も出さなかったが、`GOTOOLCHAIN=go1.26.6 govulncheck -show verbose ./...` では stdlib@go1.26.6 に対する 12 件（Module / Package Results、いずれも到達不能）が出た。`GOTOOLCHAIN=auto` は `toolchain` 行より新しいローカル版をそのまま使うため、スキャン対象の stdlib が CI・GoReleaser が実際に使う版とずれる。検証時は `GOTOOLCHAIN=<toolchain 行の版>` を付けて `make check` と `govulncheck` を回すと一致する。
- 覆す条件: `toolchain` 行を使わず `go` 行とローカル版が一致する構成が続く場合（今回の変更後はこの状態）。`toolchain` 行を再び導入したら、この手順を再び適用する。

## 2026-10-31: IPv6 対応で接続先の角括弧（`user@[::1]`）を外してから組み立てる

- 却下した案: (A) `host:port` の組み立てを `net.JoinHostPort` に置き換えるだけにする。(B) 括弧付きの入力をエラーにして、括弧なしの `user@::1` だけを受け付ける。
- 決め手: 修正前の `fmt.Sprintf("%s:%d")` では、括弧なしの `::1` は `::1:22` になり接続前に失敗する一方、括弧付きの `[::1]` は偶然 `[::1]:22` になって接続できていた。(A) は `JoinHostPort` が括弧を付け足すため `[[::1]]:22` となり、偶然動いていた入力を壊す。(B) も同じ入力を新たに拒否することになる。括弧は接続先を決めた後（CLI の alias と ssh_config の `HostName` の両方）で外し、接続先・known_hosts 照合・表示はすべて同じ組み立て関数を通すと、両方の書き方が同じ `[::1]:22`（known_hosts 上は port 22 なら `::1`、それ以外なら `[::1]:<port>`）に揃った。ssh_config の `Host` 照合には括弧を外す前の入力をそのまま使う。
- 覆す条件: ssh_config の `Host` パターンを括弧なしの IPv6 で書く利用者が括弧付きで指定し、alias が一致しないという報告が来た場合。その時は照合前にも括弧を外すかを決め直す。

## 2026-10-31: 鍵が既にあっても ACL を毎回設定し直す（確認してから直す方式は採らない）

- 却下した案: (A) 鍵がある場合は従来どおり ACL に触れずに終了する。(B) `Get-Acl` で保護フラグと SID の集合を確かめ、ずれていたときだけ `icacls` を実行し、修復したことを新しいマーカーで返す。
- 決め手: (A) では、追記後に `icacls` が失敗した状態から抜け出せない。実機でディレクトリと鍵ファイルの継承を再有効化してから再実行すると、修正前は「既に存在」で正常終了し、保護フラグは外れたまま、継承 ACE は 3 件残った。(B) は「正しい ACL」の定義（余分な明示 ACE を許すか、権限をどう比べるか）と比較用の PowerShell が必要になり、`Get-Acl` の失敗という新しい失敗の種類も増える。`icacls /inheritance:r /grant` は何度実行しても結果が同じなので、追記だけを重複判定で飛ばして ACL 設定は毎回通すと、変更はスクリプトの順番の入れ替えで済み、同じ再現手順で修復できた。結果マーカーは ACL 設定の成功後に出すので、Go 側の解析は変えずに済んだ。
- 覆す条件: 明示的に追加された余分な ACE（作成者トークン既定の LogonSessionId の読み取り ACE など。実機でもバックアップから戻したファイルに残っていた）まで取り除く必要が出た場合、または毎回 ACL を書き換えること自体が問題になった場合。その時は (B) に削除処理を加えて設計し直す。

## 2026-10-31: integration テストのコンパイル検査は `go test -run '^$'` で行い、実機テストには `-count=1` を付ける

- 却下した案: (A) コンパイル検査を従来どおり `go build -tags=integration ./...` で行う。(B) 実機テストの実行コマンドはキャッシュ制御を付けずに据え置く。
- 決め手: integration テストのファイルに未定義シンボルを参照する行を一時的に足すと、(A) は成功し、`go test -tags=integration -run '^$' ./...` は未定義シンボルで失敗した。`go build` はテストファイルをコンパイル対象にしないため、`make check` と CI はテストコードの崩れを検知できていなかった。`-run '^$'` はテストを 1 件も実行しないので、実機には接続しない。(B) については、env ファイル経由で同じ認証情報を渡して 2 回目を実行すると `ok ... (cached)` が返り、実機に接続しないまま PASS と表示された。テスト結果のキャッシュは実機の状態の変化を入力として扱わない。
- 覆す条件: integration テストに、起動時に接続する `TestMain` などのパッケージ初期化処理を足した場合。`-run '^$'` でも初期化処理は動くので、コンパイル検査の方法を見直す。


## 2026-11-11: known_hosts の `ssh-rsa` は署名方式 3 つへ展開し、`ssh-rsa` 自体も残す

- 却下した案: (A) `ssh-rsa` を `rsa-sha2-512` / `rsa-sha2-256` だけに置き換える（SHA-1 を交渉候補から外す）。(B) 交渉に失敗したら制限を外して再試行する既存の動きに任せる。
- 決め手: RSA SHA-2 署名だけを出し ECDSA も持つ loopback サーバ（`ssh.NewSignerWithAlgorithms` で RSA signer を SHA-2 に限定）に、known_hosts に RSA だけを登録して `dialSSH` すると、修正前は ECDSA に対する `REMOTE HOST IDENTIFICATION HAS CHANGED` が出て、`no` で接続に失敗した。(B) がまさにこの経路だった。x/crypto v0.58.0 の既定一覧（`defaultHostKeyAlgos`）は `rsa-sha2-256` / `rsa-sha2-512` / `ssh-rsa` をすべて含むので、制限を付けない接続では起きない。`HostKeyAlgorithms` を明示するとその一覧だけが使われるため、known_hosts から作った制限リストだけが SHA-2 を欠いていた。(A) にすると、SHA-1 しか話さない古いサーバでは今まで通っていた接続が「交渉失敗→制限解除→known_hosts に無い種別で鍵変更警告」に変わる。OpenSSH と同じく SHA-2 を優先し `ssh-rsa` を最後に残すと、新旧どちらのサーバでも known_hosts の RSA 鍵で交渉が成立した。本当に RSA 鍵が変わった場合は、変わった RSA 鍵について確認を求め続けることもテストで固定した。
- 覆す条件: x/crypto の既定一覧から `ssh-rsa` が外れた場合（SHA-1 のサーバは既定でも接続できなくなるので、制限リストだけ残す意味が無い）。その時は (A) にする。

## 2026-11-11: authorized_keys の重複判定は OpenSSH と同じ位置だけを比べる（スライド窓をやめた）

- 却下した案: (A) 2026-06-20 のスライド窓を残し、コメント部分だけを除外する。(B) 重複判定をやめ、毎回追記する。
- 決め手: スライド窓は行内のどこにでも一致する。鍵 A の行のコメントに鍵 B の `type base64` を付けると、`ssh.ParseAuthorizedKey` は A を鍵、B をコメントと解釈する一方、スライド窓は B を見つけて「既存」と判定し、B を配置しないまま成功を返した。引用 options（`command="echo <B>"`）の中でも同じことが起きる。(A) は「どこからがコメントか」を決めるためにまず鍵の位置を特定する必要があり、結局 OpenSSH と同じ解析が要る。(B) は重複行が増えるうえ、v1.9.1 の「既存でも ACL を設定し直す」流れと噛み合わない。OpenSSH（`sshkey_advance_past_options`）は「行頭が鍵ならそれ、そうでなければ options を読み飛ばした直後」の 2 か所しか見ないので、同じ 2 か所だけを比べるようにした。行頭に別の鍵がある行で options 扱いの読み飛ばしをしても、続く先頭トークンは base64 になり、`-` を含む鍵種別とは一致しないため誤検知しない。
- 検証の限界: この環境では PowerShell を実行できなかった。ユニットテストでは同じアルゴリズムの Go 版を `ssh.ParseAuthorizedKey` と 13 ケースで突き合わせ、生成スクリプトに対応する行が含まれることを文字列で固定した。2026-06-20 の記録どおり、文字列テストは PowerShell 上の挙動を証明しない。`make itest-all` の `TestIntegration_DuplicateByBlob`（options 付き行の検知）で実機確認が必要。
- 覆す条件: OpenSSH が authorized_keys の options 解析（引用符・エスケープの扱い）を変えた場合。その時は `sshkey_advance_past_options` の実装に合わせ直す。

## 2026-11-11: リリース前だけ govulncheck を自動ゲートにする（PR の CI には入れない）

- 却下した案: (A) PR / master push の CI にも govulncheck を入れる。(B) これまでどおり手動実行と GitLab のスケジュール実行に任せる。
- 決め手: (B) では手動の実行漏れがあっても、到達可能な脆弱性を含むバイナリがそのまま配布される。(A) は脆弱性 DB に新しい登録が入るたびに、無関係な PR が依存更新まで落ち続ける。配布物を出す直前、つまり GitHub の release ワークフローでは GoReleaser の前、GitLab では v* タグの test ステージに置けば、配布だけを確実に止められる。govulncheck は v1.9.0 に固定した（`@latest` だとリリース当日に挙動が変わり得る）。
- 確認できていないこと: この環境からは vuln.go.dev に接続できず、ローカルでも CI 上でも実行結果を見ていない。次のタグで両 CI のログを確認する。なお `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0` をモジュール外の版選択に任せると、ローカルの古い Go（1.26）でビルドされ、`go 1.27` のパッケージを読めずに失敗した。CI は setup-go / `golang:1.27` で go.mod の版を入れてから実行するので該当しないが、ローカルでは `GOTOOLCHAIN=go1.27.3` を付ける。
- 覆す条件: リリース時に govulncheck が繰り返し到達不能な指摘や DB の一時障害で落ちる場合。その時は再試行や `-show` の調整を検討し、ゲート自体は外さない。

## 2026-11-12: 生成 PowerShell の分岐は、生成元から抜き出した片を Windows PowerShell で直接回して確かめる

- 却下した案: (A) 2026-11-11 の重複判定を、Go 版の突き合わせと文字列テスト、`make itest-all` だけで確認済みとする。(B) 誤検知のケースを統合テストに追加して実機で確かめる。
- 決め手: `TestIntegration_DuplicateByBlob` が見るのは options 付き行の「本当の重複」だけで、AUD-001 の本題である「別の鍵のコメントや引用 options に同じ文字列がある行を重複扱いしない」側は通らない。WSL から `powershell.exe`（5.1）を呼べるので、`deploy.go` の raw string から判定部分を抜き出し、Go 側と同じ 13 ケースを一時ファイル越しに `Invoke-Expression` で回したところ、全件一致した。(B) は鍵ファイルを書き換える実機テストを増やすことになり、隔離を扱う AUD-004 より前に入れたくない。なお、抜き出した片は呼び出し側のスコープで動くので、検証用ハーネスのループ変数 `$c` が片の中の `$c = $t[$j]` に上書きされ、最初は 9 件が偽の失敗になった。ハーネス側の変数名は片と衝突しないものにする。
- 覆す条件: 統合テストが隔離された（AUD-004）うえで誤検知ケースを実機テストに入れられた場合。その時は抜き出し検証をやめ、統合テストに一本化する。

## 2026-11-12: 統合テストの authorized_keys 退避はロックと実行ごとの退避名で守り、中断の跡があれば止まる

- 却下した案: (A) 固定名の `.pushkey-test-bak` のまま、既存の退避を消さずに上書きだけやめる。(B) 統合テストを別アカウントや別ホストに隔離する運用ルールだけを決め、コードは変えない。
- 決め手: 旧方式は「既存の退避を削除 → コピー → 復元時に move、退避が無ければ本体を削除」だった。同じ対象に 2 つの実行が重なると、A の退避を B が消して A のテスト状態を退避し直し、A がそれを戻した後、B は退避不在と判断して本体を削除する。(A) だけでは、退避不在から「元々ファイルが無かった」と推測して本体を消す部分が残る。(B) は管理者アカウント同士が `administrators_authorized_keys` を共有するので、アカウントを分けても防げない。`[IO.File]::Open(..., CreateNew)` でロックを作り（既にあれば IOException）、退避名に実行ごとの ID を付け、「元々無い」は目印ファイルで明示し、復元できたときだけ自分のロックを外すようにした。中断で退避やロックが残っていれば、何も変えずに `t.Fatalf` で止め、手で確かめさせる（中断の跡に元の鍵が入っている可能性があるため、自動で消しも戻しもしない）。
- 検証の限界: 生成スクリプトの構造（退避の削除が無い、本体の削除は目印の分岐だけ、復元失敗ではロックを外さない）は通常のユニットテストで固定した。PowerShell 上の動作（`catch [System.IO.IOException]` が .NET メソッドの例外を捕まえるか等）は、この環境では未確認。2 つの実行を重ねる再現と、中断後の再実行は実機での確認が必要。
- 覆す条件: 統合テスト用の使い捨てホスト（またはスナップショットから戻せる VM）が用意され、実機の authorized_keys を退避・復元する必要自体が無くなった場合。その時はロックと退避をやめ、fixture を毎回作り直す。

## 2026-11-13: 統合テストの退避は鍵ファイルを書き換える全テストに掛け、復元は内容の書き戻しで行う

- 却下した案: (A) ロックと退避を、既存の 2 テスト（options 行の重複検知と末尾改行ガード）だけに掛けたままにする。(B) 復元は `Move-Item` で退避ファイルを鍵ファイルに置き換えたままにし、ACL は各テストの後始末で直す。
- 決め手: (A) では `TestIntegration_DeployKey` と `TestIntegration_ReapplyACLOnExistingKey` が、ロックも退避もなしに同じ鍵ファイルへ追記し ACL も崩すため、重なった実行は相手のテストの前提を崩せた。全テストを退避の内側に入れたところ、同じ管理者アカウントで 2 つを同時に走らせると後発がロックで何も変えずに止まり、先発は成功した。(B) の `Copy-Item` → `Move-Item` では、復元後の鍵ファイルが退避ファイルの ACL（親から継承＋作成者既定の ACE）になり、全テストに退避を掛けると、単体で走らせたテストの後に保護された ACL が残らない。既存ファイルへ内容を書き戻すと、Windows PowerShell 5.1 で保護 ACL（継承なし）がそのまま残ることを確かめた。書き戻しは `[IO.File]::Open(..., Truncate)` で行う（`WriteAllBytes` の `FileMode.Create` は Hidden 属性のファイルで失敗する）。テストが鍵ファイルを消していた場合だけ新規作成になる。ACL 修復のように後始末で鍵ファイルに触る defer は、退避より後に登録してロックを持ったまま走らせる（先に登録すると、ロック中で止まった実行が他の実行のファイルを触り、ロック解除後にも走る）。2026-11-12 の記録の「検証の限界」に挙げた点（`catch [System.IO.IOException]` が .NET の例外を捕まえること、2 つの実行の重なり、中断の跡で止まること）も、同じ日に実機と Windows PowerShell 5.1 で確認した。
- 覆す条件: 鍵ファイルの ACL まで元の状態へ正確に戻す必要が出た場合（元の ACL が保護されていないなど）。その時は退避時に SDDL も記録し、復元時に戻す。

## 2026-11-13: 配置先の期待値は env で外から与え、鍵認証だけの再接続を判定から独立した検証にする

- 却下した案: (A) 期待値の env を任意にし、未設定なら照合を Skip する。(B) 期待値を `Administrators` グループ所属から求める。(C) 配置先の検証は鍵ファイルの中身の確認だけで済ませ、鍵での再接続はしない。
- 決め手: 監査の指摘は「判定が True / False のどちらでも通る」ことで、(A) では env を書き忘れた環境が同じ状態のまま緑になる。(B) は `resolveKeyFileTarget` が `sshd -T` を見る理由そのもの（グループ所属だけでは決まらない）を無視する。この環境では管理者アカウントでも `sshd -T` が user 側を返し、グループ所属からの推定と食い違う。(C) は判定と同じ結果から確認するファイルを選ぶので、判定が誤っても通る。変異で確かめると、判定を常に admin にした変異と期待値を逆にした場合は、どちらも鍵ファイルに触る前に照合で止まった。配置先のパスを sshd が読まないファイルに変えた変異は、照合を通ったうえで鍵だけの再接続が `unable to authenticate` で失敗した。鍵はメモリ上で生成して秘密鍵をディスクに書かないので、復元に失敗して公開鍵の行が残っても何も認可しない。配置前に同じ鍵が認証の拒否で弾かれることも確かめ、接続断を拒否と取り違えないようにした。拒否のエラーに試行方法として publickey が含まれることも確かめ、sshd が公開鍵認証を提示しない設定を、配置先の誤りと取り違えないようにした。
- 検証の限界: この環境の sshd は両アカウントに user 側の鍵ファイルを使うため、`administrators_authorized_keys` 側の配置と、Match 設定ごとの期待値の違いは実機で確かめていない。照合は鍵ファイルを読み書きする 6 テストすべてで、配置先を得る共通の関数の中で行う（最初は 2 テストだけに入れたため、残り 4 テストは判定が誤ったまま鍵ファイルを書き換えられた）。判定を常に admin にする変異で両アカウントの統合テストを全部走らせると、6 テストとも鍵ファイルに触る前に照合で止まった。
- 覆す条件: 配置先を変えた sshd 設定を使い捨てホストで用意できるようになった場合。その時は Match 設定ごとの fixture を作り、期待値をホスト設定から自動で決める。

## 2026-11-14: 品質監査の Issue は、再現しなかった項目と確かめられない項目を残したまま閉じる

- 却下した案: (A) 再現を待たずに、`sshd -T` の stderr に警告が出たら失敗として扱う修正（フォールバックするか、明示的に止める）を入れる。(B) 使い捨ての Windows ホストが用意できるまで Issue を開いたままにする。
- 決め手: OpenSSH 10.0p2 for Windows の実機で、管理者アカウントで SSH 接続したセッションから、読み取りだけで確かめた。`Match Group administrators` が有効な同梱のデフォルト設定を `sshd -T -f` で評価すると、終了コード 0、stderr 0 行で、`authorizedkeysfile` は admin 側だった。本番と同じ文面のスクリプトも admin 側を選んだ。稼働中の設定は該当の Match ブロックがコメントアウトされていて、問題の前提そのものが無かった。Issue の完了条件は「非成立なら候補を閉じる」で、事前に書いた判定表でも、警告だけ・終了コード 0 だけでは修正の根拠にしないと決めていた。(A) は観測していない失敗に合わせた分岐になる。(B) で残るのは、この環境では進められない検証（admin 側への配置と鍵ログイン、過去に警告が出た条件の切り分け）とテストコードの整理だけで、再現した不具合は無い。仮に起きても、結果は鍵が user 側に置かれてログインできないことで、配置先は実行時に表示され、既存の鍵を失うことも意図しない相手を認可することもない。開き直す条件はクローズ時のコメントに書いた。
- 検証の限界: 確かめたのは 1 台のホスト、別途入れた 1 つの OpenSSH 版、loopback 接続、ローカルアカウントだけ。Windows 同梱版の OpenSSH サーバーはそのホストに入っておらず、確かめていない。デフォルト設定は `-f` で評価しただけで、その設定で動く sshd が実際に admin 側のファイルで認証するかは見ていない。2026-06-21 に `ga_init, unable to resolve user` が出たのは別のマシンで、OpenSSH の版も終了コードも記録していない。違いはマシン、版、実行した場所（SSH 経由かローカルか）、ユーザー名の形式の 4 つで、どれが原因かは特定していない。同日の「`sshd -T -C user=...` ではグループ解決が効かない」というルールは、無条件ではなく、その時の条件での観測として読む。
- 覆す条件: 管理者アカウントで配置が成功と表示されたのにその鍵でログインできない、という報告があった場合。または、別の OpenSSH 版・ローカルコンソールからの実行・ドメインアカウントや Microsoft アカウントのいずれかで、警告が出たうえで終了コード 0 と誤った `authorizedkeysfile` が返るのを観測した場合。その時は、stderr を捨てて終了コード 0 を成功として扱っている部分を見直す。使い捨てのホストが用意できた場合は、admin 側の配置と鍵ログインを統合テストに加える。

## 2026-11-14: 一般ユーザー側の .ssh だけ、付ける ACE を継承できるものにする

- 却下した案: (A) 管理者側の `C:\ProgramData\ssh` も含めて、ディレクトリに付ける ACE をすべて `(OI)(CI)` にする。(B) `.ssh` の ACL には触らず、鍵ファイルだけに ACL を付ける。
- 決め手: 検証用仮想マシン（Windows 11 Pro、OpenSSH_for_Windows_9.5）で、`.ssh` が無い一般アカウントに修正前のコードで配置すると、隣に置いたファイルの ACE が空になり、持ち主の `ReadAllText` が「Access to the path ... is denied」になった。統合テストの退避用ファイルも同じく空になり、復元が失敗した。修正後は同じ状態から統合テスト 9 件がすべて通り、`.ssh` には SYSTEM・Administrators・本人の `(OI)(CI)(F)` が付き、配置した鍵での認証も通った。(A) は、`C:\ProgramData\ssh` がインストール時から SYSTEM・Administrators・Authenticated Users の `(OI)(CI)` を明示的に持ち、`sshd_config` と `sshd.pid` はそれを `(I)` で継承していた。継承できる ACE にすると、配置した管理者個人の Full がこれらに広がる。管理者側は修正前後とも統合テストが全件通り、`icacls` の結果も修正前と同じだったので、変える理由がない。(B) は、`.ssh` の ACL が正しくないと認証に失敗した過去の記録（Windows OpenSSH の ACL 要件の節）に反する。
- 覆す条件: 一般ユーザー側で、`.ssh` に継承できる ACE があることを理由に sshd が `authorized_keys` を拒む例を観測した場合。または、管理者側で `C:\ProgramData\ssh` が継承できる ACE を持たない環境（手動で ACL を作り直したホストなど）を観測した場合。その時は管理者側の既存ファイルの ACE も消えるので、管理者側の扱いを見直す。

## 2027-01-01: PowerShell のスクリプト本体は標準入力で渡し、コマンドラインには固定長の起動部だけを載せる

- 却下した案: (A) 本体を `-EncodedCommand` に載せたまま、鍵の重複を省くなどしてスクリプトを短くする。(B) 標準入力を EOF まで読む（`ReadToEnd`、`$input`）。(C) 1 行だけ読んで実行し、PowerShell の起動オプションは変えず、末尾の `exit` も付けない。
- 決め手: 既定シェルが `cmd.exe` の仮想マシンで、RSA 3072 と 4096 の配置が `The command line is too long.` で失敗した（上限は 8,191 文字、配置コマンドは 8,938〜9,950 文字）。(A) は、スクリプトが UTF-16 と Base64 で約 2.7 倍になるため、重複を省いても RSA 4096 で上限とほぼ同じ長さにしかならず、スクリプトか鍵が少し伸びれば再発する。(B) は、設計レビュー時に `ReadToEnd` が 10KB 以上で 3 回とも止まり、`$input` も仮想マシンで 4 セッションを同時に動かすと 12 回中 3 回止まった（順次実行ではホストで 24 回とも成功）。(C) は、1 接続で 3 セッションを同時に動かすと 8 回中 2 回止まった。`exit` を足しただけでは 31 回中 3 回、`-InputFormat None` だけでは 38 回中 1 回止まり、両方を入れた採用形は、順次実行で 106 回とも成功した。同時実行では採用形でも 86 回中 1 回止まったが、ツールは 1 接続で順番にしか実行しない。別に、標準エラーの進捗 CLIXML が改行なしで結果マーカーの行頭にくっつき、`hasMarkerLine` が外れた回があったため、起動部の先頭で進捗表示を止めた。修正後は、仮想マシンの両アカウントで RSA 4096 の配置と、その鍵でのログインが通った。
- 検証の限界: 停止の仕組みは特定していない。「PowerShell 本体や外側の既定シェルも標準入力の終わりを待つ」という説明は、`-InputFormat None` と `exit` で減ったことからの推測。停止は実機でだけ、しかも時々起きるので、ユニットテストは起動部の形しか守れない。起動部を変えたら、統合テストに加えて、同じ接続での同時実行を 40 回ほど繰り返して確かめる（1〜2 回の成功では差が見えない）。
- 覆す条件: 1 接続で複数のスクリプトを並行に実行する必要が出た場合、または順次実行で応答が返らない報告があった場合。その時は、起動部が結果の終端を出力し、クライアント側がそれを見てセッションを閉じる方式にする。

## 2027-01-01: v2 は OpenSSH クライアント（`ssh`）を必須とし、自前の SSH 接続を持たない

- 却下した案: (A) Go の SSH 実装を拡張し、秘密鍵・agent・ProxyJump などへ順に対応する（agent だけの縮小版を含む）。(B) Go の実装と `ssh` を併用し、自動またはオプションで切り替える。(C) パスワード認証だけの現状を保つ。
- 決め手: 現行の認証は `ssh.Password` だけで、公開鍵認証だけを許すサーバーには接続できない（C では解決しない）。(A) は、使っているライブラリが ssh_config の `Match` に非対応で、FIDO2 鍵を直接扱えず、ProxyJump も自前実装になる。縮小版も、agent に無関係な鍵が 7 本あると `Too many authentication failures` で切断され、パスワード認証まで進めなかった。`ssh.go` を変えたコミットは 21 件あり、半数以上が known_hosts とホスト鍵の修正・追随だった。(B) はその保守を残したまま、テスト対象が 2 系統になる。`ssh` への委任は、Linux の sshd に対して、既存鍵の指定・鍵の絞り込み・ProxyJump のいずれも標準入力の利用と両立した。Windows サーバーに対しても、パスワード認証とスクリプトの一括送信が 3 回とも成功した。
- 引き受ける不利益: `ssh` の無い環境では動かない（v1 系を案内する）。コマンドラインの `DOMAIN\user@host` は `ssh` が拒否する（ssh_config の `User` なら通る）。ホスト鍵が変わったときの対話更新は無くなる。
- 検証の限界: 委任を試したクライアントは Linux だけ。Windows の `ssh.exe` で、標準入力を使いながらパスワードなどを入力できるかは、ソースを読んだだけで動かしていない。
- 覆す条件: Windows の `ssh.exe` で対話入力と標準入力の利用を両立できず、別の渡し方も見つからない場合。または、`ssh` の無い環境での利用が無視できないと分かった場合。

## 2027-01-01: 標準入力で渡したスクリプトの成否は、スクリプトブロックの中の `$?` で決める

- 却下した案: (A) ドットソースの後に `exit [int](-not $?)` を置く（同日の標準入力化で最初に入れた形）。(B) `try` を使わず、例外は PowerShell の既定の終了に任せる。
- 決め手: (A) は、Windows PowerShell 5.1 で `Get-Item <無いパス>` や `cmd /c exit 3` で終わるスクリプトが、以前の終了コード 1 から 0 に変わっていた。スクリプトブロックの外の `$?` は、中の最後の文が失敗していても真になる。統合テストは全件通っていて、コードレビューで初めて見つかった。(B) では、例外のときだけ `exit` を通らず、停止を防ぐ仕組みが効かない（例外での停止は観測していない）。`try` に入れると .NET の例外がそこで打ち切りになる点は以前と違うが、失敗を見逃さない側の変化なので受け入れた。
- 覆す条件: .NET の例外を無視して続ける必要のあるスクリプトが出た場合。その時は、そのスクリプトの中で個別に `try` / `catch` する。

## 2027-01-01: 鍵のコメントは、PowerShell の引用符 5 種類を重ねて埋め込む

- 却下した案: (A) ASCII の `'` だけを重ねる（従来の形）。(B) 鍵を Base64 で埋め込み、スクリプトの中で復号する。(C) 引用符を含むコメントを拒否するか、取り除く。
- 決め手: (A) は、コメントに U+2019 で囲んだコマンドを書くと、Windows PowerShell 5.1 でそのコマンドが実行された。`John’s laptop` のような普通のコメントは構文エラーになった。PowerShell は U+2018・U+2019・U+201A・U+201B も単一引用符として扱い、5 種類とも 2 つ重ねれば文字列のまま残ることを確かめた。(B) でも防げるが、生成したスクリプトを読んでも鍵が分からなくなり、既存の内容テストも書き直しになる。(C) は正当なコメントを持つ鍵を配置できないか、内容を変えてしまう。
- 覆す条件: PowerShell が単一引用符として扱う文字がほかにも見つかった場合。その時は (B) に切り替える。

## 2027-01-02: リモートの処理 1 本ごとに 60 秒の上限を付け、超えたら接続ごと閉じて中断する

- 却下した案: (A) 上限を付けない（従来の形）。(B) 上限を超えたら、そのスクリプトだけを失敗とみなして次の手段（`sshd_config` の解析やユーザー側への配置）へ進む。(C) 自動で再試行する。
- 決め手: 標準入力で渡す方式は、途中の版で応答が返らない回があり、原因を特定できていない。最終形の順次実行では 52 回とも止まらなかったが、(A) だと、起きたときに何も表示されないまま待ち続ける。所要時間は通常 3〜5 秒、仮想マシンに負荷をかけたときで最大 13 秒ほどだったので、60 秒なら正常な処理を打ち切らない。(B) は、応答が無いことを「管理者ではない」「設定が無い」と取り違える。接続を閉じているので誤った場所に書くことはないが、中断の処理を外して確かめると、本当の原因ではなく `use of closed network connection` が表示された。(C) は、前の処理がサーバー側でまだ動いている可能性がある。利用者がもう一度実行すれば、重複判定により二重には登録されない。
- 覆す条件: 正常な環境で 60 秒を超えるという報告があった場合。その時は上限を延ばすか、オプションで変えられるようにする。

## 2027-01-02: リモートの処理の上限を、マージ前に 60 秒から 180 秒へ延ばす

- 却下した案: 同日に決めた 60 秒のままにする。
- 決め手: コードレビューで、ドメイン参加や高負荷のホストでは 1 本の処理が 60 秒を超え得ると指摘された。最大 13 秒という実測は 2 台の結果でしかなく、どちらもドメインに参加していない。60 秒を超えるホストがあると、以前は待てば配置できたのに、何度実行しても失敗する。上限の目的は無限に待つのを防ぐことなので、延ばして失うのは、応答が無いときに早く気づけることだけ。上限を超えたら接続ごと閉じて中断する点は変えない。
- 覆す条件: 正常な環境で 180 秒を超えるという報告があった場合。その時は、オプションで変えられるようにする。

## 2027-01-02: 配置先の判定を Go から PowerShell へ移し、配置全体を 1 本のスクリプトにする

- 却下した案: (A) v1 のまま 4〜5 本のスクリプトに分け、判定を Go に残す（2026-06-21 の判断）。(B) 1 本の接続で、判定の結果を Go に返してから続きのスクリプトを送る。(C) ControlMaster で接続を共有する。
- 決め手: v2 はスクリプト 1 本ごとに `ssh` を起動するので、(A) ではログインも 4〜5 回になる。(B) は、設計レビュー時の実測で `sshd -T` の段階で停止した。(C) は Windows の `ssh.exe` が対応していない。2026-06-21 に判定を Go に置いた理由は、CI でユニットテストできることだった。判定のうち文字列の解釈だけを関数（`targetFunctions`）に分け、テストで実際の PowerShell に読ませることで、その利点を保った（手元は Windows PowerShell 5.1、GitHub Actions は `pwsh`）。
- 検証の限界: 判定の関数を 5.1 で動かすのは手元のテストと統合テストだけで、CI の `pwsh` では 5.1 との違いを見つけられない。GitLab の CI には PowerShell が無く、スキップする。
- 覆す条件: 1 回のログインで複数のやり取りが安定してできる方法が見つかり、判定の途中で利用者に確認を求める必要も出た場合。

## 2027-01-02: 待ち時間の上限は、リモートの PowerShell が最初に出す目印から数える

- 却下した案: (A) `ssh` の起動から 180 秒を数える。(B) 上限をなくす。(C) 起動からの上限を、人の入力時間を見込んで長くする。
- 決め手: (A) は、試作を手で動かした 1 回でホスト鍵の確認とパスワードの入力に時間がかかり、全体で 68.6 秒になった。パスワードを探す間に打ち切る恐れがある。(B) は、応答が返らないことがある問題（2027-01-01 のエントリ）に備えられない。(C) は、応答の無いホストに気づくのが遅れるうえ、入力にかかる時間の上限は決められない。起動部が最初に `SSH_PUSHKEY_LOGIN_OK` を出せば、`ssh` の内部を知らなくてもログインの完了が分かる。同じ目印で、PowerShell の無いホストも見分けられるようになり、エラー文の断片から推測する処理（`looksLikeNonWindows`）をやめられた。標準エラーは `ssh` 自身の案内と混ざるので、v2 ではその推測が成り立たない。
- 引き受ける不利益: ログインが済んだ後、PowerShell が動き出す前に止まると、上限は働かない。利用者が Ctrl+C で止める。
- 覆す条件: ログイン後、目印が出る前に止まるという報告があった場合。

## 2027-01-02: Windows で端末が無いときは、`ssh` に入力を求めさせない

- 却下した案: (A) 何も指定しない。(B) 端末が無ければ実行を拒否する。
- 決め手: (A) は、使えるコンソールの無い状態で `ssh.exe` を起動すると、何も表示しないまま待ち続けた（9.5 と 10.4 で 6 回中 6 回）。(B) は、agent や鍵だけで入力なしにログインできる使い方まで止めてしまう。標準入力が端末でないときに `BatchMode=yes` を付ければ、鍵でのログインは通り、入力が必要なときはすぐ失敗する。利用者の `-o` を先に並べるので、`-o BatchMode=no` で戻せる。Linux と macOS では `ssh` 自身が失敗で終わるので付けない。
- 覆す条件: 標準入力が端末でなくても `ssh` が入力を受け付ける Windows の端末（一部の Git Bash など）で、パスワードを入力できないという報告があった場合。

## 2027-01-02: 配置の妨げになる ssh_config の設定は、`ssh` が知っている場合だけ個別に打ち消す

- 却下した案: (A) `RemoteCommand` と転送だけを打ち消す（最初の形）。(B) `-F none` で利用者の設定を読まない。(C) 知らない版でも失敗しないよう、`IgnoreUnknown` を付けて渡す。(D) `ssh -V` の版番号で判断する。
- 決め手: (A) は、コードレビューの指摘を実際の `ssh` で再現した。`SessionType none` では応答のないまま止まり、`StdinNull yes` ではスクリプトが 1 バイトも届かず、改行なしで出力する `LocalCommand` では配置に成功しても失敗と表示された。(B) は `Host` エイリアスや `ProxyJump` が使えなくなり、v2 の目的に反する。(C) は、同じ設定の最初の値が使われるため、利用者の ssh_config の `IgnoreUnknown`（macOS の `UseKeychain` など）を打ち消してしまう。(D) は派生版の番号を解釈する必要がある。`ssh -G` に渡して成功するかを見れば、接続せずに確かめられ、Windows の 3 種類の `ssh.exe` でも判別できた。
- あわせて決めたこと: `--insecure` では `ControlPath=none` を付ける。付けないと、ホスト鍵を検証していない接続が `ControlPersist` で残り、後の普通の `ssh` が警告なしで使い回す（接続が残ることを再現した）。`--insecure` でなければ、接続の共有は利用者の設定に任せる。
- 追記: `RemoteCommand=none` も同じ確認を通す。最初は常に付けていたが、OpenSSH 7.6 より前の `ssh` は知らない設定として拒否し、接続前に必ず失敗することを 2 回目のレビューで指摘された（古い版の実物では試していない。偽の `ssh` で、知らない設定を渡さないことを確かめた）。
- 覆す条件: ほかの設定でも配置が妨げられると分かった場合は、`commandOverrides` に足す。足す数が増え続けるなら (B) に近い形を再検討する。

## 2027-01-02: v1 系は重大な不具合だけを直し、常設のブランチは作らない

- 却下した案: (A) v1 系の不具合もすべて直す。(B) v1 用のブランチを先に作って維持する。
- 決め手: v1.9.5 と v2 の差は、製品のコード 3 ファイルで 445 行の追加と 967 行の削除があり、多くの修正は両方へ別々に書くことになる。v1 を残す目的は、`ssh` を入れられない環境への案内だけである。ブランチは、必要になったときにタグから切れる。
- 覆す条件: v1 を使い続ける必要があるという要望が実際に届いた場合は、対象を広げる。届かなければ、v1 の修正をやめる。

## 2027-01-02: 管理者用の鍵ファイルには、個人の ACE を付けない

- 却下した案: (A) 2026-03-10 のルールのまま、管理者側にも実行者個人の ACE を付ける。(B) 管理者側の ACE を SYSTEM と Administrators だけに作り直し、ほかの ACE はすべて消す。
- 決め手: (A) は、検証用仮想マシン（OpenSSH_for_Windows_9.5）に管理者を 2 人用意して配置すると、もう 1 人が鍵でログインできなくなった。2 人とも配置すると 2 人とも拒否され、個人の ACE を外すと両方とも通った。sshd は、ログインする本人・SYSTEM・Administrators・TrustedInstaller 以外に書き込みを許す ACE があると、ファイルごと無視する。2026-03-10 の「Admin ユーザーでもユーザー個別の ACE が必要」は、この実測で成り立たなかった（SYSTEM と Administrators だけで、2 人ともログインできた）。(B) は、管理者が意図して付けた ACE まで黙って消す。本人の ACE だけは、以前の版が付けたものとみて、再実行した本人の分を取り除く。
- あわせて決めたこと: `C:\ProgramData\ssh` の ACL は変えない。インストール時の ACL のままで、配置も鍵でのログインも通った。以前の版が残した個人の ACE は、ログインの妨げにならないので、消し方を README に書くだけにする。
- 覆す条件: SYSTEM と Administrators だけの ACL で、管理者が鍵でログインできない環境を観測した場合。

## 2027-01-02: sshd が無視する状態の鍵ファイルは、直さずにエラーにする

- 却下した案: (A) 2026-10-31 の判断のまま、余分な ACE は範囲外とする。(B) 余分な ACE と所有者を自動で直す。(C) 警告だけ出して配置を続ける。
- 決め手: (A) は、別のアカウントの書き込み ACE や所有権がある鍵ファイルに配置すると、成功と表示して終了コード 0 になるのに、その鍵でログインできないことを仮想マシンで確かめた。2026-10-31 の「覆す条件」に当たる。(B) は、意図して付けた権限を黙って消すことになる。(C) は、終了コードで見分けられず、成功と取り違える問題が残る。読み取りだけの ACE ではログインできたので、対象は sshd が見る権限に絞った。OpenSSH 10.0 までは書き込みの 4 つ（0x116）だが、コードレビューの指摘でソースを見ると、10.4 から `DELETE`・`WRITE_DAC`・`WRITE_OWNER` も増えていたので、版に関わらず 7 つ（0xD0116）を見る。
- 引き受ける不利益: `StrictModes no` のサーバーでは、sshd が受け付ける状態でもエラーになる。一般ユーザーは sshd の設定を読めないので、見分けられない。OpenSSH 8.1 は読み取りだけの ACE も拒否するが、検出しない。ソースを読むと、sshd は SID が違っても同じ名前に解決される相手（sidHistory）を本人とみなすが、ツールはそこまで見ない。10.0 までの sshd が受け付ける「削除だけできる ACE」なども、エラーになる。
- 覆す条件: 上の不利益のどれかで、実際に配置できないという報告があった場合。

## 2027-01-02: UTF-16 の鍵ファイルはエラーにし、UTF-8 の BOM は受け付ける

- 却下した案: (A) UTF-8 の BOM もエラーにする。(B) UTF-16 を自動で UTF-8 に変換する。(C) ファイルの文字コードに合わせて追記する。
- 決め手: 検証用仮想マシン（OpenSSH_for_Windows_9.5）で確かめた。UTF-16LE / UTF-16BE のファイルでは、中の鍵でログインできないのに、重複判定の `Get-Content` は読めるので「登録済み」と表示して成功した。別の鍵は UTF-8 で追記され、1 つのファイルに 2 つの文字コードが混ざった。UTF-8 の BOM が付いたファイルでは、1 行目の鍵でも、追記した鍵でもログインできたので、(A) は使えているサーバーで配置できなくするだけになる。(B) は、すでに混在しているファイルを変換すると一部の行が壊れるので、利用者が控えを取って確かめられるよう、コマンドの案内にとどめた。(C) は、sshd が読めないファイルに鍵を足すだけになる。
- 覆す条件: UTF-8 の BOM が付いたファイルの鍵を拒否する sshd を観測した場合。

## 2027-01-02: 配置後の確認は、ログインの成否ではなく「Server accepts key」の指紋で案内する

- 却下した案: (A) 配置後に自動で接続して確かめる。(B) `ssh -i <鍵> -o IdentitiesOnly=yes` を案内し、ログインできれば成功とする。
- 決め手: (A) は、ログインが 1 回増え、秘密鍵が手元に無いこともある。(B) は、手元の sshd で試すと、ssh_config の `IdentityFile` の鍵が agent にあるときに、その鍵が `-i` の鍵より先に使われてログインでき、配置した鍵は一度も試されなかった。`IdentityAgent=none` を付けると `-i` の鍵が最初になる。sshd は鍵を受け付ける時点で `Server accepts key:` と指紋を返し、秘密鍵が無く `.pub` だけを渡した場合にも返したので、この行で判断すれば別の鍵での成功と見分けられる。
- レビューで直したこと: 最初の形は、利用者の設定しだいで確認にならなかった。どれも手元の sshd か検証用の小さなサーバーで再現した。(1) `RemoteCommand` があると接続前に止まり、`PubkeyAuthentication no` では鍵が試されないので、コマンドの側で打ち消す。(2) パスワードの後に鍵を求めるサーバーでは、`PreferredAuthentications=publickey` だけだと鍵の段階まで進まないので、パスワードなども許す。(3) 証明書は同じ指紋で `ED25519-CERT` と表示されるので、鍵の種類も並べて示す。(4) 踏み台の `ssh` にも `-v` が渡り、踏み台が鍵を受け付けた行が混ざるので、最後の `Authenticating to` より後を見てもらう。(5) `FingerprintHash md5` だと指紋の形式が合わないので、`sha256` に固定する。(6) ssh_config の証明書とトークンの鍵は `-i` の鍵より先に使われるので、どちらも外す。(7) 7.9 より前の `ssh` は `Server accepts key:` に指紋を出さないが、直前の `Offering public key:` には出すので、2 行を続けて見てもらう。
- あわせて決めたこと: 表示するコマンドは cmd.exe・PowerShell・bash で共通の 1 つにする。シェルごとに出し分けるには、利用者がどのシェルに貼り付けるかを推測する必要があるため。どれかのシェルが解釈する文字（`%` や `$` など）を含む部分は、コマンドから外し、足し方を添える。
- 検証の限界: トークンの鍵と、7.9 より前の `ssh` は、ソースを読んだだけで動かしていない。
- 覆す条件: `Offering public key:` の次の行が `Server accepts key:` にならない版の `ssh` を観測した場合。

## 2027-01-02: 統合テストの時短は、テストを変えずに仮想マシン側で行う

- 却下した案: (A) 準備や確認のスクリプトを 1 本にまとめ、PowerShell の起動回数を減らす。(B) テスト用の接続を `ControlMaster` で使い回す。(C) 一般ユーザーのアカウントを増やして並列に回す。
- 決め手: 1 回の呼び出しを分けて測ると、ログインは 0.4 秒で、PowerShell の起動が 1.3 秒以上、`Get-Acl` の初回の読み込みが 1.2 秒だった。PowerShell 本体のネイティブイメージが古く、使われていなかった。`ngen executeQueuedItems`（55 秒）で作り直すと、`Get-Acl` を使う呼び出しは約 2.1 秒から 0.78 秒になり、全件は 399 秒から 143 秒に縮んだ。(B) で減らせるのはログインの 0.4 秒だけで、接続のしかたも製品と変わる。(A) は、1 本ずつ分かれている準備と確認が混ざり、失敗したときに原因を見分けにくくなる。(C) は、管理者側が全員で 1 つの鍵ファイルを共有するので、全体の時間がほとんど縮まない。
- 学んだこと: 測る前は、ログインの繰り返しが遅いと考えていた。コア数を増やした後も CPU 使用率が上がりきらないのに遅かったのは、1 本ごとの処理に無駄があったため。
- 覆す条件: `ngen` を済ませた 8 コアの仮想マシンで、全件が 5 分を超えるようになった場合。その時は (A) から検討する。

## 2027-01-02: 以前の版が残した権限の掃除は、ツールに入れずスクリプトで配る

- 却下した案: (A) `ssh-pushkey` に、掃除のためのオプションを足す。(B) 配置のときに `C:\ProgramData\ssh` の個人の権限も自動で取り除く。(C) README の `icacls` の手順だけにする。
- 決め手: 掃除が要るのは以前の版を使ったサーバーだけで、1 回で済む。(A) は、その 1 回のためにオプションが残り続ける。(B) は、`C:\ProgramData\ssh` の ACL を変えないという決定に反し、意図して付けた権限も黙って消す。(C) は、`icacls /remove:g` に `Administrators` を指定すると必要な権限まで消え、削除されたアカウントには効かない（1332）。スクリプトは、以前の版が付けた形（個人のアカウント、フルコントロール、継承なし）だけを対象にし、既定では表示だけにして、消すときは 1 件ずつ確認する。
- 覆す条件: 以前の版が残した形と同じ権限を、意図して付けている環境が多いと分かった場合。
