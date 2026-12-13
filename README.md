# phoenix-account-unlimit

Windows 向け **Discord Phoenix** クライアントのアカウントスイッチャーにある「5 アカウントまで」の上限を撤廃し、**6 垢目以降の追加・再起動後の維持・切り替え**を可能にする単体（Sunbird 非依存）のメモリパッチャです。

## 特徴

- **単体動作・ゼロ設定**: `phxal-launch.exe` / `phxal.exe` / `phoenix-account-unlimit.dll` の 3 ファイルだけで動作（Sunbird や `.ini` 設定は不要）。
- **全チャンネル自動検出**: 公式ロールアウト版 Phoenix（`Discord` / `DiscordPTB` / `DiscordCanary` / `DiscordDevelopment` の `phoenix-*`）およびスタンドアロン版 `DiscordPhoenix` を自動検出し、最新版を対象にします（クラシック Electron 版 `app-1.0.*` のみの環境は対象外として案内）。
- **既起動チェック**: Discord が未パッチのまま起動中（タスクトレイ常駐含む）の場合、そのまま 2 つ目を起動して既存プロセスへ引き渡してしまう事故を防ぎ、GUI では再起動確認ダイアログを表示します。
- **メモリパッチのみ**: ディスク上の Discord 実行ファイルは一切変更しません。
- **資格情報・`accounts.json` 非接触**: 認証トークンの読み出し・複製・改変や `accounts.json` の直接編集は行いません。クライアント本来のログイン・保存・切替処理がそのまま動作します。
- **動的シグネチャ探索＋安全停止（フェイルセーフ）**:
  - 4 箇所のパッチ位置をビルド非依存のバイトパターンで探索します（一意に 1 件一致する場合のみ適用）。
  - Discord Phoenix の更新で 1 箇所でもシグネチャが不一致になった場合は、**未パッチ起動による 6 垢目以降の自動ログアウトを防ぐため起動を中止して警告を表示**します。
- **`Ctrl+R` 自動引き継ぎ**: `kernel32!CreateProcessW` フック（実行ファイル名完全一致）と GPUI 再起動スクリプト置換により、`Ctrl+R` 等のアプリ内再起動でも自動でパッチを引き継ぎます。

## 使い方

### 1. 動作確認（推奨・何も書き換えません）

```powershell
.\phxal.exe --list
.\phxal.exe --verify
```

`--list` で検出された Discord Phoenix のパスを確認でき、`--verify` で `verify: all 4 patch(es) apply to this build` と表示されればお使いのビルドに対応しています。

### 2. 起動

以下のいずれかで起動します（Discord が未パッチで起動中・トレイ常駐中の場合、`phxal-launch.exe` は終了して再起動するか確認します）。

- **GUI 起動（普段使い向け・コンソール非表示）**: `phxal-launch.exe` をダブルクリック（スタートメニューやタスクバーへピン留め可能）。別チャンネルを指定したい場合は、対象の `Discord*.exe` を `phxal-launch.exe` にドラッグ＆ドロップするかショートカット引数で渡せます。
- **CLI 起動**:
  ```powershell
  .\phxal.exe --launch
  # 未パッチで起動中なら終了して再起動する場合
  .\phxal.exe --launch --restart
  # 実行ファイルを明示する場合（例: 公式 Stable Phoenix）
  .\phxal.exe --launch "$env:LOCALAPPDATA\Discord\phoenix-2.0.101321\Discord.exe"
  # 環境変数で固定する場合
  $env:PHXAL_DISCORD_EXE = "$env:LOCALAPPDATA\Discord\phoenix-2.0.101321\Discord.exe"
  ```

起動後は普段通りアカウントスイッチャーから 6 垢目を追加・切り替えできます。適用状況は同じフォルダの `phoenix-account-unlimit.log` に出力されます。

## 重要な注意点

- **未パッチ起動に注意**: メモリパッチのみのため、Discord を完全終了したあとに **通常のショートカットやスタートアップから起動すると、Discord 自身の起動時同期処理で 6 件目以降が自動ログアウトされます**。6 垢以上を維持する間は毎回 `phxal-launch.exe`（または `phxal.exe --launch`）から起動してください。
- **Discord 更新時**: Phoenix のアップデートでシグネチャが合わなくなった場合、`phxal-launch.exe` は 6 垢目保護のため起動を停止します。アップデート対応版が出るまで待つか、上級者向けに同フォルダへ `phoenix_account_unlimit.ini` を置くと RVA を手動オーバーライドできます。
- **利用規約・免責**: Discord クライアントのメモリ改変にあたるため、利用は自己責任でお願いします。サーバー側の仕様や制限は変更できません。
- **セキュリティソフトの誤検知**: DLL インジェクション（`CreateRemoteThread` + `LoadLibraryW`）および `CreateProcessW` フックを使用するため、Windows Defender 等に誤検知される場合があります。すべてのソースコードを公開しており、ローカルの `build.ps1` または GitHub Actions から直接ビルドできます。

## パッチ内容（技術概要）

1. **追加ゲート撤廃（3 箇所）**:
   - スイッチャーの 5 件上限判定（`cmp rdx, 5` / `cmp rsi, 5` → `0x7F`）とページ側の追加可否フラグ（`cmp qword ptr [reg+disp8], 4` → `0x7F`、新旧レイアウト両対応）を緩和し、5 垢以上でもログイン画面を開けるようにします。
2. **切り詰め・トークン削除の抑止（1 箇所）**:
   - ログイン後・起動時同期から呼ばれる `accounts.split_off(5)` 相当の切り詰めヘルパー（`cmp rbx, 5; jbe ...`）を無条件に空返し（`jmp`）へ差し替え、6 件目以降の `multi:<id>:token` 削除と `accounts.json` の 5 件切り詰めを防ぎます。
3. **再起動時の引き継ぎ**:
   - 起動時（`--launch`）および `Ctrl+R` の子プロセス起動時（`CreateProcessW` フック）に `CREATE_SUSPENDED` で生成 → DLL 注入 → `Local\phxal_ready_<pid>` / `Local\phxal_ok_<pid>` 完了待機 → `ResumeThread` を行い、未パッチ命令が 1 つも実行されない構成にしています。

## ソースからのビルド

Windows (x64) + Visual Studio Build Tools（C++ ワークロード）が必要です。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

出力先（`dist\`）:
- `phxal-launch.exe` — コンソール非表示の起動ランチャー
- `phxal.exe` — CLI（`--list` / `--verify` / `--launch` / `--restart` / `--attach` / `--pid`）
- `phoenix-account-unlimit.dll` — パッチ本体（`Phxal_Restore` をエクスポート）

## アンインストール

`phxal-launch.exe` / `phxal.exe` の使用をやめ、Discord を完全終了して通常起動したうえで、本ツールのフォルダを削除するだけです。Discord 本体のインストールフォルダには何も残りません。

## ライセンス

- 本体: [MIT License](LICENSE)
- 同梱ライブラリ: [MinHook](third_party/minhook/LICENSE.txt)（BSD 2-Clause License、[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）
