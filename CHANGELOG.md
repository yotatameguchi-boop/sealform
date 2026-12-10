# 変更履歴

## 0.5.1（2026-12-10）

### 使い方を3ステップにした（機能は変えていない）
- `sealform init` を追加。質問2つ（担当者の名前・パスフレーズ）で、秘密鍵・鍵の束・`sealform.js`・`integrity` と指紋を書き込んだフォームの例をまとめて作る。同じフォルダで再び実行すると担当者を足す
- 復号ツールを「① 鍵を選ぶ ② 暗号文を入れる ③ 開く」の3ステップにした。パスフレーズの欄はパスフレーズの鍵を選んだときだけ出す。ファイルはドロップでも入れられる。宛先フォームの限定などは「詳しい設定」にしまった
- パスキーの登録を別の入力欄から、開いたあとの案内（ボタン1つ）に変えた。元の鍵とパスフレーズを入れ直す必要が無くなった。開いた鍵が複数あれば1つのパスキーでまとめて守る。同じパスキーの鍵が複数あっても本人確認は1回
- `sealform check --keys <鍵の束.json>` で、指紋を並べる代わりに鍵の束を渡せる
- README の冒頭に「はじめかた（3ステップ）」を置いた

## 0.5.0（2026-12-10）

第三者レビュー前の自主的な改良。空欄の有無も隠せる一括暗号化、配布物の出所の証明、ファズテスト、パスキーで守る秘密鍵。

### 一括暗号化（空欄も隠す）
- フォームに `data-sealform-bundle` を付けると、添付ファイル以外の全項目を空欄も含めて1つの暗号文にまとめて送る。v0.4.0 で残った「どの欄が空かがサーバーに分かる」を、必要なフォームでは隠せるようにした
- 暗号文の種類に `form` を追加（形式は sf2 のまま。平文は `{"fields":[[項目名,[値…]],…]}` を 256 バイト単位に丸める）
- `sealForm()` / `openForm()` / `openAny()` / `isSealedForm()` を追加。PHP（`sealform_is_sealed_form`）・Python（`is_sealed_form`）にも追加し、共通ベクタに8件を足した
- CLI の `open` と復号ツールが、一括暗号化の暗号文を項目ごとに表示する
- `sealform check --bundle` で、一括暗号化が外されていないかも確かめられる
- Node の受け取り例に `/bundle` を追加し、実ブラウザテストで確かめる

### 配布物の出所の証明
- Release ワークフローで、配布物（SHA256SUMS に載るすべて）に Sigstore の出所の証明（SLSA provenance）を付ける（`actions/attest-build-provenance`、SHA で固定）
- `sealform check --provenance` で、配信中の sealform.js が公式リポジトリの Release ワークフローでビルドされたものかを GitHub CLI で確かめる（フォークは `--provenance-repo`）
- GitHub Actions の点検の例を `--provenance` 付きにした

### パスキーで秘密鍵を守る
- 復号ツールで、パスフレーズの鍵ファイルから**パスキー（WebAuthn PRF 拡張）で開ける鍵ファイル**を作れるようにした。PRF の出力から HKDF-SHA256 で鍵を導き、AES-256-GCM で秘密鍵を包む。本人確認（指紋・顔・PIN）が必須
- 作った直後にもう一度本人確認して開けることを確かめてから保存する。PRF に対応していないパスキーでは作らずに知らせる
- `sealform opener` を追加。復号ツールを `http://localhost` で配信する（パスキーは file:// では使えず、ホスト名に結びつくため）。Host ヘッダーが `localhost:<port>` 以外の要求には応じない
- `protectWithPasskey()` / `unlockWithPasskey()` / `passkeyRequestOf()` / `isPasskeyKeyFile()` を追加。CLI の `open` にパスキーの鍵ファイルを渡すと、復号ツールを案内する
- Chromium の仮想の認証器（PRF 対応・非対応）で、登録から復号までを実ブラウザテストで確かめる

### ファズテスト
- `test/fuzz.test.ts`（fast-check）を追加。壊れた・書き換えた暗号文、ファイル、公開鍵、復旧コード、秘密鍵ファイル、HTML を大量に与え、「落ちない（SealformError 以外の例外を出さない）」「書き換えた暗号文が別の中身として復号されない」を確かめる
- 書き換えた入力で Node・PHP・Python の検証関数の判定が一致することも確かめる（差分ファズ）。週1回、100倍の回数で回す（`.github/workflows/fuzz.yml`）
- **見つかった問題（修正済み）**
  - 長さが 4 で割って 1 余る base64url の部分を含む暗号文で、`open()` などが `SealformError` ではない例外（InvalidCharacterError）を投げていた。暗号文が壊れている（`bad-token`）として扱うようにした
  - base64url の末尾の余りのビットが 0 でない「正規でない表記」を受け付けていたため、**同じ暗号文を別の文字列で書けた**。復号結果は変わらないが、README で勧めていた「暗号文のハッシュで重複を拒否する」運用をすり抜けられた。Node・PHP・Python のすべてで正規の表記だけを受け付けるようにし、共通ベクタに2件を足した

## 0.4.0（2026-10-14）

外部レビュー（v0.3.0 対象）の指摘への対応。平文が送られうる経路を閉じた。

### 平文が送られうる経路を閉じた
- **WordPress: 公開鍵がすべて期限切れになると、普通の平文フォームに戻っていた。** 「暗号化を有効にする」設定と鍵の有効性を切り離した。有効にした後は、鍵が期限切れ・不正・未設定でもフォームは「送信できない」状態のままにし、サーバー側の平文の拒否も続ける。管理画面に警告を出し、期限 30 日前にも知らせる。**この設定は既定で無効になった**（有効にしないと何も変わらない）
- **暗号化している間にフォームへ足された欄が、平文で送られていた。** 送信開始時のフォームの状態を記録し、暗号化の直後に照合して、変わっていれば送らない。照合から送信までは同期処理で、割り込めない
- **読み込んだ後に期限切れになった鍵で暗号化し続けていた。** 送信時に期限を確かめ直し、切れていれば取り直す（取れなければ送らない）。`seal` / `sealFile` も期限切れの鍵を拒否する
- 鍵が無いなど送れない状態の間は、他のスクリプト（Contact Form 7 の同意チェックなど）が送信ボタンを押せる状態に戻しても、押せないままにする

### 必須チェック
- `required` / `aria-required="true"` の欄が空なら、暗号化する前にブラウザで止める
- 空欄は暗号化せずに空のまま送る。サーバー側（Contact Form 7 を含む）の必須チェックが働く。どの欄が空だったかはサーバーに分かる
- WordPress: 外す Contact Form 7 の検査を、CF7 自身の処理（関数名が `wpcf7_` で始まるもの）だけに絞った。他のプラグインの検査は残す

### sealform check
- HTML をブラウザと同じ規則で解釈する（parse5）。コメント・`<template>`・`<noscript>` の中の「正しい HTML」に騙されない
- `script-src *`・`https:`・`'unsafe-eval'` など広すぎる CSP を「制限なし」とみなす。`<meta>` の CSP も読む
- `--form-action` と `--sealed-field` で、守られているべきフォームと項目を登録できる
- 保護の付いていない送信ボタン、sealform の付いていない POST フォーム、sealform 以外のスクリプトを知らせる
- 「点検に通っても実際の暗号化までは保証しない」ことを出力と README に明記

### 検証関数
- `isSealed` / `isSealedFile`（Node・PHP・Python）が、見出しの中身・種類・宛先一覧と本文の長さまで確かめるようにした（`sf2.YQ.YQ.YQ` や見出しだけのファイルを通していた）。共通ベクタを 33 件に増やした

### テストと配布
- 実ブラウザ（Chromium・Firefox・WebKit）で送信し、サーバーに届いた中身に平文が無いことを確かめるテスト（Playwright）
- WordPress 7.1 + Contact Form 7 6.2.2 の実環境テスト（期限切れの鍵、必須の空欄、添付、平文の直接送信）。どちらも CI で実行
- GitHub Actions をコミット SHA で固定。リリースに全配布物の `SHA256SUMS` と既知の制限を載せる
- 検証用の WordPress・MariaDB・wp-cli・Contact Form 7 の版を固定

### その他
- 「使い回しの検出」の説明を「別フォーム・別項目への転用の検出」に改め、同じ暗号文の再送（リプレイ）は防がないことを明記
- 復旧コードの HTML（`sealform-recovery-*.html`）を Git の除外対象にした
- 対応する Node を 20.19.0 以上にした（依存の @noble/hashes に合わせた）。package-lock.json の版・ライセンス表記を揃えた
- CONTRIBUTING.md と docs/SUPPORT.md（対応環境と保守方針）を加えた


## 0.3.0（2026-10-12）

- 紙の復旧コード: `sealform recovery export / import`。秘密鍵を検査値付きの Crockford Base32 にし、印刷用 HTML を出力する
- サーバー側の受け取り例: Express・Next.js・Flask・PHP（examples/）。PHP と Python の検証関数（server/）
- WordPress プラグイン（wordpress/sealform、`npm run build:wordpress`）: Contact Form 7 のフォームを丸ごと暗号化し、CF7 の値の検査を暗号文向けに差し替える
- submit イベントを document の捕捉段階で受け取り、他のスクリプトに渡さないようにした（CF7 などが平文を AJAX 送信するのを防ぐ）
- サーバーが差し戻した暗号文が入力欄に入っていたら空にする（二重の暗号化を防ぐ）
- `data-sealform-manual`: 自動初期化しない指定（React などで自分で attach するとき）。最新の表示を `data-sealform-message` にも残す
- 英語表示: `<html lang="en">` または `data-sealform-lang="en"`。README.en.md
- テストベクタ: X-Wing 公式ベクタ（draft-10）、sealform の復号ベクタ、Node・PHP・Python 共通の検証関数ベクタ
- 配布物のハッシュは `npm run release:build` のときだけ hashes.json に記録し、記録済みの版の中身が変わっていたら止める
- CI（Node 20/22/24、PHP 7.4、Python 3.9）と、タグで GitHub Release を作るワークフロー（npm には公開しない方針。NPM_TOKEN を登録したときだけ provenance 付きで公開する）
- GitHub から直接インストールできるようにした（`npm install github:yotatameguchi-boop/sealform#v0.3.0`。インストール時に自動でビルド）

## 0.2.0（2026-10-12）

暗号文の形式が sf2 に変わった。v0.1.0 の暗号文（sf1）は引き続き復号できる。

- 複数の担当者: サイトに置く公開鍵を「鍵の束」にでき、束の全員に宛てて暗号化する。各自が自分の秘密鍵だけで読める
- 鍵の更新: `sealform keys add/remove/list`。期限切れの鍵は使わない。`open --key` を複数並べれば古い暗号文も開ける
- 添付ファイル: `<input type="file" data-seal>` の中身・ファイル名・種類を暗号化して送る（上限 50MB、`data-sealform-max-mb` で変更可）
- 指紋の固定を複数の鍵に対応。束に登録外の鍵が足されていたら送信しない。`check` も検出する
- `keygen` の出力ファイル名に kid を含めるようにした（鍵の更新で上書きしないため）
- 復号ツール（単一 HTML）で複数の秘密鍵と添付ファイルを扱えるようにした
- API の変更: `open(秘密鍵, kid, 暗号文)` → `open({ kid, privateKey } または その配列, 暗号文)`

## 0.1.0（2026-10-12）

最初の版。
