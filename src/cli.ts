import { readFile, writeFile, access, mkdir, mkdtemp, rm } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { createInterface } from "node:readline/promises";
import { createHash } from "node:crypto";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import {
  findTokens,
  generateKeyPair,
  inspectFile,
  isSealedFile,
  loadKeys,
  loadPublicKey,
  openAny,
  openFile,
  safeFileName,
  SealformError,
  type KeySetDoc,
  type PrivateKeyEntry,
  type PublicKeyDoc,
} from "./core.js";
import { isPasskeyKeyFile, MIN_PASSPHRASE_LENGTH, protectPrivateKey, unlockPrivateKey } from "./keyfile.js";
import { createServer } from "node:http";
import { CHECK_SCOPE_NOTE, checkSite, worstLevel } from "./check.js";
import { describePrivateKey, fromRecoveryCode, recoverySheetHtml, toRecoveryCode } from "./recovery.js";

const HERE = dirname(fileURLToPath(import.meta.url));

const HELP = `sealform ${__SEALFORM_VERSION__} — Web フォームをブラウザ内で暗号化する

はじめかた（3ステップ）:
  1. npx sealform init       … 鍵とサイトに置くファイルを作る（質問に2つ答えるだけ）
  2. 作られたファイルをサイトに置き、フォームに script と属性をコピーする
  3. npx sealform opener     … 届いた相談を、ブラウザの復号ツールで開く

  sealform init [--dir <フォルダ>] [--label <担当者の名前>] [--action <送信先>]
      鍵を作り、サイトに置くファイル（鍵の束・sealform.js・フォームの例）をまとめて用意する。
      同じフォルダでもう一度実行すると、担当者を1人増やす

詳しい使い方:
  sealform keygen [--out <dir>] [--days <n>] [--label <名前>]
      鍵ペアを作る。sealform-key-<kid>.json（公開鍵）と
      sealform-private-key-<kid>.json（秘密鍵・パスフレーズで保護）を出力する

  sealform keys add <鍵の束.json> <公開鍵.json>...
  sealform keys remove <鍵の束.json> <kid>
  sealform keys list <鍵の束.json>
      サイトに置く鍵の束（/.well-known/sealform-key.json）を編集する。
      複数の担当者の鍵を並べると、誰の鍵でも復号できる。
      鍵の更新は「新しい鍵を add → 古い鍵を remove」。古い秘密鍵は手元に残せば古い暗号文も開ける

  sealform open --key <秘密鍵> [--key <秘密鍵>...] [--form <id>] [--field <name>] [--out <dir>] [--json] [<file>...]
      復号する。テキスト（CSV・ログ等）や標準入力からは sf1./sf2. で始まる暗号文を拾う。
      暗号化された添付ファイル（.sf）を渡すと、--out のフォルダに元の名前で書き出す

  sealform recovery export <秘密鍵.json> [--out <file.html>]
      秘密鍵を紙に印刷できる復旧コードにする（パスフレーズ無しで鍵を復元できるので厳重に保管）
  sealform recovery import [--out <dir>]
      復旧コードから秘密鍵ファイルを作り直す（新しいパスフレーズを決める）

  sealform check <url> [--keys <鍵の束.json>] [--fingerprint <SHA256:...>...] [--form-action <path>...] [--sealed-field <name>...] [--bundle] [--provenance]
                      [--script-hash <sha384-...>] [--json]
      公開中のページを外から点検する（JS・公開鍵の差し替え、送信ボタンの保護など）
      --form-action と --sealed-field で、守られているべきフォームと項目を登録できる
      --bundle は、一括暗号化（data-sealform-bundle）が外されていないかも確かめる
      --provenance は、配信中の JS の出所の証明（Sigstore）を GitHub CLI で確かめる
        （フォークを使うなら --provenance-repo <owner/repo>）
      問題があれば終了コード 1。定期実行して改ざんを検知する用途を想定
      ※ 点検に通っても、そのページで実際に暗号化されることまでは保証しない

  sealform sri
      同梱の sealform.js の integrity 値を表示する

  sealform opener [--port <番号>]
      復号ツールを http://localhost で開く（この端末だけから使える）。パスキーで守った鍵ファイルを
      作る・使うときに必要（パスキーはファイルを直接開いたときには使えないため）

パスフレーズは環境変数 SEALFORM_PASSPHRASE でも渡せる（自動化用）。`;

async function promptHidden(question: string): Promise<string> {
  const { stdin, stderr } = process;
  if (!stdin.isTTY) throw new Error("パスフレーズを入力できません。SEALFORM_PASSPHRASE を設定してください");
  stderr.write(question);
  stdin.setRawMode(true);
  stdin.resume();
  stdin.setEncoding("utf8");
  return new Promise((done, fail) => {
    let buf = "";
    const onData = (ch: string) => {
      for (const c of ch) {
        if (c === "\r" || c === "\n") {
          cleanup();
          stderr.write("\n");
          return done(buf);
        }
        if (c === "\u0003") {
          cleanup();
          stderr.write("\n");
          return fail(new Error("中断しました"));
        }
        if (c === "\u007f" || c === "\b") buf = [...buf].slice(0, -1).join("");
        else buf += c;
      }
    };
    const cleanup = () => {
      stdin.off("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
    };
    stdin.on("data", onData);
  });
}

async function passphrase(question: string, confirm: boolean): Promise<string> {
  const env = process.env.SEALFORM_PASSPHRASE;
  if (env) return env;
  const p = await promptHidden(question);
  if (confirm && (await promptHidden("もう一度: ")) !== p) throw new Error("パスフレーズが一致しません");
  return p;
}

async function exists(p: string) {
  return access(p).then(() => true, () => false);
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

async function cmdKeygen(args: string[]) {
  const { values } = parseArgs({
    args,
    options: { out: { type: "string", default: "." }, days: { type: "string", default: "365" }, label: { type: "string" } },
  });
  const dir = resolve(values.out!);
  const days = Number(values.days);
  if (!Number.isInteger(days) || days < 1 || days > 3650) throw new Error("--days は 1〜3650 の整数で指定してください");
  process.stderr.write(`秘密鍵を守るパスフレーズを決めてください（${MIN_PASSPHRASE_LENGTH} 文字以上）\n`);
  const pass = await passphrase("パスフレーズ: ", true);
  const kp = await generateKeyPair({ validDays: days, label: values.label });
  const pubPath = join(dir, `sealform-key-${kp.publicDoc.kid}.json`);
  const privPath = join(dir, `sealform-private-key-${kp.publicDoc.kid}.json`);
  const file = await protectPrivateKey(kp.privateKey, kp.publicDoc.publicKey, pass);
  kp.privateKey.fill(0);
  await mkdir(dir, { recursive: true });
  await writeFile(privPath, JSON.stringify(file, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  await writeFile(pubPath, JSON.stringify(kp.publicDoc, null, 2) + "\n", { flag: "wx" });
  console.log(`公開鍵: ${pubPath}
  → sealform keys add <鍵の束.json> ${basename(pubPath)} で、サイトに置く鍵の束に加えてください
秘密鍵: ${privPath}
  → サーバーには置かないでください。復号する担当者の手元だけで保管します
指紋:   ${kp.publicDoc.fingerprint}
有効期限: ${kp.publicDoc.expires}
  → 秘密鍵の紛失に備えて、sealform recovery export ${basename(privPath)} で紙の控えを作れます`);
}

async function ask(question: string, fallback: string): Promise<string> {
  if (!process.stdin.isTTY) return fallback;
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return (await rl.question(question)).trim() || fallback;
  } finally {
    rl.close();
  }
}

const escHtml = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);

/**
 * はじめての設定を3ステップで済ませる。
 * 1. 担当者の名前 2. パスフレーズ 3. ファイルを書き出す（秘密鍵・鍵の束・sealform.js・フォームの例）
 * 同じフォルダで再び実行すると、鍵の束に担当者を足し、フォームの例の指紋も更新する。
 */
async function cmdInit(args: string[]) {
  const { values } = parseArgs({
    args,
    options: {
      dir: { type: "string", default: "sealform-setup" },
      label: { type: "string" },
      action: { type: "string", default: "/contact" },
      days: { type: "string", default: "365" },
    },
  });
  const dir = resolve(values.dir!);
  const setPath = join(dir, "sealform-key.json");
  const set = await readKeySet(setPath);
  const days = Number(values.days);
  if (!Number.isInteger(days) || days < 1 || days > 3650) throw new Error("--days は 1〜3650 の整数で指定してください");
  const adding = set.keys.length > 0;
  process.stderr.write(adding ? `${setPath} に担当者を1人足します\n\n` : "sealform の設定を始めます\n\n");

  const n = set.keys.length + 1;
  process.stderr.write("[1/3] 担当者\n");
  const label = values.label ?? (await ask(`  名前（表示用。例: 相談員A）[担当者${n}]: `, `担当者${n}`));

  process.stderr.write(`\n[2/3] 秘密鍵を守るパスフレーズ（${MIN_PASSPHRASE_LENGTH} 文字以上。あとでパスキーにも切り替えられます）\n`);
  const pass = await passphrase("  パスフレーズ: ", true);

  const kp = await generateKeyPair({ validDays: days, label });
  const file = await protectPrivateKey(kp.privateKey, kp.publicDoc.publicKey, pass);
  kp.privateKey.fill(0);
  set.keys.push(kp.publicDoc);
  await loadKeys(set); // 上限や重複を確かめてから書き出す
  const fps = set.keys.filter((k) => Date.parse(k.expires) > Date.now()).map((k) => k.fingerprint);

  await mkdir(dir, { recursive: true });
  const privName = `sealform-private-key-${kp.publicDoc.kid}.json`;
  await writeFile(join(dir, privName), JSON.stringify(file, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  await writeFile(setPath, JSON.stringify(set, null, 2) + "\n");
  const js = await readFile(join(HERE, "sealform.js"));
  await writeFile(join(dir, "sealform.js"), js);
  const integrity = "sha384-" + createHash("sha384").update(js).digest("base64");
  const action = escHtml(values.action!);
  await writeFile(join(dir, "form-example.html"), `<!-- sealform のフォームの例。<script> と <form> の属性を、相談フォームにコピーしてください -->
<script src="/sealform.js" integrity="${integrity}" crossorigin="anonymous" defer></script>

<form method="post" action="${action}" enctype="multipart/form-data"
      data-sealform-key="/.well-known/sealform-key.json"
      data-sealform-fingerprint="${fps.join(" ")}">
  <label for="name">お名前（匿名可）</label>
  <input id="name" name="name">
  <label for="message">相談内容</label>
  <textarea id="message" name="message" required></textarea>
  <label for="attachment">添付ファイル（任意）</label>
  <input id="attachment" type="file" name="attachment">
  <p data-sealform-status aria-live="polite"></p>
  <!-- 送信ボタンは disabled のまま。暗号化の準備ができたら sealform が押せるようにします -->
  <button type="submit" disabled data-sealform-submit>暗号化して送信</button>
</form>
`);

  process.stderr.write(`\n[3/3] ファイルを作りました: ${dir}\n`);
  console.log(`
  ${privName}
      ${label} の秘密鍵。この人の手元だけに置き、サーバーには置かないでください
  sealform-key.json   → サイトの /.well-known/sealform-key.json に置く（担当者 ${set.keys.length} 人分）
  sealform.js         → サイトの /sealform.js に置く
  form-example.html   → <script> と <form> の属性を、相談フォームにコピーする

次にやること:
  1. sealform-key.json と sealform.js をサイトに置き、フォームを form-example.html のとおりにする
     （受け取る側の処理は README の「サーバー側」を参照。届くのは暗号文だけです）
  2. 届いた相談は npx sealform opener で開いた画面で読む（鍵を選ぶ → 貼る → 開く）
  3. 外から見張るなら: npx sealform check https://<サイト>/<フォームのページ> --keys ${relativeOrAbs(setPath)} --provenance

担当者を増やすときは、同じフォルダで npx sealform init --dir ${relativeOrAbs(dir)} をもう一度実行してください。
秘密鍵の紛失に備えて、npx sealform recovery export ${relativeOrAbs(join(dir, privName))} で紙の控えを作れます。`);
}

function relativeOrAbs(p: string) {
  const cwd = process.cwd();
  return p.startsWith(cwd + "/") ? p.slice(cwd.length + 1) : p;
}

async function readKeySet(path: string): Promise<KeySetDoc> {
  if (!(await exists(path))) return { sealform: 1, type: "key-set", keys: [] };
  const doc = JSON.parse(await readFile(path, "utf8"));
  if (doc?.type === "key-set") return doc as KeySetDoc;
  // 1つの公開鍵だけのファイル（v0.1 の形式）は束に変換する
  await loadPublicKey(doc).catch((e) => {
    if (!(e instanceof SealformError && e.code === "key-expired")) throw e;
  });
  return { sealform: 1, type: "key-set", keys: [doc as PublicKeyDoc] };
}

function describeSet(set: KeySetDoc) {
  const now = Date.now();
  for (const k of set.keys) {
    const expired = Date.parse(k.expires) <= now;
    console.log(`${expired ? "✗ 期限切れ" : "✓ 有効   "}  ${k.kid}  ${k.fingerprint}  〜${k.expires.slice(0, 10)}${k.label ? `  ${k.label}` : ""}`);
  }
  const active = set.keys.filter((k) => Date.parse(k.expires) > now);
  if (active.length > 0) {
    console.log(`\nHTML の data-sealform-fingerprint と sealform check に使う指紋:\n  ${active.map((k) => k.fingerprint).join(" ")}`);
  }
}

async function cmdKeys(args: string[]) {
  const [sub, setPath, ...rest] = args;
  if (!sub || !setPath) throw new Error("使い方: sealform keys add|remove|list <鍵の束.json> ...");
  const set = await readKeySet(setPath);
  if (sub === "list") {
    if (set.keys.length === 0) throw new Error(`${setPath} に鍵がありません`);
    return describeSet(set);
  }
  const notes: string[] = [];
  if (sub === "add") {
    if (rest.length === 0) throw new Error("加える公開鍵ファイルを指定してください");
    for (const p of rest) {
      const k = await loadPublicKey(JSON.parse(await readFile(p, "utf8")));
      if (set.keys.some((x) => x.kid === k.doc.kid)) {
        console.error(`! ${k.doc.kid} は既に入っています`);
        continue;
      }
      set.keys.push(k.doc);
      notes.push(`+ ${k.doc.kid}${k.doc.label ? `（${k.doc.label}）` : ""} を加えました`);
    }
  } else if (sub === "remove") {
    const kid = rest[0];
    const before = set.keys.length;
    set.keys = set.keys.filter((k) => k.kid !== kid);
    if (set.keys.length === before) throw new Error(`${kid} は鍵の束にありません`);
    if (set.keys.length === 0) throw new Error("最後の鍵は外せません。先に新しい鍵を add してください");
    notes.push(`- ${kid} を外しました。古い暗号文を開くために、この鍵の秘密鍵は手元に残してください`);
  } else {
    throw new Error(`不明なサブコマンドです: ${sub}`);
  }
  await loadKeys(set); // 有効な鍵が残っているか、上限を超えていないかを確かめてから保存する
  await writeFile(setPath, JSON.stringify(set, null, 2) + "\n");
  notes.forEach((n) => console.error(n));
  describeSet(set);
}

async function unlockAll(paths: string[]): Promise<PrivateKeyEntry[]> {
  const ring: PrivateKeyEntry[] = [];
  for (const p of paths) {
    const file = JSON.parse(await readFile(p, "utf8"));
    if (isPasskeyKeyFile(file)) {
      throw new Error(`${basename(p)} はパスキーで保護されています。パスキーはブラウザでしか使えないため、npx sealform opener で開いた復号ツールで復号してください`);
    }
    ring.push(await unlockPrivateKey(file, await passphrase(`パスフレーズ（${basename(p)}）: `, false)));
  }
  return ring;
}

async function cmdOpen(args: string[]) {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      key: { type: "string", multiple: true },
      form: { type: "string" },
      field: { type: "string" },
      out: { type: "string" },
      json: { type: "boolean" },
    },
  });
  if (!values.key?.length) throw new Error("--key に秘密鍵ファイルを指定してください（複数指定できます）");
  const expect = { form: values.form, field: values.field };

  // 入力を、暗号化された添付ファイルとテキストに振り分ける
  const sealedFiles: [string, Uint8Array][] = [];
  let text = "";
  if (positionals.length === 0) text = await readStdin();
  for (const p of positionals) {
    const buf = new Uint8Array(await readFile(p));
    if (isSealedFile(buf)) sealedFiles.push([p, buf]);
    else text += new TextDecoder().decode(buf) + "\n";
  }
  const tokens = findTokens(text);
  if (tokens.length === 0 && sealedFiles.length === 0) throw new Error("暗号文（sf1./sf2.〜）も、暗号化されたファイルも見つかりません");
  if (sealedFiles.length > 0 && !values.out) throw new Error("暗号化されたファイルを復号するには --out <フォルダ> を指定してください");

  const ring = await unlockAll(values.key);
  let failed = 0;
  const report = (ok: boolean, obj: Record<string, unknown>, human: string) => {
    if (!ok) failed++;
    if (values.json) console.log(JSON.stringify({ ok, ...obj }));
    else if (ok) console.log(human);
    else console.error(human);
  };

  for (const t of tokens) {
    try {
      const r = await openAny(ring, t, expect);
      if (r.kind === "form") {
        const body = r.fields.map(([n, vs]) => `${n}: ${vs.length === 0 ? "（未選択）" : vs.join(" / ")}`).join("\n");
        report(true, { form: r.form, field: r.field, kind: "form", sealedAt: r.sealedAt.toISOString(), fields: Object.fromEntries(r.fields) },
          `[${r.sealedAt.toISOString()}] ${r.form}（一括）\n${body}\n`);
      } else {
        const value = r.fields[0]![1][0]!;
        report(true, { form: r.form, field: r.field, sealedAt: r.sealedAt.toISOString(), value },
          `[${r.sealedAt.toISOString()}] ${r.form} / ${r.field}\n${value}\n`);
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      report(false, { error: msg, token: t.slice(0, 40) + "…" }, `✗ ${msg}（${t.slice(0, 40)}…）\n`);
    }
  }
  if (sealedFiles.length > 0) await mkdir(resolve(values.out!), { recursive: true });
  for (const [path, buf] of sealedFiles) {
    try {
      const r = await openFile(ring, buf, expect);
      // 同じ名前があれば上書きせず、番号を付ける
      const name = safeFileName(r.name);
      let dest = join(resolve(values.out!), name);
      for (let i = 1; await exists(dest); i++) dest = join(resolve(values.out!), name.replace(/(\.[^.]*)?$/, `-${i}$1`));
      await writeFile(dest, r.data, { flag: "wx", mode: 0o600 });
      report(true, { form: r.form, field: r.field, sealedAt: r.sealedAt.toISOString(), file: dest, type: r.type, bytes: r.data.length },
        `[${r.sealedAt.toISOString()}] ${r.form} / ${r.field}\n${basename(path)} → ${dest}（${r.type || "種類不明"}, ${r.data.length} バイト）\n`);
      r.data.fill(0);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      const info = (() => { try { return inspectFile(buf); } catch { return undefined; } })();
      report(false, { error: msg, file: path, recipients: info?.recipients }, `✗ ${basename(path)}: ${msg}\n`);
    }
  }
  ring.forEach((k) => k.privateKey.fill(0));
  const total = tokens.length + sealedFiles.length;
  process.stderr.write(`${total - failed}/${total} 件を復号しました\n`);
  if (failed) process.exitCode = 1;
}

async function cmdRecovery(args: string[]) {
  const [sub, ...rest] = args;
  if (sub === "export") {
    const { values, positionals } = parseArgs({ args: rest, allowPositionals: true, options: { out: { type: "string" } } });
    const keyPath = positionals[0];
    if (!keyPath) throw new Error("秘密鍵ファイルを指定してください");
    const file = JSON.parse(await readFile(keyPath, "utf8"));
    const { kid, privateKey } = await unlockPrivateKey(file, await passphrase(`パスフレーズ（${basename(keyPath)}）: `, false));
    const info = await describePrivateKey(privateKey);
    const code = await toRecoveryCode(privateKey);
    privateKey.fill(0);
    const out = values.out ?? `sealform-recovery-${kid}.html`;
    await writeFile(out, recoverySheetHtml({ code, kid, fingerprint: info.fingerprint, created: new Date().toISOString().slice(0, 10) }), { mode: 0o600, flag: "wx" });
    console.log(`復旧コードの印刷用ページ: ${out}
  → ブラウザで開いて印刷し、印刷したらこのファイルは削除してください（紙だけを残す）
  → この紙はパスフレーズ無しで鍵になります。金庫など鍵のかかる場所に保管してください`);
    return;
  }
  if (sub === "import") {
    const { values } = parseArgs({ args: rest, options: { out: { type: "string", default: "." } } });
    const code = process.stdin.isTTY ? await promptHidden("復旧コード: ") : (await readStdin()).trim();
    const privateKey = await fromRecoveryCode(code);
    const info = await describePrivateKey(privateKey);
    console.error(`kid: ${info.kid}\n指紋: ${info.fingerprint}\n→ 印刷した紙の kid・指紋と同じか確かめてください`);
    process.stderr.write(`新しいパスフレーズを決めてください（${MIN_PASSPHRASE_LENGTH} 文字以上）\n`);
    const file = await protectPrivateKey(privateKey, info.publicKey, await passphrase("新しいパスフレーズ: ", true));
    privateKey.fill(0);
    const dir = resolve(values.out!);
    await mkdir(dir, { recursive: true });
    const dest = join(dir, `sealform-private-key-${info.kid}.json`);
    await writeFile(dest, JSON.stringify(file, null, 2) + "\n", { mode: 0o600, flag: "wx" });
    console.log(`秘密鍵ファイルを作り直しました: ${dest}`);
    return;
  }
  throw new Error("使い方: sealform recovery export <秘密鍵.json> | sealform recovery import");
}

async function bundledScriptHashes(): Promise<string[]> {
  try {
    const h = JSON.parse(await readFile(join(HERE, "hashes.json"), "utf8")) as Record<string, string>;
    return Object.values(h);
  } catch {
    return [];
  }
}

/** 公式の配布元。Release ワークフローが Sigstore で署名している。 */
const OFFICIAL_REPO = "yotatameguchi-boop/sealform";

/**
 * gh attestation verify で、配信中の JS が「公式リポジトリの Release ワークフローがビルドしたもの」かを確かめる。
 * 検証そのものは GitHub CLI（Sigstore の公式の検証実装）に任せ、自前で署名の検証は書かない。
 */
function ghProvenance(repo: string) {
  return async (script: Uint8Array): Promise<{ ok: boolean; message: string }> => {
    const dir = await mkdtemp(join(tmpdir(), "sealform-check-"));
    const file = join(dir, "sealform.js");
    try {
      await writeFile(file, script);
      const r = spawnSync("gh", [
        "attestation", "verify", file, "--repo", repo,
        "--signer-workflow", `${repo}/.github/workflows/release.yml`, "--format", "json",
      ], { encoding: "utf8", timeout: 60_000 });
      if (r.error && (r.error as NodeJS.ErrnoException).code === "ENOENT") {
        return { ok: false, message: "出所の証明を確かめるには GitHub CLI（gh）が必要です" };
      }
      if (r.status !== 0) {
        const last = (r.stderr || r.stdout || "").trim().split("\n").filter(Boolean).at(-1) ?? `終了コード ${r.status}`;
        const why = /HTTP 404/.test(last) ? "証明が見つかりません。公式の配布物ではないか、署名を始める前（v0.4.0 以前）の版です" : last;
        return { ok: false, message: `配信中の JS に、${repo} の Release ワークフローによる出所の証明がありません（${why}）` };
      }
      let ref = "";
      try {
        const v = JSON.parse(r.stdout)[0]?.verificationResult?.signature?.certificate;
        ref = v?.sourceRepositoryRef ? `（${String(v.sourceRepositoryRef).replace("refs/tags/", "")}）` : "";
      } catch {}
      return { ok: true, message: `配信中の JS は ${repo} の Release ワークフローがビルドしたものです${ref}（Sigstore で確認）` };
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  };
}

async function cmdCheck(args: string[]) {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      fingerprint: { type: "string", multiple: true },
      "form-action": { type: "string", multiple: true },
      "sealed-field": { type: "string", multiple: true },
      bundle: { type: "boolean" },
      provenance: { type: "boolean" },
      "provenance-repo": { type: "string" },
      keys: { type: "string" },
      "script-hash": { type: "string", multiple: true },
      json: { type: "boolean" },
    },
  });
  const url = positionals[0];
  if (!url) throw new Error("点検するページの URL を指定してください");
  // --keys: 手元の鍵の束から、有効な鍵の指紋を読む（--fingerprint を並べる代わり）
  const fromKeys = values.keys
    ? (await readKeySet(values.keys)).keys.filter((k) => Date.parse(k.expires) > Date.now()).map((k) => k.fingerprint)
    : [];
  const findings = await checkSite(url, {
    fingerprints: [...fromKeys, ...(values.fingerprint ?? []).flatMap((f) => f.split(/[\s,]+/)).filter(Boolean)],
    knownScriptHashes: [...(await bundledScriptHashes()), ...(values["script-hash"] ?? [])],
    formActions: values["form-action"],
    sealedFields: values["sealed-field"],
    requireBundle: values.bundle,
    verifyProvenance: values.provenance ? ghProvenance(values["provenance-repo"] ?? OFFICIAL_REPO) : undefined,
  });
  const worst = worstLevel(findings);
  if (values.json) console.log(JSON.stringify({ url, result: worst, findings, note: CHECK_SCOPE_NOTE }, null, 2));
  else {
    const mark = { pass: "✓", warn: "!", fail: "✗" } as const;
    for (const f of findings) console.log(`${mark[f.level]} ${f.message}`);
    console.log(`\n結果: ${{ pass: "問題なし", warn: "警告あり", fail: "要対応" }[worst]}`);
    console.log(`※ ${CHECK_SCOPE_NOTE}`);
  }
  if (worst === "fail") process.exitCode = 1;
}

/**
 * 復号ツールを http://localhost で配信する。WebAuthn（パスキー）は file:// では使えず、
 * パスキーは登録したホスト名（rpId）に結びつくため、いつも同じ "localhost" で開けるようにする。
 * 配信するのは同梱の HTML 1つだけで、ページからこのサーバーへの通信は無い（CSP で禁止している）。
 */
async function cmdOpener(args: string[]) {
  const { values } = parseArgs({ args, options: { port: { type: "string", default: "8780" } } });
  const port = Number(values.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("--port の値が不正です");
  const html = await readFile(join(HERE, "sealform-opener.html"));
  const server = createServer((req, res) => {
    // 別のサイトから localhost を指す名前でたどり着かれても応じない（DNS リバインディング対策）
    const host = (req.headers.host ?? "").toLowerCase();
    if (host !== `localhost:${port}` || req.method !== "GET" || (req.url !== "/" && !req.url?.startsWith("/?"))) {
      res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
      return res.end("not found");
    }
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
    });
    res.end(html);
  });
  await new Promise<void>((ok, ng) => {
    server.once("error", ng);
    server.listen(port, "localhost", () => ok());
  });
  console.log(`復号ツール: http://localhost:${port}/
  → ブラウザでこのアドレスを開いてください（この端末からだけ使えます）
  → パスキーは "localhost" に結びつきます。いつもこのアドレス（ポート番号は変わっても可）で開いてください
  → 終わったら Ctrl+C で止めてください`);
}

async function cmdSri() {
  const js = await readFile(join(HERE, "sealform.js"));
  console.log("sha384-" + createHash("sha384").update(js).digest("base64"));
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  switch (cmd) {
    case "init": return cmdInit(rest);
    case "keygen": return cmdKeygen(rest);
    case "keys": return cmdKeys(rest);
    case "open": return cmdOpen(rest);
    case "recovery": return cmdRecovery(rest);
    case "check": return cmdCheck(rest);
    case "sri": return cmdSri();
    case "opener": return cmdOpener(rest);
    case "fingerprint": {
      const k = await loadPublicKey(JSON.parse(await readFile(rest[0]!, "utf8")));
      return console.log(k.doc.fingerprint);
    }
    case "--version": case "-v": return console.log(__SEALFORM_VERSION__);
    default:
      console.log(HELP);
      if (cmd && cmd !== "help" && cmd !== "--help" && cmd !== "-h") process.exitCode = 2;
  }
}

main().catch((e) => {
  console.error(`エラー: ${e instanceof Error ? e.message : String(e)}`);
  process.exitCode = 1;
});
