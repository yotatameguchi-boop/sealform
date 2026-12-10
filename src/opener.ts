// オフライン復号ツール（dist/sealform-opener.html に1ファイルとして埋め込まれる）
import { findTokens, isSealedFile, openAny, openFile, safeFileName, type PrivateKeyEntry } from "./core.js";
import { isPasskeyKeyFile, passkeyRequestOf, protectWithPasskey, unlockPrivateKey, unlockWithPasskey } from "./keyfile.js";
import { evaluatePasskey, passkeyUnavailableReason, registerPasskey } from "./passkey.js";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

const keyInput = $<HTMLInputElement>("key");
const passInput = $<HTMLInputElement>("pass");
const tokensInput = $<HTMLTextAreaElement>("tokens");
const fileInput = $<HTMLInputElement>("tokens-file");
const fileList = $<HTMLUListElement>("sealed-files");
const formInput = $<HTMLInputElement>("expect-form");
const runBtn = $<HTMLButtonElement>("run");
const clearBtn = $<HTMLButtonElement>("clear");
const statusEl = $<HTMLElement>("status");
const results = $<HTMLTableSectionElement>("results");
const table = $<HTMLTableElement>("result-table");

/** 読み込んだ暗号化ファイル（.sf）。テキストのファイルは暗号文の欄に足す。 */
let sealedFiles: { name: string; data: Uint8Array }[] = [];
/** 復号したファイルのダウンロード用 URL。消去するときに解放する。 */
let objectUrls: string[] = [];

function renderFileList() {
  fileList.replaceChildren(
    ...sealedFiles.map((f) => {
      const li = document.createElement("li");
      li.textContent = `${f.name}（${f.data.length.toLocaleString()} バイト）`;
      return li;
    }),
  );
}

fileInput.addEventListener("change", async () => {
  for (const f of Array.from(fileInput.files ?? [])) {
    const data = new Uint8Array(await f.arrayBuffer());
    if (isSealedFile(data)) sealedFiles.push({ name: f.name, data });
    else tokensInput.value += (tokensInput.value ? "\n" : "") + new TextDecoder().decode(data);
  }
  fileInput.value = "";
  renderFileList();
});

function say(msg: string, kind: "info" | "error" = "info") {
  statusEl.textContent = msg;
  statusEl.dataset.kind = kind;
}

function row(cells: (string | Node)[], cls?: string) {
  const tr = document.createElement("tr");
  if (cls) tr.className = cls;
  for (const c of cells) {
    const td = document.createElement("td");
    td.append(c);
    tr.append(td);
  }
  results.append(tr);
}

function releaseUrls() {
  objectUrls.forEach((u) => URL.revokeObjectURL(u));
  objectUrls = [];
}

runBtn.addEventListener("click", async () => {
  results.replaceChildren();
  releaseUrls();
  table.hidden = true;
  const keyFiles = Array.from(keyInput.files ?? []);
  if (keyFiles.length === 0) return say("秘密鍵ファイルを選んでください", "error");
  const tokens = findTokens(tokensInput.value);
  if (tokens.length === 0 && sealedFiles.length === 0) {
    return say("暗号文（sf1./sf2. で始まる文字列）も、暗号化されたファイルもありません", "error");
  }
  runBtn.disabled = true;
  say("鍵を開いています…（鍵1つにつき数秒かかります）");
  const ring: PrivateKeyEntry[] = [];
  const keyErrors: string[] = [];
  for (const f of keyFiles) {
    try {
      const file = JSON.parse(await f.text());
      if (isPasskeyKeyFile(file)) {
        // パスキーで守った鍵: 本人確認（指紋・顔・PIN）をして PRF の出力を得る
        say(`パスキーで本人確認してください（${f.name}）`);
        const prf = await evaluatePasskey(await passkeyRequestOf(file));
        ring.push(await unlockWithPasskey(file, prf));
        prf.fill(0);
      } else {
        ring.push(await unlockPrivateKey(file, passInput.value));
      }
    } catch (e) {
      keyErrors.push(`${f.name}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  passInput.value = "";
  if (ring.length === 0) {
    runBtn.disabled = false;
    return say(keyErrors.join(" / "), "error");
  }
  const expect = { form: formInput.value.trim() || undefined };
  let ok = 0;
  for (const t of tokens) {
    try {
      const r = await openAny(ring, t, expect);
      if (r.kind === "form") {
        // 一括暗号化: 項目ごとに1行ずつ表示する
        for (const [name, values] of r.fields) {
          const pre = document.createElement("pre");
          pre.textContent = values.length === 0 ? "（未選択）" : values.join("\n");
          row([r.sealedAt.toLocaleString("ja-JP"), r.form, name, pre]);
        }
      } else {
        const pre = document.createElement("pre");
        pre.textContent = r.fields[0]![1][0]!;
        row([r.sealedAt.toLocaleString("ja-JP"), r.form, r.field, pre]);
      }
      ok++;
    } catch (e) {
      row(["—", "—", "—", `✗ ${e instanceof Error ? e.message : String(e)}`], "error");
    }
  }
  for (const f of sealedFiles) {
    try {
      const r = await openFile(ring, f.data, expect);
      const url = URL.createObjectURL(new Blob([r.data as BlobPart], { type: "application/octet-stream" }));
      objectUrls.push(url);
      const a = document.createElement("a");
      a.href = url;
      a.download = safeFileName(r.name);
      a.textContent = `${safeFileName(r.name)} を保存`;
      const span = document.createElement("span");
      span.append(a, `（${r.type || "種類不明"}・${r.data.length.toLocaleString()} バイト）`);
      row([r.sealedAt.toLocaleString("ja-JP"), r.form, r.field, span]);
      ok++;
    } catch (e) {
      row(["—", "—", "—", `✗ ${f.name}: ${e instanceof Error ? e.message : String(e)}`], "error");
    }
  }
  ring.forEach((k) => k.privateKey.fill(0));
  table.hidden = false;
  runBtn.disabled = false;
  const total = tokens.length + sealedFiles.length;
  const keyNote = keyErrors.length ? `（開けなかった鍵: ${keyErrors.join(" / ")}）` : "";
  say(
    `${total} 件中 ${ok} 件を復号しました。結果はこの画面にだけ表示され、保存されません。${keyNote}`,
    ok === total && !keyErrors.length ? "info" : "error",
  );
});

clearBtn.addEventListener("click", () => {
  results.replaceChildren();
  releaseUrls();
  table.hidden = true;
  tokensInput.value = "";
  passInput.value = "";
  sealedFiles = [];
  renderFileList();
  say("消去しました");
});

// ---------------------------------------------------------------- パスキーで守った鍵ファイルを作る

const pkKey = $<HTMLInputElement>("pk-key");
const pkPass = $<HTMLInputElement>("pk-pass");
const pkLabel = $<HTMLInputElement>("pk-label");
const pkCreate = $<HTMLButtonElement>("pk-create");
const pkStatus = $<HTMLElement>("pk-status");

function pkSay(msg: string | Node, kind: "info" | "error" = "info") {
  pkStatus.replaceChildren(msg);
  pkStatus.dataset.kind = kind;
}

const unavailable = passkeyUnavailableReason();
if (unavailable) {
  pkCreate.disabled = true;
  pkSay(unavailable, "error");
}

pkCreate.addEventListener("click", async () => {
  const f = pkKey.files?.[0];
  if (!f) return pkSay("元の秘密鍵ファイルを選んでください", "error");
  pkCreate.disabled = true;
  let privateKey: Uint8Array | undefined;
  try {
    pkSay("鍵を開いています…");
    const file = JSON.parse(await f.text());
    if (isPasskeyKeyFile(file)) throw new Error("パスフレーズで守った鍵ファイルを選んでください");
    const unlocked = await unlockPrivateKey(file, pkPass.value);
    privateKey = unlocked.privateKey;
    pkPass.value = "";
    pkSay("パスキーを登録してください（端末の案内に従って、指紋・顔・PIN で確認します）");
    const label = pkLabel.value.trim();
    const reg = await registerPasskey({ kid: unlocked.kid, label });
    const out = await protectWithPasskey(privateKey, file.publicKey, reg.prf, { ...reg, label: label || undefined });
    reg.prf.fill(0);
    // 作ったファイルが本当に開けるかを、その場で確かめる（もう一度本人確認を求める）
    pkSay("作った鍵ファイルを開けるか確かめます。もう一度本人確認してください");
    const check = await evaluatePasskey(await passkeyRequestOf(out));
    const back = await unlockWithPasskey(out, check);
    check.fill(0);
    const same = back.privateKey.length === privateKey.length && back.privateKey.every((b, i) => b === privateKey![i]);
    back.privateKey.fill(0);
    if (!same) throw new Error("作った鍵ファイルを開けませんでした");

    const url = URL.createObjectURL(new Blob([JSON.stringify(out, null, 2) + "\n"], { type: "application/json" }));
    objectUrls.push(url);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sealform-private-key-${unlocked.kid}-passkey.json`;
    a.textContent = `${a.download} を保存`;
    const span = document.createElement("span");
    span.append("パスキーで守った鍵ファイルができました: ", a, "。元のパスフレーズの鍵ファイル（または紙の復旧コード）は、予備として安全な場所に残してください。");
    pkSay(span);
  } catch (e) {
    pkSay(e instanceof Error ? e.message : String(e), "error");
  } finally {
    privateKey?.fill(0);
    pkCreate.disabled = !!unavailable;
  }
});
