// オフライン復号ツール（dist/sealform-opener.html に1ファイルとして埋め込まれる）
//
// 使う人の手順は3つだけ: 1. 鍵を選ぶ 2. 暗号文を入れる 3. 開く
// - パスフレーズの入力欄は、パスフレーズで守った鍵を選んだときだけ出す
// - パスキーで守った鍵は、開くときに本人確認（指紋・顔・PIN）を求める
// - パスフレーズの鍵で開けたら、その場で「次からパスキーで開く」を案内する
import { findTokens, isSealedFile, openAny, openFile, safeFileName, type PrivateKeyEntry } from "./core.js";
import { isPasskeyKeyFile, passkeyRequestOf, protectWithPasskey, unlockPrivateKey, unlockWithPasskey } from "./keyfile.js";
import { evaluatePasskey, passkeyUnavailableReason, registerPasskey } from "./passkey.js";
import { toHex } from "./encoding.js";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

const keyInput = $<HTMLInputElement>("key");
const keyInfo = $<HTMLElement>("key-info");
const passRow = $<HTMLElement>("pass-row");
const passInput = $<HTMLInputElement>("pass");
const tokensInput = $<HTMLTextAreaElement>("tokens");
const fileInput = $<HTMLInputElement>("tokens-file");
const drop = $<HTMLElement>("drop");
const fileList = $<HTMLUListElement>("sealed-files");
const formInput = $<HTMLInputElement>("expect-form");
const runBtn = $<HTMLButtonElement>("run");
const clearBtn = $<HTMLButtonElement>("clear");
const statusEl = $<HTMLElement>("status");
const results = $<HTMLTableSectionElement>("results");
const table = $<HTMLTableElement>("result-table");
const offer = $<HTMLElement>("passkey-offer");
const pkCreate = $<HTMLButtonElement>("pk-create");
const pkStatus = $<HTMLElement>("pk-status");

/** 選んだ鍵ファイル（中身を読んだもの）。 */
let keyFiles: { name: string; file: unknown; passkey: boolean }[] = [];
/** 読み込んだ暗号化ファイル（.sf）。テキストのファイルは暗号文の欄に足す。 */
let sealedFiles: { name: string; data: Uint8Array }[] = [];
/** ダウンロード用 URL。消去するときに解放する。 */
let objectUrls: string[] = [];
/** パスフレーズで開けた鍵。パスキーの登録に使うため、案内を出している間だけ持っておく（最長 5 分）。 */
let forPasskey: { kid: string; publicKey: string; privateKey: Uint8Array }[] = [];
let forPasskeyTimer: number | undefined;

function say(msg: string, kind: "info" | "error" = "info") {
  statusEl.textContent = msg;
  statusEl.dataset.kind = kind;
}

function pkSay(msg: string | Node, kind: "info" | "error" = "info") {
  pkStatus.replaceChildren(msg);
  pkStatus.dataset.kind = kind;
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

function forgetForPasskey() {
  forPasskey.forEach((k) => k.privateKey.fill(0));
  forPasskey = [];
  clearTimeout(forPasskeyTimer);
  offer.hidden = true;
}

// ---------------------------------------------------------------- 1. 鍵を選ぶ

keyInput.addEventListener("change", async () => {
  keyFiles = [];
  const bad: string[] = [];
  for (const f of Array.from(keyInput.files ?? [])) {
    try {
      const file = JSON.parse(await f.text());
      keyFiles.push({ name: f.name, file, passkey: isPasskeyKeyFile(file) });
    } catch {
      bad.push(f.name);
    }
  }
  const pk = keyFiles.filter((k) => k.passkey).length;
  const pw = keyFiles.length - pk;
  passRow.hidden = pw === 0;
  const parts = [];
  if (pw) parts.push(`パスフレーズで開く鍵 ${pw} 個`);
  if (pk) parts.push(`パスキー（指紋・顔・PIN）で開く鍵 ${pk} 個`);
  keyInfo.textContent =
    (parts.length ? `選んだ鍵: ${parts.join("・")}` : "鍵ファイルが選ばれていません") +
    (bad.length ? `（読めないファイル: ${bad.join(", ")}）` : "");
  if (pw) passInput.focus();
});

// ---------------------------------------------------------------- 2. 暗号文を入れる

function renderFileList() {
  fileList.replaceChildren(
    ...sealedFiles.map((f) => {
      const li = document.createElement("li");
      li.textContent = `添付ファイル ${f.name}（${f.data.length.toLocaleString()} バイト）`;
      return li;
    }),
  );
}

async function addFiles(files: File[]) {
  for (const f of files) {
    const data = new Uint8Array(await f.arrayBuffer());
    if (isSealedFile(data)) sealedFiles.push({ name: f.name, data });
    else tokensInput.value += (tokensInput.value ? "\n" : "") + new TextDecoder().decode(data);
  }
  renderFileList();
}

fileInput.addEventListener("change", async () => {
  await addFiles(Array.from(fileInput.files ?? []));
  fileInput.value = "";
});

drop.addEventListener("dragover", (e) => {
  if (!e.dataTransfer?.types.includes("Files")) return;
  e.preventDefault();
  drop.classList.add("over");
});
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", async (e) => {
  drop.classList.remove("over");
  const files = Array.from(e.dataTransfer?.files ?? []);
  if (files.length === 0) return;
  e.preventDefault();
  await addFiles(files);
});

// ---------------------------------------------------------------- 3. 開く

runBtn.addEventListener("click", async () => {
  results.replaceChildren();
  releaseUrls();
  forgetForPasskey();
  table.hidden = true;
  if (keyFiles.length === 0) return say("1 で秘密鍵ファイルを選んでください", "error");
  const tokens = findTokens(tokensInput.value);
  if (tokens.length === 0 && sealedFiles.length === 0) {
    return say("2 に暗号文（sf2. で始まる文字列）か、暗号化されたファイルを入れてください", "error");
  }
  if (keyFiles.some((k) => !k.passkey) && !passInput.value) {
    passInput.focus();
    return say("パスフレーズを入れてください", "error");
  }
  runBtn.disabled = true;
  say("鍵を開いています…（鍵1つにつき数秒かかります）");
  const ring: PrivateKeyEntry[] = [];
  const keyErrors: string[] = [];
  // 同じパスキーで守った鍵が複数あっても、本人確認は1回で済ませる
  const prfCache = new Map<string, Uint8Array>();
  for (const k of keyFiles) {
    try {
      if (k.passkey) {
        const req = await passkeyRequestOf(k.file);
        const cacheKey = `${toHex(req.credentialId)}.${toHex(req.salt)}`;
        let prf = prfCache.get(cacheKey);
        if (!prf) {
          say("パスキーで本人確認してください（指紋・顔・PIN）");
          prf = await evaluatePasskey(req);
          prfCache.set(cacheKey, prf);
        }
        ring.push(await unlockWithPasskey(k.file, prf));
      } else {
        const unlocked = await unlockPrivateKey(k.file, passInput.value);
        ring.push(unlocked);
        forPasskey.push({ kid: unlocked.kid, privateKey: unlocked.privateKey.slice(), publicKey: (k.file as { publicKey: string }).publicKey });
      }
    } catch (e) {
      keyErrors.push(`${k.name}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  prfCache.forEach((p) => p.fill(0));
  passInput.value = "";
  if (ring.length === 0) {
    runBtn.disabled = false;
    forgetForPasskey();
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
    `${total} 件中 ${ok} 件を開きました。結果はこの画面にだけ表示され、保存されません。${keyNote}`,
    ok === total && !keyErrors.length ? "info" : "error",
  );

  // パスフレーズで開けた鍵があり、パスキーが使える画面なら、次からパスキーで開けるよう案内する
  if (forPasskey.length > 0 && !passkeyUnavailableReason()) {
    pkSay("");
    pkCreate.hidden = false;
    offer.hidden = false;
    forPasskeyTimer = window.setTimeout(forgetForPasskey, 5 * 60_000);
  } else {
    forgetForPasskey();
  }
});

clearBtn.addEventListener("click", () => {
  results.replaceChildren();
  releaseUrls();
  forgetForPasskey();
  table.hidden = true;
  tokensInput.value = "";
  passInput.value = "";
  sealedFiles = [];
  renderFileList();
  say("消去しました");
});

// ---------------------------------------------------------------- パスキーの登録（3 のあとの案内）

pkCreate.addEventListener("click", async () => {
  if (forPasskey.length === 0) return;
  pkCreate.disabled = true;
  try {
    pkSay("パスキーを登録してください（端末の案内に従って、指紋・顔・PIN で確認します）");
    const reg = await registerPasskey({ kid: forPasskey[0]!.kid, label: "" });
    // 1つのパスキーで、開けた鍵のすべてを守る（鍵ごとに kid を混ぜて別の鍵を導く）
    const outs = [];
    for (const k of forPasskey) outs.push(await protectWithPasskey(k.privateKey, k.publicKey, reg.prf, reg));
    // 作った鍵ファイルが本当に開けるかを確かめる（登録時の値しか無ければ、もう一度本人確認を求める）
    let prf = reg.prf;
    if (!reg.checked) {
      pkSay("作った鍵ファイルを開けるか確かめます。もう一度本人確認してください");
      prf = await evaluatePasskey(reg);
    }
    for (const [i, out] of outs.entries()) {
      const back = await unlockWithPasskey(out, prf);
      const orig = forPasskey[i]!.privateKey;
      const same = back.privateKey.length === orig.length && back.privateKey.every((b, j) => b === orig[j]);
      back.privateKey.fill(0);
      if (!same) throw new Error("作った鍵ファイルを開けませんでした");
    }
    reg.prf.fill(0);
    prf.fill(0);

    const span = document.createElement("span");
    span.append("登録しました。次の鍵ファイルを保存して、次からはこちらを選んでください（パスフレーズは不要です）: ");
    outs.forEach((out, i) => {
      const url = URL.createObjectURL(new Blob([JSON.stringify(out, null, 2) + "\n"], { type: "application/json" }));
      objectUrls.push(url);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sealform-private-key-${out.kid}-passkey.json`;
      a.textContent = `${a.download} を保存`;
      if (i) span.append(" ・ ");
      span.append(a);
    });
    span.append("。元の鍵ファイル（または紙の復旧コード）は、パスキーを失くしたときの予備として残してください。");
    pkSay(span);
    pkCreate.hidden = true;
    forPasskey.forEach((k) => k.privateKey.fill(0));
    forPasskey = [];
    clearTimeout(forPasskeyTimer);
  } catch (e) {
    pkSay(e instanceof Error ? e.message : String(e), "error");
  } finally {
    pkCreate.disabled = false;
  }
});
