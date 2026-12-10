// 壊れた入力・書き換えられた入力を大量に与えて、次を確かめるファズテスト（fast-check）。
// - 落ちない: 検証関数は例外を出さずに true/false を返す。解析・復号は SealformError だけを投げる
// - すり替えられない: 書き換えた暗号文が復号に成功するなら、中身は元と同じ（別の中身にはならない）
// - 3つの検証関数（Node・PHP・Python）が、書き換えた入力でも同じ判定をする（差分ファズ）
// 回数は FUZZ_RUNS で増やせる（既定は CI 向けに控えめ。例: FUZZ_RUNS=5000 npx vitest run test/fuzz.test.ts）
import { beforeAll, describe, expect, it } from "vitest";
import fc from "fast-check";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  generateKeyPair, inspect, inspectFile, isSealed, isSealedFile, isSealedForm, loadKeys, open, openAny,
  openFile, openForm, seal, sealFile, sealForm, SealformError, type KeyPair, type LoadedPublicKey,
} from "../src/core.js";
import { fromRecoveryCode, toRecoveryCode } from "../src/recovery.js";
import { protectPrivateKey, unlockPrivateKey } from "../src/keyfile.js";
import { checkSite } from "../src/check.js";

const RUNS = Number(process.env.FUZZ_RUNS ?? 200);
const opts = (scale = 1) => ({ numRuns: Math.max(10, Math.round(RUNS * scale)) });
const ctx = { form: "/contact", field: "body" };
const fctx = { form: "/contact", field: "sealform" };

let kp: KeyPair;
let keys: LoadedPublicKey[];
let ring: { kid: string; privateKey: Uint8Array };
let textToken: string;
let formToken: string;
let fileBytes: Uint8Array;
const FILE_DATA = new TextEncoder().encode("ファイルの中身");
const FIELDS: [string, string[]][] = [["name", ["山田"]], ["tel", [""]], ["agree", []]];

beforeAll(async () => {
  kp = await generateKeyPair();
  keys = await loadKeys(kp.publicDoc);
  ring = { kid: kp.publicDoc.kid, privateKey: kp.privateKey };
  textToken = await seal(keys, "元の相談内容", ctx);
  formToken = await sealForm(keys, FIELDS, fctx);
  fileBytes = await sealFile(keys, FILE_DATA, { name: "a.txt", type: "text/plain" }, { form: "/contact", field: "attachment" });
});

// ---------------------------------------------------------------- 入力の作り方

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const TOKEN_CHARS = B64 + ".=+/ \n";

/** 文字列への書き換え: 1文字の置き換え・削除・挿入・切り詰め・区切りの入れ替えなどを1〜3回。 */
const strEdit = fc.oneof(
  fc.record({ op: fc.constant("set" as const), at: fc.nat(), ch: fc.constantFrom(...TOKEN_CHARS) }),
  fc.record({ op: fc.constant("del" as const), at: fc.nat(), len: fc.integer({ min: 1, max: 8 }) }),
  fc.record({ op: fc.constant("ins" as const), at: fc.nat(), s: fc.string({ unit: fc.constantFrom(...TOKEN_CHARS), maxLength: 8 }) }),
  fc.record({ op: fc.constant("cut" as const), at: fc.nat() }),
  fc.record({ op: fc.constant("swap" as const), a: fc.nat(), b: fc.nat() }),
);
type StrEdit = typeof strEdit extends fc.Arbitrary<infer T> ? T : never;

function applyStr(s: string, edits: StrEdit[]): string {
  for (const e of edits) {
    const n = Math.max(1, s.length);
    if (e.op === "set") { const i = e.at % n; s = s.slice(0, i) + e.ch + s.slice(i + 1); }
    else if (e.op === "del") { const i = e.at % n; s = s.slice(0, i) + s.slice(i + e.len); }
    else if (e.op === "ins") { const i = e.at % (s.length + 1); s = s.slice(0, i) + e.s + s.slice(i); }
    else if (e.op === "cut") s = s.slice(0, e.at % n);
    else {
      // "." で区切った部分を入れ替える（見出し・宛先・本文の取り違え）
      const parts = s.split(".");
      const i = e.a % parts.length, j = e.b % parts.length;
      [parts[i], parts[j]] = [parts[j]!, parts[i]!];
      s = parts.join(".");
    }
  }
  return s;
}
const strEdits = fc.array(strEdit, { minLength: 1, maxLength: 3 });

/** バイト列への書き換え。 */
const byteEdit = fc.oneof(
  fc.record({ op: fc.constant("flip" as const), at: fc.nat(), bit: fc.integer({ min: 0, max: 7 }) }),
  fc.record({ op: fc.constant("set" as const), at: fc.nat(), v: fc.integer({ min: 0, max: 255 }) }),
  fc.record({ op: fc.constant("cut" as const), at: fc.nat() }),
  fc.record({ op: fc.constant("ins" as const), at: fc.nat(), b: fc.uint8Array({ maxLength: 16 }) }),
);
type ByteEdit = typeof byteEdit extends fc.Arbitrary<infer T> ? T : never;

function applyBytes(src: Uint8Array, edits: ByteEdit[]): Uint8Array {
  let b = src.slice();
  for (const e of edits) {
    const n = Math.max(1, b.length);
    if (e.op === "flip") { if (b.length) b[e.at % n]! ^= 1 << e.bit; }
    else if (e.op === "set") { if (b.length) b[e.at % n] = e.v; }
    else if (e.op === "cut") b = b.slice(0, e.at % n);
    else { const i = e.at % (b.length + 1); b = Uint8Array.from([...b.subarray(0, i), ...e.b, ...b.subarray(i)]); }
  }
  return b;
}
const byteEdits = fc.array(byteEdit, { minLength: 1, maxLength: 3 });

/** 例外が SealformError であることを確かめる（それ以外の例外は、想定していない入力で落ちたということ）。 */
async function onlySealformError(f: () => Promise<unknown> | unknown): Promise<unknown> {
  try {
    return await f();
  } catch (e) {
    if (!(e instanceof SealformError)) throw new Error(`SealformError 以外の例外: ${e instanceof Error ? e.stack : e}`);
    return undefined;
  }
}

// ---------------------------------------------------------------- 検証関数（サーバー側）

describe("検証関数は落ちない", () => {
  it("任意の文字列で isSealed / isSealedForm は true/false を返し、例外を出さない", () => {
    fc.assert(fc.property(fc.oneof(fc.string(), fc.string({ unit: fc.constantFrom(...TOKEN_CHARS) })), (s) => {
      expect(typeof isSealed(s)).toBe("boolean");
      expect(typeof isSealedForm(s)).toBe("boolean");
    }), opts(5));
  });

  it("任意の値（文字列以外）でも false を返す", () => {
    fc.assert(fc.property(fc.anything(), (v) => {
      if (typeof v !== "string") {
        expect(isSealed(v)).toBe(false);
        expect(isSealedForm(v)).toBe(false);
      }
    }), opts());
  });

  it("任意のバイト列で isSealedFile は true/false を返す", () => {
    fc.assert(fc.property(fc.uint8Array({ maxLength: 2048 }), (b) => {
      expect(typeof isSealedFile(b)).toBe("boolean");
    }), opts(5));
  });

  it("isSealed / isSealedForm が true なら、解析もでき種類も合っている（判定と解析が食い違わない）", () => {
    fc.assert(fc.property(fc.constantFrom("text", "form"), strEdits, (kind, edits) => {
      const s = applyStr(kind === "text" ? textToken : formToken, edits);
      if (isSealed(s)) expect(inspect(s).kind).toBe("text");
      if (isSealedForm(s)) expect(inspect(s).kind).toBe("form");
      expect(isSealed(s) && isSealedForm(s)).toBe(false);
    }), opts(5));
  });
});

// ---------------------------------------------------------------- 解析と復号

describe("解析・復号は SealformError だけを投げ、中身をすり替えられない", () => {
  it("任意の文字列の inspect", async () => {
    await fc.assert(fc.asyncProperty(fc.string({ unit: fc.constantFrom(...TOKEN_CHARS), maxLength: 300 }), async (s) => {
      await onlySealformError(() => inspect(s));
    }), opts(5));
  });

  it("書き換えた文字列の暗号文: 復号に失敗するか、元と同じ中身が出る", async () => {
    await fc.assert(fc.asyncProperty(strEdits, async (edits) => {
      const s = applyStr(textToken, edits);
      const r = await onlySealformError(() => open(ring, s));
      if (r) expect((r as { plaintext: string }).plaintext).toBe("元の相談内容");
    }), opts(0.5));
  });

  it("書き換えたフォーム一式: 復号に失敗するか、元と同じ中身が出る", async () => {
    await fc.assert(fc.asyncProperty(strEdits, async (edits) => {
      const s = applyStr(formToken, edits);
      const r = await onlySealformError(() => openForm(ring, s));
      if (r) expect((r as { fields: unknown }).fields).toEqual(FIELDS);
      await onlySealformError(() => openAny(ring, s));
    }), opts(0.5));
  });

  it("書き換えたファイル: 復号に失敗するか、元と同じ中身が出る", async () => {
    await fc.assert(fc.asyncProperty(byteEdits, async (edits) => {
      const b = applyBytes(fileBytes, edits);
      await onlySealformError(() => inspectFile(b));
      const r = await onlySealformError(() => openFile(ring, b));
      if (r) expect(Array.from((r as { data: Uint8Array }).data)).toEqual(Array.from(FILE_DATA));
    }), opts(0.5));
  });

  it("書き換えた公開鍵は loadKeys で SealformError になるか、元の鍵として読める", async () => {
    const json = JSON.stringify(kp.publicDoc);
    await fc.assert(fc.asyncProperty(strEdits, async (edits) => {
      let doc: unknown;
      try { doc = JSON.parse(applyStr(json, edits)); } catch { return; }
      const r = (await onlySealformError(() => loadKeys(doc))) as LoadedPublicKey[] | undefined;
      if (r) expect(r[0]!.doc.publicKey).toBe(kp.publicDoc.publicKey);
    }), opts(0.5));
  });
});

// ---------------------------------------------------------------- 復旧コードと秘密鍵ファイル

describe("復旧コードと秘密鍵ファイル", () => {
  it("書き換えた復旧コードは拒否されるか、元の鍵に戻る（別の鍵にはならない）", async () => {
    const code = await toRecoveryCode(kp.privateKey);
    await fc.assert(fc.asyncProperty(strEdits, async (edits) => {
      let out: Uint8Array | undefined;
      try { out = await fromRecoveryCode(applyStr(code, edits)); } catch (e) { expect(e).toBeInstanceOf(Error); return; }
      expect(Array.from(out)).toEqual(Array.from(kp.privateKey));
    }), opts());
  });

  it("任意の文字列の復旧コードで落ちない", async () => {
    await fc.assert(fc.asyncProperty(fc.string({ maxLength: 120 }), async (s) => {
      try { await fromRecoveryCode(s); } catch (e) { expect(e).toBeInstanceOf(Error); }
    }), opts());
  });

  it("書き換えた秘密鍵ファイルは開けないか、元の鍵として開ける（Argon2 の設定値は書き換えない）", async () => {
    const pass = "fuzz-passphrase-123";
    const file = await protectPrivateKey(kp.privateKey, kp.publicDoc.publicKey, pass);
    const fields = ["kid", "publicKey", "iv", "ciphertext", "type"] as const;
    await fc.assert(fc.asyncProperty(fc.constantFrom(...fields), strEdits, async (field, edits) => {
      const f = { ...file, [field]: applyStr(String((file as Record<string, unknown>)[field]), edits) };
      try {
        const r = await unlockPrivateKey(f, pass);
        expect(Array.from(r.privateKey)).toEqual(Array.from(kp.privateKey));
      } catch (e) {
        expect(e).toBeInstanceOf(Error);
      }
    }), opts(0.1));
  }, 120_000);
});

// ---------------------------------------------------------------- check の HTML 解析

describe("check は壊れた HTML でも落ちない", () => {
  const piece = fc.constantFrom(
    "<form", "</form>", "<form method=post action=/c data-sealform-key=/k.json>", "<input name=a data-seal>",
    "<button disabled data-sealform-submit>", "<script src=/sealform.js integrity=sha384-x>", "</script>",
    "<!--", "-->", "<template>", "</template>", "<noscript>", "<meta http-equiv=Content-Security-Policy content=\"script-src 'self'\">",
    "<textarea>", "</textarea>", "<input form=f name=b>", "<form id=f>", "\"", "'", ">", "<", "&amp;", " ",
  );
  it("断片を組み合わせた HTML で、結果の一覧を返す", async () => {
    const kpDoc = kp.publicDoc;
    await fc.assert(fc.asyncProperty(fc.array(fc.oneof(piece, fc.string({ maxLength: 6 })), { maxLength: 40 }), async (parts) => {
      const html = parts.join("");
      const fetch = async (u: string | URL | Request) => {
        const p = new URL(String(u instanceof Request ? u.url : u)).pathname;
        if (p === "/") return new Response(html, { headers: { "content-type": "text/html" } });
        if (p.endsWith(".json")) return new Response(JSON.stringify(kpDoc));
        return new Response("/*js*/");
      };
      const fs = await checkSite("https://example.org/", { fetch: fetch as typeof globalThis.fetch });
      expect(Array.isArray(fs)).toBe(true);
      for (const f of fs) expect(["pass", "warn", "fail"]).toContain(f.level);
    }), opts(0.5));
  });
});

// ---------------------------------------------------------------- Node・PHP・Python の差分ファズ

describe("3つの検証関数が、書き換えた入力でも同じ判定をする", () => {
  function have(cmd: string, args: string[]) {
    return spawnSync(cmd, args, { encoding: "utf8" }).status === 0;
  }

  it("Node と Python・PHP（入っていれば）で isSealed / isSealedForm / isSealedFile の判定が一致する", async () => {
    const corpus = {
      text: fc.sample(strEdits, opts(2).numRuns).map((e) => applyStr(textToken, e)).concat([textToken, formToken]),
      forms: fc.sample(strEdits, opts(2).numRuns).map((e) => applyStr(formToken, e)).concat([formToken, textToken]),
      files: fc.sample(byteEdits, opts().numRuns).map((e) => Buffer.from(applyBytes(fileBytes, e)).toString("base64")).concat([Buffer.from(fileBytes).toString("base64")]),
    };
    const expected = {
      text: corpus.text.map((s) => isSealed(s)),
      forms: corpus.forms.map((s) => isSealedForm(s)),
      files: corpus.files.map((b) => isSealedFile(Uint8Array.from(Buffer.from(b, "base64")))),
    };
    // 判定が true/false の両方に分かれていること（どちらかに偏ったコーパスでは比べる意味がない）
    expect(expected.text).toContain(true);
    expect(expected.text).toContain(false);

    const dir = mkdtempSync(join(tmpdir(), "sealform-fuzz-"));
    const corpusPath = join(dir, "corpus.json");
    writeFileSync(corpusPath, JSON.stringify(corpus));
    const root = process.cwd();
    const runners: [string, string, string[]][] = [];
    if (have("python3", ["--version"])) {
      runners.push(["Python", "python3", ["-I", "-c", `
import base64, json, sys
sys.path.insert(0, ${JSON.stringify(join(root, "server/python"))})
from sealform_check import is_sealed, is_sealed_form, is_sealed_file
c = json.load(open(sys.argv[1], encoding="utf-8"))
print(json.dumps({"text": [is_sealed(s) for s in c["text"]], "forms": [is_sealed_form(s) for s in c["forms"]],
  "files": [is_sealed_file(base64.b64decode(b)) for b in c["files"]]}))`, corpusPath]]);
    }
    if (have("php", ["--version"])) {
      runners.push(["PHP", "php", ["-r", `
require ${JSON.stringify(join(root, "server/php/sealform.php"))};
$c = json_decode(file_get_contents($argv[1]), true);
echo json_encode(["text" => array_map("sealform_is_sealed", $c["text"]), "forms" => array_map("sealform_is_sealed_form", $c["forms"]),
  "files" => array_map(fn($b) => sealform_is_sealed_file(base64_decode($b)), $c["files"])]);`, corpusPath]]);
    }
    if (runners.length === 0) console.warn("python3 も php も無いため、差分ファズは Node だけで終わりました");
    for (const [label, cmd, args] of runners) {
      const r = spawnSync(cmd, args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      expect(r.status, `${label}: ${r.stderr}`).toBe(0);
      const got = JSON.parse(r.stdout);
      for (const k of ["text", "forms", "files"] as const) {
        const diff = expected[k].map((v, i) => (v === got[k][i] ? -1 : i)).filter((i) => i >= 0);
        expect(diff.map((i) => ({ kind: k, value: String(corpus[k][i]).slice(0, 80), node: expected[k][i] })), `${label} と Node の判定の食い違い`).toEqual([]);
      }
    }
  }, 120_000);
});
