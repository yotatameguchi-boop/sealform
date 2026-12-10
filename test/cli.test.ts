// CLI の「はじめかた」（sealform init）を、ビルド済みの dist/cli.js で確かめる（npm run build のあとに実行）
import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadKeys, open, seal } from "../src/core.js";
import { unlockPrivateKey } from "../src/keyfile.js";

const CLI = join(process.cwd(), "dist", "cli.js");
const PASS = "cli-test-passphrase";
const run = (cwd: string, ...args: string[]) =>
  execFileSync(process.execPath, [CLI, ...args], { cwd, env: { ...process.env, SEALFORM_PASSPHRASE: PASS }, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

describe.skipIf(!existsSync(CLI))("sealform init", () => {
  it("1回目で鍵とサイトに置くファイルを作り、2回目で担当者を足す", async () => {
    const cwd = mkdtempSync(join(tmpdir(), "sealform-init-"));
    run(cwd, "init", "--label", "相談員A", "--action", "/soudan");
    run(cwd, "init", "--label", "相談員B", "--action", "/soudan");
    const dir = join(cwd, "sealform-setup");
    const files = readdirSync(dir).sort();
    expect(files.filter((f) => f.startsWith("sealform-private-key-"))).toHaveLength(2);
    expect(files).toEqual(expect.arrayContaining(["form-example.html", "sealform-key.json", "sealform.js"]));

    const set = JSON.parse(readFileSync(join(dir, "sealform-key.json"), "utf8"));
    expect(set.keys.map((k: { label: string }) => k.label)).toEqual(["相談員A", "相談員B"]);

    // フォームの例に、送信先・全員の指紋・配布した sealform.js の integrity が入っている
    const html = readFileSync(join(dir, "form-example.html"), "utf8");
    expect(html).toContain('action="/soudan"');
    for (const k of set.keys) expect(html).toContain(k.fingerprint);
    const integrity = "sha384-" + createHash("sha384").update(readFileSync(join(dir, "sealform.js"))).digest("base64");
    expect(html).toContain(`integrity="${integrity}"`);
    expect(html).toMatch(/<button[^>]*disabled[^>]*data-sealform-submit/);

    // 作った秘密鍵で、鍵の束に宛てた暗号文を開ける
    const token = await seal(await loadKeys(set), "init で作った鍵", { form: "/soudan", field: "message" });
    for (const f of files.filter((f) => f.startsWith("sealform-private-key-"))) {
      const ring = await unlockPrivateKey(JSON.parse(readFileSync(join(dir, f), "utf8")), PASS);
      expect((await open(ring, token)).plaintext).toBe("init で作った鍵");
    }
  });
});
