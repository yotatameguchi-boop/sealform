import { expect, test } from "@playwright/test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { isPasskeyKeyFile, loadKeys, sealForm, seal } from "../dist/index.js";
import { DATA } from "./helpers";

// 復号ツールで、パスキー（WebAuthn PRF）で守った鍵ファイルを作り、それで復号する。
// Chromium の仮想の認証器（CDP の WebAuthn ドメイン、PRF 対応）を使う。本物の端末の確認は手動で行う。

test.skip(({ browserName }) => browserName !== "chromium", "仮想の認証器は Chromium だけで使える");

const keysDir = join(DATA, "keys");
const demoKeyFile = () => join(keysDir, readdirSync(keysDir).find((f) => f.startsWith("sealform-private-key-"))!);

test("パスキーで守った鍵ファイルを作り、パスフレーズ無しで復号できる", async ({ page, context }) => {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal",
      hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
      hasPrf: true, automaticPresenceSimulation: true,
    },
  });

  // デモの鍵の束に宛てた暗号文（文字列とフォーム一式）
  const keys = await loadKeys(JSON.parse(readFileSync(join(DATA, "sealform-key.json"), "utf8")));
  const t1 = await seal(keys, "パスキーで開く相談内容", { form: "/contact", field: "message" });
  const t2 = await sealForm(keys, [["name", ["匿名"]], ["message", ["一括のほう"]]], { form: "/contact-bundle", field: "sealform" });

  // 1回目: パスフレーズで開く（1 鍵を選ぶ → 2 貼る → 3 開く）。開けたらパスキーの登録を案内される
  await page.goto("/opener");
  await expect(page.locator("#pass-row")).toBeHidden();
  await page.setInputFiles("#key", demoKeyFile());
  await expect(page.locator("#pass-row")).toBeVisible();
  await page.fill("#pass", "demo-passphrase-123");
  await page.fill("#tokens", t1);
  await page.click("#run");
  await expect(page.locator("#status")).toContainText("1 件中 1 件を開きました");
  await expect(page.locator("#passkey-offer")).toBeVisible();
  const downloadP = page.waitForEvent("download");
  await page.click("#pk-create");
  await page.locator("#pk-status a").click();
  await expect(page.locator("#pk-create")).toBeHidden();
  const download = await downloadP;
  expect(download.suggestedFilename()).toMatch(/^sealform-private-key-[0-9a-f]{16}-passkey\.json$/);
  const passkeyFile = readFileSync(await download.path());
  const parsed = JSON.parse(passkeyFile.toString("utf8"));
  expect(isPasskeyKeyFile(parsed)).toBe(true);
  expect(parsed.kdf.rpId).toBe("localhost");
  // 登録したパスキーは1つ
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  expect(credentials).toHaveLength(1);

  // 2回目: パスキーの鍵ファイルだけで開く（パスフレーズの欄は出ない）
  await page.reload();
  await page.setInputFiles("#key", { name: download.suggestedFilename(), mimeType: "application/json", buffer: passkeyFile });
  await expect(page.locator("#key-info")).toContainText("パスキー");
  await expect(page.locator("#pass-row")).toBeHidden();
  await page.fill("#tokens", `${t1}\n${t2}`);
  await page.click("#run");
  await expect(page.locator("#status")).toContainText("2 件中 2 件を開きました");
  await expect(page.locator("#passkey-offer")).toBeHidden(); // パスキーで開いたので案内は出さない
  await expect(page.locator("#results")).toContainText("パスキーで開く相談内容");
  await expect(page.locator("#results")).toContainText("一括のほう");

  // 認証器（パスキー）が無くなれば開けない
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
  });
  await page.reload();
  await page.setInputFiles("#key", { name: download.suggestedFilename(), mimeType: "application/json", buffer: passkeyFile });
  await page.fill("#tokens", t1);
  await page.click("#run");
  await expect(page.locator("#status")).toContainText("本人確認できませんでした", { timeout: 30_000 });
});

test("PRF に対応していない認証器では、鍵ファイルを作らずに理由を伝える", async ({ page, context }) => {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: false, automaticPresenceSimulation: true },
  });
  const keys = await loadKeys(JSON.parse(readFileSync(join(DATA, "sealform-key.json"), "utf8")));
  await page.goto("/opener");
  await page.setInputFiles("#key", demoKeyFile());
  await page.fill("#pass", "demo-passphrase-123");
  await page.fill("#tokens", await seal(keys, "x", { form: "/contact", field: "message" }));
  await page.click("#run");
  await expect(page.locator("#passkey-offer")).toBeVisible();
  await page.click("#pk-create");
  await expect(page.locator("#pk-status")).toContainText("PRF", { timeout: 30_000 });
  await expect(page.locator("#pk-status a")).toHaveCount(0);
});
