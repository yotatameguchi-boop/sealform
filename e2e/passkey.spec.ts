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

  await page.goto("/opener");
  await page.locator("#passkey-box summary").click();
  await expect(page.locator("#pk-create")).toBeEnabled();
  await page.setInputFiles("#pk-key", demoKeyFile());
  await page.fill("#pk-pass", "demo-passphrase-123");
  await page.fill("#pk-label", "テスト端末");
  const downloadP = page.waitForEvent("download");
  await page.click("#pk-create");
  await page.locator("#pk-status a").click();
  const download = await downloadP;
  expect(download.suggestedFilename()).toMatch(/^sealform-private-key-[0-9a-f]{16}-passkey\.json$/);
  const passkeyFile = readFileSync(await download.path());
  const parsed = JSON.parse(passkeyFile.toString("utf8"));
  expect(isPasskeyKeyFile(parsed)).toBe(true);
  expect(parsed.kdf.rpId).toBe("localhost");
  expect(parsed.label).toBe("テスト端末");
  // 登録したパスキーは1つ
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  expect(credentials).toHaveLength(1);

  // デモの鍵の束に宛てた暗号文（文字列とフォーム一式）を、パスキーの鍵ファイルだけで開く
  const keys = await loadKeys(JSON.parse(readFileSync(join(DATA, "sealform-key.json"), "utf8")));
  const t1 = await seal(keys, "パスキーで開く相談内容", { form: "/contact", field: "message" });
  const t2 = await sealForm(keys, [["name", ["匿名"]], ["message", ["一括のほう"]]], { form: "/contact-bundle", field: "sealform" });
  await page.reload();
  await page.setInputFiles("#key", { name: download.suggestedFilename(), mimeType: "application/json", buffer: passkeyFile });
  await page.fill("#tokens", `${t1}\n${t2}`);
  await page.click("#run");
  await expect(page.locator("#status")).toContainText("2 件中 2 件を復号しました");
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
  await page.goto("/opener");
  await page.locator("#passkey-box summary").click();
  await page.setInputFiles("#pk-key", demoKeyFile());
  await page.fill("#pk-pass", "demo-passphrase-123");
  await page.click("#pk-create");
  await expect(page.locator("#pk-status")).toContainText("PRF", { timeout: 30_000 });
  await expect(page.locator("#pk-status a")).toHaveCount(0);
});
