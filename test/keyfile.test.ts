import { describe, expect, it } from "vitest";
import { generateKeyPair, loadPublicKey, open, seal } from "../src/core.js";
import { isPasskeyKeyFile, passkeyRequestOf, protectPrivateKey, protectWithPasskey, unlockPrivateKey, unlockWithPasskey } from "../src/keyfile.js";

describe("秘密鍵ファイル", () => {
  it("パスフレーズで開け、その鍵で復号できる", async () => {
    const kp = await generateKeyPair();
    const file = await protectPrivateKey(kp.privateKey, kp.publicDoc.publicKey, "correct horse battery");
    expect(JSON.stringify(file)).not.toContain(Buffer.from(kp.privateKey).toString("base64url"));
    const unlocked = await unlockPrivateKey(JSON.parse(JSON.stringify(file)), "correct horse battery");
    const t = await seal(await loadPublicKey(kp.publicDoc), "ok", { form: "/f", field: "x" });
    expect((await open(unlocked, t)).plaintext).toBe("ok");
  });

  it("パスフレーズが違えば開けない", async () => {
    const kp = await generateKeyPair();
    const file = await protectPrivateKey(kp.privateKey, kp.publicDoc.publicKey, "correct horse battery");
    await expect(unlockPrivateKey(file, "wrong horse battery")).rejects.toThrow(/パスフレーズが違う/);
  });

  it("短いパスフレーズを拒否する", async () => {
    const kp = await generateKeyPair();
    await expect(protectPrivateKey(kp.privateKey, kp.publicDoc.publicKey, "short")).rejects.toThrow(/12 文字以上/);
  });

  it("鍵導出の設定値が極端なファイルを拒否する", async () => {
    const kp = await generateKeyPair();
    const file = await protectPrivateKey(kp.privateKey, kp.publicDoc.publicKey, "correct horse battery");
    await expect(unlockPrivateKey({ ...file, kdf: { ...file.kdf, m: 1 << 30 } }, "correct horse battery")).rejects.toThrow(/大きすぎ/);
  });
});

describe("パスキー（WebAuthn PRF）で守った秘密鍵ファイル", () => {
  const prf = new Uint8Array(32).fill(7);
  const req = () => ({ rpId: "localhost", credentialId: new Uint8Array([1, 2, 3, 4]), salt: new Uint8Array(32).fill(9), label: "テスト端末" });

  it("PRF の出力で包み、同じ出力で開ける", async () => {
    const kp = await generateKeyPair();
    const file = await protectWithPasskey(kp.privateKey, kp.publicDoc.publicKey, prf, req());
    expect(file.kdf.alg).toBe("webauthn-prf");
    expect(isPasskeyKeyFile(file)).toBe(true);
    expect(JSON.stringify(file)).not.toContain(Buffer.from(kp.privateKey).toString("base64url"));
    const r = await passkeyRequestOf(file);
    expect(r).toMatchObject({ kid: kp.publicDoc.kid, rpId: "localhost" });
    expect(Array.from(r.salt)).toEqual(Array.from(req().salt));
    const back = await unlockWithPasskey(file, prf);
    expect(Array.from(back.privateKey)).toEqual(Array.from(kp.privateKey));
  });

  it("違う PRF の出力・書き換えた salt では開けない", async () => {
    const kp = await generateKeyPair();
    const file = await protectWithPasskey(kp.privateKey, kp.publicDoc.publicKey, prf, req());
    await expect(unlockWithPasskey(file, new Uint8Array(32).fill(8))).rejects.toThrow("パスキーが違う");
    const salt = Buffer.from(new Uint8Array(32).fill(1)).toString("base64url");
    await expect(unlockWithPasskey({ ...file, kdf: { ...file.kdf, salt } }, prf)).rejects.toThrow("パスキーが違う");
    await expect(unlockWithPasskey(file, new Uint8Array(16))).rejects.toThrow("32 バイト");
  });

  it("パスフレーズの関数とパスキーの関数を取り違えると、分かる言葉で断る", async () => {
    const kp = await generateKeyPair();
    const pk = await protectWithPasskey(kp.privateKey, kp.publicDoc.publicKey, prf, req());
    await expect(unlockPrivateKey(pk, "correct horse battery")).rejects.toThrow("パスキーで保護されています");
    const pw = await protectPrivateKey(kp.privateKey, kp.publicDoc.publicKey, "correct horse battery");
    expect(isPasskeyKeyFile(pw)).toBe(false);
    await expect(unlockWithPasskey(pw, prf)).rejects.toThrow("パスフレーズで保護されています");
  });
});
