import { argon2idAsync } from "@noble/hashes/argon2.js";
import { b64url, fromB64url, utf8 } from "./encoding.js";
import { kidOf } from "./core.js";

/**
 * 保護した秘密鍵ファイル。秘密鍵（32 バイトの種）を AES-256-GCM で包む。包む鍵の作り方は2通り:
 * - パスフレーズ: Argon2id（OWASP 推奨の m=19MiB, t=2, p=1）
 * - パスキー: WebAuthn の PRF 拡張の出力（32 バイト）から HKDF-SHA256 で導く（v0.5.0〜）
 */
export interface PrivateKeyFile {
  sealform: 1;
  type: "private-key";
  kid: string;
  publicKey: string;
  kdf: ArgonKdf | PasskeyKdf;
  iv: string;
  ciphertext: string;
  /** 表示用の名前（パスキーのとき。任意）。 */
  label?: string;
}

export interface ArgonKdf {
  alg: "argon2id";
  m: number;
  t: number;
  p: number;
  salt: string;
}

/**
 * パスキー（WebAuthn PRF）で保護するときの設定。credentialId のパスキーに salt を渡して得た PRF の出力が鍵の材料になる。
 * パスキーは rpId（登録したときのホスト名。sealform opener なら "localhost"）に結びつくので、同じホスト名でしか開けない。
 */
export interface PasskeyKdf {
  alg: "webauthn-prf";
  rpId: string;
  credentialId: string;
  salt: string;
}

export const MIN_PASSPHRASE_LENGTH = 12;
const KDF = { m: 19456, t: 2, p: 1 } as const;

async function deriveKey(passphrase: string, salt: Uint8Array, k: { m: number; t: number; p: number }) {
  const raw = await argon2idAsync(utf8(passphrase.normalize("NFC")), salt, { ...k, dkLen: 32 });
  return crypto.subtle.importKey("raw", raw as BufferSource, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function protectPrivateKey(
  privateKey: Uint8Array,
  publicKeyB64: string,
  passphrase: string,
): Promise<PrivateKeyFile> {
  if ([...passphrase].length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`パスフレーズは ${MIN_PASSPHRASE_LENGTH} 文字以上にしてください`);
  }
  const kid = await kidOf(fromB64url(publicKeyB64));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt, KDF);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: utf8(`sealform-private-key.${kid}`) as BufferSource },
    key,
    privateKey as BufferSource,
  );
  return {
    sealform: 1,
    type: "private-key",
    kid,
    publicKey: publicKeyB64,
    kdf: { alg: "argon2id", ...KDF, salt: b64url(salt) },
    iv: b64url(iv),
    ciphertext: b64url(new Uint8Array(ct)),
  };
}

/** ファイルの形と kid を確かめる。保存された kid を信用せず、公開鍵から計算し直す。 */
async function checkFile(file: unknown, alg: PrivateKeyFile["kdf"]["alg"]): Promise<{ f: PrivateKeyFile; kid: string }> {
  const f = file as PrivateKeyFile;
  if (!f || f.sealform !== 1 || f.type !== "private-key" || typeof f.publicKey !== "string" || !f.kdf) {
    throw new Error("sealform の秘密鍵ファイルではありません");
  }
  if (f.kdf.alg !== alg) {
    if (f.kdf.alg === "webauthn-prf") {
      throw new Error("この秘密鍵ファイルはパスキーで保護されています。復号ツール（npx sealform opener）で開いてください");
    }
    if (f.kdf.alg === "argon2id") throw new Error("この秘密鍵ファイルはパスフレーズで保護されています");
    throw new Error("sealform の秘密鍵ファイルではありません");
  }
  let kid: string;
  try {
    kid = await kidOf(fromB64url(f.publicKey));
  } catch {
    throw new Error("秘密鍵ファイルが壊れています");
  }
  if (kid !== f.kid) throw new Error("秘密鍵ファイルが壊れています（kid 不一致）");
  return { f, kid };
}

async function unwrap(f: PrivateKeyFile, kid: string, key: CryptoKey, wrong: string) {
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromB64url(f.iv) as BufferSource, additionalData: utf8(`sealform-private-key.${kid}`) as BufferSource },
      key,
      fromB64url(f.ciphertext) as BufferSource,
    );
    return { kid, privateKey: new Uint8Array(pt) };
  } catch {
    throw new Error(wrong);
  }
}

export async function unlockPrivateKey(file: unknown, passphrase: string): Promise<{ kid: string; privateKey: Uint8Array }> {
  const { f, kid } = await checkFile(file, "argon2id");
  const k = f.kdf as ArgonKdf;
  // 極端な値で端末を固まらせるファイルを拒否する
  if (k.m > 1_048_576 || k.t > 20 || k.p > 8) throw new Error("鍵導出の設定値が大きすぎます");
  if (!(k.m >= 8 && k.t >= 1 && k.p >= 1)) throw new Error("鍵導出の設定値が不正です");
  let salt: Uint8Array;
  try {
    salt = fromB64url(k.salt);
  } catch {
    throw new Error("秘密鍵ファイルが壊れています");
  }
  return unwrap(f, kid, await deriveKey(passphrase, salt, k), "パスフレーズが違うか、秘密鍵ファイルが壊れています");
}

// ---------------------------------------------------------------- パスキー（WebAuthn PRF）

/** パスキーで保護したファイルか。 */
export function isPasskeyKeyFile(file: unknown): boolean {
  return (file as PrivateKeyFile)?.kdf?.alg === "webauthn-prf";
}

async function prfKey(prf: Uint8Array, salt: Uint8Array, kid: string): Promise<CryptoKey> {
  if (prf.length !== 32) throw new Error("パスキーの PRF の出力が 32 バイトではありません");
  const ikm = await crypto.subtle.importKey("raw", prf as BufferSource, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: salt as BufferSource, info: utf8(`sealform-private-key-prf.v1.${kid}`) as BufferSource },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * パスキーの PRF の出力で秘密鍵を包む。prf は、credentialId のパスキーに salt を渡して得た 32 バイト。
 * WebAuthn の呼び出し自体はブラウザ側（src/passkey.ts）で行う。
 */
export async function protectWithPasskey(
  privateKey: Uint8Array,
  publicKeyB64: string,
  prf: Uint8Array,
  p: { rpId: string; credentialId: Uint8Array; salt: Uint8Array; label?: string },
): Promise<PrivateKeyFile> {
  if (p.salt.length !== 32) throw new Error("salt は 32 バイトにしてください");
  const kid = await kidOf(fromB64url(publicKeyB64));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await prfKey(prf, p.salt, kid);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: utf8(`sealform-private-key.${kid}`) as BufferSource },
    key,
    privateKey as BufferSource,
  );
  return {
    sealform: 1,
    type: "private-key",
    kid,
    publicKey: publicKeyB64,
    kdf: { alg: "webauthn-prf", rpId: p.rpId, credentialId: b64url(p.credentialId), salt: b64url(p.salt) },
    iv: b64url(iv),
    ciphertext: b64url(new Uint8Array(ct)),
    ...(p.label ? { label: p.label } : {}),
  };
}

/** パスキーで開くために、WebAuthn に渡す値を取り出す。 */
export async function passkeyRequestOf(file: unknown): Promise<{ kid: string; rpId: string; credentialId: Uint8Array; salt: Uint8Array }> {
  const { f, kid } = await checkFile(file, "webauthn-prf");
  const k = f.kdf as PasskeyKdf;
  try {
    const salt = fromB64url(k.salt);
    const credentialId = fromB64url(k.credentialId);
    if (salt.length !== 32 || credentialId.length === 0 || typeof k.rpId !== "string" || !k.rpId) throw new Error();
    return { kid, rpId: k.rpId, credentialId, salt };
  } catch {
    throw new Error("秘密鍵ファイルが壊れています");
  }
}

/** パスキーの PRF の出力で秘密鍵ファイルを開く。 */
export async function unlockWithPasskey(file: unknown, prf: Uint8Array): Promise<{ kid: string; privateKey: Uint8Array }> {
  const req = await passkeyRequestOf(file);
  const { f } = await checkFile(file, "webauthn-prf");
  return unwrap(f, req.kid, await prfKey(prf, req.salt, req.kid), "パスキーが違うか、秘密鍵ファイルが壊れています");
}

