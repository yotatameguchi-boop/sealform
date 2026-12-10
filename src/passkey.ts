// パスキー（WebAuthn の PRF 拡張）で秘密鍵ファイルを守るための、ブラウザ側の処理。復号ツールから使う。
//
// PRF 拡張は、パスキーの中にある秘密と、こちらが渡す salt から、毎回同じ 32 バイトを返す。
// これを鍵の材料にして秘密鍵を包む（keyfile.ts）。パスキーを持ち、指紋・顔・PIN で本人確認できる人だけが開ける。
// サーバーとのやり取りは無い（署名の検証もしない）。必要なのは PRF の出力だけ。
//
// パスキーは「登録したときのホスト名（rpId）」に結びつく。file:// では WebAuthn が使えないので、
// 復号ツールは `npx sealform opener`（http://localhost）で開く。

/** このページでパスキーが使えるか。使えなければ理由を返す。 */
export function passkeyUnavailableReason(): string | undefined {
  if (location.protocol === "file:") {
    return "パスキーは、ファイルを直接開いたときには使えません。ターミナルで npx sealform opener を実行して、表示された http://localhost のアドレスで開いてください";
  }
  if (!window.isSecureContext || typeof PublicKeyCredential === "undefined" || !navigator.credentials) {
    return "このブラウザ（またはこのアドレス）ではパスキーを使えません";
  }
  return undefined;
}

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

type PrfResults = { enabled?: boolean; results?: { first?: ArrayBuffer | ArrayBufferView } };

function prfOf(cred: Credential | null): PrfResults | undefined {
  const ext = (cred as PublicKeyCredential | null)?.getClientExtensionResults?.() as { prf?: PrfResults } | undefined;
  return ext?.prf;
}

function toBytes(v: ArrayBuffer | ArrayBufferView): Uint8Array {
  return v instanceof ArrayBuffer ? new Uint8Array(v) : new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
}

/** 登録済みのパスキーに salt を渡して、PRF の出力（32 バイト）を得る。本人確認（指紋・顔・PIN）を求める。 */
export async function evaluatePasskey(p: { rpId: string; credentialId: Uint8Array; salt: Uint8Array }): Promise<Uint8Array> {
  const why = passkeyUnavailableReason();
  if (why) throw new Error(why);
  if (p.rpId !== location.hostname) {
    throw new Error(`このパスキーは ${p.rpId} で登録されています。同じアドレスで開いてください（今は ${location.hostname}）`);
  }
  let cred: Credential | null;
  try {
    cred = await navigator.credentials.get({
      publicKey: {
        challenge: random(32) as BufferSource,
        rpId: p.rpId,
        allowCredentials: [{ type: "public-key", id: p.credentialId as BufferSource }],
        userVerification: "required",
        timeout: 120_000,
        extensions: { prf: { eval: { first: p.salt as BufferSource } } } as AuthenticationExtensionsClientInputs,
      },
    });
  } catch (e) {
    throw new Error(`パスキーで本人確認できませんでした（${e instanceof Error ? e.name : e}）`);
  }
  const first = prfOf(cred)?.results?.first;
  if (!first) throw new Error("このパスキーは PRF 拡張に対応していないため、鍵を開けません");
  const out = toBytes(first).slice();
  if (out.length !== 32) throw new Error("パスキーの PRF の出力が想定と違います");
  return out;
}

/**
 * パスキーを新しく登録し、PRF の出力を得る。登録時に PRF の値を返さない認証器もあるので、
 * その場合は続けて本人確認をもう一度求めて値を得る。
 */
export async function registerPasskey(p: { kid: string; label: string }): Promise<{
  rpId: string;
  credentialId: Uint8Array;
  salt: Uint8Array;
  prf: Uint8Array;
  /** PRF の値を、登録とは別の本人確認（get）で得たか。得ていれば、作った鍵ファイルを開けることも確かめ済み。 */
  checked: boolean;
}> {
  const why = passkeyUnavailableReason();
  if (why) throw new Error(why);
  const rpId = location.hostname;
  const salt = random(32);
  let cred: Credential | null;
  try {
    cred = await navigator.credentials.create({
      publicKey: {
        rp: { name: "sealform", id: rpId },
        user: { id: random(16) as BufferSource, name: `sealform-${p.kid}`, displayName: p.label || `sealform の鍵 ${p.kid}` },
        challenge: random(32) as BufferSource,
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },   // ES256
          { type: "public-key", alg: -8 },   // Ed25519
          { type: "public-key", alg: -257 }, // RS256
        ],
        authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
        timeout: 120_000,
        extensions: { prf: { eval: { first: salt as BufferSource } } } as AuthenticationExtensionsClientInputs,
      },
    });
  } catch (e) {
    throw new Error(`パスキーを登録できませんでした（${e instanceof Error ? e.name : e}）`);
  }
  if (!cred) throw new Error("パスキーを登録できませんでした");
  const credentialId = new Uint8Array((cred as PublicKeyCredential).rawId).slice();
  const prf = prfOf(cred);
  if (prf?.enabled === false) {
    throw new Error("このパスキー（端末・パスワード管理ソフト）は PRF 拡張に対応していません。別のパスキーを使ってください");
  }
  const first = prf?.results?.first;
  const out = first ? toBytes(first).slice() : await evaluatePasskey({ rpId, credentialId, salt });
  if (out.length !== 32) throw new Error("パスキーの PRF の出力が想定と違います");
  return { rpId, credentialId, salt, prf: out, checked: !first };
}
