import { isSealed, isSealedForm, loadKeys, seal, sealFile, sealForm, SealformError, type FormFields, type LoadedPublicKey } from "./core.js";

/**
 * フォームへの組み込み。
 *
 * <form method="post" action="/contact" data-sealform-key="/.well-known/sealform-key.json">
 *   <textarea name="body" data-seal></textarea>
 *   <p data-sealform-status></p>
 *   <button type="submit" disabled data-sealform-submit>送信</button>
 * </form>
 *
 * 安全側に倒す決まりごと（フェイルクローズ）:
 * - 送信ボタンは HTML の時点で disabled にしておく。JS が動かない・鍵が読めないときは押せないまま。
 * - 暗号化に失敗したら送信しない。平文で送り直すことはしない。
 * - method が POST でないフォームは扱わない（暗号文が URL やアクセスログに載るため）。
 * - 添付ファイルを暗号化するときは enctype="multipart/form-data" が必要。
 *
 * 公開鍵が鍵の束（複数の担当者・更新中の新旧の鍵）なら、有効な全部の鍵に宛てて暗号化する。
 * data-sealform-fingerprint には、空白区切りで複数の指紋を書ける。束の鍵はすべてこの中に無いといけない。
 *
 * submit イベントは document の捕捉段階で先に受け取り、他のスクリプトには渡さない。
 * フォーム部品（Contact Form 7 など）が自前で平文を AJAX 送信してしまうのを防ぐため。
 *
 * 表示の言語は data-sealform-lang、無ければ祖先の lang 属性で決める（ja / en）。
 *
 * 送信の流れ:
 * 1. その時点のフォームの状態（項目・値・属性・添付ファイル）を記録する
 * 2. 必須項目を確かめる（サーバーは中身を見られないので、暗号化する前にここで確かめる）
 * 3. 鍵の期限を確かめ、切れていれば取り直す
 * 4. DOM に触らずに全部を暗号化する
 * 5. フォームが 1 の記録から変わっていないかを確かめ、変わっていれば送らない
 * 6. 待ち時間を挟まずに、暗号文に差し替えて送信する（5 と 6 の間に他の処理は割り込めない）
 *
 * 空欄は暗号化せず、空のまま送る（サーバー側の必須チェックを効かせるため）。
 * そのため「その欄が空だった」ことはサーバーに分かる。
 *
 * 一括暗号化（<form data-sealform-bundle>）にすると、添付ファイル以外の全項目を、空欄も含めて
 * 1つの暗号文にまとめ、name="sealform"（data-sealform-bundle="名前" で変えられる）の1項目だけを送る。
 * どの欄が空だったか・各欄の長さはサーバーに分からなくなる。代わりにサーバー側の必須チェックは効かない
 * （必須はブラウザで確かめる。サーバーは isSealedForm() で形だけを確かめる）。
 */

type Lang = "ja" | "en";

const MESSAGES = {
  ja: {
    loading: "暗号化の準備をしています…",
    readyOne: (fp: string) => `入力内容はこの端末で暗号化してから送信されます（鍵の指紋 ${fp}…）`,
    readyMany: (n: number) => `入力内容はこの端末で暗号化してから送信されます（読める担当者の鍵 ${n} 個）`,
    sending: "暗号化しています…",
    prepFailed: (r: string) => `暗号化の準備に失敗したため、送信できません: ${r}`,
    sealFailed: (r: string) => `暗号化に失敗したため、送信を止めました: ${r}`,
    notPost: 'このフォームは method="post" ではないため、送信できません（設定の誤り）',
    needMultipart: '添付ファイルを暗号化するには enctype="multipart/form-data" が必要です（設定の誤り）',
    noCrypto: "このブラウザは暗号化に対応していないため、送信できません",
    noDataTransfer: "このブラウザでは添付ファイルを暗号化して送れません",
    cleared: "前回の入力内容は暗号化して送信済みのため、ここには表示できません。お手数ですが入力し直してください。",
    required: (label: string) => `「${label}」は必須です。入力してから送信してください。`,
    changed: "暗号化している間にフォームの内容が変わったため、送信を止めました。内容を確かめて、もう一度送信してください。",
    bundleConflict: "一括暗号化の送信名と同じ name の項目があります（設定の誤り）",
  },
  en: {
    loading: "Preparing encryption…",
    readyOne: (fp: string) => `Your input will be encrypted on this device before it is sent (key fingerprint ${fp}…)`,
    readyMany: (n: number) => `Your input will be encrypted on this device before it is sent (readable by ${n} recipients)`,
    sending: "Encrypting…",
    prepFailed: (r: string) => `This form cannot be sent because encryption could not be prepared: ${r}`,
    sealFailed: (r: string) => `Sending was stopped because encryption failed: ${r}`,
    notPost: 'This form cannot be sent because its method is not "post" (configuration error)',
    needMultipart: 'Encrypting attachments requires enctype="multipart/form-data" (configuration error)',
    noCrypto: "This browser does not support the encryption this form requires",
    noDataTransfer: "This browser cannot send encrypted attachments",
    cleared: "Your previous input was encrypted and cannot be shown here. Please enter it again.",
    required: (label: string) => `"${label}" is required. Please fill it in before sending.`,
    changed: "Sending was stopped because the form changed while it was being encrypted. Please check it and send again.",
    bundleConflict: "A field has the same name as the bundle (configuration error)",
  },
} as const;

const EN_REASONS: Record<string, string> = {
  "bad-key": "the public key could not be loaded or is invalid",
  "key-expired": "the public key has expired",
  "fingerprint-mismatch": "the public key does not match the registered fingerprints",
  "too-large": "the file is too large",
};

function langOf(form: HTMLFormElement): Lang {
  const l = form.dataset.sealformLang || form.closest("[lang]")?.getAttribute("lang") || "ja";
  return l.toLowerCase().startsWith("en") ? "en" : "ja";
}

function reason(e: unknown, lang: Lang): string {
  if (lang === "ja") return e instanceof Error ? e.message : String(e);
  return (e instanceof SealformError && EN_REASONS[e.code]) || "an unexpected error occurred";
}

const SKIP_TYPES = new Set(["hidden", "submit", "button", "reset", "image"]);

export interface FormStatus {
  state: "loading" | "ready" | "sending" | "error";
  message: string;
}

type Field = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;

const keyCache = new Map<string, Promise<LoadedPublicKey[]>>();

async function fetchKeys(url: string, pins: string[]): Promise<LoadedPublicKey[]> {
  const cacheKey = `${url}\n${pins.join(" ")}`;
  let p = keyCache.get(cacheKey);
  if (!p) {
    p = (async () => {
      const res = await fetch(url, { credentials: "omit", cache: "no-cache" });
      if (!res.ok) throw new SealformError("bad-key", `公開鍵を取得できません（HTTP ${res.status}）`);
      return loadKeys(await res.json(), { pins });
    })();
    keyCache.set(cacheKey, p);
    p.catch(() => keyCache.delete(cacheKey));
  }
  return p;
}

function setStatus(form: HTMLFormElement, status: FormStatus) {
  form.dataset.sealformState = status.state;
  // React などで後から購読する側のために、最新の表示を残しておく（sealform:status イベントでも通知する）
  form.dataset.sealformMessage = status.message;
  const el = form.querySelector<HTMLElement>("[data-sealform-status]");
  if (el) {
    el.textContent = status.message;
    el.setAttribute("role", status.state === "error" ? "alert" : "status");
  }
  form.dispatchEvent(new CustomEvent("sealform:status", { detail: status }));
}

function setSubmittable(form: HTMLFormElement, on: boolean) {
  form.querySelectorAll<HTMLButtonElement | HTMLInputElement>("[data-sealform-submit]").forEach((b) => {
    b.disabled = !on;
  });
}

/** 暗号化する項目を選ぶ。data-seal が1つも無ければ、hidden 以外の全項目（添付ファイルを含む）を対象にする。 */
export function fieldsToSeal(form: HTMLFormElement): Field[] {
  const all = Array.from(form.elements).filter(
    (el): el is Field =>
      (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement) &&
      !!el.name &&
      !el.disabled,
  );
  const marked = all.filter((el) => el.hasAttribute("data-seal"));
  return marked.length > 0 ? marked : all.filter((el) => !(el instanceof HTMLInputElement && SKIP_TYPES.has(el.type)));
}

const isFileInput = (el: Field): el is HTMLInputElement => el instanceof HTMLInputElement && el.type === "file";

/** フォームの設定が sealform の前提を満たしているか。満たさなければ理由を返す。 */
/** 一括暗号化の送信名。一括暗号化でなければ undefined。 */
export function bundleNameOf(form: HTMLFormElement): string | undefined {
  if (!form.hasAttribute("data-sealform-bundle")) return undefined;
  return form.getAttribute("data-sealform-bundle")?.trim() || "sealform";
}

function configProblem(form: HTMLFormElement): "notPost" | "needMultipart" | "noCrypto" | "bundleConflict" | undefined {
  if ((form.getAttribute("method") || "get").toLowerCase() !== "post") return "notPost";
  const bundle = bundleNameOf(form);
  if (bundle && Array.from(form.elements).some((el) => (el as HTMLInputElement).name === bundle)) return "bundleConflict";
  if (fieldsToSeal(form).some(isFileInput) && form.enctype !== "multipart/form-data") return "needMultipart";
  if (!globalThis.crypto?.subtle) return "noCrypto";
  return undefined;
}

function valuesOf(el: Field): string[] {
  if (el instanceof HTMLSelectElement) return Array.from(el.selectedOptions, (o) => o.value);
  if (el instanceof HTMLInputElement && (el.type === "checkbox" || el.type === "radio")) {
    return el.checked ? [el.value] : [];
  }
  return [el.value];
}

export function formIdOf(form: HTMLFormElement): string {
  return form.dataset.sealformId || new URL(form.getAttribute("action") || "", location.href).pathname;
}

function randomName() {
  return "sealed-" + Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("") + ".sf";
}

/**
 * フォームの今の状態。暗号化している間に、項目の追加・削除・値・属性・添付ファイルが
 * 変わっていないかを比べるために使う（変わっていたら、暗号化していない項目が混ざるおそれがある）。
 */
// sealform 自身が書き換える属性は比べない
const OWN_FORM_ATTRS = new Set(["data-sealform-state", "data-sealform-message", "data-sealform-attached"]);

function snapshotOf(form: HTMLFormElement): { text: string; files: File[] } {
  const parts: unknown[] = [];
  const files: File[] = [];
  for (const name of form.getAttributeNames().sort()) {
    if (!OWN_FORM_ATTRS.has(name)) parts.push(["form", name, form.getAttribute(name)]);
  }
  for (const el of Array.from(form.elements)) {
    // 送信ボタンの disabled は sealform が切り替える
    const own = el.hasAttribute("data-sealform-submit");
    const attrs = el.getAttributeNames().sort().filter((n) => !(own && n === "disabled")).map((n) => [n, el.getAttribute(n)]);
    const row: unknown[] = [el.tagName, attrs];
    if (el instanceof HTMLInputElement) {
      row.push(el.type, el.name, own ? null : el.disabled, el.value, el.checked);
      if (el.type === "file") for (const f of Array.from(el.files ?? [])) files.push(f);
    } else if (el instanceof HTMLTextAreaElement) {
      row.push(el.name, el.disabled, el.value);
    } else if (el instanceof HTMLSelectElement) {
      row.push(el.name, el.disabled, Array.from(el.options, (o) => [o.value, o.selected]));
    } else if (el instanceof HTMLButtonElement) {
      row.push(el.name, el.value);
    }
    parts.push(row);
  }
  return { text: JSON.stringify(parts), files };
}

function sameSnapshot(a: ReturnType<typeof snapshotOf>, b: ReturnType<typeof snapshotOf>): boolean {
  return a.text === b.text && a.files.length === b.files.length && a.files.every((f, i) => f === b.files[i]);
}

function isRequired(el: Field): boolean {
  return el.required || el.getAttribute("aria-required") === "true";
}

function labelOf(el: Field): string {
  const t = el.labels?.[0]?.textContent?.replace(/\s+/g, " ").trim();
  return (t || el.name).slice(0, 40);
}

/** 必須なのに空の項目（最初の1つ）。チェックボックス・ラジオは同じ name のどれかが選ばれていればよい。 */
function missingRequired(form: HTMLFormElement, targets: Field[]): Field | undefined {
  for (const el of targets) {
    if (!isRequired(el)) continue;
    if (isFileInput(el)) {
      if ((el.files?.length ?? 0) === 0) return el;
    } else if (el instanceof HTMLInputElement && (el.type === "checkbox" || el.type === "radio")) {
      const group = Array.from(form.elements).filter((x): x is HTMLInputElement => x instanceof HTMLInputElement && x.name === el.name);
      if (!group.some((x) => x.checked)) return el;
    } else if (valuesOf(el).every((v) => v.trim() === "")) {
      return el;
    }
  }
  return undefined;
}

interface Prepared {
  texts: Field[];
  sealedTexts: [string, string][];
  sealedFiles: [HTMLInputElement, File[]][];
}

/**
 * 暗号化だけを行い、DOM には触らない。空欄は暗号化せず、そのままにする。
 */
async function prepareSealed(form: HTMLFormElement, keys: LoadedPublicKey[]): Promise<Prepared> {
  const formId = formIdOf(form);
  const maxMb = Number(form.dataset.sealformMaxMb);
  const maxBytes = Number.isFinite(maxMb) && maxMb > 0 ? maxMb * 1024 * 1024 : undefined;
  const targets = fieldsToSeal(form);
  const texts: Field[] = [];
  const sealedTexts: [string, string][] = [];
  const bundle = bundleNameOf(form);
  if (bundle) {
    // 空欄も含めて、添付ファイル以外の全項目を1つにまとめる（同じ name の項目は1つにまとめる）
    const fields: FormFields = [];
    for (const el of targets) {
      if (isFileInput(el)) continue;
      texts.push(el);
      const row = fields.find((f) => f[0] === el.name);
      if (row) row[1].push(...valuesOf(el));
      else fields.push([el.name, valuesOf(el)]);
    }
    sealedTexts.push([bundle, await sealForm(keys, fields, { form: formId, field: bundle })]);
  }
  for (const el of bundle ? [] : targets) {
    if (isFileInput(el)) continue;
    const values = valuesOf(el).filter((v) => v !== "");
    if (values.length === 0) continue; // 空欄（未選択を含む）は暗号化しない
    texts.push(el);
    for (const v of values) sealedTexts.push([el.name, await seal(keys, v, { form: formId, field: el.name })]);
  }
  const sealedFiles: [HTMLInputElement, File[]][] = [];
  for (const el of targets.filter(isFileInput)) {
    const out: File[] = [];
    for (const f of Array.from(el.files ?? [])) {
      const bytes = await sealFile(keys, new Uint8Array(await f.arrayBuffer()), { name: f.name, type: f.type }, { form: formId, field: el.name }, { maxBytes });
      out.push(new File([bytes as BlobPart], randomName(), { type: "application/octet-stream" }));
    }
    if (out.length > 0) sealedFiles.push([el, out]);
  }
  if (sealedFiles.length > 0 && typeof DataTransfer === "undefined") {
    throw new SealformError("bad-token", MESSAGES[langOf(form)].noDataTransfer);
  }
  return { texts, sealedTexts, sealedFiles };
}

/**
 * 暗号化した値に差し替える（同期処理）。文字列は暗号文を hidden で差し込んで元の項目を送信対象から外し、
 * 添付ファイルは暗号化したファイルに入れ替える。元に戻すための関数を返す。
 */
function applySealed(form: HTMLFormElement, p: Prepared, submitter: HTMLElement | null) {
  const added: HTMLInputElement[] = [];
  const add = (name: string, value: string) => {
    const h = document.createElement("input");
    h.type = "hidden";
    h.name = name;
    h.value = value;
    h.dataset.sealformGenerated = "";
    form.appendChild(h);
    added.push(h);
  };
  for (const el of p.texts) {
    el.dataset.sealformName = el.name;
    el.removeAttribute("name");
  }
  for (const [n, v] of p.sealedTexts) add(n, v);
  const originals: [HTMLInputElement, FileList | null][] = [];
  for (const [el, out] of p.sealedFiles) {
    originals.push([el, el.files]);
    const dt = new DataTransfer();
    out.forEach((f) => dt.items.add(f));
    el.files = dt.files;
  }
  // form.submit() は押されたボタンの name/value を送らないので補う
  if (submitter instanceof HTMLButtonElement || submitter instanceof HTMLInputElement) {
    if (submitter.name) add(submitter.name, submitter.value);
  }
  return () => {
    added.forEach((h) => h.remove());
    for (const el of p.texts) {
      el.name = el.dataset.sealformName!;
      delete el.dataset.sealformName;
    }
    for (const [el, list] of originals) if (list) el.files = list;
  };
}

const keyExpired = (k: LoadedPublicKey) => !(Date.parse(k.doc.expires) > Date.now());

export function attach(form: HTMLFormElement): void {
  if (form.dataset.sealformAttached) return;
  form.dataset.sealformAttached = "";
  const keyUrl = form.dataset.sealformKey!;
  const pins = (form.dataset.sealformFingerprint ?? "").split(/[\s,]+/).filter(Boolean);
  const lang = langOf(form);
  const m = MESSAGES[lang];
  let keys: LoadedPublicKey[] | undefined;
  let restore: (() => void) | undefined;

  setSubmittable(form, false);
  setStatus(form, { state: "loading", message: m.loading });

  // 設定に問題があっても submit の横取りはしておく（他のスクリプトに平文を渡さないため）
  const problem = configProblem(form);

  // 鍵が無い・設定に問題があるなど、送れない状態の間は、他のスクリプトが送信ボタンを押せる状態に
  // 戻しても（Contact Form 7 の同意チェックなど）押せないままにする。送信自体は submit の横取りでも止まる
  if (typeof MutationObserver !== "undefined") {
    new MutationObserver(() => {
      if (keys && !problem) return;
      form.querySelectorAll<HTMLButtonElement | HTMLInputElement>("[data-sealform-submit]").forEach((b) => {
        if (!b.disabled) b.disabled = true;
      });
    }).observe(form, { subtree: true, attributes: true, attributeFilter: ["disabled"] });
  }

  // サーバーが検査で差し戻したとき、受け取った暗号文を入力欄に戻してくることがある（Contact Form 7 など）。
  // そのまま送ると暗号文をさらに暗号化してしまうので、暗号文の入った欄は空にする
  let cleared = false;
  for (const el of Array.from(form.elements)) {
    if ((el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) && el.type !== "hidden" && (isSealed(el.value) || isSealedForm(el.value))) {
      el.value = "";
      cleared = true;
    }
  }

  const readyMessage = (ks: LoadedPublicKey[]) =>
    (cleared ? m.cleared + " " : "") +
    (ks.length === 1 ? m.readyOne(ks[0]!.doc.fingerprint.slice(0, 19)) : m.readyMany(ks.length));

  if (problem) {
    setStatus(form, { state: "error", message: m[problem] });
  } else {
    fetchKeys(keyUrl, pins).then(
      (ks) => {
        keys = ks;
        setSubmittable(form, true);
        setStatus(form, { state: "ready", message: readyMessage(ks) });
      },
      (e: unknown) => setStatus(form, { state: "error", message: m.prepFailed(reason(e, lang)) }),
    );
  }

  const onSubmit = async (ev: Event) => {
    if (ev.target !== form) return;
    ev.preventDefault();
    ev.stopImmediatePropagation();
    if (!keys || form.dataset.sealformState === "sending") return;
    const submitter = (ev as SubmitEvent).submitter;
    const before = snapshotOf(form);

    const missing = missingRequired(form, fieldsToSeal(form));
    if (missing) {
      setStatus(form, { state: "error", message: m.required(labelOf(missing)) });
      missing.focus();
      return;
    }

    setSubmittable(form, false);
    setStatus(form, { state: "sending", message: m.sending });

    // ページを長く開いていた間に鍵の期限が切れていたら、取り直す（取れなければ送らない）
    if (keys.some(keyExpired)) {
      keyCache.delete(`${keyUrl}\n${pins.join(" ")}`);
      try {
        keys = await fetchKeys(keyUrl, pins);
      } catch (e) {
        keys = undefined;
        setStatus(form, { state: "error", message: m.prepFailed(reason(e, lang)) });
        return;
      }
    }

    let prepared: Prepared;
    try {
      prepared = await prepareSealed(form, keys);
    } catch (e) {
      setSubmittable(form, true);
      setStatus(form, { state: "error", message: m.sealFailed(reason(e, lang)) });
      return;
    }
    // ここから送信までは同期処理だけ。比べた直後の状態のまま送られる
    if (!sameSnapshot(before, snapshotOf(form))) {
      setSubmittable(form, true);
      setStatus(form, { state: "error", message: m.changed });
      return;
    }
    restore = applySealed(form, prepared, submitter);
    // requestSubmit() だと submit イベントが再び発火するので、素の submit() を使う
    HTMLFormElement.prototype.submit.call(form);
  };
  form.ownerDocument.addEventListener("submit", onSubmit, true);

  // 「戻る」で bfcache から復元されたときに、入力欄を元に戻す
  addEventListener("pageshow", (ev) => {
    if (!(ev as PageTransitionEvent).persisted || !restore) return;
    restore();
    restore = undefined;
    if (keys) {
      setSubmittable(form, true);
      setStatus(form, { state: "ready", message: readyMessage(keys) });
    }
  });
}

/**
 * ページ内のフォームを自動でつなぐ。data-sealform-manual の付いたフォームは対象外
 * （React などで、描画が落ち着いてから自分で attach() するとき用）。
 */
export function init(root: ParentNode = document): void {
  root.querySelectorAll<HTMLFormElement>("form[data-sealform-key]:not([data-sealform-manual])").forEach(attach);
}
