import {
  ready,
  deriveKey,
  deriveMasterKek,
  deriveRecoveryKek,
  wrapKey,
  encodeAad,
  generateKxKeyPair,
  generateSigningKeyPair,
  computeRecoveryLookupHash,
  generateMnemonicAsync,
} from "./dist/browser.js";
import sodium from "libsodium-wrappers-sumo";

const API_BASE = process.env.API_BASE || "https://pass.runadev.com";
const EMAIL = process.env.SV_EMAIL || "totokatzenelson@gmail.com";
const INVITE_CODE = process.env.SV_INVITE_CODE;
const MASTER_PASSWORD = process.env.SV_PASSWORD || "rojo-botella-sello-jaula-duna-calma";

if (!INVITE_CODE) {
  console.error("ERROR: SV_INVITE_CODE env var required");
  process.exit(1);
}

const AAD_LABEL_MASTER = "sv:user-master:v1|";
const AAD_LABEL_RECOVERY = "sv:user-recovery:v1|";
const AAD_LABEL_SIGN_SK = "sv:user-sign-sk:v1|";
const AAD_LABEL_KX_SK = "sv:user-kx-sk:v1|";

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function bytesToCrockford(bytes) {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CROCKFORD[(value >>> bits) & 0x1f];
    }
  }
  if (bits > 0) out += CROCKFORD[(value << (5 - bits)) & 0x1f];
  return out.match(/.{1,4}/g).join("-");
}

const enc = new TextEncoder();
function emailHash(email) {
  return sodium.crypto_hash_sha256(enc.encode(email.toLowerCase()));
}
function aadFor(label, params, h) {
  const prefix = enc.encode(label);
  const ctx = new Uint8Array(prefix.length + h.length);
  ctx.set(prefix, 0);
  ctx.set(h, prefix.length);
  return encodeAad(params, ctx);
}
function b64(b) {
  return sodium.to_base64(b, sodium.base64_variants.ORIGINAL);
}
function packWrapped(blob) {
  const out = new Uint8Array(blob.nonce.length + blob.ciphertext.length);
  out.set(blob.nonce, 0);
  out.set(blob.ciphertext, blob.nonce.length);
  return b64(out);
}

async function postJson(path, body) {
  const res = await fetch(API_BASE + path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) {}
  if (!res.ok) {
    console.error(`POST ${path} failed: ${res.status}`);
    console.error(text);
    process.exit(1);
  }
  return json;
}

await ready();
await sodium.ready;

console.log("Step 1/4: Redeeming invite for argon2 params...");
const redeem = await postJson("/invite/redeem", { code: INVITE_CODE });
console.log("  inviteId:", redeem.inviteId);
console.log("  email (from invite):", redeem.email);
console.log("  argon2Params:", JSON.stringify(redeem.argon2Params));

if (redeem.email !== EMAIL.toLowerCase()) {
  console.error(`ERROR: invite email (${redeem.email}) != requested (${EMAIL})`);
  process.exit(1);
}

console.log("\nStep 2/4: Generating fresh secrets...");
const secretKey = sodium.randombytes_buf(16);
const mnemonic = await generateMnemonicAsync();
console.log("  secret_key bytes generated (16 B)");
console.log("  mnemonic generated (24 words)");

console.log("\nStep 3/4: Building signup envelope (Argon2id derivation, may take 1-3s)...");
const h = emailHash(EMAIL);
const userArgonSalt = sodium.randombytes_buf(16);
const masterKek = await deriveMasterKek({
  password: MASTER_PASSWORD,
  secretKey,
  email: EMAIL,
  userArgonSalt,
  argon2Params: redeem.argon2Params,
});
const masterDek = sodium.randombytes_buf(32);
const sign = await generateSigningKeyPair();
const kx = await generateKxKeyPair();
const recoveryKek = await deriveRecoveryKek({ mnemonic, userId: h });

const wrappedMasterDek = await wrapKey(masterDek, masterKek, aadFor(AAD_LABEL_MASTER, redeem.argon2Params, h));
const wrappedMasterDekRecovery = await wrapKey(masterDek, recoveryKek, aadFor(AAD_LABEL_RECOVERY, redeem.argon2Params, h));
const wrappedUserSigningSk = await wrapKey(sign.secretKey, masterKek, aadFor(AAD_LABEL_SIGN_SK, redeem.argon2Params, h));
const wrappedUserKxSk = await wrapKey(kx.secretKey, masterKek, aadFor(AAD_LABEL_KX_SK, redeem.argon2Params, h));

const serverArgonSalt = sodium.from_base64(redeem.serverArgonSalt, sodium.base64_variants.ORIGINAL);
const argon2SecretKeyHash = await deriveKey(secretKey, serverArgonSalt, redeem.argon2Params, 32);
const recoveryInnerHash = computeRecoveryLookupHash(mnemonic);

const envelope = {
  inviteId: redeem.inviteId,
  argon2SecretKeyHash: b64(argon2SecretKeyHash),
  argon2Params: redeem.argon2Params,
  userArgonSalt: b64(userArgonSalt),
  wrappedMasterDek: packWrapped(wrappedMasterDek),
  wrappedMasterDekRecovery: packWrapped(wrappedMasterDekRecovery),
  recoveryInnerHash: b64(recoveryInnerHash),
  userPubKey: b64(kx.publicKey),
  wrappedUserSigningSk: packWrapped(wrappedUserSigningSk),
  wrappedUserKxSk: packWrapped(wrappedUserKxSk),
};
console.log("  envelope built");

console.log("\nStep 4/4: POST /auth/signup...");
const signupRes = await postJson("/auth/signup", envelope);
console.log("  signup OK:", JSON.stringify(signupRes));

console.log("\n================================================================");
console.log("ACCOUNT CREATED — LOGIN CREDENTIALS:");
console.log("================================================================");
console.log("URL:        " + API_BASE + "/login");
console.log("Email:      " + EMAIL);
console.log("Password:   " + MASTER_PASSWORD);
console.log("Secret key: " + bytesToCrockford(secretKey));
console.log("================================================================");
console.log("\nRecovery phrase (24 words — guard well, only way to recover if you lose password):");
console.log("  " + mnemonic);
console.log("\n");
