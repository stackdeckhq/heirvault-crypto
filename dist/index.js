// src/encoding.ts
var BASE64_CHUNK_SIZE = 32768;
function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  const chunks = [];
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK_SIZE) {
    const slice = bytes.subarray(i, i + BASE64_CHUNK_SIZE);
    chunks.push(String.fromCharCode(...slice));
  }
  return btoa(chunks.join(""));
}
var BASE64_PATTERN = /^[A-Za-z0-9+/]*={0,2}$/;
function base64ToBytes(base64) {
  if (base64.length % 4 !== 0 || !BASE64_PATTERN.test(base64)) {
    throw new Error("Invalid base64 input");
  }
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(base64, "base64"));
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
function stringToUtf8Bytes(text) {
  return new TextEncoder().encode(text);
}
function utf8BytesToString(bytes) {
  return new TextDecoder().decode(bytes);
}

// src/aes-gcm.ts
function toArrayBuffer(bytes) {
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength
  );
}
var IV_LENGTH = 12;
function encodeAad(additionalData) {
  if (additionalData === void 0) return void 0;
  if (typeof additionalData === "string") {
    return toArrayBuffer(new TextEncoder().encode(additionalData));
  }
  return toArrayBuffer(additionalData);
}
function assertIvLength(iv) {
  if (iv.length !== IV_LENGTH) {
    throw new Error(`Invalid AES-GCM IV length: ${iv.length}`);
  }
}
async function encryptUtf8(plaintext, key, options) {
  const iv = new Uint8Array(IV_LENGTH);
  crypto.getRandomValues(iv);
  const additionalData = encodeAad(options?.additionalData);
  const cipherBuffer = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      ...additionalData ? { additionalData } : {}
    },
    key,
    new TextEncoder().encode(plaintext)
  );
  return {
    ciphertext: bytesToBase64(new Uint8Array(cipherBuffer)),
    iv: bytesToBase64(iv)
  };
}
async function decryptUtf8(payload, key, options) {
  const iv = base64ToBytes(payload.iv);
  assertIvLength(iv);
  const ciphertext = base64ToBytes(payload.ciphertext);
  const additionalData = encodeAad(options?.additionalData);
  const plainBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      ...additionalData ? { additionalData } : {}
    },
    key,
    toArrayBuffer(ciphertext)
  );
  return new TextDecoder().decode(plainBuffer);
}
async function encryptBinary(plaintext, key, options) {
  const iv = new Uint8Array(IV_LENGTH);
  crypto.getRandomValues(iv);
  const additionalData = encodeAad(options?.additionalData);
  const cipherBuffer = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      ...additionalData ? { additionalData } : {}
    },
    key,
    toArrayBuffer(plaintext)
  );
  return {
    ciphertext: new Uint8Array(cipherBuffer),
    iv: bytesToBase64(iv)
  };
}
async function decryptBinary(ciphertext, ivBase64, key, options) {
  const iv = base64ToBytes(ivBase64);
  assertIvLength(iv);
  const additionalData = encodeAad(options?.additionalData);
  const plainBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      ...additionalData ? { additionalData } : {}
    },
    key,
    toArrayBuffer(ciphertext)
  );
  return new Uint8Array(plainBuffer);
}
function vaultFieldAad(parts) {
  return JSON.stringify([
    parts.vaultId,
    parts.itemId,
    parts.field,
    parts.kind ?? ""
  ]);
}
function deviceWrapAad(parts) {
  return JSON.stringify([parts.vaultId, parts.credentialId]);
}

// src/argon2.ts
import { argon2id, argon2idAsync } from "@noble/hashes/argon2";

// src/password.ts
var PASSWORD_MIN_LENGTH = 8;
var PASSWORD_MAX_LENGTH = 128;
var PASSWORD_HARD_MAX_BYTES = 1024;
var DISALLOWED_CONTROL_CHARS = /[\u0000-\u001F\u007F-\u009F]/u;
function normalizePassword(password) {
  return password.normalize("NFC");
}
function containsDisallowedPasswordChars(password) {
  return DISALLOWED_CONTROL_CHARS.test(password);
}
function getPasswordPolicyError(password) {
  const normalized = normalizePassword(password);
  if (normalized.length < PASSWORD_MIN_LENGTH) return "too_short";
  if (normalized.length > PASSWORD_MAX_LENGTH) return "too_long";
  if (containsDisallowedPasswordChars(normalized)) return "control_chars";
  return null;
}
function passwordPolicyErrorMessage(code) {
  switch (code) {
    case "too_short":
      return `Password must be at least ${PASSWORD_MIN_LENGTH} characters`;
    case "too_long":
      return `Password must be at most ${PASSWORD_MAX_LENGTH} characters`;
    case "control_chars":
      return "Password cannot include control characters";
  }
}
function isPasswordPolicySatisfied(password) {
  return getPasswordPolicyError(password) === null;
}
var COMMON_WEAK_PASSWORDS = /* @__PURE__ */ new Set([
  "password",
  "password1",
  "password123",
  "passw0rd",
  "12345678",
  "123456789",
  "1234567890",
  "qwerty123",
  "qwertyuiop",
  "letmein1",
  "welcome1",
  "admin123",
  "iloveyou",
  "trustno1",
  "sunshine",
  "princess",
  "football",
  "baseball",
  "monkey123",
  "dragon123",
  "heirvault",
  "heirvault1",
  "heirvault123",
  "changeme",
  "default1",
  "abcdefgh",
  "abcd1234",
  "00000000",
  "11111111"
]);
function isCommonWeakPassword(password) {
  const normalized = normalizePassword(password).trim().toLowerCase();
  if (normalized.length === 0) return true;
  if (COMMON_WEAK_PASSWORDS.has(normalized)) return true;
  if (/^(.)\1+$/u.test(normalized)) return true;
  return false;
}
function preparePasswordForKdf(password) {
  const normalized = normalizePassword(password);
  const byteLength = new TextEncoder().encode(normalized).byteLength;
  if (byteLength > PASSWORD_HARD_MAX_BYTES) {
    throw new Error("Password is too long");
  }
  return normalized;
}

// src/argon2.ts
var ARGON2_MEMORY_KIB = 65536;
var ARGON2_ITERATIONS = 3;
var ARGON2_PARALLELISM = 4;
var ARGON2_KEY_LENGTH = 32;
var ARGON2_SALT_LENGTH = 16;
function toArrayBuffer2(bytes) {
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength
  );
}
function deriveStretchedKeyBytes(password, salt) {
  const passwordBytes = new TextEncoder().encode(
    preparePasswordForKdf(password)
  );
  try {
    return new Uint8Array(
      argon2id(passwordBytes, salt, {
        t: ARGON2_ITERATIONS,
        m: ARGON2_MEMORY_KIB,
        p: ARGON2_PARALLELISM,
        dkLen: ARGON2_KEY_LENGTH
      })
    );
  } finally {
    passwordBytes.fill(0);
  }
}
async function deriveStretchedKeyBytesAsync(password, salt) {
  const passwordBytes = new TextEncoder().encode(
    preparePasswordForKdf(password)
  );
  try {
    return new Uint8Array(
      await argon2idAsync(passwordBytes, salt, {
        t: ARGON2_ITERATIONS,
        m: ARGON2_MEMORY_KIB,
        p: ARGON2_PARALLELISM,
        dkLen: ARGON2_KEY_LENGTH
      })
    );
  } finally {
    passwordBytes.fill(0);
  }
}
async function deriveVaultKeyArgon2(password, salt, deriveStretchedKey = deriveStretchedKeyBytesAsync) {
  const keyBytes = await deriveStretchedKey(password, salt);
  try {
    return await crypto.subtle.importKey(
      "raw",
      toArrayBuffer2(keyBytes),
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  } finally {
    keyBytes.fill(0);
  }
}
function randomSaltArgon2() {
  const salt = new Uint8Array(ARGON2_SALT_LENGTH);
  crypto.getRandomValues(salt);
  return salt;
}
function serializeArgon2Salt(salt) {
  return bytesToBase64(salt);
}
function deserializeArgon2Salt(encoded) {
  const salt = base64ToBytes(encoded);
  if (salt.length !== ARGON2_SALT_LENGTH) {
    throw new Error(`Invalid Argon2 salt length: ${salt.length}`);
  }
  return salt;
}

// src/hkdf.ts
var HKDF_INFO_AUTH = "heirvault-auth-v1";
var HKDF_INFO_VAULT_KEK = "heirvault-vault-kek-v1";
var HKDF_INFO_DEVICE = "heirvault-device-wrap-v1";
var HKDF_INFO_RECOVERY_AUTH = "heirvault-recovery-auth-v1";
function toArrayBuffer3(bytes) {
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength
  );
}
async function hkdfExpand(ikm, info, length = 32) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer3(ikm),
    "HKDF",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new ArrayBuffer(0),
      info: toArrayBuffer3(new TextEncoder().encode(info))
    },
    baseKey,
    length * 8
  );
  return new Uint8Array(bits);
}
async function hkdfExtractExpand(ikm, salt, info, length = 32) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer3(ikm),
    "HKDF",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer3(salt),
      info: toArrayBuffer3(new TextEncoder().encode(info))
    },
    baseKey,
    length * 8
  );
  return new Uint8Array(bits);
}
async function deriveOpaquePassword(stretchedKey) {
  const authBytes = await hkdfExpand(stretchedKey, HKDF_INFO_AUTH);
  return bytesToBase64(authBytes);
}
async function deriveVaultKek(stretchedKey) {
  const kekBytes = await hkdfExpand(stretchedKey, HKDF_INFO_VAULT_KEK);
  return crypto.subtle.importKey(
    "raw",
    toArrayBuffer3(kekBytes),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}
function serializeKeyBytes(bytes) {
  return bytesToBase64(bytes);
}
function deserializeKeyBytes(encoded) {
  return base64ToBytes(encoded);
}

// src/vault.ts
function toArrayBuffer4(bytes) {
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength
  );
}
async function generateVaultDek() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
    "encrypt",
    "decrypt"
  ]);
}
async function exportDekRaw(dek) {
  const raw = await crypto.subtle.exportKey("raw", dek);
  return new Uint8Array(raw);
}
async function importDekFromRaw(raw, extractable = true) {
  return crypto.subtle.importKey(
    "raw",
    toArrayBuffer4(raw),
    { name: "AES-GCM", length: 256 },
    extractable,
    ["encrypt", "decrypt"]
  );
}
async function wrapDekWithKek(dek, kek, options) {
  const raw = await exportDekRaw(dek);
  try {
    return await encryptUtf8(bytesToBase64(raw), kek, options);
  } finally {
    raw.fill(0);
  }
}
async function unwrapDekWithKek(wrap, kek, options) {
  const rawB64 = await decryptUtf8(wrap, kek, options);
  const raw = base64ToBytes(rawB64);
  try {
    return await importDekFromRaw(raw);
  } finally {
    raw.fill(0);
  }
}
async function createVaultCrypto(password, options) {
  const deriveStretchedKey = options?.deriveStretchedKey ?? deriveStretchedKeyBytesAsync;
  const accountSalt = options?.accountSaltB64 ? deserializeArgon2Salt(options.accountSaltB64) : randomSaltArgon2();
  const stretchedKey = await deriveStretchedKey(password, accountSalt);
  const vaultKek = await deriveVaultKek(stretchedKey);
  const opaquePassword = await deriveOpaquePassword(stretchedKey);
  const dek = await generateVaultDek();
  const wrap = await wrapDekWithKek(dek, vaultKek, {
    additionalData: options?.additionalData
  });
  const vaultCrypto = {
    version: 2,
    accountSalt: serializeArgon2Salt(accountSalt),
    kdf: "argon2id",
    memory: ARGON2_MEMORY_KIB,
    iterations: ARGON2_ITERATIONS,
    parallelism: ARGON2_PARALLELISM,
    vaultKeyWrap: {
      ciphertext: wrap.ciphertext,
      iv: wrap.iv
    }
  };
  return {
    accountSalt,
    stretchedKey,
    vaultKek,
    opaquePassword,
    vaultCrypto,
    dek
  };
}
function assertSupportedArgon2Params(cryptoBlob) {
  if (cryptoBlob.kdf !== "argon2id") {
    throw new Error("Unsupported vault crypto KDF");
  }
  if (cryptoBlob.memory !== void 0 && cryptoBlob.memory !== ARGON2_MEMORY_KIB) {
    throw new Error("Unsupported Argon2 memory parameter");
  }
  if (cryptoBlob.iterations !== void 0 && cryptoBlob.iterations !== ARGON2_ITERATIONS) {
    throw new Error("Unsupported Argon2 iterations parameter");
  }
  if (cryptoBlob.parallelism !== void 0 && cryptoBlob.parallelism !== ARGON2_PARALLELISM) {
    throw new Error("Unsupported Argon2 parallelism parameter");
  }
}
async function unlockVaultCrypto(password, cryptoBlob, options) {
  const deriveStretchedKey = options?.deriveStretchedKey ?? deriveStretchedKeyBytesAsync;
  assertSupportedArgon2Params(cryptoBlob);
  const accountSalt = deserializeArgon2Salt(cryptoBlob.accountSalt);
  const stretchedKey = await deriveStretchedKey(password, accountSalt);
  try {
    const vaultKek = await deriveVaultKek(stretchedKey);
    const opaquePassword = await deriveOpaquePassword(stretchedKey);
    const dek = await unwrapDekWithKek(cryptoBlob.vaultKeyWrap, vaultKek, {
      additionalData: options?.additionalData
    });
    return { dek, opaquePassword, vaultKek };
  } finally {
    stretchedKey.fill(0);
  }
}
async function deriveOpaquePasswordForLogin(password, accountSaltB64, options) {
  const deriveStretchedKey = options?.deriveStretchedKey ?? deriveStretchedKeyBytesAsync;
  const accountSalt = deserializeArgon2Salt(accountSaltB64);
  const stretchedKey = await deriveStretchedKey(password, accountSalt);
  try {
    return await deriveOpaquePassword(stretchedKey);
  } finally {
    stretchedKey.fill(0);
  }
}
async function rewrapDekWithPassword(dek, newPassword, options) {
  const deriveStretchedKey = options?.deriveStretchedKey ?? deriveStretchedKeyBytesAsync;
  const accountSalt = randomSaltArgon2();
  const stretchedKey = await deriveStretchedKey(newPassword, accountSalt);
  const vaultKek = await deriveVaultKek(stretchedKey);
  const opaquePassword = await deriveOpaquePassword(stretchedKey);
  const wrap = await wrapDekWithKek(dek, vaultKek, {
    additionalData: options?.additionalData
  });
  const vaultCrypto = {
    version: 2,
    accountSalt: serializeArgon2Salt(accountSalt),
    kdf: "argon2id",
    memory: ARGON2_MEMORY_KIB,
    iterations: ARGON2_ITERATIONS,
    parallelism: ARGON2_PARALLELISM,
    vaultKeyWrap: {
      ciphertext: wrap.ciphertext,
      iv: wrap.iv
    }
  };
  return {
    accountSalt,
    stretchedKey,
    vaultKek,
    opaquePassword,
    vaultCrypto,
    dek
  };
}
function parseVaultCrypto(encryptedVaultKey) {
  let parsed;
  try {
    parsed = JSON.parse(encryptedVaultKey);
  } catch {
    throw new Error("Invalid vault crypto JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Unsupported vault crypto format");
  }
  const blob = parsed;
  if (blob.version !== 2) {
    throw new Error("Unsupported vault crypto format");
  }
  const wrap = blob.vaultKeyWrap;
  if (typeof wrap !== "object" || wrap === null || Array.isArray(wrap)) {
    throw new Error("Invalid vault crypto fields");
  }
  const keyWrap = wrap;
  if (!isNonEmptyString(blob.accountSalt) || blob.kdf !== "argon2id" || !isPositiveInteger(blob.memory) || !isPositiveInteger(blob.iterations) || !isPositiveInteger(blob.parallelism) || !isNonEmptyString(keyWrap.ciphertext) || !isNonEmptyString(keyWrap.iv)) {
    throw new Error("Invalid vault crypto fields");
  }
  return {
    version: 2,
    accountSalt: blob.accountSalt,
    kdf: "argon2id",
    memory: blob.memory,
    iterations: blob.iterations,
    parallelism: blob.parallelism,
    vaultKeyWrap: {
      ciphertext: keyWrap.ciphertext,
      iv: keyWrap.iv
    }
  };
}
function serializeVaultCrypto(crypto2) {
  return JSON.stringify(crypto2);
}
function serializeKeyWrap(wrap) {
  return JSON.stringify(wrap);
}
function isNonEmptyString(value) {
  return typeof value === "string" && value.length > 0;
}
function isPositiveInteger(value) {
  return typeof value === "number" && Number.isInteger(value) && value > 0;
}
function parseKeyWrap(raw) {
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Invalid key wrap JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Invalid key wrap shape");
  }
  const wrap = parsed;
  if (!isNonEmptyString(wrap.salt) || !isPositiveInteger(wrap.iterations) || wrap.kdf !== "argon2id" || !isNonEmptyString(wrap.ciphertext) || !isNonEmptyString(wrap.iv)) {
    throw new Error("Invalid key wrap fields");
  }
  if (wrap.memory !== void 0 && !isPositiveInteger(wrap.memory)) {
    throw new Error("Invalid key wrap memory");
  }
  if (wrap.parallelism !== void 0 && !isPositiveInteger(wrap.parallelism)) {
    throw new Error("Invalid key wrap parallelism");
  }
  return {
    salt: wrap.salt,
    iterations: wrap.iterations,
    kdf: "argon2id",
    memory: wrap.memory,
    parallelism: wrap.parallelism,
    ciphertext: wrap.ciphertext,
    iv: wrap.iv
  };
}
async function wrapDekWithSecret(dek, secret, options) {
  const salt = randomSaltArgon2();
  const kek = await deriveVaultKeyArgon2(
    secret,
    salt,
    options?.deriveStretchedKey
  );
  const payload = await wrapDekWithKek(dek, kek, {
    additionalData: options?.additionalData
  });
  return {
    salt: serializeArgon2Salt(salt),
    iterations: ARGON2_ITERATIONS,
    kdf: "argon2id",
    memory: ARGON2_MEMORY_KIB,
    parallelism: ARGON2_PARALLELISM,
    ciphertext: payload.ciphertext,
    iv: payload.iv
  };
}
async function unwrapDekWithSecret(wrap, secret, options) {
  assertSupportedArgon2Params(wrap);
  const kek = await deriveVaultKeyArgon2(
    secret,
    deserializeArgon2Salt(wrap.salt),
    options?.deriveStretchedKey
  );
  return unwrapDekWithKek(
    { ciphertext: wrap.ciphertext, iv: wrap.iv },
    kek,
    { additionalData: options?.additionalData }
  );
}
async function encryptVaultSecret(plaintext, vaultKey, options) {
  return encryptUtf8(plaintext, vaultKey, options);
}
async function decryptVaultSecret(payload, vaultKey, options) {
  return decryptUtf8(payload, vaultKey, options);
}

// src/recovery.ts
import { generateMnemonic, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
function generateRecoveryPhrase(wordCount = 12) {
  const strength = wordCount / 3 * 32;
  return generateMnemonic(wordlist, strength);
}
function normalizeRecoveryPhrase(phrase) {
  return phrase.trim().toLowerCase().replace(/\s+/g, " ");
}
function isValidRecoveryPhrase(phrase) {
  return validateMnemonic(normalizeRecoveryPhrase(phrase), wordlist);
}
function assertGeneratedRecoveryPhrase(phrase) {
  if (!isValidRecoveryPhrase(phrase)) {
    throw new Error("Recovery phrase is not a valid BIP39 mnemonic");
  }
}
var RECOVERY_SALT_LENGTH = 16;
function randomRecoverySalt() {
  return bytesToBase64(crypto.getRandomValues(new Uint8Array(RECOVERY_SALT_LENGTH)));
}
function deserializeRecoverySalt(encoded) {
  const salt = base64ToBytes(encoded);
  if (salt.length !== RECOVERY_SALT_LENGTH) {
    throw new Error(`Invalid recovery salt length: ${salt.length}`);
  }
  return salt;
}
async function deriveRecoveryOpaquePassword(phrase, recoverySaltB64) {
  assertGeneratedRecoveryPhrase(phrase);
  const ikm = new TextEncoder().encode(normalizeRecoveryPhrase(phrase));
  let authBytes = null;
  try {
    authBytes = await hkdfExtractExpand(
      ikm,
      deserializeRecoverySalt(recoverySaltB64),
      HKDF_INFO_RECOVERY_AUTH
    );
    return bytesToBase64(authBytes);
  } finally {
    ikm.fill(0);
    authBytes?.fill(0);
  }
}
async function wrapDekWithRecoveryPhrase(dek, phrase, deriveStretchedKey, options) {
  assertGeneratedRecoveryPhrase(phrase);
  const salt = randomSaltArgon2();
  const kek = await deriveVaultKeyArgon2(
    normalizeRecoveryPhrase(phrase),
    salt,
    deriveStretchedKey
  );
  const raw = await exportDekRaw(dek);
  try {
    const payload = await encryptUtf8(bytesToBase64(raw), kek, options);
    return {
      salt: serializeArgon2Salt(salt),
      iterations: ARGON2_ITERATIONS,
      kdf: "argon2id",
      memory: ARGON2_MEMORY_KIB,
      parallelism: ARGON2_PARALLELISM,
      ciphertext: payload.ciphertext,
      iv: payload.iv
    };
  } finally {
    raw.fill(0);
  }
}
async function unlockWithPhrase(phrase, wrap, salt, deriveStretchedKey, options) {
  const kek = await deriveVaultKeyArgon2(phrase, salt, deriveStretchedKey);
  const rawB64 = await decryptUtf8(
    { ciphertext: wrap.ciphertext, iv: wrap.iv },
    kek,
    options
  );
  const raw = base64ToBytes(rawB64);
  try {
    return await importDekFromRaw(raw);
  } finally {
    raw.fill(0);
  }
}
async function unlockDekWithRecoveryDetailed(phrase, wrap, deriveStretchedKey, options) {
  assertSupportedArgon2Params(wrap);
  const salt = deserializeArgon2Salt(wrap.salt);
  const normalized = normalizeRecoveryPhrase(phrase);
  try {
    return {
      dek: await unlockWithPhrase(
        normalized,
        wrap,
        salt,
        deriveStretchedKey,
        options
      ),
      usedLegacyRawPhrase: false
    };
  } catch (normalizedError) {
    if (phrase === normalized) {
      throw normalizedError;
    }
    try {
      return {
        dek: await unlockWithPhrase(
          phrase,
          wrap,
          salt,
          deriveStretchedKey,
          options
        ),
        usedLegacyRawPhrase: true
      };
    } catch {
      throw normalizedError;
    }
  }
}
async function unlockDekWithRecovery(phrase, wrap, deriveStretchedKey, options) {
  const { dek } = await unlockDekWithRecoveryDetailed(
    phrase,
    wrap,
    deriveStretchedKey,
    options
  );
  return dek;
}

// src/vault-identity.ts
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
function vaultIdentityAad(vaultId) {
  return `heirvault-vault-identity-v1|${vaultId}`;
}
function buildDekProofMessage(parts) {
  return JSON.stringify([
    // v2 is the JSON-array encoding. v1 was pipe-joined, and kept its tag
    // when the encoding changed -- so a v1 verifier and a v2 signer produced
    // different messages under the same name and simply failed to agree.
    // Nothing persists a proof (challenges are single-use with a 2 minute
    // TTL), so the tag can move without a migration; keep it in step with
    // the encoding from here on.
    "heirvault-dek-proof-v2",
    parts.purpose,
    parts.vaultId,
    parts.challengeId,
    parts.nonce
  ]);
}
function hashMessage(message) {
  return sha256(new TextEncoder().encode(message));
}
async function generateVaultIdentity(dek, options) {
  const privateKey = p256.utils.randomPrivateKey();
  try {
    const publicKey = p256.getPublicKey(privateKey, true);
    const encryptedVaultIdentityKey = await encryptUtf8(
      bytesToBase64(privateKey),
      dek,
      { additionalData: options.aad }
    );
    return {
      dekPublicKey: bytesToBase64(publicKey),
      encryptedVaultIdentityKey
    };
  } finally {
    privateKey.fill(0);
  }
}
async function unwrapIdentityPrivateKey(dek, encryptedVaultIdentityKey, aad) {
  const privB64 = await decryptUtf8(encryptedVaultIdentityKey, dek, {
    additionalData: aad
  });
  const priv = base64ToBytes(privB64);
  if (priv.length !== 32) {
    throw new Error("Invalid vault identity private key");
  }
  return priv;
}
async function signDekChallenge(dek, encryptedVaultIdentityKey, message, options) {
  const privateKey = await unwrapIdentityPrivateKey(
    dek,
    encryptedVaultIdentityKey,
    options.aad
  );
  try {
    const digest = hashMessage(message);
    const signature = p256.sign(digest, privateKey);
    return bytesToBase64(signature.toCompactRawBytes());
  } finally {
    privateKey.fill(0);
  }
}
function verifyDekProof(dekPublicKey, message, signature) {
  try {
    const pub = base64ToBytes(dekPublicKey);
    const sig = base64ToBytes(signature);
    if (pub.length !== 33 && pub.length !== 65) return false;
    if (sig.length !== 64) return false;
    return p256.verify(sig, hashMessage(message), pub);
  } catch {
    return false;
  }
}

// src/hybrid-kem.ts
import { sha256 as sha2562 } from "@noble/hashes/sha256";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
var HYBRID_KEM_ALGORITHM = "X-Wing-AES-256-GCM";
var HYBRID_KEM_PUBLIC_KEY_BYTES = 1216;
var HYBRID_KEM_SECRET_KEY_BYTES = 32;
var HYBRID_KEM_CIPHERTEXT_BYTES = 1120;
var HKDF_INFO_HYBRID_WRAP = "heirvault-xwing-wrap-v1";
function toArrayBuffer5(bytes) {
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength
  );
}
function buildWrapAad(kemCiphertextB64, additionalData) {
  return JSON.stringify([
    HYBRID_KEM_ALGORITHM,
    kemCiphertextB64,
    additionalData ?? ""
  ]);
}
async function deriveHybridWrappingKey(sharedSecret) {
  const kekBytes = await hkdfExpand(sharedSecret, HKDF_INFO_HYBRID_WRAP, 32);
  try {
    return await crypto.subtle.importKey(
      "raw",
      toArrayBuffer5(kekBytes),
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  } finally {
    kekBytes.fill(0);
  }
}
function generateHybridKemKeyPair() {
  const { publicKey, secretKey } = ml_kem768_x25519.keygen();
  try {
    return {
      algorithm: HYBRID_KEM_ALGORITHM,
      publicKey: bytesToBase64(publicKey),
      secretKey: bytesToBase64(secretKey)
    };
  } finally {
    secretKey.fill(0);
  }
}
function isValidHybridKemPublicKey(publicKeyB64) {
  try {
    return base64ToBytes(publicKeyB64).length === HYBRID_KEM_PUBLIC_KEY_BYTES;
  } catch {
    return false;
  }
}
function isValidHybridKemSecretKey(secretKeyB64) {
  try {
    return base64ToBytes(secretKeyB64).length === HYBRID_KEM_SECRET_KEY_BYTES;
  } catch {
    return false;
  }
}
function publicKeySafetyCode(publicKeyB64) {
  const keyBytes = base64ToBytes(publicKeyB64);
  if (keyBytes.length === 0) {
    throw new Error("Public key is empty");
  }
  const digest = sha2562(keyBytes);
  const hex = Array.from(digest.subarray(0, 16)).map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return (hex.match(/.{1,4}/g) ?? []).join(" ");
}
async function wrapKeyHybrid(rawKey, recipientPublicKeyB64, options) {
  const publicKeyBytes = base64ToBytes(recipientPublicKeyB64);
  if (publicKeyBytes.length !== HYBRID_KEM_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Invalid X-Wing public key length: ${publicKeyBytes.length}`
    );
  }
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKeyBytes);
  try {
    const kemCiphertext = bytesToBase64(cipherText);
    const wrappingKey = await deriveHybridWrappingKey(sharedSecret);
    const encrypted = await encryptBinary(rawKey, wrappingKey, {
      additionalData: buildWrapAad(kemCiphertext, options?.additionalData)
    });
    return {
      algorithm: HYBRID_KEM_ALGORITHM,
      kemCiphertext,
      ciphertext: bytesToBase64(encrypted.ciphertext),
      iv: encrypted.iv
    };
  } finally {
    sharedSecret.fill(0);
  }
}
async function unwrapKeyHybrid(wrap, recipientSecretKeyB64, options) {
  if (wrap.algorithm !== HYBRID_KEM_ALGORITHM) {
    throw new Error("Unsupported hybrid key wrap algorithm");
  }
  const kemCiphertextBytes = base64ToBytes(wrap.kemCiphertext);
  if (kemCiphertextBytes.length !== HYBRID_KEM_CIPHERTEXT_BYTES) {
    throw new Error(
      `Invalid X-Wing ciphertext length: ${kemCiphertextBytes.length}`
    );
  }
  const secretKeyBytes = base64ToBytes(recipientSecretKeyB64);
  if (secretKeyBytes.length !== HYBRID_KEM_SECRET_KEY_BYTES) {
    secretKeyBytes.fill(0);
    throw new Error(
      `Invalid X-Wing secret key length: ${secretKeyBytes.length}`
    );
  }
  let sharedSecret = null;
  try {
    sharedSecret = ml_kem768_x25519.decapsulate(
      kemCiphertextBytes,
      secretKeyBytes
    );
    const wrappingKey = await deriveHybridWrappingKey(sharedSecret);
    return await decryptBinary(
      base64ToBytes(wrap.ciphertext),
      wrap.iv,
      wrappingKey,
      {
        additionalData: buildWrapAad(
          wrap.kemCiphertext,
          options?.additionalData
        )
      }
    );
  } finally {
    secretKeyBytes.fill(0);
    sharedSecret?.fill(0);
  }
}
function isNonEmptyString2(value) {
  return typeof value === "string" && value.length > 0;
}
function parseHybridKeyWrap(raw) {
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Invalid hybrid key wrap JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Invalid hybrid key wrap shape");
  }
  const wrap = parsed;
  if (wrap.algorithm !== HYBRID_KEM_ALGORITHM || !isNonEmptyString2(wrap.kemCiphertext) || !isNonEmptyString2(wrap.ciphertext) || !isNonEmptyString2(wrap.iv)) {
    throw new Error("Invalid hybrid key wrap fields");
  }
  return {
    algorithm: HYBRID_KEM_ALGORITHM,
    kemCiphertext: wrap.kemCiphertext,
    ciphertext: wrap.ciphertext,
    iv: wrap.iv
  };
}
export {
  ARGON2_ITERATIONS,
  ARGON2_KEY_LENGTH,
  ARGON2_MEMORY_KIB,
  ARGON2_PARALLELISM,
  ARGON2_SALT_LENGTH,
  HKDF_INFO_AUTH,
  HKDF_INFO_DEVICE,
  HKDF_INFO_HYBRID_WRAP,
  HKDF_INFO_RECOVERY_AUTH,
  HKDF_INFO_VAULT_KEK,
  HYBRID_KEM_ALGORITHM,
  HYBRID_KEM_CIPHERTEXT_BYTES,
  HYBRID_KEM_PUBLIC_KEY_BYTES,
  HYBRID_KEM_SECRET_KEY_BYTES,
  PASSWORD_HARD_MAX_BYTES,
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH,
  RECOVERY_SALT_LENGTH,
  assertGeneratedRecoveryPhrase,
  assertSupportedArgon2Params,
  base64ToBytes,
  buildDekProofMessage,
  bytesToBase64,
  containsDisallowedPasswordChars,
  createVaultCrypto,
  decryptBinary,
  decryptUtf8,
  decryptVaultSecret,
  deriveOpaquePassword,
  deriveOpaquePasswordForLogin,
  deriveRecoveryOpaquePassword,
  deriveStretchedKeyBytes,
  deriveStretchedKeyBytesAsync,
  deriveVaultKek,
  deriveVaultKeyArgon2,
  deserializeArgon2Salt,
  deserializeKeyBytes,
  deserializeRecoverySalt,
  deviceWrapAad,
  encryptBinary,
  encryptUtf8,
  encryptVaultSecret,
  exportDekRaw,
  generateHybridKemKeyPair,
  generateRecoveryPhrase,
  generateVaultDek,
  generateVaultIdentity,
  getPasswordPolicyError,
  hkdfExpand,
  hkdfExtractExpand,
  importDekFromRaw,
  isCommonWeakPassword,
  isPasswordPolicySatisfied,
  isValidHybridKemPublicKey,
  isValidHybridKemSecretKey,
  isValidRecoveryPhrase,
  normalizePassword,
  normalizeRecoveryPhrase,
  parseHybridKeyWrap,
  parseKeyWrap,
  parseVaultCrypto,
  passwordPolicyErrorMessage,
  preparePasswordForKdf,
  publicKeySafetyCode,
  randomRecoverySalt,
  randomSaltArgon2,
  rewrapDekWithPassword,
  serializeArgon2Salt,
  serializeKeyBytes,
  serializeKeyWrap,
  serializeVaultCrypto,
  signDekChallenge,
  stringToUtf8Bytes,
  unlockDekWithRecovery,
  unlockDekWithRecoveryDetailed,
  unlockVaultCrypto,
  unwrapDekWithKek,
  unwrapDekWithSecret,
  unwrapKeyHybrid,
  utf8BytesToString,
  vaultFieldAad,
  vaultIdentityAad,
  verifyDekProof,
  wrapDekWithKek,
  wrapDekWithRecoveryPhrase,
  wrapDekWithSecret,
  wrapKeyHybrid
};
//# sourceMappingURL=index.js.map