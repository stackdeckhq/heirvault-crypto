// src/hybrid-kem.ts
import { sha256 } from "@noble/hashes/sha256";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";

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

// src/hkdf.ts
function toArrayBuffer2(bytes) {
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength
  );
}
async function hkdfExpand(ikm, info, length = 32) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer2(ikm),
    "HKDF",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new ArrayBuffer(0),
      info: toArrayBuffer2(new TextEncoder().encode(info))
    },
    baseKey,
    length * 8
  );
  return new Uint8Array(bits);
}

// src/hybrid-kem.ts
var HYBRID_KEM_ALGORITHM = "X-Wing-AES-256-GCM";
var HYBRID_KEM_PUBLIC_KEY_BYTES = 1216;
var HYBRID_KEM_SECRET_KEY_BYTES = 32;
var HYBRID_KEM_CIPHERTEXT_BYTES = 1120;
var HKDF_INFO_HYBRID_WRAP = "heirvault-xwing-wrap-v1";
function toArrayBuffer3(bytes) {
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
      toArrayBuffer3(kekBytes),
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
  const digest = sha256(keyBytes);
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
function isNonEmptyString(value) {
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
  if (wrap.algorithm !== HYBRID_KEM_ALGORITHM || !isNonEmptyString(wrap.kemCiphertext) || !isNonEmptyString(wrap.ciphertext) || !isNonEmptyString(wrap.iv)) {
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
  HKDF_INFO_HYBRID_WRAP,
  HYBRID_KEM_ALGORITHM,
  HYBRID_KEM_CIPHERTEXT_BYTES,
  HYBRID_KEM_PUBLIC_KEY_BYTES,
  HYBRID_KEM_SECRET_KEY_BYTES,
  generateHybridKemKeyPair,
  isValidHybridKemPublicKey,
  isValidHybridKemSecretKey,
  parseHybridKeyWrap,
  publicKeySafetyCode,
  unwrapKeyHybrid,
  wrapKeyHybrid
};
//# sourceMappingURL=hybrid-kem.js.map