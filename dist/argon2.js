// src/argon2.ts
import { argon2id, argon2idAsync } from "@noble/hashes/argon2";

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

// src/password.ts
var PASSWORD_HARD_MAX_BYTES = 1024;
function normalizePassword(password) {
  return password.normalize("NFC");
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
function toArrayBuffer(bytes) {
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
      toArrayBuffer(keyBytes),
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
export {
  ARGON2_ITERATIONS,
  ARGON2_KEY_LENGTH,
  ARGON2_MEMORY_KIB,
  ARGON2_PARALLELISM,
  ARGON2_SALT_LENGTH,
  deriveStretchedKeyBytes,
  deriveStretchedKeyBytesAsync,
  deriveVaultKeyArgon2,
  deserializeArgon2Salt,
  randomSaltArgon2,
  serializeArgon2Salt
};
//# sourceMappingURL=argon2.js.map