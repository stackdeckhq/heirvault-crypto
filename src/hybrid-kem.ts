/**
 * Hybrid post-quantum key encapsulation (X-Wing = ML-KEM-768 + X25519) with
 * HKDF-SHA-256 and AES-256-GCM key wrapping.
 *
 * Pure JS/TS via @noble/post-quantum so it runs identically in browsers and
 * server runtimes (including Convex). Protects wrapped keys against harvest-now
 * decrypt-later attacks while retaining classical X25519 security.
 */
import { sha256 } from '@noble/hashes/sha256'
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js'
import { decryptBinary, encryptBinary } from './aes-gcm'
import { base64ToBytes, bytesToBase64 } from './encoding'
import { hkdfExpand } from './hkdf'

export const HYBRID_KEM_ALGORITHM = 'X-Wing-AES-256-GCM' as const
export const HYBRID_KEM_PUBLIC_KEY_BYTES = 1216 as const
export const HYBRID_KEM_SECRET_KEY_BYTES = 32 as const
export const HYBRID_KEM_CIPHERTEXT_BYTES = 1120 as const
export const HKDF_INFO_HYBRID_WRAP = 'heirvault-xwing-wrap-v1'

export type HybridKemKeyPair = {
  algorithm: typeof HYBRID_KEM_ALGORITHM
  /** X-Wing public key (1216 bytes), base64. */
  publicKey: string
  /** X-Wing secret seed (32 bytes), base64. */
  secretKey: string
}

export type HybridKeyWrap = {
  algorithm: typeof HYBRID_KEM_ALGORITHM
  /** X-Wing KEM ciphertext (1120 bytes), base64. */
  kemCiphertext: string
  /** AES-256-GCM ciphertext of wrapped key bytes, base64. */
  ciphertext: string
  /** 12-byte AES-GCM IV, base64. */
  iv: string
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength
  ) as ArrayBuffer
}

function buildWrapAad(
  kemCiphertextB64: string,
  additionalData: string | undefined
): string {
  return JSON.stringify([
    HYBRID_KEM_ALGORITHM,
    kemCiphertextB64,
    additionalData ?? '',
  ])
}

async function deriveHybridWrappingKey(
  sharedSecret: Uint8Array
): Promise<CryptoKey> {
  const kekBytes = await hkdfExpand(sharedSecret, HKDF_INFO_HYBRID_WRAP, 32)
  try {
    return await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(kekBytes),
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    )
  } finally {
    kekBytes.fill(0)
  }
}

/** Generate a fresh X-Wing (ML-KEM-768 + X25519) keypair. */
export function generateHybridKemKeyPair(): HybridKemKeyPair {
  const { publicKey, secretKey } = ml_kem768_x25519.keygen()
  try {
    return {
      algorithm: HYBRID_KEM_ALGORITHM,
      publicKey: bytesToBase64(publicKey),
      secretKey: bytesToBase64(secretKey),
    }
  } finally {
    secretKey.fill(0)
  }
}

/** True when the input is strict base64 decoding to an exact X-Wing public key. */
export function isValidHybridKemPublicKey(publicKeyB64: string): boolean {
  try {
    return base64ToBytes(publicKeyB64).length === HYBRID_KEM_PUBLIC_KEY_BYTES
  } catch {
    return false
  }
}

/** True when the input is strict base64 decoding to an exact X-Wing secret seed. */
export function isValidHybridKemSecretKey(secretKeyB64: string): boolean {
  try {
    return base64ToBytes(secretKeyB64).length === HYBRID_KEM_SECRET_KEY_BYTES
  } catch {
    return false
  }
}

/**
 * Compute a human-comparable safety code (first 16 bytes of SHA-256 grouped
 * as 8 four-character hex blocks) for any base64-encoded public key.
 */
export function publicKeySafetyCode(publicKeyB64: string): string {
  const keyBytes = base64ToBytes(publicKeyB64)
  if (keyBytes.length === 0) {
    throw new Error('Public key is empty')
  }
  const digest = sha256(keyBytes)
  const hex = Array.from(digest.subarray(0, 16))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('')
  return (hex.match(/.{1,4}/g) ?? []).join(' ')
}

/** Wrap raw key bytes to an X-Wing recipient public key with AES-256-GCM. */
export async function wrapKeyHybrid(
  rawKey: Uint8Array,
  recipientPublicKeyB64: string,
  options?: { additionalData?: string }
): Promise<HybridKeyWrap> {
  const publicKeyBytes = base64ToBytes(recipientPublicKeyB64)
  if (publicKeyBytes.length !== HYBRID_KEM_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Invalid X-Wing public key length: ${publicKeyBytes.length}`
    )
  }
  const { cipherText, sharedSecret } =
    ml_kem768_x25519.encapsulate(publicKeyBytes)
  try {
    const kemCiphertext = bytesToBase64(cipherText)
    const wrappingKey = await deriveHybridWrappingKey(sharedSecret)
    const encrypted = await encryptBinary(rawKey, wrappingKey, {
      additionalData: buildWrapAad(kemCiphertext, options?.additionalData),
    })
    return {
      algorithm: HYBRID_KEM_ALGORITHM,
      kemCiphertext,
      ciphertext: bytesToBase64(encrypted.ciphertext),
      iv: encrypted.iv,
    }
  } finally {
    sharedSecret.fill(0)
  }
}

/** Unwrap raw key bytes from an X-Wing hybrid wrap using the recipient secret seed. */
export async function unwrapKeyHybrid(
  wrap: HybridKeyWrap,
  recipientSecretKeyB64: string,
  options?: { additionalData?: string }
): Promise<Uint8Array> {
  if (wrap.algorithm !== HYBRID_KEM_ALGORITHM) {
    throw new Error('Unsupported hybrid key wrap algorithm')
  }
  const kemCiphertextBytes = base64ToBytes(wrap.kemCiphertext)
  if (kemCiphertextBytes.length !== HYBRID_KEM_CIPHERTEXT_BYTES) {
    throw new Error(
      `Invalid X-Wing ciphertext length: ${kemCiphertextBytes.length}`
    )
  }
  const secretKeyBytes = base64ToBytes(recipientSecretKeyB64)
  if (secretKeyBytes.length !== HYBRID_KEM_SECRET_KEY_BYTES) {
    secretKeyBytes.fill(0)
    throw new Error(
      `Invalid X-Wing secret key length: ${secretKeyBytes.length}`
    )
  }
  let sharedSecret: Uint8Array | null = null
  try {
    sharedSecret = ml_kem768_x25519.decapsulate(
      kemCiphertextBytes,
      secretKeyBytes
    )
    const wrappingKey = await deriveHybridWrappingKey(sharedSecret)
    return await decryptBinary(
      base64ToBytes(wrap.ciphertext),
      wrap.iv,
      wrappingKey,
      {
        additionalData: buildWrapAad(
          wrap.kemCiphertext,
          options?.additionalData
        ),
      }
    )
  } finally {
    secretKeyBytes.fill(0)
    sharedSecret?.fill(0)
  }
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0
}

/** Parse and validate a serialized HybridKeyWrap JSON string. */
export function parseHybridKeyWrap(raw: string): HybridKeyWrap {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new Error('Invalid hybrid key wrap JSON')
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Invalid hybrid key wrap shape')
  }
  const wrap = parsed as Record<string, unknown>
  if (
    wrap.algorithm !== HYBRID_KEM_ALGORITHM ||
    !isNonEmptyString(wrap.kemCiphertext) ||
    !isNonEmptyString(wrap.ciphertext) ||
    !isNonEmptyString(wrap.iv)
  ) {
    throw new Error('Invalid hybrid key wrap fields')
  }
  return {
    algorithm: HYBRID_KEM_ALGORITHM,
    kemCiphertext: wrap.kemCiphertext,
    ciphertext: wrap.ciphertext,
    iv: wrap.iv,
  }
}
