import { describe, expect, it } from 'vitest'
import { base64ToBytes, bytesToBase64 } from './encoding'
import {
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
  wrapKeyHybrid,
} from './hybrid-kem'

describe('hybrid-kem (X-Wing ML-KEM-768 + X25519)', () => {
  it('generates valid keypairs with expected lengths', () => {
    const pair = generateHybridKemKeyPair()
    expect(pair.algorithm).toBe(HYBRID_KEM_ALGORITHM)
    expect(base64ToBytes(pair.publicKey)).toHaveLength(
      HYBRID_KEM_PUBLIC_KEY_BYTES
    )
    expect(base64ToBytes(pair.secretKey)).toHaveLength(
      HYBRID_KEM_SECRET_KEY_BYTES
    )
    expect(isValidHybridKemPublicKey(pair.publicKey)).toBe(true)
    expect(isValidHybridKemSecretKey(pair.secretKey)).toBe(true)
    expect(isValidHybridKemPublicKey('YQ==')).toBe(false)
    expect(isValidHybridKemSecretKey('YQ==')).toBe(false)
  })

  it('wraps and unwraps a 32-byte key with matching AAD', async () => {
    const pair = generateHybridKemKeyPair()
    const rawKey = crypto.getRandomValues(new Uint8Array(32))
    const wrap = await wrapKeyHybrid(rawKey, pair.publicKey, {
      additionalData: 'handoff:b1',
    })
    expect(wrap.algorithm).toBe(HYBRID_KEM_ALGORITHM)
    expect(base64ToBytes(wrap.kemCiphertext)).toHaveLength(
      HYBRID_KEM_CIPHERTEXT_BYTES
    )

    const parsed = parseHybridKeyWrap(JSON.stringify(wrap))
    const unwrapped = await unwrapKeyHybrid(parsed, pair.secretKey, {
      additionalData: 'handoff:b1',
    })
    expect(bytesToBase64(unwrapped)).toBe(bytesToBase64(rawKey))
  })

  it('rejects unwrap with wrong secret key', async () => {
    const alice = generateHybridKemKeyPair()
    const bob = generateHybridKemKeyPair()
    const rawKey = crypto.getRandomValues(new Uint8Array(32))
    const wrap = await wrapKeyHybrid(rawKey, alice.publicKey)
    await expect(unwrapKeyHybrid(wrap, bob.secretKey)).rejects.toThrow()
  })

  it('rejects unwrap when AAD mismatches', async () => {
    const pair = generateHybridKemKeyPair()
    const rawKey = crypto.getRandomValues(new Uint8Array(32))
    const wrap = await wrapKeyHybrid(rawKey, pair.publicKey, {
      additionalData: 'context:a',
    })
    await expect(
      unwrapKeyHybrid(wrap, pair.secretKey, { additionalData: 'context:b' })
    ).rejects.toThrow()
  })

  it('rejects unwrap when KEM ciphertext is tampered', async () => {
    const pair = generateHybridKemKeyPair()
    const rawKey = crypto.getRandomValues(new Uint8Array(32))
    const wrap = await wrapKeyHybrid(rawKey, pair.publicKey)
    const ct = base64ToBytes(wrap.kemCiphertext)
    ct[0] ^= 0xff
    const tampered = { ...wrap, kemCiphertext: bytesToBase64(ct) }
    await expect(unwrapKeyHybrid(tampered, pair.secretKey)).rejects.toThrow()
  })

  it('computes a deterministic formatted safety code matching SHA-256 hex grouping', async () => {
    const pair = generateHybridKemKeyPair()
    const code = publicKeySafetyCode(pair.publicKey)
    expect(code).toMatch(/^([0-9a-f]{4} ){7}[0-9a-f]{4}$/)
    expect(publicKeySafetyCode(pair.publicKey)).toBe(code)
    const digest = new Uint8Array(
      await crypto.subtle.digest(
        'SHA-256',
        new Uint8Array(base64ToBytes(pair.publicKey))
      )
    )
    const expected = Array.from(digest.subarray(0, 16))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
      .match(/.{1,4}/g)!
      .join(' ')
    expect(code).toBe(expected)
    expect(() => publicKeySafetyCode('')).toThrow(/Public key is empty/)
  })

  it('rejects malformed HybridKeyWrap JSON', () => {
    expect(() => parseHybridKeyWrap('{')).toThrow(/Invalid hybrid key wrap JSON/)
    expect(() =>
      parseHybridKeyWrap(JSON.stringify({ algorithm: 'RSA-OAEP' }))
    ).toThrow(/Invalid hybrid key wrap fields/)
  })
})
