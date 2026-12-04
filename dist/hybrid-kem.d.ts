declare const HYBRID_KEM_ALGORITHM: "X-Wing-AES-256-GCM";
declare const HYBRID_KEM_PUBLIC_KEY_BYTES: 1216;
declare const HYBRID_KEM_SECRET_KEY_BYTES: 32;
declare const HYBRID_KEM_CIPHERTEXT_BYTES: 1120;
declare const HKDF_INFO_HYBRID_WRAP = "heirvault-xwing-wrap-v1";
type HybridKemKeyPair = {
    algorithm: typeof HYBRID_KEM_ALGORITHM;
    /** X-Wing public key (1216 bytes), base64. */
    publicKey: string;
    /** X-Wing secret seed (32 bytes), base64. */
    secretKey: string;
};
type HybridKeyWrap = {
    algorithm: typeof HYBRID_KEM_ALGORITHM;
    /** X-Wing KEM ciphertext (1120 bytes), base64. */
    kemCiphertext: string;
    /** AES-256-GCM ciphertext of wrapped key bytes, base64. */
    ciphertext: string;
    /** 12-byte AES-GCM IV, base64. */
    iv: string;
};
/** Generate a fresh X-Wing (ML-KEM-768 + X25519) keypair. */
declare function generateHybridKemKeyPair(): HybridKemKeyPair;
/** True when the input is strict base64 decoding to an exact X-Wing public key. */
declare function isValidHybridKemPublicKey(publicKeyB64: string): boolean;
/** True when the input is strict base64 decoding to an exact X-Wing secret seed. */
declare function isValidHybridKemSecretKey(secretKeyB64: string): boolean;
/**
 * Compute a human-comparable safety code (first 16 bytes of SHA-256 grouped
 * as 8 four-character hex blocks) for any base64-encoded public key.
 */
declare function publicKeySafetyCode(publicKeyB64: string): string;
/** Wrap raw key bytes to an X-Wing recipient public key with AES-256-GCM. */
declare function wrapKeyHybrid(rawKey: Uint8Array, recipientPublicKeyB64: string, options?: {
    additionalData?: string;
}): Promise<HybridKeyWrap>;
/** Unwrap raw key bytes from an X-Wing hybrid wrap using the recipient secret seed. */
declare function unwrapKeyHybrid(wrap: HybridKeyWrap, recipientSecretKeyB64: string, options?: {
    additionalData?: string;
}): Promise<Uint8Array>;
/** Parse and validate a serialized HybridKeyWrap JSON string. */
declare function parseHybridKeyWrap(raw: string): HybridKeyWrap;

export { HKDF_INFO_HYBRID_WRAP, HYBRID_KEM_ALGORITHM, HYBRID_KEM_CIPHERTEXT_BYTES, HYBRID_KEM_PUBLIC_KEY_BYTES, HYBRID_KEM_SECRET_KEY_BYTES, type HybridKemKeyPair, type HybridKeyWrap, generateHybridKemKeyPair, isValidHybridKemPublicKey, isValidHybridKemSecretKey, parseHybridKeyWrap, publicKeySafetyCode, unwrapKeyHybrid, wrapKeyHybrid };
