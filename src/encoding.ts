const BASE64_CHUNK_SIZE = 0x8000

export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64')
  }
  const chunks: string[] = []
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK_SIZE) {
    const slice = bytes.subarray(i, i + BASE64_CHUNK_SIZE)
    chunks.push(String.fromCharCode(...slice))
  }
  return btoa(chunks.join(''))
}

const BASE64_PATTERN = /^[A-Za-z0-9+/]*={0,2}$/

export function base64ToBytes(base64: string): Uint8Array {
  // Enforce the exact same strict base64 validation in both Node and browser:
  // Buffer.from silently drops invalid characters, and browser atob ignores
  // ASCII whitespace.
  if (base64.length % 4 !== 0 || !BASE64_PATTERN.test(base64)) {
    throw new Error('Invalid base64 input')
  }
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(base64, 'base64'))
  }
  const binary = atob(base64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

export function stringToUtf8Bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text)
}

export function utf8BytesToString(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes)
}
