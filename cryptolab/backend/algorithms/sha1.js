/**
 * SHA-1 Message Digest — Pure JavaScript Implementation
 * ─────────────────────────────────────────────────────────────────
 * SHA-1 (Secure Hash Algorithm 1) produces a 160-bit (20-byte) hash.
 * Designed by NSA, published by NIST in 1995.
 *
 * Algorithm steps:
 *   1. Pre-processing: pad message to multiple of 512 bits
 *   2. Parse into 512-bit (16 × 32-bit word) blocks
 *   3. For each block: expand to 80 words, run 80 rounds of compression
 *   4. Produce 160-bit digest from 5 × 32-bit hash values (H0–H4)
 *
 * Note: SHA-1 is cryptographically broken (collision attacks exist).
 *       Included here for educational / CNS lab purposes only.
 *       Use SHA-256+ in production.
 */

/**
 * Left-rotate a 32-bit integer by n bits.
 */
function rotl32(x, n) {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

/**
 * Convert a number to an 8-character hex string (32-bit, zero-padded).
 */
function toHex32(n) {
  return (n >>> 0).toString(16).padStart(8, '0');
}

/**
 * Core SHA-1 function.
 * @param {string} message  — UTF-8 plaintext
 * @returns {object}        — digest details
 */
function sha1(message) {
  // ── Initial hash values (first 32 bits of fractional parts of sqrt of primes) ──
  let H0 = 0x67452301;
  let H1 = 0xEFCDAB89;
  let H2 = 0x98BADCFE;
  let H3 = 0x10325476;
  let H4 = 0xC3D2E1F0;

  // ── Pre-processing: encode message as bytes ───────────────────────────────────
  const msgBytes = [];
  for (let i = 0; i < message.length; i++) {
    const code = message.charCodeAt(i);
    if (code < 0x80) {
      msgBytes.push(code);
    } else if (code < 0x800) {
      msgBytes.push(0xC0 | (code >> 6), 0x80 | (code & 0x3F));
    } else {
      msgBytes.push(0xE0 | (code >> 12), 0x80 | ((code >> 6) & 0x3F), 0x80 | (code & 0x3F));
    }
  }

  const origLen = msgBytes.length;

  // Append bit '1' (0x80 byte), then zeros, then 64-bit big-endian length
  msgBytes.push(0x80);
  while ((msgBytes.length % 64) !== 56) msgBytes.push(0x00);

  // Append original length in bits as 64-bit big-endian
  const bitLen = origLen * 8;
  for (let i = 7; i >= 0; i--) {
    msgBytes.push((bitLen / Math.pow(2, i * 8)) & 0xFF);
  }

  // ── Process each 512-bit (64-byte) block ─────────────────────────────────────
  for (let blockStart = 0; blockStart < msgBytes.length; blockStart += 64) {
    // Prepare message schedule W[0..79]
    const W = new Array(80);

    for (let i = 0; i < 16; i++) {
      W[i] = ((msgBytes[blockStart + i * 4]     << 24) |
               (msgBytes[blockStart + i * 4 + 1] << 16) |
               (msgBytes[blockStart + i * 4 + 2] <<  8) |
               (msgBytes[blockStart + i * 4 + 3]      )) >>> 0;
    }
    for (let i = 16; i < 80; i++) {
      W[i] = rotl32(W[i-3] ^ W[i-8] ^ W[i-14] ^ W[i-16], 1);
    }

    // Initialise working variables
    let a = H0, b = H1, c = H2, d = H3, e = H4;

    // ── 80 rounds ──────────────────────────────────────────────────────────────
    for (let t = 0; t < 80; t++) {
      let f, k;
      if (t < 20) {
        f = ((b & c) | (~b & d)) >>> 0;
        k = 0x5A827999;
      } else if (t < 40) {
        f = (b ^ c ^ d) >>> 0;
        k = 0x6ED9EBA1;
      } else if (t < 60) {
        f = ((b & c) | (b & d) | (c & d)) >>> 0;
        k = 0x8F1BBCDC;
      } else {
        f = (b ^ c ^ d) >>> 0;
        k = 0xCA62C1D6;
      }

      const temp = (rotl32(a, 5) + f + e + k + W[t]) >>> 0;
      e = d; d = c;
      c = rotl32(b, 30);
      b = a; a = temp;
    }

    // Add compressed chunk to current hash
    H0 = (H0 + a) >>> 0;
    H1 = (H1 + b) >>> 0;
    H2 = (H2 + c) >>> 0;
    H3 = (H3 + d) >>> 0;
    H4 = (H4 + e) >>> 0;
  }

  const digest = toHex32(H0) + toHex32(H1) + toHex32(H2) + toHex32(H3) + toHex32(H4);

  return {
    plaintext:   message,
    digest:      digest.toUpperCase(),
    digestLower: digest,
    bits:        160,
    blocks:      msgBytes.length / 64,
    inputBytes:  origLen,
    breakdown: {
      H0: toHex32(H0).toUpperCase(),
      H1: toHex32(H1).toUpperCase(),
      H2: toHex32(H2).toUpperCase(),
      H3: toHex32(H3).toUpperCase(),
      H4: toHex32(H4).toUpperCase()
    }
  };
}

module.exports = { sha1 };
