/**
 * Diffie-Hellman Key Exchange
 * ─────────────────────────────────────────────────────────────────
 * The D-H protocol allows two parties (Alice & Bob) to establish a
 * shared secret key over an insecure channel WITHOUT ever sending
 * the secret itself.
 *
 * Math recap:
 *   Public values : prime p, base g
 *   Alice private : a   → Alice public  A = g^a mod p
 *   Bob   private : b   → Bob   public  B = g^b mod p
 *   Shared secret : s   = B^a mod p  = A^b mod p  ✓
 */

/**
 * Modular exponentiation: base^exp mod mod
 * Uses BigInt so it handles large primes safely.
 */
function modPow(base, exp, mod) {
  base = BigInt(base);
  exp  = BigInt(exp);
  mod  = BigInt(mod);

  if (mod === 1n) return 0n;
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp % 2n === 1n) result = (result * base) % mod;
    exp  = exp  >> 1n;
    base = (base * base) % mod;
  }
  return result;
}

function diffieHellman(p, g, a, b) {
  // Validate inputs
  p = parseInt(p); g = parseInt(g);
  a = parseInt(a); b = parseInt(b);

  if (!p || !g || !a || !b)
    throw new Error('All four values (p, g, a, b) are required.');
  if (p < 2)  throw new Error('p must be a prime number ≥ 2.');
  if (g < 2)  throw new Error('g (base) must be ≥ 2.');
  if (a < 1)  throw new Error('Private key a must be ≥ 1.');
  if (b < 1)  throw new Error('Private key b must be ≥ 1.');

  // Step 1: Compute public keys
  const A = modPow(g, a, p);   // Alice's public key
  const B = modPow(g, b, p);   // Bob's public key

  // Step 2: Compute shared secret (both sides get the same value)
  const sharedByAlice = modPow(B, a, p);   // Alice computes: B^a mod p
  const sharedByBob   = modPow(A, b, p);   // Bob   computes: A^b mod p

  // Sanity check — must always be equal
  if (sharedByAlice !== sharedByBob)
    throw new Error('Internal error: shared secrets do not match.');

  return {
    p, g,
    privateKeyAlice: a,
    privateKeyBob:   b,
    publicKeyAlice:  Number(A),
    publicKeyBob:    Number(B),
    sharedSecret:    Number(sharedByAlice),
    steps: [
      `Step 1 — Public values agreed: p = ${p}, g = ${g}`,
      `Step 2 — Alice computes public key: A = g^a mod p = ${g}^${a} mod ${p} = ${A}`,
      `Step 3 — Bob   computes public key: B = g^b mod p = ${g}^${b} mod ${p} = ${B}`,
      `Step 4 — Alice computes shared secret: B^a mod p = ${B}^${a} mod ${p} = ${sharedByAlice}`,
      `Step 5 — Bob   computes shared secret: A^b mod p = ${A}^${b} mod ${p} = ${sharedByBob}`,
      `Step 6 — Shared Secret = ${sharedByAlice} ✓ (both sides match)`
    ]
  };
}

module.exports = { diffieHellman };
