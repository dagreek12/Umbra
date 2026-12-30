/*
 * Native steps of checking a private payment's proof (src/zk/proof.js), for x86-64 with AES-NI
 * and PCLMULQDQ. The same results byte for byte as the JavaScript and WebAssembly code, which stays
 * the reference: proof.js uses this only after it gave the same answers at start-up, and a computer
 * without it (or without these instructions) checks proofs as before.
 *
 *   reconstruct  rebuild every tree but its hidden leaf, stretch the seeds, add up the rows, apply
 *                the corrections: the columns Q and the commitment to the trees
 *   uhash        the consistency hash of all 128 columns
 *   rows         columns to rows, plus Delta where the masked witness has a one, and the rows / Delta
 *   pairs        g0 * (low half) + g1 * (high half) of each 32-byte commitment of a ring
 *   mul          one multiplication in GF(2^128), for the start-up comparison
 *
 * Nothing here decides whether a proof is valid: it computes values, and proof.js compares them.
 */
#include <node_api.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
/* Only x86-64 with GCC or Clang: anywhere else this builds to a module that says it can't be used,
 * and proof.js checks proofs as before. */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__)) && !defined(ZK_STUB)
#define ZK_NATIVE 1
#include <immintrin.h>
#include <cpuid.h>
#endif
#ifdef ZK_NATIVE

/* ---------------- Keccak-f[1600] and SHAKE (FIPS 202) ---------------- */
static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
/* Keccak-f[1600], unrolled: 25 lanes in registers (the plan of the "compact" reference implementation) */
#define KROL(x, n) (((x) << (n)) | ((x) >> (64 - (n))))
static void keccakf(uint64_t st[25]) {
  uint64_t a00 = st[0], a01 = st[1], a02 = st[2], a03 = st[3], a04 = st[4], a05 = st[5], a06 = st[6], a07 = st[7], a08 = st[8], a09 = st[9],
           a10 = st[10], a11 = st[11], a12 = st[12], a13 = st[13], a14 = st[14], a15 = st[15], a16 = st[16], a17 = st[17], a18 = st[18],
           a19 = st[19], a20 = st[20], a21 = st[21], a22 = st[22], a23 = st[23], a24 = st[24];
  for (int r = 0; r < 24; r++) {
    uint64_t c0 = a00 ^ a05 ^ a10 ^ a15 ^ a20, c1 = a01 ^ a06 ^ a11 ^ a16 ^ a21, c2 = a02 ^ a07 ^ a12 ^ a17 ^ a22,
             c3 = a03 ^ a08 ^ a13 ^ a18 ^ a23, c4 = a04 ^ a09 ^ a14 ^ a19 ^ a24;
    uint64_t d0 = c4 ^ KROL(c1, 1), d1 = c0 ^ KROL(c2, 1), d2 = c1 ^ KROL(c3, 1), d3 = c2 ^ KROL(c4, 1), d4 = c3 ^ KROL(c0, 1);
    /* theta, then rho and pi: b[y][2x+3y] = rot(a[x][y]) */
    uint64_t b00 = a00 ^ d0, b01 = KROL(a06 ^ d1, 44), b02 = KROL(a12 ^ d2, 43), b03 = KROL(a18 ^ d3, 21), b04 = KROL(a24 ^ d4, 14);
    uint64_t b05 = KROL(a03 ^ d3, 28), b06 = KROL(a09 ^ d4, 20), b07 = KROL(a10 ^ d0, 3), b08 = KROL(a16 ^ d1, 45), b09 = KROL(a22 ^ d2, 61);
    uint64_t b10 = KROL(a01 ^ d1, 1), b11 = KROL(a07 ^ d2, 6), b12 = KROL(a13 ^ d3, 25), b13 = KROL(a19 ^ d4, 8), b14 = KROL(a20 ^ d0, 18);
    uint64_t b15 = KROL(a04 ^ d4, 27), b16 = KROL(a05 ^ d0, 36), b17 = KROL(a11 ^ d1, 10), b18 = KROL(a17 ^ d2, 15), b19 = KROL(a23 ^ d3, 56);
    uint64_t b20 = KROL(a02 ^ d2, 62), b21 = KROL(a08 ^ d3, 55), b22 = KROL(a14 ^ d4, 39), b23 = KROL(a15 ^ d0, 41), b24 = KROL(a21 ^ d1, 2);
    /* chi, then iota */
    a00 = b00 ^ (~b01 & b02), a01 = b01 ^ (~b02 & b03), a02 = b02 ^ (~b03 & b04), a03 = b03 ^ (~b04 & b00), a04 = b04 ^ (~b00 & b01);
    a05 = b05 ^ (~b06 & b07), a06 = b06 ^ (~b07 & b08), a07 = b07 ^ (~b08 & b09), a08 = b08 ^ (~b09 & b05), a09 = b09 ^ (~b05 & b06);
    a10 = b10 ^ (~b11 & b12), a11 = b11 ^ (~b12 & b13), a12 = b12 ^ (~b13 & b14), a13 = b13 ^ (~b14 & b10), a14 = b14 ^ (~b10 & b11);
    a15 = b15 ^ (~b16 & b17), a16 = b16 ^ (~b17 & b18), a17 = b17 ^ (~b18 & b19), a18 = b18 ^ (~b19 & b15), a19 = b19 ^ (~b15 & b16);
    a20 = b20 ^ (~b21 & b22), a21 = b21 ^ (~b22 & b23), a22 = b22 ^ (~b23 & b24), a23 = b23 ^ (~b24 & b20), a24 = b24 ^ (~b20 & b21);
    a00 ^= RC[r];
  }
  st[0] = a00, st[1] = a01, st[2] = a02, st[3] = a03, st[4] = a04, st[5] = a05, st[6] = a06, st[7] = a07, st[8] = a08, st[9] = a09;
  st[10] = a10, st[11] = a11, st[12] = a12, st[13] = a13, st[14] = a14, st[15] = a15, st[16] = a16, st[17] = a17, st[18] = a18;
  st[19] = a19, st[20] = a20, st[21] = a21, st[22] = a22, st[23] = a23, st[24] = a24;
}
#define HOT __attribute__((target("aes,pclmul,sse4.1")))
typedef uint64_t v4 __attribute__((vector_size(32)));
/* the same on four states at once, one in each 64-bit part of a 256-bit register */
HOT static void keccakf4(v4 st[25]) {
  v4 a00 = st[0], a01 = st[1], a02 = st[2], a03 = st[3], a04 = st[4], a05 = st[5], a06 = st[6], a07 = st[7], a08 = st[8], a09 = st[9],
           a10 = st[10], a11 = st[11], a12 = st[12], a13 = st[13], a14 = st[14], a15 = st[15], a16 = st[16], a17 = st[17], a18 = st[18],
           a19 = st[19], a20 = st[20], a21 = st[21], a22 = st[22], a23 = st[23], a24 = st[24];
  for (int r = 0; r < 24; r++) {
    v4 c0 = a00 ^ a05 ^ a10 ^ a15 ^ a20, c1 = a01 ^ a06 ^ a11 ^ a16 ^ a21, c2 = a02 ^ a07 ^ a12 ^ a17 ^ a22,
             c3 = a03 ^ a08 ^ a13 ^ a18 ^ a23, c4 = a04 ^ a09 ^ a14 ^ a19 ^ a24;
    v4 d0 = c4 ^ KROL(c1, 1), d1 = c0 ^ KROL(c2, 1), d2 = c1 ^ KROL(c3, 1), d3 = c2 ^ KROL(c4, 1), d4 = c3 ^ KROL(c0, 1);
    /* theta, then rho and pi: b[y][2x+3y] = rot(a[x][y]) */
    v4 b00 = a00 ^ d0, b01 = KROL(a06 ^ d1, 44), b02 = KROL(a12 ^ d2, 43), b03 = KROL(a18 ^ d3, 21), b04 = KROL(a24 ^ d4, 14);
    v4 b05 = KROL(a03 ^ d3, 28), b06 = KROL(a09 ^ d4, 20), b07 = KROL(a10 ^ d0, 3), b08 = KROL(a16 ^ d1, 45), b09 = KROL(a22 ^ d2, 61);
    v4 b10 = KROL(a01 ^ d1, 1), b11 = KROL(a07 ^ d2, 6), b12 = KROL(a13 ^ d3, 25), b13 = KROL(a19 ^ d4, 8), b14 = KROL(a20 ^ d0, 18);
    v4 b15 = KROL(a04 ^ d4, 27), b16 = KROL(a05 ^ d0, 36), b17 = KROL(a11 ^ d1, 10), b18 = KROL(a17 ^ d2, 15), b19 = KROL(a23 ^ d3, 56);
    v4 b20 = KROL(a02 ^ d2, 62), b21 = KROL(a08 ^ d3, 55), b22 = KROL(a14 ^ d4, 39), b23 = KROL(a15 ^ d0, 41), b24 = KROL(a21 ^ d1, 2);
    /* chi, then iota */
    a00 = b00 ^ (~b01 & b02), a01 = b01 ^ (~b02 & b03), a02 = b02 ^ (~b03 & b04), a03 = b03 ^ (~b04 & b00), a04 = b04 ^ (~b00 & b01);
    a05 = b05 ^ (~b06 & b07), a06 = b06 ^ (~b07 & b08), a07 = b07 ^ (~b08 & b09), a08 = b08 ^ (~b09 & b05), a09 = b09 ^ (~b05 & b06);
    a10 = b10 ^ (~b11 & b12), a11 = b11 ^ (~b12 & b13), a12 = b12 ^ (~b13 & b14), a13 = b13 ^ (~b14 & b10), a14 = b14 ^ (~b10 & b11);
    a15 = b15 ^ (~b16 & b17), a16 = b16 ^ (~b17 & b18), a17 = b17 ^ (~b18 & b19), a18 = b18 ^ (~b19 & b15), a19 = b19 ^ (~b15 & b16);
    a20 = b20 ^ (~b21 & b22), a21 = b21 ^ (~b22 & b23), a22 = b22 ^ (~b23 & b24), a23 = b23 ^ (~b24 & b20), a24 = b24 ^ (~b20 & b21);
    a00 ^= (v4){RC[r], RC[r], RC[r], RC[r]};
  }
  st[0] = a00, st[1] = a01, st[2] = a02, st[3] = a03, st[4] = a04, st[5] = a05, st[6] = a06, st[7] = a07, st[8] = a08, st[9] = a09;
  st[10] = a10, st[11] = a11, st[12] = a12, st[13] = a13, st[14] = a14, st[15] = a15, st[16] = a16, st[17] = a17, st[18] = a18;
  st[19] = a19, st[20] = a20, st[21] = a21, st[22] = a22, st[23] = a23, st[24] = a24;
}

typedef struct { uint64_t s[25]; size_t rate, pos; } sponge;
static void sp_init(sponge *k, size_t rate) { memset(k, 0, sizeof *k); k->rate = rate; }
static void sp_absorb(sponge *k, const uint8_t *m, size_t n) {
  uint8_t *st = (uint8_t *)k->s; /* (little-endian lanes, as on every machine this is built for) */
  while (n) {
    size_t c = k->rate - k->pos;
    if (c > n) c = n;
    for (size_t i = 0; i < c; i++) st[k->pos + i] ^= m[i];
    k->pos += c, m += c, n -= c;
    if (k->pos == k->rate) keccakf(k->s), k->pos = 0;
  }
}
static void sp_squeeze(sponge *k, uint8_t *out, size_t n) { /* SHAKE padding: 0x1f ... 0x80 */
  uint8_t *st = (uint8_t *)k->s;
  st[k->pos] ^= 0x1f;
  st[k->rate - 1] ^= 0x80;
  keccakf(k->s);
  for (;;) {
    size_t c = n < k->rate ? n : k->rate;
    memcpy(out, st, c);
    out += c, n -= c;
    if (!n) return;
    keccakf(k->s);
  }
}

/* ---------------- AES-128 in counter mode (AES-NI) ---------------- */
HOT static inline __m128i ks_step(__m128i k, __m128i g) {
  g = _mm_shuffle_epi32(g, 0xff);
  k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
  k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
  k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
  return _mm_xor_si128(k, g);
}
HOT static void aes_keys(const uint8_t key[16], __m128i r[11]) {
  r[0] = _mm_loadu_si128((const __m128i *)key);
#define KX(i, c) r[i] = ks_step(r[i - 1], _mm_aeskeygenassist_si128(r[i - 1], c));
  KX(1, 0x01) KX(2, 0x02) KX(3, 0x04) KX(4, 0x08) KX(5, 0x10) KX(6, 0x20) KX(7, 0x40) KX(8, 0x80) KX(9, 0x1b) KX(10, 0x36)
}
/* ---------------- GF(2^128), modulus X^128 + X^7 + X^2 + X + 1, bit i of the 128-bit LE number = X^i ---------------- */
HOT static inline __m128i gmul(__m128i a, __m128i b) {
  __m128i lo = _mm_clmulepi64_si128(a, b, 0x00), hi = _mm_clmulepi64_si128(a, b, 0x11);
  __m128i mid = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x01), _mm_clmulepi64_si128(a, b, 0x10));
  lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
  hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
  /* hi * X^128 = hi * (X^7 + X^2 + X + 1), twice: the first time it can carry into the upper 64 bits */
  const __m128i P = _mm_set_epi64x(0, 0x87);
  __m128i t = _mm_clmulepi64_si128(hi, P, 0x01); /* upper half of hi times P: up to 71 bits */
  lo = _mm_xor_si128(lo, _mm_slli_si128(t, 8));
  hi = _mm_xor_si128(_mm_and_si128(hi, _mm_set_epi64x(0, -1)), _mm_srli_si128(t, 8));
  return _mm_xor_si128(lo, _mm_clmulepi64_si128(hi, P, 0x00));
}

#define CH 32 /* AES blocks of every leaf at a time: what the columns take in while it is in the cache */
/* ---------------- N-API plumbing ---------------- */
#define CHECK(x) if ((x) != napi_ok) { napi_throw_error(env, NULL, "zkfast: bad call"); return NULL; }
static uint8_t *buf_of(napi_env env, napi_value v, size_t *n) {
  void *p = NULL;
  bool ok = false;
  if (napi_is_buffer(env, v, &ok) != napi_ok || !ok) return NULL;
  if (napi_get_buffer_info(env, v, &p, n) != napi_ok) return NULL;
  return (uint8_t *)p;
}
static int64_t int_of(napi_env env, napi_value v) {
  int64_t x = -1;
  napi_get_value_int64(env, v, &x);
  return x;
}
static napi_value new_buf(napi_env env, size_t n, uint8_t **p) {
  napi_value b;
  void *q = NULL;
  *p = NULL;
  if (napi_create_buffer(env, n, &q, &b) != napi_ok || !q) return NULL;
  *p = (uint8_t *)q;
  memset(q, 0, n);
  return b;
}
HOT static void xor_into(uint8_t *restrict a, const uint8_t *restrict b, size_t n) {
  size_t i = 0;
  for (; i + 16 <= n; i += 16)
    _mm_storeu_si128((__m128i *)(a + i), _mm_xor_si128(_mm_loadu_si128((__m128i *)(a + i)), _mm_loadu_si128((__m128i *)(b + i))));
  for (; i < n; i++) a[i] ^= b[i];
}

/*
 * reconstruct(proof, iv, nbytes, aes, ks, base, deltas, opens, corr, tags) -> [cols, hcom]
 *   ks, base, deltas, opens: Buffers of uint32 (one per tree); corr: (tau - 1) * nbytes bytes;
 *   tags: one Buffer of node | leaf | prg | tree | hcom, each 0-terminated as in proof.js.
 * Throws where an opening does not cover a leaf (proof.js then rejects the proof).
 */
HOT static napi_value reconstruct(napi_env env, napi_callback_info info) {
  size_t argc = 10;
  napi_value a[10];
  CHECK(napi_get_cb_info(env, info, &argc, a, NULL, NULL));
  if (argc != 10) { napi_throw_error(env, NULL, "zkfast: reconstruct takes 10"); return NULL; }
  size_t np, nIv, nKs, nBase, nDel, nOp, nCorr, nTags;
  uint8_t *proof = buf_of(env, a[0], &np), *iv = buf_of(env, a[1], &nIv);
  const int64_t nbytes = int_of(env, a[2]);
  const int aes = (int)int_of(env, a[3]);
  uint32_t *ks = (uint32_t *)buf_of(env, a[4], &nKs), *base = (uint32_t *)buf_of(env, a[5], &nBase);
  uint32_t *deltas = (uint32_t *)buf_of(env, a[6], &nDel), *opens = (uint32_t *)buf_of(env, a[7], &nOp);
  uint8_t *corr = buf_of(env, a[8], &nCorr), *tags = buf_of(env, a[9], &nTags);
  const size_t tau = nKs / 4;
  if (!proof || !iv || nIv != 16 || !ks || !base || !deltas || !opens || !tags || nbytes <= 0 || nbytes > (1 << 20) ||
      nbytes % 4 || tau < 2 || tau > 32 || nBase != nKs || nDel != nKs || nOp != nKs || !corr ||
      nCorr != (tau - 1) * (size_t)nbytes) {
    napi_throw_error(env, NULL, "zkfast: bad arguments");
    return NULL;
  }
  /* the five tags, one after another */
  const uint8_t *tg[5];
  size_t tl[5], off = 0;
  for (int i = 0; i < 5; i++) {
    const uint8_t *z = memchr(tags + off, 0, nTags - off);
    if (!z) { napi_throw_error(env, NULL, "zkfast: bad tags"); return NULL; }
    tg[i] = tags + off, tl[i] = (size_t)(z - (tags + off)) + 1, off += tl[i];
  }
  uint8_t *cols = NULL;
  napi_value colsV = new_buf(env, 128 * (size_t)nbytes, &cols), hcomV;
  uint8_t *hcom = NULL;
  hcomV = new_buf(env, 32, &hcom);
  uint8_t *rows = malloc(16); /* (nothing is held per row any more) */
  uint8_t nodes[512 * 16], known[512], com[256 * 32], hs[32 * 32], seeds[256 * 16];
  __m128i (*rk)[11] = aligned_alloc(64, 256 * 11 * 16);
  if (!rk) { free(rows); napi_throw_error(env, NULL, "zkfast: out of memory"); return NULL; }
  if (!colsV || !hcomV || !rows) { free(rows), free(rk); napi_throw_error(env, NULL, "zkfast: out of memory"); return NULL; }
  for (size_t t = 0; t < tau; t++) {
    const uint32_t k = ks[t], nleaf = 1u << k, delta = deltas[t], pd = opens[t];
    if (k < 1 || k > 8 || delta >= nleaf || base[t] > 128 - k || (uint64_t)pd + k * 16 + 32 > np) { /* (no sum that can wrap) */
      free(rows), free(rk);
      napi_throw_error(env, NULL, "zkfast: bad tree");
      return NULL;
    }
    uint8_t prefix[17];
    memcpy(prefix, iv, 16);
    prefix[16] = (uint8_t)t;
    memset(known, 0, sizeof known);
    for (uint32_t i = 0; i < k; i++) {
      const uint32_t p = ((nleaf + delta) >> i) ^ 1;
      memcpy(nodes + p * 16, proof + pd + i * 16, 16);
      known[p] = 1;
    }
    for (uint32_t i = 1; i < nleaf; i++)
      if (known[i]) {
        sponge s;
        uint8_t idx[2] = {(uint8_t)i, (uint8_t)(i >> 8)};
        sp_init(&s, 168);
        sp_absorb(&s, tg[0], tl[0]), sp_absorb(&s, prefix, 17), sp_absorb(&s, idx, 2), sp_absorb(&s, nodes + i * 16, 16);
        sp_squeeze(&s, nodes + 2 * i * 16, 32);
        known[2 * i] = known[2 * i + 1] = 1;
      }
    /* every leaf but the hidden one: its seed and commitment */
    for (uint32_t j = 0; j < nleaf; j++) {
      if (j == delta) {
        memcpy(com + j * 32, proof + pd + k * 16, 32);
        continue;
      }
      if (!known[nleaf + j]) {
        free(rows), free(rk);
        napi_throw_error(env, NULL, "opening does not cover a leaf");
        return NULL;
      }
      uint8_t lf[48], idx[2] = {(uint8_t)j, (uint8_t)(j >> 8)};
      sponge s;
      sp_init(&s, 168);
      sp_absorb(&s, tg[1], tl[1]), sp_absorb(&s, prefix, 17), sp_absorb(&s, idx, 2), sp_absorb(&s, nodes + (nleaf + j) * 16, 16);
      sp_squeeze(&s, lf, 48);
      memcpy(com + j * 32, lf + 16, 32);
      memcpy(seeds + j * 16, lf, 16);
    }
    {
      sponge s;
      sp_init(&s, 136);
      sp_absorb(&s, tg[3], tl[3]), sp_absorb(&s, com, nleaf * 32);
      sp_squeeze(&s, hs + 32 * t, 32);
    }
    /*
     * Each leaf's string goes into the columns of the bits set in its row number j ^ delta: what adding
     * up the rows pair by pair gives (proof.js fold), without the rows ever being held.
     */
    uint8_t *colT = cols + (size_t)base[t] * nbytes;
    if (aes) {
      for (uint32_t j = 0; j < nleaf; j++)
        if (j != delta) aes_keys(seeds + j * 16, rk[j]);
      uint8_t ctr[12];
      memcpy(ctr, iv, 12);
      const uint32_t w0 = (uint32_t)ctr[8] | (uint32_t)ctr[9] << 8 | (uint32_t)ctr[10] << 16 | (uint32_t)ctr[11] << 24;
      const size_t nblk = ((size_t)nbytes + 15) / 16;
      for (size_t c0 = 0; c0 < nblk; c0 += CH) {
        const size_t nb = nblk - c0 < CH ? nblk - c0 : CH;
        const size_t len = (c0 + nb) * 16 > (size_t)nbytes ? (size_t)nbytes - c0 * 16 : nb * 16;
        for (uint32_t j = 0; j < nleaf; j++) {
          if (j == delta) continue;
          const uint32_t w = w0 ^ (uint32_t)((t << 16) | j);
          __m128i blk[CH];
          uint8_t b16[16];
          memcpy(b16, ctr, 8);
          b16[8] = w, b16[9] = w >> 8, b16[10] = w >> 16, b16[11] = w >> 24;
          const __m128i *K = rk[j];
          b16[12] = b16[13] = b16[14] = b16[15] = 0;
          const __m128i head = _mm_loadu_si128((const __m128i *)b16);
          for (size_t q0 = 0; q0 < nb; q0 += 8) {
            __m128i x0, x1, x2, x3, x4, x5, x6, x7;
/* (the counter put into its place in a register: built in memory byte by byte, every block would wait for its stores) */
#define CTRB(v, q) v = _mm_xor_si128(_mm_insert_epi32(head, (int)__builtin_bswap32((uint32_t)(c0 + q0 + (q))), 3), K[0]);
            CTRB(x0, 0) CTRB(x1, 1) CTRB(x2, 2) CTRB(x3, 3) CTRB(x4, 4) CTRB(x5, 5) CTRB(x6, 6) CTRB(x7, 7)
            for (int rr = 1; rr < 10; rr++) {
              const __m128i kk = K[rr];
              x0 = _mm_aesenc_si128(x0, kk), x1 = _mm_aesenc_si128(x1, kk), x2 = _mm_aesenc_si128(x2, kk), x3 = _mm_aesenc_si128(x3, kk);
              x4 = _mm_aesenc_si128(x4, kk), x5 = _mm_aesenc_si128(x5, kk), x6 = _mm_aesenc_si128(x6, kk), x7 = _mm_aesenc_si128(x7, kk);
            }
            blk[q0] = _mm_aesenclast_si128(x0, K[10]), blk[q0 + 1] = _mm_aesenclast_si128(x1, K[10]);
            blk[q0 + 2] = _mm_aesenclast_si128(x2, K[10]), blk[q0 + 3] = _mm_aesenclast_si128(x3, K[10]);
            blk[q0 + 4] = _mm_aesenclast_si128(x4, K[10]), blk[q0 + 5] = _mm_aesenclast_si128(x5, K[10]);
            blk[q0 + 6] = _mm_aesenclast_si128(x6, K[10]), blk[q0 + 7] = _mm_aesenclast_si128(x7, K[10]);
          }
          const uint32_t row = j ^ delta;
          for (uint32_t b = 0; b < k; b++)
            if ((row >> b) & 1) xor_into(colT + (size_t)b * nbytes + c0 * 16, (const uint8_t *)blk, len);
        }
      }
    } else {
      /* four leaves at a time, each in its own part of the registers */
      uint32_t js[256], n4 = 0;
      for (uint32_t j = 0; j < nleaf; j++)
        if (j != delta) js[n4++] = j;
      for (uint32_t g = 0; g < n4; g += 4) {
        const uint32_t m = n4 - g < 4 ? n4 - g : 4;
        uint64_t one[4][25];
        for (uint32_t l = 0; l < 4; l++) {
          const uint32_t j = js[g + (l < m ? l : 0)];
          uint8_t idx[2] = {(uint8_t)j, (uint8_t)(j >> 8)};
          sponge s;
          sp_init(&s, 168);
          sp_absorb(&s, tg[2], tl[2]), sp_absorb(&s, prefix, 17), sp_absorb(&s, idx, 2), sp_absorb(&s, seeds + j * 16, 16);
          uint8_t *st = (uint8_t *)s.s;
          st[s.pos] ^= 0x1f, st[167] ^= 0x80;
          memcpy(one[l], s.s, 200);
        }
        v4 S4[25];
        for (int q = 0; q < 25; q++) S4[q] = (v4){one[0][q], one[1][q], one[2][q], one[3][q]};
        for (size_t o = 0; o < (size_t)nbytes; o += 168) {
          keccakf4(S4);
          const size_t len = (size_t)nbytes - o < 168 ? (size_t)nbytes - o : 168;
          for (uint32_t l = 0; l < m; l++) {
            uint64_t blk[21];
            for (int q = 0; q < 21; q++) blk[q] = S4[q][l];
            const uint32_t row = js[g + l] ^ delta;
            for (uint32_t b = 0; b < k; b++)
              if ((row >> b) & 1) xor_into(colT + (size_t)b * nbytes + o, (const uint8_t *)blk, len);
          }
        }
      }
    }
    if (t > 0)
      for (uint32_t b = 0; b < k; b++)
        if ((delta >> b) & 1) xor_into(cols + (size_t)(base[t] + b) * nbytes, corr + (t - 1) * (size_t)nbytes, (size_t)nbytes);
  }
  free(rows);
  free(rk);
  {
    sponge s;
    sp_init(&s, 136);
    sp_absorb(&s, tg[4], tl[4]), sp_absorb(&s, hs, 32 * tau);
    sp_squeeze(&s, hcom, 32);
  }
  napi_value out;
  CHECK(napi_create_array_with_length(env, 2, &out));
  CHECK(napi_set_element(env, out, 0, colsV));
  CHECK(napi_set_element(env, out, 1, hcomV));
  return out;
}

/* uhash(cols, nbytes, r, r2) -> 128 x 32 bytes: per column, the two polynomial evaluations plus its last 256 bits */
HOT static napi_value uhash(napi_env env, napi_callback_info info) {
  size_t argc = 4, nc, nr, nr2;
  napi_value a[4];
  CHECK(napi_get_cb_info(env, info, &argc, a, NULL, NULL));
  uint8_t *cols = buf_of(env, a[0], &nc), *r = buf_of(env, a[2], &nr), *r2 = buf_of(env, a[3], &nr2);
  const int64_t nbytes = int_of(env, a[1]);
  if (argc != 4 || !cols || !r || !r2 || nr != 16 || nr2 != 16 || nbytes < 48 || nbytes % 16 || nc != 128 * (size_t)nbytes) {
    napi_throw_error(env, NULL, "zkfast: bad arguments");
    return NULL;
  }
  uint8_t *out = NULL;
  napi_value o = new_buf(env, 128 * 32, &out);
  if (!o) { napi_throw_error(env, NULL, "zkfast: out of memory"); return NULL; }
  const __m128i R = _mm_loadu_si128((__m128i *)r), R2 = _mm_loadu_si128((__m128i *)r2);
  const size_t nb = (size_t)nbytes / 16 - 2;
  for (int c = 0; c < 128; c++) {
    const uint8_t *X = cols + (size_t)c * nbytes;
    __m128i x = _mm_setzero_si128(), y = _mm_setzero_si128();
    for (size_t i = 0; i < nb; i++) {
      const __m128i v = _mm_loadu_si128((const __m128i *)(X + 16 * i));
      x = gmul(_mm_xor_si128(x, v), R);
      y = gmul(_mm_xor_si128(y, v), R2);
    }
    _mm_storeu_si128((__m128i *)(out + 32 * c), _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)(X + 16 * nb))));
    _mm_storeu_si128((__m128i *)(out + 32 * c + 16), _mm_xor_si128(y, _mm_loadu_si128((const __m128i *)(X + 16 * nb + 16))));
  }
  return o;
}

/* rows(cols, nbytes, nRows, d, Delta, eps) -> [rows (nRows x 16, with Delta added where d has a one), N (rows of d x 16, each / Delta)] */
HOT static napi_value rows(napi_env env, napi_callback_info info) {
  size_t argc = 6, nc, nd, n1, n2;
  napi_value a[6];
  CHECK(napi_get_cb_info(env, info, &argc, a, NULL, NULL));
  uint8_t *cols = buf_of(env, a[0], &nc), *d = buf_of(env, a[3], &nd), *D = buf_of(env, a[4], &n1), *E = buf_of(env, a[5], &n2);
  const int64_t nbytes = int_of(env, a[1]), nRows = int_of(env, a[2]);
  if (argc != 6 || !cols || !d || !D || !E || n1 != 16 || n2 != 16 || nbytes <= 0 || nRows <= 0 || nRows % 8 ||
      nc != 128 * (size_t)nbytes || (size_t)nRows > 8 * (size_t)nbytes || nd * 8 > (size_t)nRows || nd % 16) {
    napi_throw_error(env, NULL, "zkfast: bad arguments");
    return NULL;
  }
  uint8_t *R = NULL, *N = NULL;
  napi_value rv = new_buf(env, (size_t)nRows * 16, &R), nv = new_buf(env, nd * 8 * 16, &N);
  if (!rv || !nv) { napi_throw_error(env, NULL, "zkfast: out of memory"); return NULL; }
  /* bit r of column c -> bit c of row r, 16 columns and 8 rows at a time */
  for (size_t p = 0; p < (size_t)nRows / 8; p++)
    for (int g = 0; g < 8; g++) {
      uint8_t lane[16];
      for (int i = 0; i < 16; i++) lane[i] = cols[(size_t)(16 * g + i) * nbytes + p];
      __m128i v = _mm_loadu_si128((__m128i *)lane);
      for (int bit = 7; bit >= 0; bit--) {
        /* the byte's top bit is the column's bit 8p + bit */
        const uint16_t m = (uint16_t)_mm_movemask_epi8(v);
        memcpy(R + (8 * p + bit) * 16 + 2 * g, &m, 2);
        v = _mm_add_epi8(v, v);
      }
    }
  const __m128i Dv = _mm_loadu_si128((__m128i *)D), Ev = _mm_loadu_si128((__m128i *)E);
  for (size_t i = 0; i < nd * 8; i++) {
    __m128i x = _mm_loadu_si128((__m128i *)(R + 16 * i));
    if ((d[i >> 3] >> (i & 7)) & 1) x = _mm_xor_si128(x, Dv), _mm_storeu_si128((__m128i *)(R + 16 * i), x);
    _mm_storeu_si128((__m128i *)(N + 16 * i), gmul(x, Ev));
  }
  napi_value out;
  CHECK(napi_create_array_with_length(env, 2, &out));
  CHECK(napi_set_element(env, out, 0, rv));
  CHECK(napi_set_element(env, out, 1, nv));
  return out;
}

/* pairs(ring, g0, g1) -> for each 32-byte commitment: g0 * (its first 16 bytes) + g1 * (its last 16) */
HOT static napi_value pairs(napi_env env, napi_callback_info info) {
  size_t argc = 3, nr, n0, n1;
  napi_value a[3];
  CHECK(napi_get_cb_info(env, info, &argc, a, NULL, NULL));
  uint8_t *ring = buf_of(env, a[0], &nr), *g0 = buf_of(env, a[1], &n0), *g1 = buf_of(env, a[2], &n1);
  if (argc != 3 || !ring || !g0 || !g1 || n0 != 16 || n1 != 16 || nr % 32) {
    napi_throw_error(env, NULL, "zkfast: bad arguments");
    return NULL;
  }
  uint8_t *y = NULL;
  napi_value o = new_buf(env, nr / 2, &y);
  if (!o) { napi_throw_error(env, NULL, "zkfast: out of memory"); return NULL; }
  const __m128i A = _mm_loadu_si128((__m128i *)g0), B = _mm_loadu_si128((__m128i *)g1);
  for (size_t j = 0; j < nr / 32; j++)
    _mm_storeu_si128((__m128i *)(y + 16 * j), _mm_xor_si128(gmul(A, _mm_loadu_si128((__m128i *)(ring + 32 * j))),
                                                            gmul(B, _mm_loadu_si128((__m128i *)(ring + 32 * j + 16)))));
  return o;
}

HOT static napi_value mul1(napi_env env, napi_callback_info info) {
  size_t argc = 2, n0, n1;
  napi_value a[2];
  CHECK(napi_get_cb_info(env, info, &argc, a, NULL, NULL));
  uint8_t *x = buf_of(env, a[0], &n0), *y = buf_of(env, a[1], &n1), *z = NULL;
  if (argc != 2 || !x || !y || n0 != 16 || n1 != 16) { napi_throw_error(env, NULL, "zkfast: bad arguments"); return NULL; }
  napi_value o = new_buf(env, 16, &z);
  if (!o) { napi_throw_error(env, NULL, "zkfast: out of memory"); return NULL; }
  _mm_storeu_si128((__m128i *)z, gmul(_mm_loadu_si128((__m128i *)x), _mm_loadu_si128((__m128i *)y)));
  return o;
}

/* ---------------- Keccak on field elements (keccak.js roundsField, field-wasm.js rounds) ---------------- */
/* Keccak on field elements: after theta, element i of the next state is S[SRC[0][i]] + (S[SRC[1][i]] + 1) * S[SRC[2][i]] (keccak.js, which derives them) */
static const int16_t SRC[3][1600] = {
  {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,404,405,406,407,408,409,410,411,412,413,414,415,416,417,418,419,420,421,422,423,424,425,426,427,428,429,430,431,432,433,434,435,436,437,438,439,440,441,442,443,444,445,446,447,384,385,386,387,388,389,390,391,392,393,394,395,396,397,398,399,400,401,402,403,789,790,791,792,793,794,795,796,797,798,799,800,801,802,803,804,805,806,807,808,809,810,811,812,813,814,815,816,817,818,819,820,821,822,823,824,825,826,827,828,829,830,831,768,769,770,771,772,773,774,775,776,777,778,779,780,781,782,783,784,785,786,787,788,1195,1196,1197,1198,1199,1200,1201,1202,1203,1204,1205,1206,1207,1208,1209,1210,1211,1212,1213,1214,1215,1152,1153,1154,1155,1156,1157,1158,1159,1160,1161,1162,1163,1164,1165,1166,1167,1168,1169,1170,1171,1172,1173,1174,1175,1176,1177,1178,1179,1180,1181,1182,1183,1184,1185,1186,1187,1188,1189,1190,1191,1192,1193,1194,1586,1587,1588,1589,1590,1591,1592,1593,1594,1595,1596,1597,1598,1599,1536,1537,1538,1539,1540,1541,1542,1543,1544,1545,1546,1547,1548,1549,1550,1551,1552,1553,1554,1555,1556,1557,1558,1559,1560,1561,1562,1563,1564,1565,1566,1567,1568,1569,1570,1571,1572,1573,1574,1575,1576,1577,1578,1579,1580,1581,1582,1583,1584,1585,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254,255,192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,224,225,226,227,620,621,622,623,624,625,626,627,628,629,630,631,632,633,634,635,636,637,638,639,576,577,578,579,580,581,582,583,584,585,586,587,588,589,590,591,592,593,594,595,596,597,598,599,600,601,602,603,604,605,606,607,608,609,610,611,612,613,614,615,616,617,618,619,701,702,703,640,641,642,643,644,645,646,647,648,649,650,651,652,653,654,655,656,657,658,659,660,661,662,663,664,665,666,667,668,669,670,671,672,673,674,675,676,677,678,679,680,681,682,683,684,685,686,687,688,689,690,691,692,693,694,695,696,697,698,699,700,1043,1044,1045,1046,1047,1048,1049,1050,1051,1052,1053,1054,1055,1056,1057,1058,1059,1060,1061,1062,1063,1064,1065,1066,1067,1068,1069,1070,1071,1072,1073,1074,1075,1076,1077,1078,1079,1080,1081,1082,1083,1084,1085,1086,1087,1024,1025,1026,1027,1028,1029,1030,1031,1032,1033,1034,1035,1036,1037,1038,1039,1040,1041,1042,1411,1412,1413,1414,1415,1416,1417,1418,1419,1420,1421,1422,1423,1424,1425,1426,1427,1428,1429,1430,1431,1432,1433,1434,1435,1436,1437,1438,1439,1440,1441,1442,1443,1444,1445,1446,1447,1448,1449,1450,1451,1452,1453,1454,1455,1456,1457,1458,1459,1460,1461,1462,1463,1464,1465,1466,1467,1468,1469,1470,1471,1408,1409,1410,127,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,506,507,508,509,510,511,448,449,450,451,452,453,454,455,456,457,458,459,460,461,462,463,464,465,466,467,468,469,470,471,472,473,474,475,476,477,478,479,480,481,482,483,484,485,486,487,488,489,490,491,492,493,494,495,496,497,498,499,500,501,502,503,504,505,871,872,873,874,875,876,877,878,879,880,881,882,883,884,885,886,887,888,889,890,891,892,893,894,895,832,833,834,835,836,837,838,839,840,841,842,843,844,845,846,847,848,849,850,851,852,853,854,855,856,857,858,859,860,861,862,863,864,865,866,867,868,869,870,1272,1273,1274,1275,1276,1277,1278,1279,1216,1217,1218,1219,1220,1221,1222,1223,1224,1225,1226,1227,1228,1229,1230,1231,1232,1233,1234,1235,1236,1237,1238,1239,1240,1241,1242,1243,1244,1245,1246,1247,1248,1249,1250,1251,1252,1253,1254,1255,1256,1257,1258,1259,1260,1261,1262,1263,1264,1265,1266,1267,1268,1269,1270,1271,1326,1327,1328,1329,1330,1331,1332,1333,1334,1335,1336,1337,1338,1339,1340,1341,1342,1343,1280,1281,1282,1283,1284,1285,1286,1287,1288,1289,1290,1291,1292,1293,1294,1295,1296,1297,1298,1299,1300,1301,1302,1303,1304,1305,1306,1307,1308,1309,1310,1311,1312,1313,1314,1315,1316,1317,1318,1319,1320,1321,1322,1323,1324,1325,293,294,295,296,297,298,299,300,301,302,303,304,305,306,307,308,309,310,311,312,313,314,315,316,317,318,319,256,257,258,259,260,261,262,263,264,265,266,267,268,269,270,271,272,273,274,275,276,277,278,279,280,281,282,283,284,285,286,287,288,289,290,291,292,348,349,350,351,352,353,354,355,356,357,358,359,360,361,362,363,364,365,366,367,368,369,370,371,372,373,374,375,376,377,378,379,380,381,382,383,320,321,322,323,324,325,326,327,328,329,330,331,332,333,334,335,336,337,338,339,340,341,342,343,344,345,346,347,758,759,760,761,762,763,764,765,766,767,704,705,706,707,708,709,710,711,712,713,714,715,716,717,718,719,720,721,722,723,724,725,726,727,728,729,730,731,732,733,734,735,736,737,738,739,740,741,742,743,744,745,746,747,748,749,750,751,752,753,754,755,756,757,1137,1138,1139,1140,1141,1142,1143,1144,1145,1146,1147,1148,1149,1150,1151,1088,1089,1090,1091,1092,1093,1094,1095,1096,1097,1098,1099,1100,1101,1102,1103,1104,1105,1106,1107,1108,1109,1110,1111,1112,1113,1114,1115,1116,1117,1118,1119,1120,1121,1122,1123,1124,1125,1126,1127,1128,1129,1130,1131,1132,1133,1134,1135,1136,1480,1481,1482,1483,1484,1485,1486,1487,1488,1489,1490,1491,1492,1493,1494,1495,1496,1497,1498,1499,1500,1501,1502,1503,1504,1505,1506,1507,1508,1509,1510,1511,1512,1513,1514,1515,1516,1517,1518,1519,1520,1521,1522,1523,1524,1525,1526,1527,1528,1529,1530,1531,1532,1533,1534,1535,1472,1473,1474,1475,1476,1477,1478,1479,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,128,129,521,522,523,524,525,526,527,528,529,530,531,532,533,534,535,536,537,538,539,540,541,542,543,544,545,546,547,548,549,550,551,552,553,554,555,556,557,558,559,560,561,562,563,564,565,566,567,568,569,570,571,572,573,574,575,512,513,514,515,516,517,518,519,520,921,922,923,924,925,926,927,928,929,930,931,932,933,934,935,936,937,938,939,940,941,942,943,944,945,946,947,948,949,950,951,952,953,954,955,956,957,958,959,896,897,898,899,900,901,902,903,904,905,906,907,908,909,910,911,912,913,914,915,916,917,918,919,920,983,984,985,986,987,988,989,990,991,992,993,994,995,996,997,998,999,1000,1001,1002,1003,1004,1005,1006,1007,1008,1009,1010,1011,1012,1013,1014,1015,1016,1017,1018,1019,1020,1021,1022,1023,960,961,962,963,964,965,966,967,968,969,970,971,972,973,974,975,976,977,978,979,980,981,982,1406,1407,1344,1345,1346,1347,1348,1349,1350,1351,1352,1353,1354,1355,1356,1357,1358,1359,1360,1361,1362,1363,1364,1365,1366,1367,1368,1369,1370,1371,1372,1373,1374,1375,1376,1377,1378,1379,1380,1381,1382,1383,1384,1385,1386,1387,1388,1389,1390,1391,1392,1393,1394,1395,1396,1397,1398,1399,1400,1401,1402,1403,1404,1405},
  {404,405,406,407,408,409,410,411,412,413,414,415,416,417,418,419,420,421,422,423,424,425,426,427,428,429,430,431,432,433,434,435,436,437,438,439,440,441,442,443,444,445,446,447,384,385,386,387,388,389,390,391,392,393,394,395,396,397,398,399,400,401,402,403,789,790,791,792,793,794,795,796,797,798,799,800,801,802,803,804,805,806,807,808,809,810,811,812,813,814,815,816,817,818,819,820,821,822,823,824,825,826,827,828,829,830,831,768,769,770,771,772,773,774,775,776,777,778,779,780,781,782,783,784,785,786,787,788,1195,1196,1197,1198,1199,1200,1201,1202,1203,1204,1205,1206,1207,1208,1209,1210,1211,1212,1213,1214,1215,1152,1153,1154,1155,1156,1157,1158,1159,1160,1161,1162,1163,1164,1165,1166,1167,1168,1169,1170,1171,1172,1173,1174,1175,1176,1177,1178,1179,1180,1181,1182,1183,1184,1185,1186,1187,1188,1189,1190,1191,1192,1193,1194,1586,1587,1588,1589,1590,1591,1592,1593,1594,1595,1596,1597,1598,1599,1536,1537,1538,1539,1540,1541,1542,1543,1544,1545,1546,1547,1548,1549,1550,1551,1552,1553,1554,1555,1556,1557,1558,1559,1560,1561,1562,1563,1564,1565,1566,1567,1568,1569,1570,1571,1572,1573,1574,1575,1576,1577,1578,1579,1580,1581,1582,1583,1584,1585,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,620,621,622,623,624,625,626,627,628,629,630,631,632,633,634,635,636,637,638,639,576,577,578,579,580,581,582,583,584,585,586,587,588,589,590,591,592,593,594,595,596,597,598,599,600,601,602,603,604,605,606,607,608,609,610,611,612,613,614,615,616,617,618,619,701,702,703,640,641,642,643,644,645,646,647,648,649,650,651,652,653,654,655,656,657,658,659,660,661,662,663,664,665,666,667,668,669,670,671,672,673,674,675,676,677,678,679,680,681,682,683,684,685,686,687,688,689,690,691,692,693,694,695,696,697,698,699,700,1043,1044,1045,1046,1047,1048,1049,1050,1051,1052,1053,1054,1055,1056,1057,1058,1059,1060,1061,1062,1063,1064,1065,1066,1067,1068,1069,1070,1071,1072,1073,1074,1075,1076,1077,1078,1079,1080,1081,1082,1083,1084,1085,1086,1087,1024,1025,1026,1027,1028,1029,1030,1031,1032,1033,1034,1035,1036,1037,1038,1039,1040,1041,1042,1411,1412,1413,1414,1415,1416,1417,1418,1419,1420,1421,1422,1423,1424,1425,1426,1427,1428,1429,1430,1431,1432,1433,1434,1435,1436,1437,1438,1439,1440,1441,1442,1443,1444,1445,1446,1447,1448,1449,1450,1451,1452,1453,1454,1455,1456,1457,1458,1459,1460,1461,1462,1463,1464,1465,1466,1467,1468,1469,1470,1471,1408,1409,1410,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254,255,192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,224,225,226,227,506,507,508,509,510,511,448,449,450,451,452,453,454,455,456,457,458,459,460,461,462,463,464,465,466,467,468,469,470,471,472,473,474,475,476,477,478,479,480,481,482,483,484,485,486,487,488,489,490,491,492,493,494,495,496,497,498,499,500,501,502,503,504,505,871,872,873,874,875,876,877,878,879,880,881,882,883,884,885,886,887,888,889,890,891,892,893,894,895,832,833,834,835,836,837,838,839,840,841,842,843,844,845,846,847,848,849,850,851,852,853,854,855,856,857,858,859,860,861,862,863,864,865,866,867,868,869,870,1272,1273,1274,1275,1276,1277,1278,1279,1216,1217,1218,1219,1220,1221,1222,1223,1224,1225,1226,1227,1228,1229,1230,1231,1232,1233,1234,1235,1236,1237,1238,1239,1240,1241,1242,1243,1244,1245,1246,1247,1248,1249,1250,1251,1252,1253,1254,1255,1256,1257,1258,1259,1260,1261,1262,1263,1264,1265,1266,1267,1268,1269,1270,1271,1326,1327,1328,1329,1330,1331,1332,1333,1334,1335,1336,1337,1338,1339,1340,1341,1342,1343,1280,1281,1282,1283,1284,1285,1286,1287,1288,1289,1290,1291,1292,1293,1294,1295,1296,1297,1298,1299,1300,1301,1302,1303,1304,1305,1306,1307,1308,1309,1310,1311,1312,1313,1314,1315,1316,1317,1318,1319,1320,1321,1322,1323,1324,1325,127,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,348,349,350,351,352,353,354,355,356,357,358,359,360,361,362,363,364,365,366,367,368,369,370,371,372,373,374,375,376,377,378,379,380,381,382,383,320,321,322,323,324,325,326,327,328,329,330,331,332,333,334,335,336,337,338,339,340,341,342,343,344,345,346,347,758,759,760,761,762,763,764,765,766,767,704,705,706,707,708,709,710,711,712,713,714,715,716,717,718,719,720,721,722,723,724,725,726,727,728,729,730,731,732,733,734,735,736,737,738,739,740,741,742,743,744,745,746,747,748,749,750,751,752,753,754,755,756,757,1137,1138,1139,1140,1141,1142,1143,1144,1145,1146,1147,1148,1149,1150,1151,1088,1089,1090,1091,1092,1093,1094,1095,1096,1097,1098,1099,1100,1101,1102,1103,1104,1105,1106,1107,1108,1109,1110,1111,1112,1113,1114,1115,1116,1117,1118,1119,1120,1121,1122,1123,1124,1125,1126,1127,1128,1129,1130,1131,1132,1133,1134,1135,1136,1480,1481,1482,1483,1484,1485,1486,1487,1488,1489,1490,1491,1492,1493,1494,1495,1496,1497,1498,1499,1500,1501,1502,1503,1504,1505,1506,1507,1508,1509,1510,1511,1512,1513,1514,1515,1516,1517,1518,1519,1520,1521,1522,1523,1524,1525,1526,1527,1528,1529,1530,1531,1532,1533,1534,1535,1472,1473,1474,1475,1476,1477,1478,1479,293,294,295,296,297,298,299,300,301,302,303,304,305,306,307,308,309,310,311,312,313,314,315,316,317,318,319,256,257,258,259,260,261,262,263,264,265,266,267,268,269,270,271,272,273,274,275,276,277,278,279,280,281,282,283,284,285,286,287,288,289,290,291,292,521,522,523,524,525,526,527,528,529,530,531,532,533,534,535,536,537,538,539,540,541,542,543,544,545,546,547,548,549,550,551,552,553,554,555,556,557,558,559,560,561,562,563,564,565,566,567,568,569,570,571,572,573,574,575,512,513,514,515,516,517,518,519,520,921,922,923,924,925,926,927,928,929,930,931,932,933,934,935,936,937,938,939,940,941,942,943,944,945,946,947,948,949,950,951,952,953,954,955,956,957,958,959,896,897,898,899,900,901,902,903,904,905,906,907,908,909,910,911,912,913,914,915,916,917,918,919,920,983,984,985,986,987,988,989,990,991,992,993,994,995,996,997,998,999,1000,1001,1002,1003,1004,1005,1006,1007,1008,1009,1010,1011,1012,1013,1014,1015,1016,1017,1018,1019,1020,1021,1022,1023,960,961,962,963,964,965,966,967,968,969,970,971,972,973,974,975,976,977,978,979,980,981,982,1406,1407,1344,1345,1346,1347,1348,1349,1350,1351,1352,1353,1354,1355,1356,1357,1358,1359,1360,1361,1362,1363,1364,1365,1366,1367,1368,1369,1370,1371,1372,1373,1374,1375,1376,1377,1378,1379,1380,1381,1382,1383,1384,1385,1386,1387,1388,1389,1390,1391,1392,1393,1394,1395,1396,1397,1398,1399,1400,1401,1402,1403,1404,1405,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,128,129},
  {789,790,791,792,793,794,795,796,797,798,799,800,801,802,803,804,805,806,807,808,809,810,811,812,813,814,815,816,817,818,819,820,821,822,823,824,825,826,827,828,829,830,831,768,769,770,771,772,773,774,775,776,777,778,779,780,781,782,783,784,785,786,787,788,1195,1196,1197,1198,1199,1200,1201,1202,1203,1204,1205,1206,1207,1208,1209,1210,1211,1212,1213,1214,1215,1152,1153,1154,1155,1156,1157,1158,1159,1160,1161,1162,1163,1164,1165,1166,1167,1168,1169,1170,1171,1172,1173,1174,1175,1176,1177,1178,1179,1180,1181,1182,1183,1184,1185,1186,1187,1188,1189,1190,1191,1192,1193,1194,1586,1587,1588,1589,1590,1591,1592,1593,1594,1595,1596,1597,1598,1599,1536,1537,1538,1539,1540,1541,1542,1543,1544,1545,1546,1547,1548,1549,1550,1551,1552,1553,1554,1555,1556,1557,1558,1559,1560,1561,1562,1563,1564,1565,1566,1567,1568,1569,1570,1571,1572,1573,1574,1575,1576,1577,1578,1579,1580,1581,1582,1583,1584,1585,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,404,405,406,407,408,409,410,411,412,413,414,415,416,417,418,419,420,421,422,423,424,425,426,427,428,429,430,431,432,433,434,435,436,437,438,439,440,441,442,443,444,445,446,447,384,385,386,387,388,389,390,391,392,393,394,395,396,397,398,399,400,401,402,403,701,702,703,640,641,642,643,644,645,646,647,648,649,650,651,652,653,654,655,656,657,658,659,660,661,662,663,664,665,666,667,668,669,670,671,672,673,674,675,676,677,678,679,680,681,682,683,684,685,686,687,688,689,690,691,692,693,694,695,696,697,698,699,700,1043,1044,1045,1046,1047,1048,1049,1050,1051,1052,1053,1054,1055,1056,1057,1058,1059,1060,1061,1062,1063,1064,1065,1066,1067,1068,1069,1070,1071,1072,1073,1074,1075,1076,1077,1078,1079,1080,1081,1082,1083,1084,1085,1086,1087,1024,1025,1026,1027,1028,1029,1030,1031,1032,1033,1034,1035,1036,1037,1038,1039,1040,1041,1042,1411,1412,1413,1414,1415,1416,1417,1418,1419,1420,1421,1422,1423,1424,1425,1426,1427,1428,1429,1430,1431,1432,1433,1434,1435,1436,1437,1438,1439,1440,1441,1442,1443,1444,1445,1446,1447,1448,1449,1450,1451,1452,1453,1454,1455,1456,1457,1458,1459,1460,1461,1462,1463,1464,1465,1466,1467,1468,1469,1470,1471,1408,1409,1410,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254,255,192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,224,225,226,227,620,621,622,623,624,625,626,627,628,629,630,631,632,633,634,635,636,637,638,639,576,577,578,579,580,581,582,583,584,585,586,587,588,589,590,591,592,593,594,595,596,597,598,599,600,601,602,603,604,605,606,607,608,609,610,611,612,613,614,615,616,617,618,619,871,872,873,874,875,876,877,878,879,880,881,882,883,884,885,886,887,888,889,890,891,892,893,894,895,832,833,834,835,836,837,838,839,840,841,842,843,844,845,846,847,848,849,850,851,852,853,854,855,856,857,858,859,860,861,862,863,864,865,866,867,868,869,870,1272,1273,1274,1275,1276,1277,1278,1279,1216,1217,1218,1219,1220,1221,1222,1223,1224,1225,1226,1227,1228,1229,1230,1231,1232,1233,1234,1235,1236,1237,1238,1239,1240,1241,1242,1243,1244,1245,1246,1247,1248,1249,1250,1251,1252,1253,1254,1255,1256,1257,1258,1259,1260,1261,1262,1263,1264,1265,1266,1267,1268,1269,1270,1271,1326,1327,1328,1329,1330,1331,1332,1333,1334,1335,1336,1337,1338,1339,1340,1341,1342,1343,1280,1281,1282,1283,1284,1285,1286,1287,1288,1289,1290,1291,1292,1293,1294,1295,1296,1297,1298,1299,1300,1301,1302,1303,1304,1305,1306,1307,1308,1309,1310,1311,1312,1313,1314,1315,1316,1317,1318,1319,1320,1321,1322,1323,1324,1325,127,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,506,507,508,509,510,511,448,449,450,451,452,453,454,455,456,457,458,459,460,461,462,463,464,465,466,467,468,469,470,471,472,473,474,475,476,477,478,479,480,481,482,483,484,485,486,487,488,489,490,491,492,493,494,495,496,497,498,499,500,501,502,503,504,505,758,759,760,761,762,763,764,765,766,767,704,705,706,707,708,709,710,711,712,713,714,715,716,717,718,719,720,721,722,723,724,725,726,727,728,729,730,731,732,733,734,735,736,737,738,739,740,741,742,743,744,745,746,747,748,749,750,751,752,753,754,755,756,757,1137,1138,1139,1140,1141,1142,1143,1144,1145,1146,1147,1148,1149,1150,1151,1088,1089,1090,1091,1092,1093,1094,1095,1096,1097,1098,1099,1100,1101,1102,1103,1104,1105,1106,1107,1108,1109,1110,1111,1112,1113,1114,1115,1116,1117,1118,1119,1120,1121,1122,1123,1124,1125,1126,1127,1128,1129,1130,1131,1132,1133,1134,1135,1136,1480,1481,1482,1483,1484,1485,1486,1487,1488,1489,1490,1491,1492,1493,1494,1495,1496,1497,1498,1499,1500,1501,1502,1503,1504,1505,1506,1507,1508,1509,1510,1511,1512,1513,1514,1515,1516,1517,1518,1519,1520,1521,1522,1523,1524,1525,1526,1527,1528,1529,1530,1531,1532,1533,1534,1535,1472,1473,1474,1475,1476,1477,1478,1479,293,294,295,296,297,298,299,300,301,302,303,304,305,306,307,308,309,310,311,312,313,314,315,316,317,318,319,256,257,258,259,260,261,262,263,264,265,266,267,268,269,270,271,272,273,274,275,276,277,278,279,280,281,282,283,284,285,286,287,288,289,290,291,292,348,349,350,351,352,353,354,355,356,357,358,359,360,361,362,363,364,365,366,367,368,369,370,371,372,373,374,375,376,377,378,379,380,381,382,383,320,321,322,323,324,325,326,327,328,329,330,331,332,333,334,335,336,337,338,339,340,341,342,343,344,345,346,347,921,922,923,924,925,926,927,928,929,930,931,932,933,934,935,936,937,938,939,940,941,942,943,944,945,946,947,948,949,950,951,952,953,954,955,956,957,958,959,896,897,898,899,900,901,902,903,904,905,906,907,908,909,910,911,912,913,914,915,916,917,918,919,920,983,984,985,986,987,988,989,990,991,992,993,994,995,996,997,998,999,1000,1001,1002,1003,1004,1005,1006,1007,1008,1009,1010,1011,1012,1013,1014,1015,1016,1017,1018,1019,1020,1021,1022,1023,960,961,962,963,964,965,966,967,968,969,970,971,972,973,974,975,976,977,978,979,980,981,982,1406,1407,1344,1345,1346,1347,1348,1349,1350,1351,1352,1353,1354,1355,1356,1357,1358,1359,1360,1361,1362,1363,1364,1365,1366,1367,1368,1369,1370,1371,1372,1373,1374,1375,1376,1377,1378,1379,1380,1381,1382,1383,1384,1385,1386,1387,1388,1389,1390,1391,1392,1393,1394,1395,1396,1397,1398,1399,1400,1401,1402,1403,1404,1405,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,128,129,521,522,523,524,525,526,527,528,529,530,531,532,533,534,535,536,537,538,539,540,541,542,543,544,545,546,547,548,549,550,551,552,553,554,555,556,557,558,559,560,561,562,563,564,565,566,567,568,569,570,571,572,573,574,575,512,513,514,515,516,517,518,519,520}};
/* per round, the elements of lane 0 that its constant flips (-1: no more) */
static const int16_t RCB[24][8] = {
  {0,-1,-1,-1,-1,-1,-1,-1},
  {1,7,15,-1,-1,-1,-1,-1},
  {1,3,7,15,63,-1,-1,-1},
  {15,31,63,-1,-1,-1,-1,-1},
  {0,1,3,7,15,-1,-1,-1},
  {0,31,-1,-1,-1,-1,-1,-1},
  {0,7,15,31,63,-1,-1,-1},
  {0,3,15,63,-1,-1,-1,-1},
  {1,3,7,-1,-1,-1,-1,-1},
  {3,7,-1,-1,-1,-1,-1,-1},
  {0,3,15,31,-1,-1,-1,-1},
  {1,3,31,-1,-1,-1,-1,-1},
  {0,1,3,7,15,31,-1,-1},
  {0,1,3,7,63,-1,-1,-1},
  {0,3,7,15,63,-1,-1,-1},
  {0,1,15,63,-1,-1,-1,-1},
  {1,15,63,-1,-1,-1,-1,-1},
  {7,63,-1,-1,-1,-1,-1,-1},
  {1,3,15,-1,-1,-1,-1,-1},
  {1,3,31,63,-1,-1,-1,-1},
  {0,7,15,31,63,-1,-1,-1},
  {7,15,63,-1,-1,-1,-1,-1},
  {0,31,-1,-1,-1,-1,-1,-1},
  {3,15,31,63,-1,-1,-1,-1}};
/* tables(src, rc): only says whether these are the tables keccak.js has (nothing is written) */
static napi_value tables(napi_env env, napi_callback_info info) {
  size_t argc = 2, n0, n1;
  napi_value a[2];
  CHECK(napi_get_cb_info(env, info, &argc, a, NULL, NULL));
  uint8_t *src = buf_of(env, a[0], &n0), *rc = buf_of(env, a[1], &n1);
  int same = argc == 2 && src && rc && n0 == 3 * 1600 * 4 && n1 == 24 * 8 * 4;
  for (int k = 0; same && k < 3; k++)
    for (int i = 0; i < 1600 && same; i++) {
      int32_t v;
      memcpy(&v, src + 4 * (1600 * k + i), 4);
      same = v == SRC[k][i];
    }
  for (int r = 0; same && r < 24; r++)
    for (int j = 0; j < 8 && same; j++) {
      int32_t v;
      memcpy(&v, rc + 4 * (8 * r + j), 4);
      same = v == RCB[r][j];
    }
  napi_value b;
  CHECK(napi_get_boolean(env, same, &b));
  return b;
}
/* rounds(A, B, from, to, only) -> 0 where the result is in A, 1 where in B (A is used as scratch, as by the reference) */
HOT static napi_value rounds(napi_env env, napi_callback_info info) {
  size_t argc = 5, na, nb;
  napi_value a[5];
  CHECK(napi_get_cb_info(env, info, &argc, a, NULL, NULL));
  uint8_t *A = buf_of(env, a[0], &na), *Bv = buf_of(env, a[1], &nb);
  const int64_t from = int_of(env, a[2]), to = int_of(env, a[3]), only = int_of(env, a[4]);
  if (argc != 5 || !A || !Bv || na != 25600 || nb != 25600 || from < 0 || to > 24 || from > to || only < 0 || only > 1600) {
    napi_throw_error(env, NULL, "zkfast: bad arguments");
    return NULL;
  }
  __m128i *S = (__m128i *)A, *T = (__m128i *)Bv;
  int which = 0;
  const __m128i ONE = _mm_set_epi64x(0, 1);
  for (int64_t rd = from; rd < to; rd++) {
    __m128i FC[320];
    for (int o = 0; o < 320; o++)
      FC[o] = _mm_xor_si128(_mm_xor_si128(_mm_xor_si128(_mm_loadu_si128(S + o), _mm_loadu_si128(S + o + 320)),
                                          _mm_xor_si128(_mm_loadu_si128(S + o + 640), _mm_loadu_si128(S + o + 960))),
                            _mm_loadu_si128(S + o + 1280));
    for (int x = 0; x < 5; x++)
      for (int z = 0; z < 64; z++) {
        const __m128i d = _mm_xor_si128(FC[64 * ((x + 4) % 5) + z], FC[64 * ((x + 1) % 5) + ((z + 63) & 63)]);
        for (int o = 64 * x + z; o < 1600; o += 320) _mm_storeu_si128(S + o, _mm_xor_si128(_mm_loadu_si128(S + o), d));
      }
    const int lim = only && rd == to - 1 ? (int)only : 1600;
    for (int i = 0; i < lim; i++) {
      const __m128i nb1 = _mm_xor_si128(_mm_loadu_si128(S + SRC[1][i]), ONE);
      _mm_storeu_si128(T + i, _mm_xor_si128(gmul(nb1, _mm_loadu_si128(S + SRC[2][i])), _mm_loadu_si128(S + SRC[0][i])));
    }
    for (int j = 0; j < 8 && RCB[rd][j] >= 0; j++) _mm_storeu_si128(T + RCB[rd][j], _mm_xor_si128(_mm_loadu_si128(T + RCB[rd][j]), ONE));
    __m128i *t = S;
    S = T, T = t, which ^= 1;
  }
  napi_value r;
  CHECK(napi_create_int32(env, which, &r));
  return r;
}
/* foldring(src, dst, len, x): dst[j] = src[2j] + (src[2j] + src[2j+1]) * x, j < len (dst may be src) */
HOT static napi_value foldring(napi_env env, napi_callback_info info) {
  size_t argc = 4, ns, nd, nx;
  napi_value a[4];
  CHECK(napi_get_cb_info(env, info, &argc, a, NULL, NULL));
  uint8_t *src = buf_of(env, a[0], &ns), *dst = buf_of(env, a[1], &nd), *x = buf_of(env, a[3], &nx);
  const int64_t len = int_of(env, a[2]);
  if (argc != 4 || !src || !dst || !x || nx != 16 || len < 1 || ns < (size_t)len * 32 || nd < (size_t)len * 16) {
    napi_throw_error(env, NULL, "zkfast: bad arguments");
    return NULL;
  }
  const __m128i X = _mm_loadu_si128((__m128i *)x);
  for (int64_t j = 0; j < len; j++) {
    const __m128i e = _mm_loadu_si128((__m128i *)(src + 32 * j)), o = _mm_loadu_si128((__m128i *)(src + 32 * j + 16));
    _mm_storeu_si128((__m128i *)(dst + 16 * j), _mm_xor_si128(e, gmul(_mm_xor_si128(e, o), X)));
  }
  return NULL;
}

static int has_instructions(void) {
  unsigned a, b, c, d;
  if (!__get_cpuid(1, &a, &b, &c, &d)) return 0;
  return (c & (1u << 25)) && (c & (1u << 1)) && (c & (1u << 19)); /* AES-NI, PCLMULQDQ, SSE4.1 */
}

static napi_value init(napi_env env, napi_value exports) {
  napi_value f, yes;
  CHECK(napi_get_boolean(env, has_instructions(), &yes));
  CHECK(napi_set_named_property(env, exports, "usable", yes));
  if (!has_instructions()) return exports;
#define EXPORT(name, fn) CHECK(napi_create_function(env, name, NAPI_AUTO_LENGTH, fn, NULL, &f)); CHECK(napi_set_named_property(env, exports, name, f));
  EXPORT("reconstruct", reconstruct)
  EXPORT("uhash", uhash)
  EXPORT("rows", rows)
  EXPORT("pairs", pairs)
  EXPORT("mul", mul1)
  EXPORT("tables", tables)
  EXPORT("rounds", rounds)
  EXPORT("foldring", foldring)
  return exports;
}
#else
static napi_value init(napi_env env, napi_value exports) {
  napi_value no;
  if (napi_get_boolean(env, false, &no) == napi_ok) napi_set_named_property(env, exports, "usable", no);
  return exports;
}
#endif
NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
