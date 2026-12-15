/* vim: set tabstop=8 shiftwidth=4 softtabstop=4 expandtab smarttab colorcolumn=80: */
/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <jose/jose.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>

/* A step that means: pieces of a random size. */
#define RANDOM SIZE_MAX

static const char *const encs[] = {
    "A128GCM", "A192GCM", "A256GCM",
    "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"
};

#define NENCS (sizeof(encs) / sizeof(*encs))

static size_t live;

static void *
counting_malloc(size_t size)
{
    void *ptr = malloc(size);

    if (ptr)
        live++;

    return ptr;
}

static void *
counting_calloc(size_t nmemb, size_t size)
{
    void *ptr = calloc(nmemb, size);

    if (ptr)
        live++;

    return ptr;
}

static void *
counting_realloc(void *ptr, size_t size)
{
    void *tmp = realloc(ptr, size);

    if (tmp && !ptr)
        live++;

    return tmp;
}

static void
counting_free(void *ptr)
{
    if (ptr)
        live--;

    free(ptr);
}

static json_t *
make_cek(const char *alg)
{
    json_t *cek = json_pack("{s:s}", "alg", alg);

    assert(cek);
    assert(jose_jwk_gen(NULL, cek));
    return cek;
}

/* Give an io its input in pieces of the given size, or all at once for a
 * step of zero. Every piece is preceded by an empty one, which an io has
 * to accept and which must change nothing. */
static bool
feed(jose_io_t *io, const void *in, size_t len, size_t step)
{
    const uint8_t *b = in;

    if (step == 0)
        return io->feed(io, b, len);

    for (size_t off = 0, n = 0; off < len; off += n) {
        n = step == RANDOM ? 1 + (size_t) random() % 5000 : step;
        if (n > len - off)
            n = len - off;

        if (!io->feed(io, &b[off], 0))
            return false;

        if (!io->feed(io, &b[off], n))
            return false;
    }

    return true;
}

/* Encrypt through the streaming interface. With aad, the JWE gets an
 * "aad" member, which is authenticated along with the header. */
static json_t *
enc(const char *alg, const json_t *cek, const void *pt, size_t ptl,
    size_t step, const char *aad)
{
    jose_io_auto_t *o = NULL;
    jose_io_auto_t *e = NULL;
    json_t *jwe = NULL;
    void *ct = NULL;
    size_t ctl = 0;

    assert((jwe = json_pack("{s:{s:s,s:s}}", "protected",
                            "alg", "dir", "enc", alg)));
    if (aad) {
        assert(json_object_set_new(jwe, "aad",
                                   jose_b64_enc(aad, strlen(aad))) == 0);
    }

    assert((o = jose_io_malloc(NULL, &ct, &ctl)));
    assert((e = jose_jwe_enc_cek_io(NULL, jwe, cek, o)));
    assert(feed(e, pt, ptl, step));
    assert(e->done(e));
    assert(json_object_set_new(jwe, "ciphertext",
                               jose_b64_enc(ctl ? ct : "", ctl)) == 0);
    return jwe;
}

/* True if the JWE decrypts, through the streaming interface, to pt. */
static bool
dec(const json_t *jwe, const json_t *cek, const void *pt, size_t ptl,
    size_t step)
{
    jose_io_auto_t *o = NULL;
    jose_io_auto_t *d = NULL;
    jose_io_auto_t *b = NULL;
    const char *ct = NULL;
    void *out = NULL;
    size_t outl = 0;
    size_t ctl = 0;

    assert(json_unpack((json_t *) jwe, "{s:s%}", "ciphertext", &ct, &ctl) == 0);
    assert((o = jose_io_malloc(NULL, &out, &outl)));

    d = jose_jwe_dec_cek_io(NULL, jwe, cek, o);
    if (!d)
        return false;

    assert((b = jose_b64_dec_io(d)));
    if (!feed(b, ct, ctl, step) || !b->done(b))
        return false;

    return outl == ptl && (ptl == 0 || memcmp(out, pt, ptl) == 0);
}

/* The same through jose_jwe_dec_cek(), which gives the plaintext back in
 * one piece or not at all. */
static bool
dec_buf(const json_t *jwe, const json_t *cek, const void *pt, size_t ptl)
{
    size_t outl = 0;
    void *out = NULL;
    bool ret = false;

    out = jose_jwe_dec_cek(NULL, jwe, cek, &outl);
    if (!out)
        return false;

    ret = outl == ptl && (ptl == 0 || memcmp(out, pt, ptl) == 0);
    free(out);
    return ret;
}

/* Replace a base64url member of the JWE by its value changed in some way:
 * one bit flipped (delta 0), or so many bytes added or taken off the end. */
static json_t *
alter(const json_t *jwe, const char *name, int delta)
{
    json_t *cpy = json_deep_copy(jwe);
    uint8_t *buf = NULL;
    size_t len = 0;

    assert(cpy);
    len = jose_b64_dec(json_object_get(cpy, name), NULL, 0);
    assert(len != SIZE_MAX);
    assert(len > 0);
    assert((buf = calloc(1, len + 16)));
    assert(jose_b64_dec(json_object_get(cpy, name), buf, len) == len);

    if (delta == 0)
        buf[len / 2] ^= 0x01;

    assert(delta >= 0 || (size_t) -delta < len);
    assert(delta <= 16);
    assert(json_object_set_new(cpy, name, jose_b64_enc(buf, len + delta)) == 0);
    free(buf);
    return cpy;
}

static void
refused(const json_t *jwe, const json_t *cek, const void *pt, size_t ptl)
{
    assert(!dec(jwe, cek, pt, ptl, 0));
    assert(!dec(jwe, cek, pt, ptl, 1));
    assert(!dec(jwe, cek, pt, ptl, RANDOM));
    assert(!dec_buf(jwe, cek, pt, ptl));
}

/* Whatever part of a JWE is changed, decryption must fail. */
static void
test_tamper(const char *alg)
{
    static const char *const names[] = {
        "protected", "iv", "ciphertext", "tag"
    };
    json_auto_t *cek = make_cek(alg);
    json_auto_t *other = make_cek(alg);
    json_auto_t *jwe = NULL;
    json_auto_t *bad = NULL;
    uint8_t pt[100];

    for (size_t i = 0; i < sizeof(pt); i++)
        pt[i] = random() & 0xff;

    assert((jwe = enc(alg, cek, pt, sizeof(pt), 0, NULL)));
    assert(dec(jwe, cek, pt, sizeof(pt), 0));
    assert(dec_buf(jwe, cek, pt, sizeof(pt)));

    /* The wrong key. */
    refused(jwe, other, pt, sizeof(pt));

    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
        static const int deltas[] = { 0, -1, 1, 16 };

        for (size_t j = 0; j < sizeof(deltas) / sizeof(*deltas); j++) {
            json_decref(bad);
            assert((bad = alter(jwe, names[i], deltas[j])));
            refused(bad, cek, pt, sizeof(pt));
        }
    }

    /* A header with the same meaning, but not the same bytes: what is
     * authenticated is the encoding, as it was sent. */
    {
        json_auto_t *prt = NULL;
        char *txt = NULL;
        char *spc = NULL;

        assert((prt = jose_b64_dec_load(json_object_get(jwe, "protected"))));
        assert((txt = json_dumps(prt, JSON_COMPACT)));
        assert((spc = malloc(strlen(txt) + 2)));
        strcpy(spc, txt);
        strcat(spc, " ");

        json_decref(bad);
        assert((bad = json_deep_copy(jwe)));
        assert(json_object_set_new(bad, "protected",
                                   jose_b64_enc(spc, strlen(spc))) == 0);
        refused(bad, cek, pt, sizeof(pt));

        free(spc);
        free(txt);
    }

    /* A member that should be there, and is not. */
    for (size_t i = 1; i < sizeof(names) / sizeof(*names); i++) {
        if (strcmp(names[i], "ciphertext") == 0)
            continue; /* dec() itself needs that one. */

        json_decref(bad);
        assert((bad = json_deep_copy(jwe)));
        assert(json_object_del(bad, names[i]) == 0);
        refused(bad, cek, pt, sizeof(pt));
    }
}

/* The "aad" member is authenticated as well. This is only run for the CBC
 * algorithms: AES-GCM does not handle the length of "aad" correctly, which
 * has a fix and a test of its own. */
static void
test_tamper_aad(const char *alg)
{
    json_auto_t *cek = make_cek(alg);
    json_auto_t *jwe = NULL;
    json_auto_t *bad = NULL;
    uint8_t pt[100];

    for (size_t i = 0; i < sizeof(pt); i++)
        pt[i] = random() & 0xff;

    assert((jwe = enc(alg, cek, pt, sizeof(pt), 0,
                      "additional data, longer than the header is")));
    assert(dec(jwe, cek, pt, sizeof(pt), 0));
    assert(dec_buf(jwe, cek, pt, sizeof(pt)));

    assert((bad = alter(jwe, "aad", 0)));
    refused(bad, cek, pt, sizeof(pt));

    json_decref(bad);
    assert((bad = alter(jwe, "aad", -1)));
    refused(bad, cek, pt, sizeof(pt));

    json_decref(bad);
    assert((bad = alter(jwe, "aad", 1)));
    refused(bad, cek, pt, sizeof(pt));

    json_decref(bad);
    assert((bad = json_deep_copy(jwe)));
    assert(json_object_del(bad, "aad") == 0);
    refused(bad, cek, pt, sizeof(pt));
}

/* A decryption that fails must give back everything that it allocated. */
static void
test_failed_dec_frees(const char *alg)
{
    assert(jose_set_alloc(counting_malloc, counting_realloc,
                          counting_free, counting_calloc) == 0);
    live = 0;

    {
        json_auto_t *cek = make_cek(alg);
        json_auto_t *jwe = NULL;
        json_auto_t *bad = NULL;
        uint8_t pt[5000] = {};

        assert((jwe = enc(alg, cek, pt, sizeof(pt), 0, NULL)));
        assert(live > 0);

        assert((bad = alter(jwe, "tag", 0)));
        refused(bad, cek, pt, sizeof(pt));

        json_decref(bad);
        assert((bad = alter(jwe, "ciphertext", -1)));
        refused(bad, cek, pt, sizeof(pt));
    }

    assert(live == 0);
    jose_reset_alloc();
}

/* However the plaintext is split between feeds on the way in, and the
 * ciphertext on the way back, the plaintext that comes out is the same. */
static void
test_split(const char *alg)
{
    static const size_t lens[] = {
        0, 1, 15, 16, 17, 47, 48, 49, 95, 96, 287, 288, 4095, 4096, 4097
    };
    static const size_t esteps[] = { 0, 1, 17, 4097, RANDOM };
    static const size_t dsteps[] = {
        0, 1, 3, 16, 17, 48, 4096, 4097, RANDOM
    };
    json_auto_t *cek = make_cek(alg);
    uint8_t pt[4097];

    for (size_t i = 0; i < sizeof(pt); i++)
        pt[i] = random() & 0xff;

    for (size_t l = 0; l < sizeof(lens) / sizeof(*lens); l++) {
        for (size_t e = 0; e < sizeof(esteps) / sizeof(*esteps); e++) {
            json_auto_t *jwe = NULL;

            assert((jwe = enc(alg, cek, pt, lens[l], esteps[e], NULL)));
            assert(dec_buf(jwe, cek, pt, lens[l]));

            for (size_t d = 0; d < sizeof(dsteps) / sizeof(*dsteps); d++)
                assert(dec(jwe, cek, pt, lens[l], dsteps[d]));
        }
    }
}

/* Payloads that take more than a few internal buffers. */
static void
test_large(const char *alg)
{
    static const size_t lens[] = { 65537, 300000 };
    json_auto_t *cek = make_cek(alg);

    for (size_t l = 0; l < sizeof(lens) / sizeof(*lens); l++) {
        json_auto_t *jwe = NULL;
        uint8_t *pt = NULL;

        assert((pt = malloc(lens[l])));
        for (size_t i = 0; i < lens[l]; i++)
            pt[i] = random() & 0xff;

        assert((jwe = enc(alg, cek, pt, lens[l], RANDOM, NULL)));
        assert(dec(jwe, cek, pt, lens[l], RANDOM));
        assert(dec_buf(jwe, cek, pt, lens[l]));

        free(pt);
    }
}

int
main(int argc, char *argv[])
{
    /* The same pieces on every run. */
    srandom(7516);

    for (size_t i = 0; i < NENCS; i++) {
        test_tamper(encs[i]);
        test_failed_dec_frees(encs[i]);
        test_split(encs[i]);
        test_large(encs[i]);

        if (strstr(encs[i], "CBC"))
            test_tamper_aad(encs[i]);
    }

    return EXIT_SUCCESS;
}
