/* vim: set tabstop=8 shiftwidth=4 softtabstop=4 expandtab smarttab colorcolumn=80: */
/*
 * Copyright 2017 Red Hat, Inc.
 *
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

/* jansson asks for its own allocations, so a refused store of the
 * protected header has to be provoked through its allocator. These
 * hooks pass every request through until the test arms one failure. */
static size_t jansson_fail_size;
static int jansson_fail;
static size_t jansson_last;
static int jansson_fail_nth;
static int jansson_seen;

static void *
jansson_malloc(size_t size)
{
    jansson_last = size;
    if (jansson_fail && size == jansson_fail_size) {
        jansson_seen++;
        if (jansson_seen == jansson_fail_nth) {
            jansson_fail = 0;
            return NULL;
        }
    }

    return malloc(size);
}

static void
jansson_free(void *ptr)
{
    free(ptr);
}

/* libjose seeds jansson from a constructor, so the allocator has to be
 * in place before that runs. */
static void __attribute__((constructor(101)))
jansson_alloc_setup(void)
{
    json_set_alloc_funcs(jansson_malloc, jansson_free);
}

#include "../lib/hooks.h" /* for MAX_COMPRESSED_SIZE */

static bool
dec_cmp(json_t *jwe, json_t *jwk, const char* expected_data, size_t expected_len)
{
    bool ret = false;
    char *pt = NULL;
    size_t ptl = 0;

    pt = jose_jwe_dec(NULL, jwe, NULL, jwk, &ptl);
    if (!pt)
        goto error;

    if (ptl != expected_len)
        goto error;

    if (strcmp(pt, expected_data) != 0)
        goto error;

    ret = true;

error:
    free(pt);
    return ret;
}

static bool
dec(json_t *jwe, json_t *jwk)
{
    return dec_cmp(jwe, jwk, "foo", 4);
}

struct zip_test_data_t {
    char* data;
    size_t datalen;
    bool expected;
};

static char*
make_data(size_t len)
{
    assert(len > 0);

    char *data = malloc(len);
    assert(data);

    for (size_t i = 0; i < len; i++) {
        data[i] = 'A' + (random() % 26);
    }
    data[len-1] = '\0';
    return data;
}

/* An algorithm is worked out from the key when the header names none.
 * A key whose "alg" or "kty" is there but is not a string says nothing
 * that can be used, and must not be given an algorithm. */
static void
test_enc_key_members(void)
{
    static const char *const names[] = { "alg", "kty" };

    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
        json_auto_t *jwk = json_pack("{s:s,s:i}", "kty", "oct", "bytes", 16);
        json_auto_t *good = json_object();
        json_auto_t *bad = json_object();

        assert(jwk);
        assert(jose_jwk_gen(NULL, jwk));
        assert(jose_jwe_enc(NULL, good, NULL, jwk, "foo", 4));

        assert(json_object_set_new(jwk, names[i], json_integer(5)) == 0);
        assert(!jose_jwe_enc(NULL, bad, NULL, jwk, "foo", 4));
    }
}

/* "p2c" is an iteration count, so it has to be positive. A value that is
 * not must be refused as it stands. Read as an int instead, a value below
 * INT_MIN turns into some positive count: 2^32 below the right one gives
 * the right one again, and a little below INT_MIN gives two billion. */
static void
test_dec_pbes2_p2c(void)
{
    json_int_t bad[] = {
        0, /* Set below: the right count, less 2^32. */
        0, -1, -32768, INT64_C(-4294967296), INT64_C(-2147483649)
    };
    json_auto_t *pwd = json_string("correct horse battery staple");
    json_auto_t *jwe = json_object();
    json_auto_t *prt = NULL;
    json_auto_t *cek = NULL;
    json_int_t p2c = 0;
    json_t *hdr = NULL;

    assert(pwd);
    assert(jwe);
    assert(jose_jwe_enc(NULL, jwe, NULL, pwd, "foo", 4));

    /* jose_jwe_enc() writes "p2c" to the protected header as well, and
     * that one is the one read. Leave only the unprotected one, which can
     * be changed freely: unwrapping the key authenticates no header. */
    assert((prt = jose_b64_dec_load(json_object_get(jwe, "protected"))));
    assert(json_object_del(prt, "p2c") == 0);
    assert(json_object_set_new(jwe, "protected", jose_b64_enc_dump(prt)) == 0);

    assert((hdr = json_object_get(jwe, "header")));
    assert(json_unpack(hdr, "{s:I}", "p2c", &p2c) == 0);
    assert(p2c > 0);

    assert((cek = jose_jwe_dec_jwk(NULL, jwe, NULL, pwd)));

    /* The premise of the test: this "p2c" is the one that counts. */
    assert(json_object_set_new(hdr, "p2c", json_integer(p2c + 1)) == 0);
    json_decref(cek);
    assert(!(cek = jose_jwe_dec_jwk(NULL, jwe, NULL, pwd)));

    bad[0] = p2c - INT64_C(4294967296);
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        json_auto_t *tmp = NULL;

        assert(json_object_set_new(hdr, "p2c", json_integer(bad[i])) == 0);
        assert(!(tmp = jose_jwe_dec_jwk(NULL, jwe, NULL, pwd)));
    }
}

/* Wrap the input in stored (uncompressed) DEFLATE blocks. This gives a
 * valid raw DEFLATE stream of a known size without depending on how well
 * the zlib in use happens to compress. */
static size_t
deflate_stored(const uint8_t *in, size_t len, uint8_t *out)
{
    size_t o = 0;

    do {
        size_t n = len > 0xffff ? 0xffff : len;

        out[o++] = len == n;            /* BFINAL; BTYPE = 00 (stored) */
        out[o++] = n & 0xff;            /* LEN */
        out[o++] = n >> 8;
        out[o++] = ~n & 0xff;           /* NLEN */
        out[o++] = (~n >> 8) & 0xff;
        memcpy(&out[o], in, n);

        o += n;
        in += n;
        len -= n;
    } while (len > 0);

    return o;
}

/* A "protected" header given as a JSON object, rather than as a base64url
 * string, still belongs to the JWE. Decryption must not release it. */
static void
test_dec_protected_object(void)
{
    static const char *const zip[] = { NULL, "DEF" };
    json_auto_t *cek = json_pack("{s:s}", "alg", "A128GCM");

    assert(cek);
    assert(jose_jwk_gen(NULL, cek));

    for (size_t i = 0; i < sizeof(zip) / sizeof(*zip); i++) {
        json_auto_t *jwe = NULL;
        json_t *prt = NULL;
        size_t ptl = 0;

        assert((jwe = json_pack("{s:{s:s,s:s},s:s,s:s,s:s}",
                                "protected", "alg", "dir", "enc", "A128GCM",
                                "iv", "AAAAAAAAAAAAAAAA",
                                "ciphertext", "AAAA",
                                "tag", "AAAAAAAAAAAAAAAAAAAAAA")));

        /* Hold a reference of our own, so that a stray release shows up
         * in the count instead of freeing the header under the JWE. */
        assert((prt = json_incref(json_object_get(jwe, "protected"))));
        if (zip[i])
            assert(json_object_set_new(prt, "zip", json_string(zip[i])) == 0);
        assert(prt->refcount == 2);

        /* This is not a decryptable JWE; only the references matter. */
        assert(!jose_jwe_dec_cek(NULL, jwe, cek, &ptl));
        assert(prt->refcount == 2);

        json_decref(prt);
    }
}

/* JSON allows a member name to be written with escapes: "zip" names
 * the member "zip". A header written that way selects compression like
 * any other, so it must be held to the same compressed size limit. */
static void
test_dec_escaped_zip_limit(void)
{
    static const char hdr[] =
        "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"z\\u0069p\":\"DEF\"}";
    /* Incompressible, so that the ciphertext stays over the limit even if
     * the encryption below compresses it once more. */
    const size_t ptl = MAX_COMPRESSED_SIZE;
    const jose_hook_alg_t *alg = NULL;
    json_auto_t *cek = json_pack("{s:s}", "alg", "A128GCM");
    json_auto_t *jwe = NULL;
    jose_io_auto_t *e = NULL;
    jose_io_auto_t *o = NULL;
    const char *b64 = NULL;
    uint8_t *pt = NULL;
    uint8_t *zp = NULL;
    void *ct = NULL;
    size_t b64l = 0;
    size_t outl = 0;
    size_t ctl = 0;
    size_t zpl = 0;

    assert(cek);
    assert(jose_jwk_gen(NULL, cek));

    assert((pt = malloc(ptl)));
    for (size_t i = 0; i < ptl; i++)
        pt[i] = random() & 0xff;

    assert((zp = malloc(ptl + (ptl / 0xffff + 1) * 5)));
    zpl = deflate_stored(pt, ptl, zp);

    /* Encrypt the compressed payload under the escaped header. This uses
     * the algorithm hook directly, because jose_jwe_enc() would rewrite
     * the header and with it the escape. */
    assert((jwe = json_pack("{s:o}", "protected",
                            jose_b64_enc(hdr, strlen(hdr)))));
    assert((alg = jose_hook_alg_find(JOSE_HOOK_ALG_KIND_ENCR, "A128GCM")));
    assert((o = jose_io_malloc(NULL, &ct, &ctl)));
    assert((e = alg->encr.enc(alg, NULL, jwe, cek, o)));
    assert(e->feed(e, zp, zpl));
    assert(e->done(e));
    assert(json_object_set_new(jwe, "ciphertext", jose_b64_enc(ct, ctl)) == 0);

    /* The premise of the test: the ciphertext is over the limit. */
    assert(json_unpack(jwe, "{s:s%}", "ciphertext", &b64, &b64l) == 0);
    assert(b64l > MAX_COMPRESSED_SIZE);

    assert(!jose_jwe_dec_cek(NULL, jwe, cek, &outl));

    free(zp);
    free(pt);
}

/* Encrypt with "zip", feeding the plaintext in pieces of the given size
 * (0 for all of it at once). However the input is split, the result must
 * have been compressed and must decrypt to the same plaintext. */
static void
test_enc_zip_feeds(const char *enc, size_t step)
{
    const size_t len = 10000;
    json_auto_t *jwk = json_pack("{s:s}", "alg", "A128KW");
    json_auto_t *jwe = NULL;
    jose_io_auto_t *i = NULL;
    jose_io_auto_t *o = NULL;
    char *data = make_data(len);
    void *ct = NULL;
    char *pt = NULL;
    size_t ctl = 0;
    size_t ptl = 0;

    assert(jwk);
    assert(jose_jwk_gen(NULL, jwk));
    assert((jwe = json_pack("{s:{s:s,s:s}}", "protected",
                            "enc", enc, "zip", "DEF")));

    assert((o = jose_io_malloc(NULL, &ct, &ctl)));
    assert((i = jose_jwe_enc_io(NULL, jwe, NULL, jwk, o)));

    for (size_t off = 0, n = 0; off < len; off += n) {
        n = step > 0 && step < len - off ? step : len - off;
        assert(i->feed(i, &data[off], n));
        assert(i->feed(i, data, 0)); /* An empty feed changes nothing. */
    }

    assert(i->done(i));
    /* Holds because make_data() emits 26-symbol data, which DEFLATE
     * compresses well below 100%. See make_data() before changing
     * it to true-random. */
    assert(ctl < len);
    assert(json_object_set_new(jwe, "ciphertext", jose_b64_enc(ct, ctl)) == 0);

    assert((pt = jose_jwe_dec(NULL, jwe, NULL, jwk, &ptl)));
    assert(ptl == len);
    assert(memcmp(pt, data, len) == 0);

    free(pt);
    free(data);
}

/* Encrypt with "zip":"DEF", giving the plaintext in a single call. */
static json_t *
enc_zip(const json_t *cek, const void *pt, size_t ptl)
{
    json_t *jwe = NULL;

    assert((jwe = json_pack("{s:{s:s,s:s,s:s}}", "protected",
                            "alg", "dir", "enc", "A128GCM", "zip", "DEF")));
    assert(jose_jwe_enc_cek(NULL, jwe, cek, pt, ptl));
    return jwe;
}

/* Decrypt through the streaming interface, giving it the ciphertext step
 * characters at a time. True if that yields the expected plaintext. */
static bool
dec_io_cmp(const json_t *jwe, const json_t *cek, size_t step,
           const void *exp, size_t expl)
{
    jose_io_auto_t *o = NULL;
    jose_io_auto_t *d = NULL;
    jose_io_auto_t *b = NULL;
    const char *ct = NULL;
    void *pt = NULL;
    size_t ctl = 0;
    size_t ptl = 0;

    assert(json_unpack((json_t *) jwe, "{s:s%}", "ciphertext", &ct, &ctl) == 0);
    assert((o = jose_io_malloc(NULL, &pt, &ptl)));
    assert((d = jose_jwe_dec_cek_io(NULL, jwe, cek, o)));
    assert((b = jose_b64_dec_io(d)));

    for (size_t i = 0; i < ctl; i += step) {
        if (!b->feed(b, &ct[i], ctl - i < step ? ctl - i : step))
            return false;
    }

    if (!b->done(b))
        return false;

    /* The plaintext is released together with the io that holds it. */
    return ptl == expl && memcmp(pt, exp, expl) == 0;
}

/* jose_jwe_dec_cek() refuses a compressed JWE whose ciphertext is over
 * the limit. Decryption through the streaming interface has to hold the
 * same JWE to the same limit, however the ciphertext is fed to it. */
static void
test_dec_io_zip_limit(void)
{
    static const size_t steps[] = { 1, 7, 4096 };
    /* Incompressible, so that it is over the limit once compressed. */
    const size_t ptl = 2 * MAX_COMPRESSED_SIZE;
    json_auto_t *cek = json_pack("{s:s}", "alg", "A128GCM");
    json_auto_t *small = NULL;
    json_auto_t *large = NULL;
    uint8_t *pt = NULL;
    size_t outl = 0;

    assert(cek);
    assert(jose_jwk_gen(NULL, cek));

    assert((pt = malloc(ptl)));
    for (size_t i = 0; i < ptl; i++)
        pt[i] = random() & 0xff;

    assert((small = enc_zip(cek, pt, 1000)));
    assert((large = enc_zip(cek, pt, ptl)));

    for (size_t i = 0; i < sizeof(steps) / sizeof(*steps); i++) {
        assert(dec_io_cmp(small, cek, steps[i], pt, 1000));
        assert(!dec_io_cmp(large, cek, steps[i], pt, ptl));
    }

    assert(!jose_jwe_dec_cek(NULL, large, cek, &outl));

    free(pt);
}

/* A compressed JWE can inflate to about a thousand times its size, so a
 * ciphertext well within its limit says little about the plaintext.
 * Decryption has to limit what it inflates as well. */
static void
test_dec_zip_inflated_limit(void)
{
    const size_t ptl = MAX_DECOMPRESSED_SIZE + 1;
    json_auto_t *cek = json_pack("{s:s}", "alg", "A128GCM");
    json_auto_t *fits = NULL;
    json_auto_t *over = NULL;
    uint8_t *pt = calloc(1, ptl);
    void *out = NULL;
    size_t outl = 0;

    assert(pt);
    assert(cek);
    assert(jose_jwk_gen(NULL, cek));

    assert((fits = enc_zip(cek, pt, ptl - 1)));
    assert((over = enc_zip(cek, pt, ptl)));

    assert((out = jose_jwe_dec_cek(NULL, fits, cek, &outl)));
    assert(outl == ptl - 1);
    assert(memcmp(out, pt, outl) == 0);
    free(out);
    assert(dec_io_cmp(fits, cek, 4096, pt, ptl - 1));

    assert(!jose_jwe_dec_cek(NULL, over, cek, &outl));
    assert(!dec_io_cmp(over, cek, 4096, pt, ptl));

    free(pt);
}

/* An empty plaintext is a plaintext like any other. Decrypting it has to
 * succeed, and to say so by returning something other than NULL. */
static void
test_dec_empty(void)
{
    static const char *const encs[] = { "A128GCM", "A128CBC-HS256" };

    for (size_t i = 0; i < sizeof(encs) / sizeof(*encs); i++) {
        json_auto_t *jwk = json_pack("{s:s}", "alg", "A128KW");
        json_auto_t *jwe = NULL;
        size_t ptl = 12345;
        char *pt = NULL;

        assert(jwk);
        assert(jose_jwk_gen(NULL, jwk));
        assert((jwe = json_pack("{s:{s:s}}", "protected", "enc", encs[i])));
        assert(jose_jwe_enc(NULL, jwe, NULL, jwk, "", 0));

        assert((pt = jose_jwe_dec(NULL, jwe, NULL, jwk, &ptl)));
        assert(ptl == 0);
        free(pt);

        /* It is still authenticated. */
        assert(json_object_set_new(jwe, "tag",
                                   json_string("AAAAAAAAAAAAAAAAAAAAAA")) == 0);
        assert(!jose_jwe_dec(NULL, jwe, NULL, jwk, &ptl));
    }
}

/* jansson releases the header even when storing it fails. Encryption
 * must not release it a second time. The store fails when the
 * allocation that inserts the "protected" key is refused. */
static void
test_enc_protected_store_fails(void)
{
    json_auto_t *probe = NULL;
    json_auto_t *cek = NULL;
    jose_io_auto_t *out = NULL;
    json_t *jwe = NULL;
    jose_io_t *enc = NULL;
    void *buf = NULL;
    size_t len = 0;
    size_t pair = 0;
    int nth = 0;
    bool stored = true;

    probe = json_object();
    assert(probe);
    assert(json_object_set_new(probe, "protected", json_object()) == 0);
    pair = jansson_last;
    assert(pair > 0);

    json_decref(probe);
    probe = json_object();
    assert(probe);
    jansson_fail_size = pair;
    jansson_fail_nth = 1;
    jansson_seen = 0;
    jansson_fail = 1;
    assert(json_object_set_new(probe, "protected", json_object()) < 0);
    assert(jansson_fail == 0);

    cek = json_pack("{s:s}", "alg", "A128GCM");
    assert(cek);
    assert(jose_jwk_gen(NULL, cek));

    out = jose_io_malloc(NULL, &buf, &len);
    assert(out);

    /* Leave "protected" out, so storing the header has to insert it.
     * That insert is not the first allocation of this size, so refuse
     * each one in turn until the store fails and the key stays absent. */
    for (nth = 1; nth <= 8 && stored; nth++) {
        json_decref(jwe);
        jwe = json_pack("{s:{s:s}}", "unprotected", "enc", "A128GCM");
        assert(jwe);

        jansson_fail_nth = nth;
        jansson_seen = 0;
        jansson_fail = 1;
        enc = jose_jwe_enc_cek_io(NULL, jwe, cek, out);
        stored = json_object_get(jwe, "protected") != NULL;
        if (enc) {
            jose_io_decref(enc);
            enc = NULL;
        }
    }

    assert(!stored);
    assert(!enc);
    assert(jansson_fail == 0);
    assert(json_is_object(jwe));
    json_decref(jwe);
}

int
main(int argc, char *argv[])
{
    json_auto_t *jwke = json_pack("{s:s}", "alg", "ECDH-ES+A128KW");
    json_auto_t *jwkr = json_pack("{s:s}", "alg", "RSA1_5");
    json_auto_t *jwko = json_pack("{s:s}", "alg", "A128KW");
    json_auto_t *jwkz = json_pack("{s:s, s:i}", "kty", "oct", "bytes", 16);
    json_auto_t *set0 = json_pack("{s:[O,O]}", "keys", jwke, jwko);
    json_auto_t *set1 = json_pack("{s:[O,O]}", "keys", jwkr, jwko);
    json_auto_t *set2 = json_pack("{s:[O,O]}", "keys", jwke, jwkr);
    json_auto_t *jwe = NULL;

    assert(jose_jwk_gen(NULL, jwke));
    assert(jose_jwk_gen(NULL, jwkr));
    assert(jose_jwk_gen(NULL, jwko));
    assert(jose_jwk_gen(NULL, jwkz));

    json_decref(jwe);
    assert((jwe = json_object()));
    assert(jose_jwe_enc(NULL, jwe, NULL, jwke, "foo", 4));
    assert(dec(jwe, jwke));
    assert(!dec(jwe, jwkr));
    assert(!dec(jwe, jwko));
    assert(dec(jwe, set0));
    assert(!dec(jwe, set1));
    assert(dec(jwe, set2));

    json_decref(jwe);
    assert((jwe = json_object()));
    assert(jose_jwe_enc(NULL, jwe, NULL, jwkr, "foo", 4));
    assert(!dec(jwe, jwke));
    assert(dec(jwe, jwkr));
    assert(!dec(jwe, jwko));
    assert(!dec(jwe, set0));
    assert(dec(jwe, set1));
    assert(dec(jwe, set2));

    json_decref(jwe);
    assert((jwe = json_object()));
    assert(jose_jwe_enc(NULL, jwe, NULL, jwko, "foo", 4));
    assert(!dec(jwe, jwke));
    assert(!dec(jwe, jwkr));
    assert(dec(jwe, jwko));
    assert(dec(jwe, set0));
    assert(dec(jwe, set1));
    assert(!dec(jwe, set2));

    json_decref(jwe);
    assert((jwe = json_object()));
    assert(jose_jwe_enc(NULL, jwe, NULL, set0, "foo", 4));
    assert(dec(jwe, jwke));
    assert(!dec(jwe, jwkr));
    assert(dec(jwe, jwko));
    assert(dec(jwe, set0));
    assert(dec(jwe, set1));
    assert(dec(jwe, set2));


    json_decref(jwe);
    assert((jwe = json_pack("{s:{s:s,s:s,s:s,s:s}}", "protected", "alg", "A128KW", "enc", "A128GCM", "typ", "JWE", "zip", "DEF")));
    assert(jose_jwe_enc(NULL, jwe, NULL, jwkz, "foo", 4));
    assert(dec(jwe, jwkz));
    assert(!dec(jwe, jwkr));
    assert(!dec(jwe, jwko));
    assert(!dec(jwe, set0));
    assert(!dec(jwe, set1));
    assert(!dec(jwe, set2));

    /* Some tests with "zip": "DEF" */
    struct zip_test_data_t zip[] = {
        {
            .data =  make_data(5),
            .datalen = 5,
            .expected = true,
        },
        {
            .data =  make_data(50),
            .datalen = 50,
            .expected = true,
        },
        {
            .data =  make_data(1000),
            .datalen = 1000,
            .expected = true,
        },
        {
            .data =  make_data(10000000),
            .datalen = 10000000,
            .expected = false, /* compressed len will be ~8000000+
                                * (i.e. > MAX_COMPRESSED_SIZE)
                                */
        },
        {
            .data =  make_data(50000),
            .datalen = 50000,
            .expected = true
        },
        {

            .data = NULL
        }
    };

    for (size_t i = 0; zip[i].data != NULL; i++) {
        json_decref(jwe);
        assert((jwe = json_pack("{s:{s:s,s:s,s:s,s:s}}", "protected", "alg", "A128KW", "enc", "A128GCM", "typ", "JWE", "zip", "DEF")));
        assert(jose_jwe_enc(NULL, jwe, NULL, jwkz, zip[i].data, zip[i].datalen));

        /* Now let's get the ciphertext compressed len. */
        char *ct = NULL;
        size_t ctl = 0;
        assert(json_unpack(jwe, "{s:s%}", "ciphertext", &ct, &ctl) != -1);
        /* And check our expectation is correct. */
        assert(zip[i].expected == (ctl < MAX_COMPRESSED_SIZE));

        assert(dec_cmp(jwe, jwkz, zip[i].data, zip[i].datalen) == zip[i].expected);
        free(zip[i].data);
        zip[i].data = NULL;
    }

    test_enc_key_members();
    test_dec_pbes2_p2c();
    test_dec_protected_object();
    test_dec_escaped_zip_limit();
    static const char *const encs[] = { "A128GCM", "A128CBC-HS256" };
    static const size_t steps[] = { 0, 1, 7, 4096 };

    for (size_t i = 0; i < sizeof(encs) / sizeof(*encs); i++) {
        for (size_t j = 0; j < sizeof(steps) / sizeof(*steps); j++)
            test_enc_zip_feeds(encs[i], steps[j]);
    }

    test_dec_io_zip_limit();
    test_dec_zip_inflated_limit();
    test_dec_empty();
    test_enc_protected_store_fails();

    return EXIT_SUCCESS;
}
