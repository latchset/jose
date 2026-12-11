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
#include <string.h>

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
    assert(ctl < len);
    assert(json_object_set_new(jwe, "ciphertext", jose_b64_enc(ct, ctl)) == 0);

    assert((pt = jose_jwe_dec(NULL, jwe, NULL, jwk, &ptl)));
    assert(ptl == len);
    assert(memcmp(pt, data, len) == 0);

    free(pt);
    free(data);
}

/* The header that applies is put together from the protected header,
 * the shared unprotected header and the header of the recipient.
 * Decryption has to find "enc" and "alg" wherever they were put, through
 * each of the ways into it. */
static void
test_dec_header_places(void)
{
    static const char *const places[] = { "protected", "unprotected" };
    json_auto_t *jwk = json_pack("{s:s}", "alg", "A128KW");

    assert(jwk);
    assert(jose_jwk_gen(NULL, jwk));

    for (size_t i = 0; i < sizeof(places) / sizeof(*places); i++) {
        json_auto_t *jwe = NULL;
        json_auto_t *cek = NULL;
        jose_io_auto_t *o = NULL;
        jose_io_auto_t *d = NULL;
        jose_io_auto_t *b = NULL;
        const char *ct = NULL;
        void *buf = NULL;
        char *pt = NULL;
        size_t ctl = 0;
        size_t len = 0;
        size_t ptl = 0;

        assert((jwe = json_pack("{s:{s:s}}", places[i], "enc", "A128GCM")));
        assert(jose_jwe_enc(NULL, jwe, NULL, jwk, "foo", 4));
        assert(json_object_get(jwe, places[i]));

        assert(dec(jwe, jwk));

        assert((cek = jose_jwe_dec_jwk(NULL, jwe, NULL, jwk)));
        assert((pt = jose_jwe_dec_cek(NULL, jwe, cek, &ptl)));
        assert(ptl == 4);
        assert(memcmp(pt, "foo", 4) == 0);
        free(pt);

        assert(json_unpack(jwe, "{s:s%}", "ciphertext", &ct, &ctl) == 0);
        assert((o = jose_io_malloc(NULL, &buf, &len)));
        assert((d = jose_jwe_dec_io(NULL, jwe, NULL, jwk, o)));
        assert((b = jose_b64_dec_io(d)));
        assert(b->feed(b, ct, ctl));
        assert(b->done(b));
        assert(len == 4);
        assert(memcmp(buf, "foo", 4) == 0);
    }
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

    test_dec_header_places();
    test_dec_protected_object();
    test_dec_escaped_zip_limit();

    static const char *const encs[] = { "A128GCM", "A128CBC-HS256" };
    static const size_t steps[] = { 0, 1, 7, 4096 };

    for (size_t i = 0; i < sizeof(encs) / sizeof(*encs); i++) {
        for (size_t j = 0; j < sizeof(steps) / sizeof(*steps); j++)
            test_enc_zip_feeds(encs[i], steps[j]);
    }

    test_dec_empty();

    return EXIT_SUCCESS;
}
