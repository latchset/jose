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

#include "../lib/hooks.h"
#include <jose/jose.h>
#include <assert.h>
#include <string.h>

/* When no algorithm is named, each one is asked in turn whether it suits
 * the key. These are the answers: to a key that names the algorithm, to
 * one that is described by its type, and to keys whose members are not
 * what they should be. */

static const jose_hook_alg_kind_t kinds[] = {
    JOSE_HOOK_ALG_KIND_SIGN, JOSE_HOOK_ALG_KIND_WRAP, JOSE_HOOK_ALG_KIND_ENCR
};

#define NKINDS (sizeof(kinds) / sizeof(*kinds))

/* The question, for whichever kind of algorithm it is put to. */
static const char *
pick(const jose_hook_alg_t *a, const json_t *jwk)
{
    switch (a->kind) {
    case JOSE_HOOK_ALG_KIND_SIGN: return a->sign.sug(a, NULL, jwk);
    case JOSE_HOOK_ALG_KIND_WRAP: return a->wrap.alg(a, NULL, jwk);
    case JOSE_HOOK_ALG_KIND_ENCR: return a->encr.sug(a, NULL, jwk);
    default: return NULL;
    }
}

static bool
asked(const jose_hook_alg_t *a)
{
    for (size_t i = 0; i < NKINDS; i++) {
        if (a->kind == kinds[i])
            return true;
    }

    return false;
}

/* How many algorithms of each kind take the key. */
static void
count(const json_t *jwk, size_t n[NKINDS])
{
    memset(n, 0, sizeof(*n) * NKINDS);

    for (const jose_hook_alg_t *a = jose_hook_alg_list(); a; a = a->next) {
        for (size_t i = 0; i < NKINDS; i++) {
            if (a->kind == kinds[i] && pick(a, jwk))
                n[i]++;
        }
    }
}

int
main(int argc, char *argv[])
{
    static const uint8_t key[32] = { 1, 2, 3 };
    json_auto_t *oct = NULL;
    json_auto_t *ecc = NULL;
    json_auto_t *num = json_integer(5);
    json_auto_t *arr = json_array();
    size_t n[NKINDS] = {};
    size_t algs = 0;

    for (const jose_hook_alg_t *a = jose_hook_alg_list(); a; a = a->next) {
        json_auto_t *named = json_pack("{s:s}", "alg", a->name);
        json_auto_t *nalg = json_pack("{s:i}", "alg", 5);
        json_auto_t *nkty = json_pack("{s:i}", "kty", 5);
        json_auto_t *both = json_pack("{s:s,s:b}", "alg", a->name, "kty", 1);
        const char *name = NULL;

        if (!asked(a))
            continue;

        fprintf(stderr, "alg: %s\n", a->name);
        algs++;

        assert(named);
        assert(nalg);
        assert(nkty);
        assert(both);

        /* A key that names an algorithm is taken by that algorithm. "dir"
         * is the exception: what its key names is the content encryption. */
        name = pick(a, named);
        if (strcmp(a->name, "dir") == 0) {
            assert(!name);
        } else {
            assert(name);
            assert(strcmp(name, a->name) == 0);
        }

        /* A member that is there but is not a string says nothing that
         * can be used, even next to one that is in order. */
        assert(!pick(a, nalg));
        assert(!pick(a, nkty));
        assert(!pick(a, both));

        /* Nor does a key that is no object at all. */
        assert(!pick(a, num));
        assert(!pick(a, arr));
    }

    assert(algs > 0);

    /* A symmetric key with no "alg" is taken on its type and its size. */
    assert((oct = json_pack("{s:s,s:o}", "kty", "oct",
                            "k", jose_b64_enc(key, sizeof(key)))));
    count(oct, n);
    for (size_t i = 0; i < NKINDS; i++)
        assert(n[i] > 0);

    assert(json_object_set_new(oct, "kty", json_string("other")) == 0);
    count(oct, n);
    for (size_t i = 0; i < NKINDS; i++)
        assert(n[i] == 0);

    /* An EC key is taken on its type and its curve, for signing and for
     * key agreement, and not if the curve is not a string. */
    assert((ecc = json_pack("{s:s,s:s}", "kty", "EC", "crv", "P-256")));
    count(ecc, n);
    assert(n[0] > 0);
    assert(n[1] > 0);

    assert(json_object_set_new(ecc, "crv", json_integer(256)) == 0);
    count(ecc, n);
    for (size_t i = 0; i < NKINDS; i++)
        assert(n[i] == 0);

    return EXIT_SUCCESS;
}
