/* vim: set tabstop=8 shiftwidth=4 softtabstop=4 expandtab smarttab colorcolumn=80: */
/*
 * Copyright 2025 Red Hat, Inc.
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
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>

static struct {
    size_t malloc_calls;
    size_t realloc_calls;
    size_t free_calls;
    size_t total_allocated;
    size_t total_freed;
    size_t live;
    int fail_malloc;
    int fail_realloc;
} alloc_stats = {0};

static void*
test_malloc(size_t size)
{
    alloc_stats.malloc_calls++;
    
    if (alloc_stats.fail_malloc)
        return NULL;
    
    void *ptr = malloc(size);
    if (ptr) {
        alloc_stats.total_allocated += size;
        alloc_stats.live++;
    }
    return ptr;
}

static void*
test_realloc(void *ptr, size_t size)
{
    alloc_stats.realloc_calls++;
    
    if (alloc_stats.fail_realloc)
        return NULL;
    
    void *out = realloc(ptr, size);
    /* Counts a realloc-as-malloc. A realloc that moves a block swaps
     * old for new and leaves the live count unchanged, and a failure
     * with a non-NULL ptr leaves it unchanged too. */
    if (out && !ptr)
        alloc_stats.live++;
    return out;
}

static void
test_free(void *ptr)
{
    alloc_stats.free_calls++;
    
    if (ptr) {
        alloc_stats.live--;
        free(ptr);
    }
}

static void*
test_calloc(size_t nmemb, size_t size)
{
    alloc_stats.malloc_calls++; // calloc is effectively malloc + zero
    
    if (alloc_stats.fail_malloc)
        return NULL;
    
    void *ptr = calloc(nmemb, size);
    if (ptr) {
        alloc_stats.total_allocated += nmemb * size;
        alloc_stats.live++;
    }
    return ptr;
}

static void
reset_alloc_stats(void)
{
    memset(&alloc_stats, 0, sizeof(alloc_stats));
}

static void
test_allocator_set_get(void)
{
    // Store original allocators
    jose_malloc_t orig_malloc;
    jose_realloc_t orig_realloc;
    jose_free_t orig_free;
    jose_calloc_t orig_calloc;
    jose_get_alloc(&orig_malloc, &orig_realloc, &orig_free, &orig_calloc);
    
    // Set our test allocators
    int ret = jose_set_alloc(test_malloc, test_realloc, test_free, test_calloc);
    assert(ret == 0);
    
    // Verify they were set correctly
    jose_malloc_t curr_malloc;
    jose_realloc_t curr_realloc;
    jose_free_t curr_free;
    jose_calloc_t curr_calloc;
    jose_get_alloc(&curr_malloc, &curr_realloc, &curr_free, &curr_calloc);
    assert(curr_malloc == test_malloc);
    assert(curr_realloc == test_realloc);
    assert(curr_free == test_free);
    assert(curr_calloc == test_calloc);
    
    // Reset to originals
    ret = jose_set_alloc(orig_malloc, orig_realloc, orig_free, orig_calloc);
    assert(ret == 0);
    
    // Verify reset worked
    jose_get_alloc(&curr_malloc, &curr_realloc, &curr_free, &curr_calloc);
    assert(curr_malloc == orig_malloc);
    assert(curr_realloc == orig_realloc);
    assert(curr_free == orig_free);
    assert(curr_calloc == orig_calloc);
}

static void
test_allocator_io_operations(void)
{
    jose_cfg_auto_t *cfg = jose_cfg();
    assert(cfg != NULL);
    
    int ret = jose_set_alloc(test_malloc, test_realloc, test_free, test_calloc);
    assert(ret == 0);
    
    reset_alloc_stats();
    
    void *buf = NULL;
    size_t len = 0;
    
    jose_io_t *io = jose_io_malloc(cfg, &buf, &len);
    assert(io != NULL);
    assert(alloc_stats.malloc_calls > 0);
    
    const char *test_data = "Hello, world! This is test data for the custom allocator.";
    size_t data_len = strlen(test_data);
    
    /* The buffer is allocated on the first feed. */
    size_t malloc_calls = alloc_stats.malloc_calls;
    assert(io->feed(io, test_data, data_len));
    assert(alloc_stats.malloc_calls > malloc_calls);
    
    assert(io->done(io));
    
    assert(buf != NULL);
    assert(len == data_len);
    assert(memcmp(buf, test_data, data_len) == 0);
    
    size_t initial_free_calls = alloc_stats.free_calls;
    jose_io_decref(io);
    assert(alloc_stats.free_calls > initial_free_calls);
                
    printf("Allocator IO operations - malloc calls: %zu, realloc calls: %zu, free calls: %zu\n",
           alloc_stats.malloc_calls, alloc_stats.realloc_calls, alloc_stats.free_calls);
}

static void
test_io_feed_overflow(void)
{
    jose_reset_alloc();
    
    void *buf = NULL;
    size_t len = 0;
    
    jose_io_t *io = jose_io_malloc(NULL, &buf, &len);
    assert(io != NULL);
    
    const char *test_data = "overflow guard";
    assert(io->feed(io, test_data, strlen(test_data)));
    assert(len == strlen(test_data));
    
    /* A feed whose length would overflow the accumulated buffer size
     * must be refused before any reallocation is attempted, leaving
     * the buffer and its length untouched. */
    assert(!io->feed(io, test_data, SIZE_MAX - 10));
    assert(len == strlen(test_data));
    assert(memcmp(buf, test_data, len) == 0);
    
    jose_io_decref(io);
    
    printf("IO feed overflow guard - rejected a length of SIZE_MAX - 10\n");
}

static void
test_allocator_failures(void)
{
    jose_cfg_auto_t *cfg = jose_cfg();
    assert(cfg != NULL);
    
    int ret = jose_set_alloc(test_malloc, test_realloc, test_free, test_calloc);
    assert(ret == 0);
    
    reset_alloc_stats();
    
    alloc_stats.fail_malloc = 1;
    
    void *buf = NULL;
    size_t len = 0;
    
    jose_io_t *io = jose_io_malloc(cfg, &buf, &len);
    assert(io == NULL);
    assert(alloc_stats.malloc_calls > 0);
    
    alloc_stats.fail_malloc = 0;
    
    reset_alloc_stats();
    
    printf("Allocator failure tests - malloc calls: %zu, realloc calls: %zu, free calls: %zu\n",
           alloc_stats.malloc_calls, alloc_stats.realloc_calls, alloc_stats.free_calls);
}

static void
test_multiple_configs(void)
{
    jose_cfg_auto_t *cfg1 = jose_cfg();
    jose_cfg_auto_t *cfg2 = jose_cfg();
    assert(cfg1 != NULL);
    assert(cfg2 != NULL);
    
    int ret1 = jose_set_alloc(test_malloc, test_realloc, test_free, test_calloc);
    assert(ret1 == 0);
    
    reset_alloc_stats();
    
    jose_malloc_t malloc_func1 = NULL, malloc_func2 = NULL;
    jose_get_alloc(&malloc_func1, NULL, NULL, NULL);
    jose_get_alloc(&malloc_func2, NULL, NULL, NULL);
    
    assert(malloc_func1 == test_malloc);
    assert(malloc_func2 == test_malloc);
    
    reset_alloc_stats();
    
    void *buf1 = NULL;
    size_t len1 = 0;
    jose_io_t *io1 = jose_io_malloc(cfg1, &buf1, &len1);
    assert(io1 != NULL);
    
    size_t custom_malloc_calls = alloc_stats.malloc_calls;
    assert(custom_malloc_calls > 0);
    
    void *buf2 = NULL;
    size_t len2 = 0;
    jose_io_t *io2 = jose_io_malloc(cfg2, &buf2, &len2);
    assert(io2 != NULL);
    
    assert(alloc_stats.malloc_calls > custom_malloc_calls);
    
    jose_io_decref(io1);
    jose_io_decref(io2);
    
    printf("Multiple configurations - malloc calls: %zu, realloc calls: %zu, free calls: %zu\n",
           alloc_stats.malloc_calls, alloc_stats.realloc_calls, alloc_stats.free_calls);
}

static void
test_null_config(void)
{
    jose_reset_alloc();
    
    void *buf = NULL;
    size_t len = 0;
    
    reset_alloc_stats();
    
    jose_io_t *io = jose_io_malloc(NULL, &buf, &len);
    assert(io != NULL);
    
    assert(alloc_stats.malloc_calls == 0);
    assert(alloc_stats.realloc_calls == 0);
    assert(alloc_stats.free_calls == 0);
    
    const char *test_data = "Test data";
    assert(io->feed(io, test_data, strlen(test_data)));
    assert(io->done(io));
    
    assert(alloc_stats.malloc_calls == 0);
    assert(alloc_stats.realloc_calls == 0);
    assert(alloc_stats.free_calls == 0);
    
    assert(buf != NULL);
    assert(len == strlen(test_data));
    assert(memcmp(buf, test_data, len) == 0);
    
    jose_io_decref(io);
    
    printf("NULL config - malloc calls: %zu, realloc calls: %zu, free calls: %zu\n",
           alloc_stats.malloc_calls, alloc_stats.realloc_calls, alloc_stats.free_calls);
}

static void
test_allocator_with_jws(void)
{
    jose_cfg_auto_t *cfg = jose_cfg();
    assert(cfg != NULL);
    
    int ret = jose_set_alloc(test_malloc, test_realloc, test_free, test_calloc);
    assert(ret == 0);
    
    reset_alloc_stats();
    
    json_auto_t *jwk = json_pack("{s:s}", "alg", "HS256");
    assert(jwk != NULL);
    assert(jose_jwk_gen(cfg, jwk));
    
    json_auto_t *jws = json_pack("{s:s}", "payload", "test payload");
    assert(jws != NULL);
    assert(jose_jws_sig(cfg, jws, NULL, jwk));
    
    assert(jose_jws_ver(cfg, jws, NULL, jwk, false));
    
    printf("  JWS operations - malloc calls: %zu, realloc calls: %zu, free calls: %zu\n",
           alloc_stats.malloc_calls, alloc_stats.realloc_calls, alloc_stats.free_calls);
    
    printf("JWS operations - malloc calls: %zu, realloc calls: %zu, free calls: %zu\n",
           alloc_stats.malloc_calls, alloc_stats.realloc_calls, alloc_stats.free_calls);
}

static void
test_global_allocators_with_b64(void)
{
    jose_cfg_auto_t *cfg = jose_cfg();
    assert(cfg != NULL);
    
    int ret = jose_set_alloc(test_malloc, test_realloc, test_free, test_calloc);
    assert(ret == 0);
    
    reset_alloc_stats();
    
    json_auto_t *test_json = json_pack("{s:s,s:i}", "message", "Hello, World!", "value", 42);
    assert(test_json != NULL);
    
    json_auto_t *encoded = jose_b64_enc_dump(test_json);
    assert(encoded != NULL);
    
    json_auto_t *decoded = jose_b64_dec_load(encoded);
    assert(decoded != NULL);
    
    const char *message = NULL;
    int value = 0;
    assert(json_unpack(decoded, "{s:s,s:i}", "message", &message, "value", &value) == 0);
    assert(strcmp(message, "Hello, World!") == 0);
    assert(value == 42);
    
    assert(alloc_stats.malloc_calls > 0);
    assert(alloc_stats.free_calls > 0);
    
    printf("  B64 operations - malloc calls: %zu, realloc calls: %zu, free calls: %zu\n",
           alloc_stats.malloc_calls, alloc_stats.realloc_calls, alloc_stats.free_calls);
    
}

/* Encrypting in several feeds must hand back every block it allocated
 * once the chain is released, with and without compression. */
static void
test_jwe_enc_releases_memory(bool zip)
{
    int ret = jose_set_alloc(test_malloc, test_realloc, test_free, test_calloc);
    assert(ret == 0);

    reset_alloc_stats();

    {
        json_auto_t *jwk = json_pack("{s:s}", "alg", "A128KW");
        json_auto_t *jwe = json_object();
        jose_io_auto_t *i = NULL;
        jose_io_auto_t *o = NULL;
        void *ct = NULL;
        size_t ctl = 0;

        assert(jwk && jwe);
        assert(jose_jwk_gen(NULL, jwk));
        if (zip)
            assert(json_object_set_new(jwe, "protected",
                                       json_pack("{s:s}", "zip", "DEF")) == 0);

        assert((o = jose_io_malloc(NULL, &ct, &ctl)));
        assert((i = jose_jwe_enc_io(NULL, jwe, NULL, jwk, o)));

        for (size_t j = 0; j < 64; j++)
            assert(i->feed(i, "x", 1));

        assert(i->done(i));
        assert(ctl > 0);
        assert(alloc_stats.live > 0);
    }

    assert(alloc_stats.live == 0);

    jose_reset_alloc();
}

/* A second set of allocators, which remembers the size of every block so
 * that the free hook can look at what is being given back. */
#define TRACKED 32

static struct {
    void *ptr;
    size_t size;
} tracked[TRACKED];

static size_t tracked_dirty;

static void *
tracking_malloc(size_t size)
{
    void *ptr = malloc(size);

    if (!ptr)
        return NULL;

    for (size_t i = 0; i < TRACKED; i++) {
        if (!tracked[i].ptr) {
            tracked[i].ptr = ptr;
            tracked[i].size = size;
            return ptr;
        }
    }

    free(ptr);
    assert(!"tracking table full");
    return NULL;
}

static void *
tracking_calloc(size_t nmemb, size_t size)
{
    void *ptr = NULL;

    assert(nmemb == 0 || size <= SIZE_MAX / nmemb);
    ptr = tracking_malloc(nmemb * size);

    if (ptr)
        memset(ptr, 0, nmemb * size);

    return ptr;
}

static void *
tracking_realloc(void *ptr, size_t size)
{
    /* A realloc that moves a block frees the old one unseen. */
    assert(!"realloc called");
    return NULL;
}

static void
tracking_free(void *ptr)
{
    if (!ptr)
        return;

    for (size_t i = 0; i < TRACKED; i++) {
        const uint8_t *b = ptr;

        if (tracked[i].ptr != ptr)
            continue;

        for (size_t j = 0; j < tracked[i].size; j++) {
            if (b[j] != 0) {
                tracked_dirty++;
                break;
            }
        }

        tracked[i].ptr = NULL;
        free(ptr);
        return;
    }

    assert(!"freed a block that was not allocated");
}

/* The buffer of jose_io_malloc() tends to hold plaintext. Every block it
 * gives back must be wiped first: the ones it outgrows as well as the
 * last one. */
static void
test_io_malloc_wipes(void)
{
    uint8_t data[1000];
    void *buf = NULL;
    size_t len = 0;
    jose_io_t *io = NULL;

    memset(data, 0xa5, sizeof(data));
    memset(tracked, 0, sizeof(tracked));
    tracked_dirty = 0;

    assert(jose_set_alloc(tracking_malloc, tracking_realloc,
                          tracking_free, tracking_calloc) == 0);

    io = jose_io_malloc(NULL, &buf, &len);
    assert(io);

    for (size_t off = 0, n = 0; off < sizeof(data); off += n) {
        n = sizeof(data) - off < 7 ? sizeof(data) - off : 7;
        assert(io->feed(io, &data[off], n));
        assert(len == off + n);
        assert(memcmp(buf, data, len) == 0);
    }

    assert(io->done(io));
    jose_io_decref(io);

    assert(buf == NULL);
    assert(len == 0);
    assert(tracked_dirty == 0);
    for (size_t i = 0; i < TRACKED; i++)
        assert(!tracked[i].ptr);

    jose_reset_alloc();
}

/* The buffer pointer and the length are outputs: what they held before is
 * not built upon. A buffer that the caller takes is left alone, and what
 * is fed after that goes into a new one. */
static void
test_io_malloc_state(void)
{
    char junk[] = "junk";
    void *buf = junk;
    size_t len = 12345;
    void *taken = NULL;
    jose_io_t *io = NULL;

    jose_reset_alloc();

    io = jose_io_malloc(NULL, &buf, &len);
    assert(io);
    assert(buf == NULL);
    assert(len == 0);

    assert(io->feed(io, "abc", 3));
    assert(len == 3);
    assert(memcmp(buf, "abc", 3) == 0);

    taken = jose_io_malloc_steal(&buf);
    assert(taken);
    assert(buf == NULL);

    assert(io->feed(io, "de", 2));
    assert(buf != NULL);
    assert(buf != taken);
    assert(len == 2);
    assert(memcmp(buf, "de", 2) == 0);

    jose_io_decref(io);
    assert(buf == NULL);
    assert(len == 0);

    assert(memcmp(taken, "abc", 3) == 0);
    jose_free(taken);
}

/* A feed that cannot get the memory it needs fails, and leaves what has
 * been collected up to then as it was, so that a later feed can still
 * add to it. */
static void
test_io_malloc_grow_fails(void)
{
    void *buf = NULL;
    void *was = NULL;
    size_t len = 0;
    jose_io_t *io = NULL;

    assert(jose_set_alloc(test_malloc, test_realloc,
                          test_free, test_calloc) == 0);
    reset_alloc_stats();

    io = jose_io_malloc(NULL, &buf, &len);
    assert(io);

    /* The first buffer cannot be had. */
    alloc_stats.fail_malloc = 1;
    alloc_stats.fail_realloc = 1;
    assert(!io->feed(io, "abc", 3));
    assert(buf == NULL);
    assert(len == 0);

    alloc_stats.fail_malloc = 0;
    alloc_stats.fail_realloc = 0;
    assert(io->feed(io, "abc", 3));
    assert(len == 3);
    assert(memcmp(buf, "abc", 3) == 0);
    was = buf;

    /* The buffer is full, and a larger one cannot be had. */
    alloc_stats.fail_malloc = 1;
    alloc_stats.fail_realloc = 1;
    assert(!io->feed(io, "defgh", 5));
    assert(buf == was);
    assert(len == 3);
    assert(memcmp(buf, "abc", 3) == 0);

    alloc_stats.fail_malloc = 0;
    alloc_stats.fail_realloc = 0;
    assert(io->feed(io, "defgh", 5));
    assert(len == 8);
    assert(memcmp(buf, "abcdefgh", 8) == 0);

    assert(io->done(io));
    jose_io_decref(io);
    assert(buf == NULL);
    assert(len == 0);

    jose_reset_alloc();
}

/* A zero-length feed is not an error, and needs no buffer. */
static void
test_io_file_zero_feed(void)
{
    FILE *file = NULL;
    jose_io_t *io = NULL;

    jose_reset_alloc();

    /* tmpfile() needs a writable temporary directory, which a sandboxed
     * run of the suite may not have. Skip, saying so, rather than abort
     * the whole suite at the assert. */
    file = tmpfile();
    if (!file) {
        fprintf(stderr, "SKIP %s: tmpfile(): %s\n", __func__, strerror(errno));
        return;
    }

    io = jose_io_file(NULL, file);
    assert(io);

    /* The return value alone cannot say whether fwrite() was handed the
     * NULL buffer: glibc takes one with a zero length in its stride,
     * and ASan, UBSan and _FORTIFY_SOURCE stay quiet about it too. What
     * it does pin is that a zero-length feed succeeds. So the stream
     * state is checked as well: no error, nothing written. */
    assert(io->feed(io, NULL, 0));
    assert(!ferror(file));
    assert(ftell(file) == 0);

    /* And the stream still takes a feed afterwards. */
    assert(io->feed(io, "x", 1));
    assert(!ferror(file));
    assert(ftell(file) == 1);

    assert(io->done(io));

    jose_io_decref(io);
    fclose(file);
}

int
main(int argc, char *argv[])
{
    
    test_allocator_set_get();
    test_allocator_io_operations();
    test_io_feed_overflow();
    test_allocator_failures();
    test_multiple_configs();
    test_null_config();
    test_allocator_with_jws();
    test_global_allocators_with_b64();
    test_jwe_enc_releases_memory(false);
    test_jwe_enc_releases_memory(true);
    test_io_malloc_wipes();
    test_io_malloc_state();
    test_io_malloc_grow_fails();
    test_io_file_zero_feed();
    
    return EXIT_SUCCESS;
}
