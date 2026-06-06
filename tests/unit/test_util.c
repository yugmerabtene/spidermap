#include "spidermap/pool.h"
#include "spidermap/ring_buffer.h"
#include "spidermap/hash.h"
#include "spidermap/log.h"
#include "spidermap/string.h"
#include "spidermap/bloom_filter.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { \
    tests_run++; \
    printf("  %-50s", #name); \
    fflush(stdout); \
} while(0)

#define PASS() do { tests_passed++; printf("[PASS]\n"); } while(0)
#define FAIL(msg) do { printf("[FAIL] %s\n", msg); } while(0)

#define ASSERT_EQ(a, b) do { if ((a) != (b)) { FAIL("assertion failed"); return; } } while(0)
#define ASSERT_NE(a, b) do { if ((a) == (b)) { FAIL("assertion failed"); return; } } while(0)
#define ASSERT_TRUE(x)  do { if (!(x))       { FAIL("assertion failed"); return; } } while(0)
#define ASSERT_FALSE(x) do { if (x)          { FAIL("assertion failed"); return; } } while(0)
#define ASSERT_STR_EQ(a, b) do { if (strcmp((a),(b)) != 0) { FAIL("assertion failed"); return; } } while(0)
#define ASSERT_NULL(x)  do { if ((x) != NULL) { FAIL("assertion failed"); return; } } while(0)
#define ASSERT_NOT_NULL(x) do { if ((x) == NULL) { FAIL("assertion failed"); return; } } while(0)

/* ===== Pool tests ===== */

static void test_pool_init_destroy(void) {
    TEST(pool_init_destroy);
    sp_pool_t pool;
    ASSERT_EQ(sp_pool_init(&pool, 64, 4096), SP_OK);
    ASSERT_EQ(sp_pool_usage(&pool), 0u);
    sp_pool_destroy(&pool);
    PASS();
}

static void test_pool_alloc_free(void) {
    TEST(pool_alloc_free);
    sp_pool_t pool;
    ASSERT_EQ(sp_pool_init(&pool, 128, 4096), SP_OK);

    void *p1 = sp_pool_alloc(&pool);
    ASSERT_NOT_NULL(p1);
    ASSERT_EQ(sp_pool_usage(&pool), 1u);

    void *p2 = sp_pool_alloc(&pool);
    ASSERT_NOT_NULL(p2);
    ASSERT_TRUE(p1 != p2);
    ASSERT_EQ(sp_pool_usage(&pool), 2u);

    sp_pool_free(&pool, p1);
    ASSERT_EQ(sp_pool_usage(&pool), 1u);

    void *p3 = sp_pool_alloc(&pool);
    ASSERT_NOT_NULL(p3);
    ASSERT_EQ(p3, p1);
    ASSERT_EQ(sp_pool_usage(&pool), 2u);

    sp_pool_destroy(&pool);
    PASS();
}

static void test_pool_many_allocs(void) {
    TEST(pool_many_allocs);
    sp_pool_t pool;
    ASSERT_EQ(sp_pool_init(&pool, 32, 256), SP_OK);

    void *ptrs[256];
    for (int i = 0; i < 256; i++) {
        ptrs[i] = sp_pool_alloc(&pool);
        ASSERT_NOT_NULL(ptrs[i]);
    }
    ASSERT_EQ(sp_pool_usage(&pool), 256u);

    for (int i = 0; i < 256; i++)
        sp_pool_free(&pool, ptrs[i]);

    ASSERT_EQ(sp_pool_usage(&pool), 0u);
    sp_pool_destroy(&pool);
    PASS();
}

static void test_pool_invalid(void) {
    TEST(pool_invalid_args);
    ASSERT_NE(sp_pool_init(NULL, 64, 4096), SP_OK);
    sp_pool_t pool;
    ASSERT_NE(sp_pool_init(&pool, 0, 4096), SP_OK);
    ASSERT_NULL(sp_pool_alloc(NULL));
    sp_pool_free(NULL, NULL);
    PASS();
}

/* ===== Ring buffer tests ===== */

static void test_ring_init_destroy(void) {
    TEST(ring_init_destroy);
    sp_ring_buffer_t rb;
    ASSERT_EQ(sp_ring_init(&rb, 16), SP_OK);
    ASSERT_TRUE(sp_ring_empty(&rb));
    ASSERT_EQ(sp_ring_size(&rb), 0u);
    sp_ring_destroy(&rb);
    PASS();
}

static void test_ring_push_pop(void) {
    TEST(ring_push_pop);
    sp_ring_buffer_t rb;
    ASSERT_EQ(sp_ring_init(&rb, 8), SP_OK);

    int a = 1, b = 2, c = 3;
    ASSERT_EQ(sp_ring_push(&rb, &a), SP_OK);
    ASSERT_EQ(sp_ring_push(&rb, &b), SP_OK);
    ASSERT_EQ(sp_ring_push(&rb, &c), SP_OK);
    ASSERT_EQ(sp_ring_size(&rb), 3u);

    void *out;
    ASSERT_EQ(sp_ring_pop(&rb, &out), SP_OK);
    ASSERT_EQ(*(int *)out, 1);
    ASSERT_EQ(sp_ring_pop(&rb, &out), SP_OK);
    ASSERT_EQ(*(int *)out, 2);
    ASSERT_EQ(sp_ring_pop(&rb, &out), SP_OK);
    ASSERT_EQ(*(int *)out, 3);
    ASSERT_EQ(sp_ring_pop(&rb, &out), SP_ERR_AGAIN);
    ASSERT_TRUE(sp_ring_empty(&rb));

    sp_ring_destroy(&rb);
    PASS();
}

static void test_ring_overflow(void) {
    TEST(ring_overflow);
    sp_ring_buffer_t rb;
    ASSERT_EQ(sp_ring_init(&rb, 4), SP_OK);

    int vals[3];
    for (int i = 0; i < 3; i++) {
        vals[i] = i;
        ASSERT_EQ(sp_ring_push(&rb, &vals[i]), SP_OK);
    }
    ASSERT_EQ(sp_ring_push(&rb, &vals[0]), SP_ERR_OVERFLOW);

    sp_ring_destroy(&rb);
    PASS();
}

static void test_ring_power_of2(void) {
    TEST(ring_power_of2_sizing);
    sp_ring_buffer_t rb;
    ASSERT_EQ(sp_ring_init(&rb, 10), SP_OK);
    ASSERT_EQ(rb.capacity, 16u);
    ASSERT_EQ(rb.mask, 15u);
    sp_ring_destroy(&rb);
    PASS();
}

/* ===== Hash tests ===== */

static void test_hash_fnv1a(void) {
    TEST(hash_fnv1a);
    uint32_t h1 = sp_hash_fnv1a("hello", 5);
    uint32_t h2 = sp_hash_fnv1a("hello", 5);
    uint32_t h3 = sp_hash_fnv1a("world", 5);
    ASSERT_EQ(h1, h2);
    ASSERT_NE(h1, h3);
    ASSERT_NE(h1, 0u);
    PASS();
}

static void test_hash_murmur3(void) {
    TEST(hash_murmur3);
    uint32_t h1 = sp_hash_murmur3("test", 4, 0);
    uint32_t h2 = sp_hash_murmur3("test", 4, 0);
    uint32_t h3 = sp_hash_murmur3("test", 4, 1);
    ASSERT_EQ(h1, h2);
    ASSERT_NE(h1, h3);
    PASS();
}

static void test_hash_int(void) {
    TEST(hash_int);
    uint32_t h1 = sp_hash_int(0);
    uint32_t h2 = sp_hash_int(1);
    uint32_t h3 = sp_hash_int(0);
    ASSERT_EQ(h1, h3);
    ASSERT_NE(h1, h2);
    PASS();
}

static void test_hash_pair(void) {
    TEST(hash_pair);
    uint32_t h1 = sp_hash_pair(1, 2);
    uint32_t h2 = sp_hash_pair(2, 1);
    uint32_t h3 = sp_hash_pair(1, 2);
    ASSERT_EQ(h1, h3);
    ASSERT_NE(h1, h2);
    PASS();
}

static void test_hashtable(void) {
    TEST(hashtable_basic);
    sp_hash_table_t ht;
    ASSERT_EQ(sp_hashtable_init(&ht, 16), SP_OK);
    ASSERT_EQ(sp_hashtable_count(&ht), 0u);

    int v1 = 42, v2 = 99;
    ASSERT_EQ(sp_hashtable_set(&ht, "key1", 4, &v1), SP_OK);
    ASSERT_EQ(sp_hashtable_set(&ht, "key2", 4, &v2), SP_OK);
    ASSERT_EQ(sp_hashtable_count(&ht), 2u);

    ASSERT_EQ(*(int *)sp_hashtable_get(&ht, "key1", 4), 42);
    ASSERT_EQ(*(int *)sp_hashtable_get(&ht, "key2", 4), 99);
    ASSERT_NULL(sp_hashtable_get(&ht, "key3", 4));

    int v3 = 77;
    ASSERT_EQ(sp_hashtable_set(&ht, "key1", 4, &v3), SP_OK);
    ASSERT_EQ(*(int *)sp_hashtable_get(&ht, "key1", 4), 77);
    ASSERT_EQ(sp_hashtable_count(&ht), 2u);

    ASSERT_EQ(sp_hashtable_del(&ht, "key1", 4), SP_OK);
    ASSERT_NULL(sp_hashtable_get(&ht, "key1", 4));
    ASSERT_EQ(sp_hashtable_count(&ht), 1u);
    ASSERT_EQ(sp_hashtable_del(&ht, "nokey", 5), SP_ERR_NOTFOUND);

    sp_hashtable_destroy(&ht);
    PASS();
}

static void test_hashtable_many(void) {
    TEST(hashtable_many_entries);
    sp_hash_table_t ht;
    ASSERT_EQ(sp_hashtable_init(&ht, 4), SP_OK);

    char keys[100][16];
    int vals[100];
    for (int i = 0; i < 100; i++) {
        snprintf(keys[i], sizeof(keys[i]), "key_%d", i);
        vals[i] = i * 10;
        ASSERT_EQ(sp_hashtable_set(&ht, keys[i], strlen(keys[i]), &vals[i]), SP_OK);
    }
    ASSERT_EQ(sp_hashtable_count(&ht), 100u);

    for (int i = 0; i < 100; i++) {
        int *v = (int *)sp_hashtable_get(&ht, keys[i], strlen(keys[i]));
        ASSERT_NOT_NULL(v);
        ASSERT_EQ(*v, i * 10);
    }

    sp_hashtable_destroy(&ht);
    PASS();
}

/* ===== Log tests ===== */

static int log_cb_count = 0;
static int log_cb_last_level = -1;

static void test_log_callback(int level, const char *msg, void *ud) {
    (void)msg;
    (void)ud;
    log_cb_count++;
    log_cb_last_level = level;
}

static void test_log_basic(void) {
    TEST(log_basic);
    sp_logger_t log;
    ASSERT_EQ(sp_log_init(&log, SP_LOG_DEBUG), SP_OK);
    ASSERT_STR_EQ(sp_log_level_str(SP_LOG_ERROR), "ERROR");
    ASSERT_STR_EQ(sp_log_level_str(SP_LOG_WARN), "WARN");
    ASSERT_STR_EQ(sp_log_level_str(SP_LOG_INFO), "INFO");
    ASSERT_STR_EQ(sp_log_level_str(SP_LOG_DEBUG), "DEBUG");
    ASSERT_STR_EQ(sp_log_level_str(SP_LOG_TRACE), "TRACE");
    sp_log_set_color(&log, false);
    sp_log_set_file(&log, NULL);
    sp_log_msg(&log, SP_LOG_INFO, "test.c", 1, "hello %s", "world");
    sp_log_destroy(&log);
    PASS();
}

static void test_log_callback_test(void) {
    TEST(log_callback);
    sp_logger_t log;
    ASSERT_EQ(sp_log_init(&log, SP_LOG_DEBUG), SP_OK);
    sp_log_set_file(&log, NULL);
    log_cb_count = 0;
    sp_log_set_callback(&log, test_log_callback, NULL);

    sp_log_msg(&log, SP_LOG_INFO, "test.c", 1, "msg1");
    sp_log_msg(&log, SP_LOG_ERROR, "test.c", 2, "msg2");
    ASSERT_EQ(log_cb_count, 2);
    ASSERT_EQ(log_cb_last_level, SP_LOG_ERROR);

    sp_log_msg(&log, SP_LOG_TRACE, "test.c", 3, "filtered");
    ASSERT_EQ(log_cb_count, 2);

    sp_log_destroy(&log);
    PASS();
}

/* ===== String tests ===== */

static void test_strlcpy(void) {
    TEST(strlcpy);
    char buf[8];
    size_t r = sp_strlcpy(buf, "hello", sizeof(buf));
    ASSERT_EQ(r, 5u);
    ASSERT_STR_EQ(buf, "hello");

    r = sp_strlcpy(buf, "toolongstring", sizeof(buf));
    ASSERT_EQ(r, 13u);
    ASSERT_STR_EQ(buf, "toolong");
    PASS();
}

static void test_strlcat(void) {
    TEST(strlcat);
    char buf[12] = "hello";
    size_t r = sp_strlcat(buf, " world", sizeof(buf));
    ASSERT_EQ(r, 11u);
    ASSERT_STR_EQ(buf, "hello world");

    char buf2[8] = "hi";
    r = sp_strlcat(buf2, " world", sizeof(buf2));
    ASSERT_TRUE(r > 7u);
    ASSERT_EQ(strlen(buf2), 7u);
    PASS();
}

static void test_strdup_test(void) {
    TEST(strdup);
    char *s = sp_strdup("hello");
    ASSERT_NOT_NULL(s);
    ASSERT_STR_EQ(s, "hello");
    free(s);

    s = sp_strndup("hello world", 5);
    ASSERT_NOT_NULL(s);
    ASSERT_STR_EQ(s, "hello");
    free(s);
    PASS();
}

static void test_strbuf(void) {
    TEST(strbuf);
    sp_strbuf_t sb;
    ASSERT_EQ(sp_strbuf_init(&sb, 8), SP_OK);
    ASSERT_EQ(sb.len, 0u);

    ASSERT_EQ(sp_strbuf_append(&sb, "hello"), SP_OK);
    ASSERT_EQ(sb.len, 5u);
    ASSERT_STR_EQ(sb.data, "hello");

    ASSERT_EQ(sp_strbuf_append(&sb, " world"), SP_OK);
    ASSERT_STR_EQ(sb.data, "hello world");

    ASSERT_EQ(sp_strbuf_appendf(&sb, " %d", 42), SP_OK);
    ASSERT_STR_EQ(sb.data, "hello world 42");

    sp_strbuf_clear(&sb);
    ASSERT_EQ(sb.len, 0u);
    ASSERT_STR_EQ(sb.data, "");

    sp_strbuf_destroy(&sb);
    PASS();
}

static void test_strbuf_trim(void) {
    TEST(strbuf_trim);
    sp_strbuf_t sb;
    ASSERT_EQ(sp_strbuf_init(&sb, 32), SP_OK);
    sp_strbuf_append(&sb, "  hello  ");
    sp_strbuf_trim(&sb);
    ASSERT_STR_EQ(sb.data, "hello");
    sp_strbuf_destroy(&sb);
    PASS();
}

static void test_strbuf_case(void) {
    TEST(strbuf_case);
    sp_strbuf_t sb;
    ASSERT_EQ(sp_strbuf_init(&sb, 32), SP_OK);
    sp_strbuf_append(&sb, "Hello World");
    sp_strbuf_lower(&sb);
    ASSERT_STR_EQ(sb.data, "hello world");
    sp_strbuf_upper(&sb);
    ASSERT_STR_EQ(sb.data, "HELLO WORLD");
    sp_strbuf_destroy(&sb);
    PASS();
}

static void test_str_split(void) {
    TEST(str_split);
    size_t count = 0;
    char **parts = sp_str_split("a,b,c", ',', &count);
    ASSERT_NOT_NULL(parts);
    ASSERT_EQ(count, 3u);
    ASSERT_STR_EQ(parts[0], "a");
    ASSERT_STR_EQ(parts[1], "b");
    ASSERT_STR_EQ(parts[2], "c");
    sp_str_split_free(parts, count);

    parts = sp_str_split("single", ',', &count);
    ASSERT_EQ(count, 1u);
    ASSERT_STR_EQ(parts[0], "single");
    sp_str_split_free(parts, count);
    PASS();
}

static void test_str_join(void) {
    TEST(str_join);
    const char *parts[] = {"a", "b", "c"};
    char *result = sp_str_join(parts, 3, ", ");
    ASSERT_NOT_NULL(result);
    ASSERT_STR_EQ(result, "a, b, c");
    free(result);

    result = sp_str_join(parts, 0, "-");
    ASSERT_NOT_NULL(result);
    ASSERT_STR_EQ(result, "");
    free(result);
    PASS();
}

static void test_str_trim(void) {
    TEST(str_trim);
    char s1[] = "  hello  ";
    sp_str_trim(s1);
    ASSERT_STR_EQ(s1, "hello");

    char s2[] = "no_trim";
    sp_str_trim(s2);
    ASSERT_STR_EQ(s2, "no_trim");
    PASS();
}

static void test_str_case(void) {
    TEST(str_case);
    char s1[] = "Hello";
    sp_str_lower(s1);
    ASSERT_STR_EQ(s1, "hello");
    sp_str_upper(s1);
    ASSERT_STR_EQ(s1, "HELLO");
    PASS();
}

static void test_str_glob(void) {
    TEST(str_glob_match);
    ASSERT_TRUE(sp_str_glob_match("*.txt", "file.txt"));
    ASSERT_FALSE(sp_str_glob_match("*.txt", "file.csv"));
    ASSERT_TRUE(sp_str_glob_match("hello?", "hello1"));
    ASSERT_FALSE(sp_str_glob_match("hello?", "hello12"));
    ASSERT_TRUE(sp_str_glob_match("*", "anything"));
    ASSERT_TRUE(sp_str_glob_match("h?llo", "hello"));
    ASSERT_TRUE(sp_str_glob_match("exact", "exact"));
    ASSERT_FALSE(sp_str_glob_match("exact", "nope"));
    ASSERT_TRUE(sp_str_glob_match("*scan*", "port_scan_result"));
    PASS();
}

static void test_str_starts_ends(void) {
    TEST(str_starts_ends_with);
    ASSERT_TRUE(sp_str_starts_with("hello world", "hello"));
    ASSERT_FALSE(sp_str_starts_with("hello", "world"));
    ASSERT_TRUE(sp_str_ends_with("hello world", "world"));
    ASSERT_FALSE(sp_str_ends_with("hello", "world"));
    PASS();
}

/* ===== Bloom filter tests ===== */

static void test_bloom_init_destroy(void) {
    TEST(bloom_init_destroy);
    sp_bloom_filter_t bf;
    ASSERT_EQ(sp_bloom_init(&bf, 1000, 0.01), SP_OK);
    ASSERT_EQ(sp_bloom_count(&bf), 0u);
    sp_bloom_destroy(&bf);
    PASS();
}

static void test_bloom_add_check(void) {
    TEST(bloom_add_check);
    sp_bloom_filter_t bf;
    ASSERT_EQ(sp_bloom_init(&bf, 1000, 0.01), SP_OK);

    ASSERT_FALSE(sp_bloom_check(&bf, "hello", 5));
    sp_bloom_add(&bf, "hello", 5);
    ASSERT_TRUE(sp_bloom_check(&bf, "hello", 5));
    ASSERT_FALSE(sp_bloom_check(&bf, "world", 5));
    ASSERT_EQ(sp_bloom_count(&bf), 1u);

    sp_bloom_add(&bf, "world", 5);
    ASSERT_TRUE(sp_bloom_check(&bf, "world", 5));
    ASSERT_EQ(sp_bloom_count(&bf), 2u);

    sp_bloom_destroy(&bf);
    PASS();
}

static void test_bloom_no_false_negatives(void) {
    TEST(bloom_no_false_negatives);
    sp_bloom_filter_t bf;
    ASSERT_EQ(sp_bloom_init(&bf, 10000, 0.001), SP_OK);

    char buf[64];
    for (int i = 0; i < 1000; i++) {
        snprintf(buf, sizeof(buf), "item_%d", i);
        sp_bloom_add(&bf, buf, strlen(buf));
    }

    for (int i = 0; i < 1000; i++) {
        snprintf(buf, sizeof(buf), "item_%d", i);
        ASSERT_TRUE(sp_bloom_check(&bf, buf, strlen(buf)));
    }

    sp_bloom_destroy(&bf);
    PASS();
}

static void test_bloom_clear(void) {
    TEST(bloom_clear);
    sp_bloom_filter_t bf;
    ASSERT_EQ(sp_bloom_init(&bf, 100, 0.01), SP_OK);
    sp_bloom_add(&bf, "test", 4);
    ASSERT_TRUE(sp_bloom_check(&bf, "test", 4));
    sp_bloom_clear(&bf);
    ASSERT_FALSE(sp_bloom_check(&bf, "test", 4));
    ASSERT_EQ(sp_bloom_count(&bf), 0u);
    sp_bloom_destroy(&bf);
    PASS();
}

static void test_bloom_fp_rate(void) {
    TEST(bloom_fp_rate);
    sp_bloom_filter_t bf;
    ASSERT_EQ(sp_bloom_init(&bf, 1000, 0.01), SP_OK);
    double rate = sp_bloom_fp_rate(&bf);
    ASSERT_TRUE(rate >= 0.0);
    sp_bloom_destroy(&bf);
    PASS();
}

static void test_bloom_invalid(void) {
    TEST(bloom_invalid_args);
    ASSERT_NE(sp_bloom_init(NULL, 100, 0.01), SP_OK);
    sp_bloom_filter_t bf;
    ASSERT_NE(sp_bloom_init(&bf, 0, 0.01), SP_OK);
    ASSERT_NE(sp_bloom_init(&bf, 100, 0.0), SP_OK);
    ASSERT_NE(sp_bloom_init(&bf, 100, 1.0), SP_OK);
    PASS();
}

/* ===== Thread safety test for pool ===== */

typedef struct {
    sp_pool_t *pool;
    int iterations;
} thread_arg_t;

static void *pool_thread_fn(void *arg) {
    thread_arg_t *ta = (thread_arg_t *)arg;
    void *ptrs[64];
    for (int i = 0; i < ta->iterations; i++) {
        for (int j = 0; j < 64; j++) {
            ptrs[j] = sp_pool_alloc(ta->pool);
        }
        for (int j = 0; j < 64; j++) {
            sp_pool_free(ta->pool, ptrs[j]);
        }
    }
    return NULL;
}

static void test_pool_threadsafe(void) {
    TEST(pool_thread_safety);
    sp_pool_t pool;
    ASSERT_EQ(sp_pool_init(&pool, 64, 4096), SP_OK);

    pthread_t threads[4];
    thread_arg_t args[4];
    for (int i = 0; i < 4; i++) {
        args[i].pool = &pool;
        args[i].iterations = 100;
        pthread_create(&threads[i], NULL, pool_thread_fn, &args[i]);
    }
    for (int i = 0; i < 4; i++)
        pthread_join(threads[i], NULL);

    ASSERT_EQ(sp_pool_usage(&pool), 0u);
    sp_pool_destroy(&pool);
    PASS();
}

/* ===== Thread safety test for ring buffer ===== */

typedef struct {
    sp_ring_buffer_t *rb;
    int count;
} ring_thread_arg_t;

static void *ring_producer(void *arg) {
    ring_thread_arg_t *ra = (ring_thread_arg_t *)arg;
    static int items[4096];
    for (int i = 0; i < ra->count; i++) {
        items[i] = i;
        while (sp_ring_push(ra->rb, &items[i]) != SP_OK) {
            /* spin */
        }
    }
    return NULL;
}

static void *ring_consumer(void *arg) {
    ring_thread_arg_t *ra = (ring_thread_arg_t *)arg;
    void *item;
    for (int i = 0; i < ra->count; i++) {
        while (sp_ring_pop(ra->rb, &item) != SP_OK) {
            /* spin */
        }
    }
    return NULL;
}

static void test_ring_threadsafe(void) {
    TEST(ring_thread_safety);
    sp_ring_buffer_t rb;
    ASSERT_EQ(sp_ring_init(&rb, 256), SP_OK);

    int count = 4096;
    ring_thread_arg_t pa = { &rb, count };
    ring_thread_arg_t ca = { &rb, count };

    pthread_t prod, cons;
    pthread_create(&prod, NULL, ring_producer, &pa);
    pthread_create(&cons, NULL, ring_consumer, &ca);
    pthread_join(prod, NULL);
    pthread_join(cons, NULL);

    ASSERT_TRUE(sp_ring_empty(&rb));
    sp_ring_destroy(&rb);
    PASS();
}

/* ===== Main ===== */

int main(void) {
    printf("SpiderMap Utility Tests\n");
    printf("=======================\n\n");

    printf("[Pool]\n");
    test_pool_init_destroy();
    test_pool_alloc_free();
    test_pool_many_allocs();
    test_pool_invalid();
    test_pool_threadsafe();

    printf("\n[Ring Buffer]\n");
    test_ring_init_destroy();
    test_ring_push_pop();
    test_ring_overflow();
    test_ring_power_of2();
    test_ring_threadsafe();

    printf("\n[Hash]\n");
    test_hash_fnv1a();
    test_hash_murmur3();
    test_hash_int();
    test_hash_pair();
    test_hashtable();
    test_hashtable_many();

    printf("\n[Log]\n");
    test_log_basic();
    test_log_callback_test();

    printf("\n[String]\n");
    test_strlcpy();
    test_strlcat();
    test_strdup_test();
    test_strbuf();
    test_strbuf_trim();
    test_strbuf_case();
    test_str_split();
    test_str_join();
    test_str_trim();
    test_str_case();
    test_str_glob();
    test_str_starts_ends();

    printf("\n[Bloom Filter]\n");
    test_bloom_init_destroy();
    test_bloom_add_check();
    test_bloom_no_false_negatives();
    test_bloom_clear();
    test_bloom_fp_rate();
    test_bloom_invalid();

    printf("\n=======================\n");
    printf("Results: %d/%d passed\n", tests_passed, tests_run);

    return (tests_passed == tests_run) ? 0 : 1;
}
