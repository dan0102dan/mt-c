#include "greatest.h"
#include <string.h>
#include "magitrickle/lookup.h"

TEST copied_keys_survive_growth_and_duplicate_insertion(void) {
    mt_lookup_t map = {0};
    size_t value = 99;
    ASSERT_FALSE(mt_lookup_get(&map, "missing", 7, &value));
    ASSERT_EQ((size_t)99, value);
    for (uint32_t key = 0; key < 50000; key++) {
        bool inserted = false;
        ASSERT_EQ(MT_OK, mt_lookup_put(&map, &key, sizeof(key), key, &inserted));
        ASSERT(inserted);
    }
    ASSERT_EQ((size_t)50000, map.len);
    for (uint32_t key = 0; key < 50000; key++) {
        bool inserted = true;
        ASSERT(mt_lookup_get(&map, &key, sizeof(key), &value));
        ASSERT_EQ((size_t)key, value);
        ASSERT_EQ(MT_OK, mt_lookup_put(&map, &key, sizeof(key), 99999, &inserted));
        ASSERT_FALSE(inserted);
        ASSERT(mt_lookup_get(&map, &key, sizeof(key), &value));
        ASSERT_EQ((size_t)key, value);
    }
    ASSERT_EQ((size_t)50000, map.len);
    mt_lookup_clear(&map);
    ASSERT(map.entries == NULL);
    ASSERT_EQ((size_t)0, map.cap);
    ASSERT_EQ((size_t)0, map.len);
    mt_lookup_clear(&map);
    PASS();
}

TEST binary_empty_keys_and_reuse(void) {
    mt_lookup_t map = {0};
    unsigned char key[] = {'a', 0, 'b'};
    const unsigned char original[] = {'a', 0, 'b'};
    size_t value;
    ASSERT_EQ(MT_OK, mt_lookup_put(&map, key, sizeof(key), 17, NULL));
    memset(key, 0xff, sizeof(key));
    ASSERT(mt_lookup_get(&map, original, sizeof(original), &value));
    ASSERT_EQ((size_t)17, value);
    ASSERT_FALSE(mt_lookup_get(&map, key, sizeof(key), NULL));
    ASSERT_EQ(MT_OK, mt_lookup_put(&map, NULL, 0, 42, NULL));
    ASSERT(mt_lookup_get(&map, NULL, 0, &value));
    ASSERT_EQ((size_t)42, value);
    mt_lookup_clear(&map);
    ASSERT_FALSE(mt_lookup_get(&map, NULL, 0, NULL));
    ASSERT_EQ(MT_OK, mt_lookup_put(&map, original, sizeof(original), 23, NULL));
    ASSERT(mt_lookup_get(&map, original, sizeof(original), &value));
    ASSERT_EQ((size_t)23, value);
    mt_lookup_clear(&map);
    PASS();
}

TEST mixed_key_lengths_survive_reserve_and_rehash(void) {
    mt_lookup_t map = {0};
    ASSERT_EQ(MT_OK, mt_lookup_reserve(&map, 0));
    ASSERT_EQ((size_t)0, map.cap);
    ASSERT_EQ(MT_OK, mt_lookup_reserve(&map, 200));
    size_t capacity = map.cap;
    unsigned char key[20];
    for (size_t i = 0; i < 2000; i++) {
        size_t len = 4 + i % 17;
        memset(key, 0x5a, sizeof(key));
        key[1] = (unsigned char)i;
        key[2] = (unsigned char)(i >> 8);
        ASSERT_EQ(MT_OK, mt_lookup_put(&map, key, len, i, NULL));
        if (i < 200) { ASSERT_EQ(capacity, map.cap); }
    }
    ASSERT(map.cap > capacity);
    ASSERT_EQ(MT_OK, mt_lookup_reserve(&map, 10000));
    ASSERT_EQ(MT_ERR_NOMEM, mt_lookup_reserve(&map, SIZE_MAX));
    for (size_t i = 0; i < 2000; i++) {
        size_t len = 4 + i % 17, value;
        key[1] = (unsigned char)i;
        key[2] = (unsigned char)(i >> 8);
        ASSERT(mt_lookup_get(&map, key, len, &value));
        ASSERT_EQ(i, value);
        ASSERT_FALSE(mt_lookup_get(&map, key, len - 1, NULL));
    }
    mt_lookup_clear(&map);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(copied_keys_survive_growth_and_duplicate_insertion);
    RUN_TEST(binary_empty_keys_and_reuse);
    RUN_TEST(mixed_key_lengths_survive_reserve_and_rehash);
    GREATEST_MAIN_END();
}
