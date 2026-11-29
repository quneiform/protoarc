/*
 * core/E5.1.1, E5.A5 (f): a PLAIN_HASH tree from strict C11, under ABI 2.
 *
 * It loads a dehydrated PLAIN_HASH tree into its own chunk store, then:
 *   1. writes a TreeDesc naming PROTOARC_REDACTION_PLAIN_HASH, sees an unknown mode refused,
 *      and sees a view of the same root through a NONE descriptor refused (the root block's
 *      magic names its mode),
 *   2. reads a scalar, a string's length, an element of a list collection, the hashes of a
 *      child message and of the collection, and finds a hidden field (a stub) has no value,
 *   3. sets a scalar and a string in a draft, forks the PLAIN_HASH tree, and reads the new
 *      values back from a view of the new root.
 *
 * Compiled with -std=c11 -Wall -Wextra -Werror -pedantic. Includes no header but the C
 * library and protoarc_c.h.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protoarc_c.h"

enum {
  F_NUMBER = 1, /* uint64 123456789 */
  F_TEXT = 2,   /* string "inline string" */
  F_CHILD = 4,  /* a child message */
  F_LIST = 6,   /* 40 int64, element i is 3 * i: a collection */
  F_HIDDEN = 9  /* a stub of an int64 */
};

/* The order of the 32-byte hashes the Rust side passes in expected_hashes. */
enum { H_CHILD = 0, H_LIST_ROOT = 1, H_COUNT = 2 };

#define MAX_BLOCKS 512

typedef struct Block {
  uint8_t hash[32];
  uint8_t* ptr;
  size_t len;
} Block;

typedef struct Store {
  Block blocks[MAX_BLOCKS];
  size_t count;
} Store;

typedef struct Arena {
  unsigned calls;
  uint8_t* last;
} Arena;

static Store g_store;

static Block* find_block(Store* s, const uint8_t hash[32]) {
  size_t i;
  for (i = 0; i < s->count; i++) {
    if (memcmp(s->blocks[i].hash, hash, 32) == 0) {
      return &s->blocks[i];
    }
  }
  return NULL;
}

static ProtoarcSlice store_read(void* ctx, const uint8_t hash[32]) {
  ProtoarcSlice out = {NULL, 0};
  Block* b = find_block((Store*)ctx, hash);
  if (b != NULL) {
    out.ptr = b->ptr;
    out.len = b->len;
  }
  return out;
}

static int32_t store_put(void* ctx, const uint8_t hash[32], const uint8_t* ptr, size_t len) {
  Store* s = (Store*)ctx;
  Block* b;
  if (find_block(s, hash) != NULL) {
    return 0;
  }
  if (s->count == MAX_BLOCKS) {
    return 1;
  }
  b = &s->blocks[s->count];
  b->ptr = (uint8_t*)malloc(len == 0 ? 1 : len);
  if (b->ptr == NULL) {
    return 2;
  }
  memcpy(b->hash, hash, 32);
  memcpy(b->ptr, ptr, len);
  b->len = len;
  s->count++;
  return 0;
}

static uint8_t* arena_alloc(void* ctx, size_t len) {
  Arena* a = (Arena*)ctx;
  a->calls++;
  a->last = (uint8_t*)malloc(len);
  return a->last;
}

static void free_store(Store* s) {
  size_t i;
  for (i = 0; i < s->count; i++) {
    free(s->blocks[i].ptr);
  }
  s->count = 0;
}

/* Loads blocks laid out as repeated [32-byte hash][u64 little-endian length][bytes]. */
static int load_store(Store* s, const uint8_t* buf, size_t len) {
  size_t off = 0;
  memset(s, 0, sizeof(*s));
  while (off < len) {
    uint64_t blen = 0;
    int k;
    if (len - off < 40) {
      return 0;
    }
    for (k = 7; k >= 0; k--) {
      blen = (blen << 8) | buf[off + 32 + (size_t)k];
    }
    if (len - off - 40 < blen) {
      return 0;
    }
    if (store_put(s, buf + off, buf + off + 40, (size_t)blen) != 0) {
      return 0;
    }
    off += 40 + (size_t)blen;
  }
  return 1;
}

static ProtoarcPath path_of(const ProtoarcPathStep* steps, size_t len) {
  ProtoarcPath p;
  p.steps = steps;
  p.len = len;
  return p;
}

#define CHECK(cond, ...)                                    \
  do {                                                      \
    if (!(cond)) {                                          \
      snprintf(report, report_cap, __VA_ARGS__);            \
      rc = __LINE__;                                        \
      goto done;                                            \
    }                                                       \
  } while (0)

#define CHECK_STATUS(call, want)                                                       \
  do {                                                                                 \
    int32_t st_ = (call);                                                              \
    CHECK(st_ == (want), "%s returned %s, expected %s", #call, protoarc_status_name(st_), \
          protoarc_status_name(want));                                                 \
  } while (0)

#define CHECK_OK(call) CHECK_STATUS(call, PROTOARC_OK)

int protoarc_plain_hash_run(const uint8_t* blocks,
                            size_t blocks_len,
                            const uint8_t root[32],
                            const uint8_t* expected_hashes,
                            size_t expected_hashes_len,
                            uint8_t new_root_out[32],
                            char* report,
                            size_t report_cap);

int protoarc_plain_hash_run(const uint8_t* blocks,
                            size_t blocks_len,
                            const uint8_t root[32],
                            const uint8_t* expected_hashes,
                            size_t expected_hashes_len,
                            uint8_t new_root_out[32],
                            char* report,
                            size_t report_cap) {
  int rc = 0;
  uint8_t desc[PROTOARC_DESC_MAX_LEN];
  uint8_t none_desc[PROTOARC_DESC_MAX_LEN];
  size_t desc_len = 0;
  size_t none_desc_len = 0;
  ProtoarcChunkReader reader;
  ProtoarcChunkStore store;
  ProtoarcAllocator allocator;
  Arena arena = {0u, NULL};
  ProtoarcView* view = NULL;
  ProtoarcView* view2 = NULL;
  ProtoarcDraft* draft = NULL;
  ProtoarcSlice diff = {NULL, 0};
  ProtoarcValue got;
  uint8_t hash[32];
  size_t n = 0;
  const ProtoarcPathStep s_number = protoarc_step_field(F_NUMBER);
  const ProtoarcPathStep s_text = protoarc_step_field(F_TEXT);
  const ProtoarcPathStep s_child = protoarc_step_field(F_CHILD);
  const ProtoarcPathStep s_list = protoarc_step_field(F_LIST);
  const ProtoarcPathStep s_list_20 = protoarc_step_index(F_LIST, 20u);
  const ProtoarcPathStep s_hidden = protoarc_step_field(F_HIDDEN);

  report[0] = '\0';
  CHECK(protoarc_abi_version() == 2u && PROTOARC_C_ABI_VERSION == 2u, "not ABI 2");
  CHECK(expected_hashes_len == (size_t)H_COUNT * 32u, "expected %u hashes", (unsigned)H_COUNT);
  CHECK(load_store(&g_store, blocks, blocks_len), "fixture blocks did not load");

  /* 1. The descriptor names the mode. */
  CHECK(PROTOARC_REDACTION_NONE == 0u && PROTOARC_REDACTION_PLAIN_HASH == 1u, "mode values");
  CHECK_STATUS(protoarc_desc_encode(PROTOARC_ALGORITHM_SHA256, 7u, 8u, 64u, 4u,
                                    PROTOARC_LIST_THRESHOLD, PROTOARC_LIST_CHUNK_SIZE, desc,
                                    sizeof desc, &desc_len),
               PROTOARC_ERR_INVALID_ARG);
  CHECK_OK(protoarc_desc_encode(PROTOARC_ALGORITHM_SHA256, PROTOARC_REDACTION_PLAIN_HASH, 8u,
                                64u, 4u, PROTOARC_LIST_THRESHOLD, PROTOARC_LIST_CHUNK_SIZE, desc,
                                sizeof desc, &desc_len));
  CHECK(desc_len >= 8u && memcmp(desc, "PATD\x02\x01\x01", 7) == 0,
        "descriptor does not name SHA-256 and PLAIN_HASH");
  CHECK_OK(protoarc_desc_encode(PROTOARC_ALGORITHM_SHA256, PROTOARC_REDACTION_NONE, 8u, 64u,
                                4u, PROTOARC_LIST_THRESHOLD, PROTOARC_LIST_CHUNK_SIZE, none_desc,
                                sizeof none_desc, &none_desc_len));

  reader.ctx = &g_store;
  reader.read_chunk = store_read;
  CHECK_STATUS(protoarc_view_open(&reader, root, none_desc, none_desc_len, &view),
               PROTOARC_ERR_BAD_DESC);
  CHECK(view == NULL, "a refused view was handed out");
  CHECK_OK(protoarc_view_open(&reader, root, desc, desc_len, &view));

  /* 2. Reads. */
  CHECK_OK(protoarc_view_get_scalar(view, path_of(&s_number, 1), &got));
  CHECK(got.kind == PROTOARC_VALUE_UINT64 && got.u == 123456789u, "f1 is not uint64 123456789");
  CHECK_OK(protoarc_view_get_len(view, path_of(&s_text, 1), &n));
  CHECK(n == 13u, "f2 has length %zu", n);
  CHECK_OK(protoarc_view_get_len(view, path_of(&s_list, 1), &n));
  CHECK(n == 40u, "f6 has %zu elements", n);
  CHECK_OK(protoarc_view_get_scalar(view, path_of(&s_list_20, 1), &got));
  CHECK(got.kind == PROTOARC_VALUE_INT64 && got.i == 60, "f6[20] is not int64 60");
  CHECK_OK(protoarc_view_get_hash(view, path_of(&s_child, 1), hash));
  CHECK(memcmp(hash, expected_hashes + 32u * H_CHILD, 32) == 0,
        "get_hash of f4 is not the child message's hash");
  CHECK_OK(protoarc_view_get_hash(view, path_of(&s_list, 1), hash));
  CHECK(memcmp(hash, expected_hashes + 32u * H_LIST_ROOT, 32) == 0,
        "get_hash of f6 is not its collection root");
  /* A hidden field is a stub: it has no value to read. */
  CHECK_STATUS(protoarc_view_get_scalar(view, path_of(&s_hidden, 1), &got),
               PROTOARC_ERR_WRONG_KIND);

  /* 3. Edit, fork, read back. */
  CHECK_OK(protoarc_draft_new(view, &draft));
  CHECK_OK(protoarc_draft_set_uint64(draft, path_of(&s_number, 1), 7u));
  CHECK_OK(protoarc_draft_set_string(draft, path_of(&s_text, 1), "edited", 6u));
  allocator.ctx = &arena;
  allocator.alloc = arena_alloc;
  CHECK_OK(protoarc_draft_finish_diff(draft, &allocator, &diff));
  protoarc_draft_free(draft);
  draft = NULL;

  store.ctx = &g_store;
  store.read_chunk = store_read;
  store.put_chunk = store_put;
  store.desc_ptr = desc;
  store.desc_len = desc_len;
  CHECK_OK(protoarc_fork(&store, root, diff, new_root_out));
  CHECK_OK(protoarc_view_open(&reader, new_root_out, desc, desc_len, &view2));
  CHECK_OK(protoarc_view_get_scalar(view2, path_of(&s_number, 1), &got));
  CHECK(got.u == 7u, "f1 after fork is %llu", (unsigned long long)got.u);
  CHECK_OK(protoarc_view_get_len(view2, path_of(&s_text, 1), &n));
  CHECK(n == 6u, "f2 after fork has length %zu", n);
  CHECK_OK(protoarc_view_get_scalar(view2, path_of(&s_list_20, 1), &got));
  CHECK(got.i == 60, "f6[20] after fork is %lld", (long long)got.i);

  snprintf(report, report_cap, "ok: %zu blocks", g_store.count);

done:
  protoarc_draft_free(draft);
  protoarc_view_close(view2);
  protoarc_view_close(view);
  free(arena.last);
  free_store(&g_store);
  return rc;
}
