/*
 * core/E5.1.2, E5.A14 (c): list collections from strict C11, under ABI 2.
 *
 * It loads a dehydrated format v3 tree with lists below, at and above the inline threshold
 * (16) into its own chunk store, then:
 *   1. writes a TreeDesc version 2 with protoarc_desc_encode, naming the list collection
 *      threshold and chunk size, and sees any other threshold or chunk size refused,
 *   2. reads list lengths with protoarc_view_get_len, and descends into collections: element
 *      scalars, the length of a string inside a message element, a chunked bytes element lent
 *      with zero copies, and with protoarc_view_get_hash the root of a collection, the hash of
 *      a message element and the chunk root of a bytes element (an inline list has no hash of
 *      its own),
 *   3. appends with protoarc_draft_push to a list at the threshold (it becomes a collection)
 *      and to a collection, checks the canonical FieldDiff bytes, forks, and reads the new
 *      lengths and collection roots from a view of the new root.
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
  F_AT_THRESHOLD = 1, /* 16 int32: inline */
  F_ABOVE = 2,        /* 17 int32: a collection */
  F_MESSAGES = 3,     /* 40 messages { 1: int32 i, 2: string "name-<i>" }: a collection */
  F_BYTES = 4,        /* 20 bytes, element i is i + 1 bytes of value i: a collection */
  F_LONG = 5,         /* 300 uint64: a collection of height 2 */
  ITEM_ID = 1,
  ITEM_NAME = 2
};

/* The order of the 32-byte hashes the Rust side passes in expected_hashes. */
enum {
  H_ABOVE_ROOT = 0,
  H_MESSAGE_7 = 1,
  H_BYTES_19 = 2,
  H_MESSAGES_ROOT = 3,
  H_AT_THRESHOLD_ROOT_AFTER = 4,
  H_ABOVE_ROOT_AFTER = 5,
  H_COUNT = 6
};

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

int protoarc_collections_run(const uint8_t* blocks,
                             size_t blocks_len,
                             const uint8_t root[32],
                             const uint8_t* expected_hashes,
                             size_t expected_hashes_len,
                             const uint8_t* expected_diff,
                             size_t expected_diff_len,
                             uint8_t new_root_out[32],
                             char* report,
                             size_t report_cap);

int protoarc_collections_run(const uint8_t* blocks,
                             size_t blocks_len,
                             const uint8_t root[32],
                             const uint8_t* expected_hashes,
                             size_t expected_hashes_len,
                             const uint8_t* expected_diff,
                             size_t expected_diff_len,
                             uint8_t new_root_out[32],
                             char* report,
                             size_t report_cap) {
  int rc = 0;
  uint8_t desc[PROTOARC_DESC_MAX_LEN];
  size_t desc_len = 0;
  ProtoarcChunkReader reader;
  ProtoarcChunkStore store;
  ProtoarcAllocator allocator;
  Arena arena = {0u, NULL};
  ProtoarcView* view = NULL;
  ProtoarcView* view2 = NULL;
  ProtoarcDraft* draft = NULL;
  ProtoarcSlice diff = {NULL, 0};
  ProtoarcValue got;
  ProtoarcValue push;
  uint8_t hash[32];
  size_t n = 0;
  const ProtoarcPathStep s_at = protoarc_step_field(F_AT_THRESHOLD);
  const ProtoarcPathStep s_above = protoarc_step_field(F_ABOVE);
  const ProtoarcPathStep s_messages = protoarc_step_field(F_MESSAGES);
  const ProtoarcPathStep s_bytes = protoarc_step_field(F_BYTES);
  const ProtoarcPathStep s_long = protoarc_step_field(F_LONG);
  const ProtoarcPathStep s_above_16 = protoarc_step_index(F_ABOVE, 16u);
  const ProtoarcPathStep s_above_17 = protoarc_step_index(F_ABOVE, 17u);
  const ProtoarcPathStep s_at_15 = protoarc_step_index(F_AT_THRESHOLD, 15u);
  const ProtoarcPathStep s_long_299 = protoarc_step_index(F_LONG, 299u);
  const ProtoarcPathStep s_message_7 = protoarc_step_index(F_MESSAGES, 7u);
  const ProtoarcPathStep s_bytes_19 = protoarc_step_index(F_BYTES, 19u);
  const ProtoarcPathStep s_bytes_3 = protoarc_step_index(F_BYTES, 3u);
  const ProtoarcPathStep s_id_39[2] = {protoarc_step_index(F_MESSAGES, 39u),
                                       protoarc_step_field(ITEM_ID)};
  const ProtoarcPathStep s_name_39[2] = {protoarc_step_index(F_MESSAGES, 39u),
                                         protoarc_step_field(ITEM_NAME)};

  report[0] = '\0';
  CHECK(protoarc_abi_version() == 2u && PROTOARC_C_ABI_VERSION == 2u, "not ABI 2");
  CHECK(expected_hashes_len == (size_t)H_COUNT * 32u, "expected %u hashes", (unsigned)H_COUNT);
  CHECK(load_store(&g_store, blocks, blocks_len), "fixture blocks did not load");

  /* 1. TreeDesc version 2 names the list collection threshold and chunk size. */
  CHECK(PROTOARC_LIST_THRESHOLD == 16u && PROTOARC_LIST_CHUNK_SIZE == 16u,
        "format v3 list constants");
  CHECK_STATUS(protoarc_desc_encode(PROTOARC_ALGORITHM_SHA256, PROTOARC_REDACTION_NONE, 8u, 64u, 4u, 8u,
                                    PROTOARC_LIST_CHUNK_SIZE, desc, sizeof desc, &desc_len),
               PROTOARC_ERR_INVALID_ARG);
  CHECK_STATUS(protoarc_desc_encode(PROTOARC_ALGORITHM_SHA256, PROTOARC_REDACTION_NONE, 8u, 64u, 4u,
                                    PROTOARC_LIST_THRESHOLD, 32u, desc, sizeof desc, &desc_len),
               PROTOARC_ERR_INVALID_ARG);
  CHECK_OK(protoarc_desc_encode(PROTOARC_ALGORITHM_SHA256, PROTOARC_REDACTION_NONE, 8u, 64u, 4u, PROTOARC_LIST_THRESHOLD,
                                PROTOARC_LIST_CHUNK_SIZE, desc, sizeof desc, &desc_len));
  CHECK(desc_len >= 7u && memcmp(desc, "PATD\x02", 5) == 0, "descriptor is not version 2");
  CHECK(desc[desc_len - 2u] == 16u && desc[desc_len - 1u] == 16u,
        "descriptor does not end with the list threshold and chunk size");

  reader.ctx = &g_store;
  reader.read_chunk = store_read;
  CHECK_OK(protoarc_view_open(&reader, root, desc, desc_len, &view));

  /* 2. Lengths, and reads that descend into collections. */
  CHECK_OK(protoarc_view_get_len(view, path_of(&s_at, 1), &n));
  CHECK(n == 16u, "list at the threshold has %zu elements", n);
  CHECK_OK(protoarc_view_get_len(view, path_of(&s_above, 1), &n));
  CHECK(n == 17u, "collection above the threshold has %zu elements", n);
  CHECK_OK(protoarc_view_get_len(view, path_of(&s_messages, 1), &n));
  CHECK(n == 40u, "message collection has %zu elements", n);
  CHECK_OK(protoarc_view_get_len(view, path_of(&s_bytes, 1), &n));
  CHECK(n == 20u, "bytes collection has %zu elements", n);
  CHECK_OK(protoarc_view_get_len(view, path_of(&s_long, 1), &n));
  CHECK(n == 300u, "long collection has %zu elements", n);

  CHECK_OK(protoarc_view_get_scalar(view, path_of(&s_above_16, 1), &got));
  CHECK(got.kind == PROTOARC_VALUE_INT32 && got.i == 16, "f2[16] is not int32 16");
  CHECK_STATUS(protoarc_view_get_scalar(view, path_of(&s_above_17, 1), &got),
               PROTOARC_ERR_NOT_FOUND);
  CHECK_OK(protoarc_view_get_scalar(view, path_of(&s_at_15, 1), &got));
  CHECK(got.kind == PROTOARC_VALUE_INT32 && got.i == 15, "f1[15] is not int32 15");
  CHECK_OK(protoarc_view_get_scalar(view, path_of(&s_long_299, 1), &got));
  CHECK(got.kind == PROTOARC_VALUE_UINT64 && got.u == 299u * 1000u, "f5[299] is %llu",
        (unsigned long long)got.u);
  CHECK_OK(protoarc_view_get_scalar(view, path_of(s_id_39, 2), &got));
  CHECK(got.kind == PROTOARC_VALUE_INT32 && got.i == 39, "f3[39].1 is not int32 39");
  CHECK_OK(protoarc_view_get_len(view, path_of(s_name_39, 2), &n));
  CHECK(n == 7u, "f3[39].2 has length %zu", n);
  CHECK_OK(protoarc_view_get_len(view, path_of(&s_bytes_3, 1), &n));
  CHECK(n == 4u, "f4[3] has length %zu", n);
  CHECK_OK(protoarc_view_get_len(view, path_of(&s_bytes_19, 1), &n));
  CHECK(n == 20u, "f4[19] has length %zu", n);
  {
    /* A chunked element is lent straight from its chunk leaf. */
    ProtoarcSlice b = {NULL, 0};
    size_t i;
    int inside = 0;
    CHECK_OK(protoarc_view_get_bytes(view, path_of(&s_bytes_19, 1), &b));
    CHECK(b.len == 20u && b.ptr[0] == 19u && b.ptr[19] == 19u, "f4[19] bytes differ");
    for (i = 0; i < g_store.count; i++) {
      if (b.ptr >= g_store.blocks[i].ptr && b.ptr < g_store.blocks[i].ptr + g_store.blocks[i].len) {
        inside = 1;
      }
    }
    CHECK(inside, "f4[19] was not lent from a stored chunk");
  }

  CHECK_OK(protoarc_view_get_hash(view, path_of(&s_above, 1), hash));
  CHECK(memcmp(hash, expected_hashes + 32u * H_ABOVE_ROOT, 32) == 0,
        "get_hash of a collection is not its collection root");
  CHECK_OK(protoarc_view_get_hash(view, path_of(&s_messages, 1), hash));
  CHECK(memcmp(hash, expected_hashes + 32u * H_MESSAGES_ROOT, 32) == 0,
        "get_hash of the message collection is not its collection root");
  CHECK_OK(protoarc_view_get_hash(view, path_of(&s_message_7, 1), hash));
  CHECK(memcmp(hash, expected_hashes + 32u * H_MESSAGE_7, 32) == 0,
        "get_hash of f3[7] is not that message's hash");
  CHECK_OK(protoarc_view_get_hash(view, path_of(&s_bytes_19, 1), hash));
  CHECK(memcmp(hash, expected_hashes + 32u * H_BYTES_19, 32) == 0,
        "get_hash of f4[19] is not its chunk root");
  /* An inline list is committed inside its node and has no hash of its own. */
  CHECK_STATUS(protoarc_view_get_hash(view, path_of(&s_at, 1), hash), PROTOARC_ERR_WRONG_KIND);

  /* 3. Push onto the list at the threshold and onto a collection; fork. */
  CHECK_OK(protoarc_draft_new(view, &draft));
  memset(&push, 0, sizeof push);
  push.kind = PROTOARC_VALUE_INT32;
  push.i = 16;
  CHECK_OK(protoarc_draft_push(draft, path_of(&s_at, 1), &push));
  push.i = 17;
  CHECK_OK(protoarc_draft_push(draft, path_of(&s_above, 1), &push));
  /* push appends to a list, so a last step naming one element is refused. */
  CHECK_STATUS(protoarc_draft_push(draft, path_of(&s_above_16, 1), &push),
               PROTOARC_ERR_EDIT_REFUSED);
  allocator.ctx = &arena;
  allocator.alloc = arena_alloc;
  CHECK_OK(protoarc_draft_finish_diff(draft, &allocator, &diff));
  CHECK(diff.len == expected_diff_len && memcmp(diff.ptr, expected_diff, diff.len) == 0,
        "FieldDiff bytes differ (got %zu bytes, expected %zu)", diff.len, expected_diff_len);
  protoarc_draft_free(draft);
  draft = NULL;

  store.ctx = &g_store;
  store.read_chunk = store_read;
  store.put_chunk = store_put;
  store.desc_ptr = desc;
  store.desc_len = desc_len;
  CHECK_OK(protoarc_fork(&store, root, diff, new_root_out));

  CHECK_OK(protoarc_view_open(&reader, new_root_out, desc, desc_len, &view2));
  CHECK_OK(protoarc_view_get_len(view2, path_of(&s_at, 1), &n));
  CHECK(n == 17u, "list pushed past the threshold has %zu elements", n);
  CHECK_OK(protoarc_view_get_len(view2, path_of(&s_above, 1), &n));
  CHECK(n == 18u, "collection after push has %zu elements", n);
  {
    const ProtoarcPathStep s_at_16 = protoarc_step_index(F_AT_THRESHOLD, 16u);
    CHECK_OK(protoarc_view_get_scalar(view2, path_of(&s_at_16, 1), &got));
    CHECK(got.i == 16, "f1[16] after fork is %lld", (long long)got.i);
    CHECK_OK(protoarc_view_get_scalar(view2, path_of(&s_above_17, 1), &got));
    CHECK(got.i == 17, "f2[17] after fork is %lld", (long long)got.i);
  }
  CHECK_OK(protoarc_view_get_hash(view2, path_of(&s_at, 1), hash));
  CHECK(memcmp(hash, expected_hashes + 32u * H_AT_THRESHOLD_ROOT_AFTER, 32) == 0,
        "the list pushed past the threshold is not the expected collection");
  CHECK_OK(protoarc_view_get_hash(view2, path_of(&s_above, 1), hash));
  CHECK(memcmp(hash, expected_hashes + 32u * H_ABOVE_ROOT_AFTER, 32) == 0,
        "the collection after push is not the expected collection");

  snprintf(report, report_cap, "ok: %zu blocks", g_store.count);

done:
  protoarc_draft_free(draft);
  protoarc_view_close(view2);
  protoarc_view_close(view);
  free(arena.last);
  free_store(&g_store);
  return rc;
}
