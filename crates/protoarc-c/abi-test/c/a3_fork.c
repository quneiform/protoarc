/*
 * A3: a strict C11 program against protoarc_c.h alone.
 *
 * It loads a dehydrated tree into its own chunk store, then:
 *   1. opens a view and reads the 4 MiB payload with zero copies (pointer equality with the
 *      stored chunk),
 *   2. records three edits in a draft (set, list push, set) and checks the canonical
 *      FieldDiff bytes,
 *      and sees every write and read through a wildcard or range step refused (ABI 2),
 *   3. forks the stored tree with protoarc_fork and checks that the payload chunk was neither
 *      read nor written, and that a view of the new root lends the same chunk pointer with
 *      the same hash.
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

/* The ABI 2 layout of ProtoarcPathStep, asserted the same way by protoarc-c's src/lib.rs:
   no implicit padding, 64 bytes on 64-bit targets. */
#define PTR_ ((size_t)sizeof(void*))
_Static_assert(offsetof(ProtoarcPathStep, index) == 8u, "index offset");
_Static_assert(offsetof(ProtoarcPathStep, key_int) == 16u, "key_int offset");
_Static_assert(offsetof(ProtoarcPathStep, key_str) == 24u, "key_str offset");
_Static_assert(offsetof(ProtoarcPathStep, key_str_len) == 24u + PTR_, "key_str_len offset");
_Static_assert(offsetof(ProtoarcPathStep, range_start) == 24u + 2u * PTR_, "range_start offset");
_Static_assert(offsetof(ProtoarcPathStep, range_end) == 32u + 2u * PTR_, "range_end offset");
_Static_assert(offsetof(ProtoarcPathStep, range_has_start) == 40u + 2u * PTR_,
               "range_has_start offset");
_Static_assert(offsetof(ProtoarcPathStep, range_has_end) == 41u + 2u * PTR_,
               "range_has_end offset");
_Static_assert(offsetof(ProtoarcPathStep, range_inclusive) == 42u + 2u * PTR_,
               "range_inclusive offset");
_Static_assert(offsetof(ProtoarcPathStep, reserved) == 43u + 2u * PTR_, "reserved offset");
_Static_assert(sizeof(ProtoarcPathStep) == 48u + 2u * PTR_, "ProtoarcPathStep size");
#undef PTR_

enum {
  F_HOPS = 1,
  F_NEXT_ACTOR = 2,
  F_LOG = 3,
  F_PAYLOAD = 4,
  F_META = 5,
  META_NOTE = 1
};

#define PAYLOAD_LEN ((size_t)4 * 1024 * 1024)
#define MAX_BLOCKS 64

typedef struct Block {
  uint8_t hash[32];
  uint8_t* ptr;
  size_t len;
  unsigned reads;
  unsigned puts;
} Block;

typedef struct Store {
  Block blocks[MAX_BLOCKS];
  size_t count;
  unsigned total_reads;
  unsigned total_puts;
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
  Store* s = (Store*)ctx;
  ProtoarcSlice out = {NULL, 0};
  Block* b = find_block(s, hash);
  s->total_reads++;
  if (b != NULL) {
    b->reads++;
    out.ptr = b->ptr;
    out.len = b->len;
  }
  return out;
}

static int32_t store_put(void* ctx, const uint8_t hash[32], const uint8_t* ptr, size_t len) {
  Store* s = (Store*)ctx;
  Block* b = find_block(s, hash);
  s->total_puts++;
  if (b != NULL) {
    b->puts++;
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
  b->reads = 0;
  b->puts = 1;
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
    if (len - off < 40 || s->count == MAX_BLOCKS) {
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
  s->total_puts = 0;
  {
    size_t i;
    for (i = 0; i < s->count; i++) {
      s->blocks[i].puts = 0;
    }
  }
  return 1;
}

static ProtoarcPath path1(const ProtoarcPathStep* step) {
  ProtoarcPath p;
  p.steps = step;
  p.len = 1;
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

#define CHECK_OK(call)                                                             \
  do {                                                                             \
    int32_t st_ = (call);                                                          \
    CHECK(st_ == PROTOARC_OK, "%s returned %s", #call, protoarc_status_name(st_)); \
  } while (0)

int protoarc_a3_run(const uint8_t* blocks,
                    size_t blocks_len,
                    const uint8_t root[32],
                    const uint8_t* expected_diff,
                    size_t expected_diff_len,
                    uint8_t new_root_out[32],
                    char* report,
                    size_t report_cap);

int protoarc_a3_run(const uint8_t* blocks,
                    size_t blocks_len,
                    const uint8_t root[32],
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
  ProtoarcSlice payload = {NULL, 0};
  ProtoarcSlice payload2 = {NULL, 0};
  ProtoarcSlice diff = {NULL, 0};
  ProtoarcValue hops;
  ProtoarcValue entry;
  uint8_t payload_hash[32];
  uint8_t payload_hash2[32];
  Block* leaf = NULL;
  size_t i;
  size_t log_len = 0;
  unsigned reads_before;
  const ProtoarcPathStep s_hops = protoarc_step_field(F_HOPS);
  const ProtoarcPathStep s_next = protoarc_step_field(F_NEXT_ACTOR);
  const ProtoarcPathStep s_log = protoarc_step_field(F_LOG);
  const ProtoarcPathStep s_payload = protoarc_step_field(F_PAYLOAD);
  const ProtoarcPathStep s_note[2] = {protoarc_step_field(F_META),
                                      protoarc_step_field(META_NOTE)};
  const ProtoarcPath p_note = {s_note, 2};

  report[0] = '\0';
  CHECK(protoarc_abi_version() == PROTOARC_C_ABI_VERSION, "library ABI %u, header ABI %u",
        (unsigned)protoarc_abi_version(), (unsigned)PROTOARC_C_ABI_VERSION);
  CHECK(load_store(&g_store, blocks, blocks_len), "fixture blocks did not load");

  CHECK_OK(protoarc_desc_encode(PROTOARC_ALGORITHM_SHA256, PROTOARC_REDACTION_NONE, 256u, (uint64_t)8 * 1024 * 1024, 4u,
                                PROTOARC_LIST_THRESHOLD, PROTOARC_LIST_CHUNK_SIZE, desc,
                                sizeof desc, &desc_len));

  reader.ctx = &g_store;
  reader.read_chunk = store_read;

  /* Bad arguments are refused, not crashed on. */
  CHECK(protoarc_view_open(NULL, root, desc, desc_len, &view) == PROTOARC_ERR_INVALID_ARG,
        "NULL reader accepted");
  CHECK(protoarc_view_open(&reader, root, desc, 3, &view) == PROTOARC_ERR_BAD_DESC,
        "truncated descriptor accepted");

  /* 1. Zero-copy read of the 4 MiB payload. */
  CHECK_OK(protoarc_view_open(&reader, root, desc, desc_len, &view));
  CHECK_OK(protoarc_view_get_bytes(view, path1(&s_payload), &payload));
  CHECK(payload.len == PAYLOAD_LEN, "payload length %zu", payload.len);
  for (i = 0; i < g_store.count; i++) {
    Block* b = &g_store.blocks[i];
    if (payload.ptr >= b->ptr && payload.ptr < b->ptr + b->len) {
      leaf = b;
    }
  }
  CHECK(leaf != NULL, "payload pointer is not inside any stored chunk");
  CHECK(payload.ptr == leaf->ptr + (leaf->len - PAYLOAD_LEN),
        "payload pointer is not the stored chunk's value bytes");
  CHECK_OK(protoarc_view_get_hash(view, path1(&s_payload), payload_hash));
  {
    ProtoarcSlice again = {NULL, 0};
    CHECK_OK(protoarc_view_get_bytes(view, path1(&s_payload), &again));
    CHECK(again.ptr == payload.ptr, "second read lent a different pointer");
  }
  CHECK_OK(protoarc_view_get_scalar(view, path1(&s_hops), &hops));
  CHECK(hops.kind == PROTOARC_VALUE_UINT64 && hops.u == 0u, "hops is not uint64 0");
  CHECK_OK(protoarc_view_get_len(view, path1(&s_log), &log_len));
  CHECK(log_len == 1u, "log has %zu entries", log_len);
  {
    ProtoarcSlice note = {NULL, 0};
    CHECK_OK(protoarc_view_get_bytes(view, p_note, &note));
    CHECK(note.len == 7u && memcmp(note.ptr, "fixture", 7) == 0, "nested note mismatch");
  }

  /* 2. Three edits recorded as a canonical FieldDiff. */
  CHECK_OK(protoarc_draft_new(view, &draft));
  CHECK_OK(protoarc_draft_set_uint64(draft, path1(&s_hops), 1u));
  memset(&entry, 0, sizeof entry);
  entry.kind = PROTOARC_VALUE_STRING;
  entry.ptr = (const uint8_t*)"cpp";
  entry.len = 3u;
  CHECK_OK(protoarc_draft_push(draft, path1(&s_log), &entry));
  CHECK_OK(protoarc_draft_set_string(draft, path1(&s_next), "python", 6u));
  {
    const ProtoarcPathStep s_past_end = protoarc_step_index(F_LOG, 9u);
    CHECK(protoarc_draft_set_uint64(draft, path1(&s_past_end), 1u) == PROTOARC_ERR_EDIT_REFUSED,
          "edit past the end of a list accepted");
  }
  /* ABI 2 (core/E5.0.1): a wildcard or range names a set of positions. Every write through
     one is refused with PROTOARC_ERR_INEXACT_PATH, and so is a read; the draft records
     nothing, so the FieldDiff below is unchanged. */
  {
    const ProtoarcPathStep inexact[4] = {
        protoarc_step_wildcard(F_LOG),
        protoarc_step_range(F_LOG, 1u, -10, 0u, 0, 0u),
        protoarc_step_range(F_LOG, 1u, 2, 1u, 4, 1u),
        protoarc_step_range(F_LOG, 0u, 0, 0u, 0, 0u)};
    size_t k;
    size_t n = 0;
    ProtoarcValue got;
    for (k = 0; k < 4u; k++) {
      const ProtoarcPath p = path1(&inexact[k]);
      int32_t st = protoarc_draft_set_uint64(draft, p, 1u);
      CHECK(st == PROTOARC_ERR_INEXACT_PATH, "set through kind %u step %zu returned %s",
            (unsigned)inexact[k].subscript, k, protoarc_status_name(st));
      st = protoarc_draft_set_string(draft, p, "x", 1u);
      CHECK(st == PROTOARC_ERR_INEXACT_PATH, "set_string through step %zu returned %s", k,
            protoarc_status_name(st));
      st = protoarc_draft_remove(draft, p);
      CHECK(st == PROTOARC_ERR_INEXACT_PATH, "remove through step %zu returned %s", k,
            protoarc_status_name(st));
      st = protoarc_draft_push(draft, p, &entry);
      CHECK(st == PROTOARC_ERR_INEXACT_PATH, "push through step %zu returned %s", k,
            protoarc_status_name(st));
      st = protoarc_view_get_len(view, p, &n);
      CHECK(st == PROTOARC_ERR_INEXACT_PATH, "get_len through step %zu returned %s", k,
            protoarc_status_name(st));
      st = protoarc_view_get_scalar(view, p, &got);
      CHECK(st == PROTOARC_ERR_INEXACT_PATH, "get_scalar through step %zu returned %s", k,
            protoarc_status_name(st));
    }
    {
      /* A flag other than 0 or 1, or a non-zero reserved byte, is a malformed argument. */
      ProtoarcPathStep bad = protoarc_step_range(F_LOG, 2u, 0, 0u, 0, 0u);
      CHECK(protoarc_draft_remove(draft, path1(&bad)) == PROTOARC_ERR_INVALID_ARG,
            "range presence flag 2 accepted");
      bad = protoarc_step_wildcard(F_LOG);
      bad.reserved[0] = 1u;
      CHECK(protoarc_draft_remove(draft, path1(&bad)) == PROTOARC_ERR_INVALID_ARG,
            "non-zero reserved byte accepted");
      /* The range fields are written 0 on every kind but PROTOARC_SUB_RANGE. */
      bad = protoarc_step_index(F_LOG, 0u);
      bad.range_has_start = 1u;
      CHECK(protoarc_draft_remove(draft, path1(&bad)) == PROTOARC_ERR_INVALID_ARG,
            "range flag on an index step accepted");
      bad = protoarc_step_wildcard(F_LOG);
      bad.range_end = 3;
      CHECK(protoarc_draft_remove(draft, path1(&bad)) == PROTOARC_ERR_INVALID_ARG,
            "range bound on a wildcard step accepted");
    }
    CHECK(strcmp(protoarc_status_name(PROTOARC_ERR_INEXACT_PATH), "PROTOARC_ERR_INEXACT_PATH") == 0,
          "status name of PROTOARC_ERR_INEXACT_PATH");
  }
  allocator.ctx = &arena;
  allocator.alloc = arena_alloc;
  CHECK_OK(protoarc_draft_finish_diff(draft, &allocator, &diff));
  CHECK(arena.calls == 1u, "alloc called %u times", arena.calls);
  CHECK(diff.ptr == arena.last, "diff not written into the allocated buffer");
  CHECK(diff.len == expected_diff_len && memcmp(diff.ptr, expected_diff, diff.len) == 0,
        "FieldDiff bytes differ (got %zu bytes, expected %zu)", diff.len, expected_diff_len);
  protoarc_draft_free(draft);
  draft = NULL;

  /* 3. Fork: the payload chunk is reused, not read or written. */
  store.ctx = &g_store;
  store.read_chunk = store_read;
  store.put_chunk = store_put;
  store.desc_ptr = desc;
  store.desc_len = desc_len;
  reads_before = leaf->reads;
  g_store.total_puts = 0;
  CHECK_OK(protoarc_fork(&store, root, diff, new_root_out));
  CHECK(memcmp(new_root_out, root, 32) != 0, "fork kept the old root");
  CHECK(leaf->reads == reads_before, "fork read the payload chunk %u times",
        leaf->reads - reads_before);
  CHECK(leaf->puts == 0u, "fork wrote the payload chunk");
  CHECK(g_store.total_puts == 1u, "fork wrote %u blocks, expected only the new root node",
        g_store.total_puts);

  CHECK_OK(protoarc_view_open(&reader, new_root_out, desc, desc_len, &view2));
  CHECK_OK(protoarc_view_get_bytes(view2, path1(&s_payload), &payload2));
  CHECK(payload2.ptr == payload.ptr, "new root lends a different payload pointer");
  CHECK(payload2.len == PAYLOAD_LEN, "new payload length %zu", payload2.len);
  CHECK_OK(protoarc_view_get_hash(view2, path1(&s_payload), payload_hash2));
  CHECK(memcmp(payload_hash, payload_hash2, 32) == 0, "payload hash changed");
  CHECK_OK(protoarc_view_get_scalar(view2, path1(&s_hops), &hops));
  CHECK(hops.u == 1u, "hops after fork is %llu", (unsigned long long)hops.u);
  CHECK_OK(protoarc_view_get_len(view2, path1(&s_log), &log_len));
  CHECK(log_len == 2u, "log after fork has %zu entries", log_len);

  snprintf(report, report_cap, "ok: payload %p reused, %u block written", (const void*)payload.ptr,
           g_store.total_puts);

done:
  protoarc_draft_free(draft);
  protoarc_view_close(view2);
  protoarc_view_close(view);
  free(arena.last);
  free_store(&g_store);
  return rc;
}
