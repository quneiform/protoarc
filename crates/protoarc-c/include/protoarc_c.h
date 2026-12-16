/*
 * protoarc_c.h: the protoarc C interface.
 *
 * Two layers over content-addressed ProtoArc trees:
 *
 *   Layer 1, read and draft: open a read-only view of a tree from chunks the caller lends
 *   (ProtoarcChunkReader), read values with zero copies, and record edits in a draft that
 *   yields a canonical FieldDiff as bytes.
 *
 *   Layer 2, fork: apply FieldDiff bytes to a tree in a caller's chunk store
 *   (ProtoarcChunkStore), writing only the blocks that changed, and get the new root hash.
 *
 * This header is plain C11. It names no host, runtime or framework: a host adapts its own
 * chunk lending to ProtoarcChunkReader, whose shape is { ctx, read_chunk }.
 *
 * Conventions for every function:
 *   - The return value is a PROTOARC_* status code; PROTOARC_OK is 0, failures are negative.
 *   - Out-parameters are written only on PROTOARC_OK.
 *   - No function lets a panic or other failure unwind into the caller; an internal failure
 *     returns PROTOARC_ERR_INTERNAL.
 *   - Hashes are 32-byte digests under the tree's algorithm (SHA-256).
 *   - A ProtoarcView or ProtoarcDraft must not be used from two threads at once.
 *   - Callbacks (read_chunk, put_chunk, alloc) must return normally. A C++ exception, a
 *     longjmp or any other non-local exit out of a callback crosses protoarc frames and is
 *     undefined behaviour: a C++ host catches inside the callback and returns {NULL, 0},
 *     non-zero or NULL instead.
 *
 * Errors are reported as status codes only. protoarc_status_name gives a static name for one.
 */

#ifndef PROTOARC_C_H
#define PROTOARC_C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The ABI this header describes. A host that loads the library at run time compares it with
   protoarc_abi_version() before calling anything else. */
/* ABI 2 (core/E5.0.1): PROTOARC_SUB_WILDCARD and PROTOARC_SUB_RANGE, the range fields of
   ProtoarcPathStep (a layout change), and PROTOARC_ERR_INEXACT_PATH. Extended before the
   commitment format v3 release (core/E5.1.2): protoarc_desc_encode takes the list collection
   threshold and chunk size, protoarc_view_get_hash gives a list collection's root, and reads,
   hashes and pushes descend into list collections. Extended again (core/E5.1.1):
   protoarc_desc_encode takes the redaction mode (PROTOARC_REDACTION_*), and views and forks
   read and build trees of the mode the descriptor names; a root block of another mode is
   refused with PROTOARC_ERR_BAD_DESC. */
#define PROTOARC_C_ABI_VERSION 2u

/* The ABI the loaded library implements; equal to PROTOARC_C_ABI_VERSION when the header
   and the library match. */
uint32_t protoarc_abi_version(void);

/* ---- Status codes ------------------------------------------------------------------- */

#define PROTOARC_OK 0
/* A required pointer was NULL, a path or value was malformed, or a string was not UTF-8. */
#define PROTOARC_ERR_INVALID_ARG (-1)
/* The reader or store returned {NULL, 0} for a chunk the operation needed. */
#define PROTOARC_ERR_MISSING_CHUNK (-2)
/* A stored block did not match its hash, or did not decode. */
#define PROTOARC_ERR_CORRUPT (-3)
/* Nothing is present at the path. */
#define PROTOARC_ERR_NOT_FOUND (-4)
/* The value at the path is not of the kind the function reads or edits. */
#define PROTOARC_ERR_WRONG_KIND (-5)
/* The value spans more than one chunk leaf, so it cannot be lent as one slice. */
#define PROTOARC_ERR_NOT_CONTIGUOUS (-6)
/* The allocation callback returned NULL. */
#define PROTOARC_ERR_ALLOC (-7)
/* The store's put_chunk callback returned non-zero. */
#define PROTOARC_ERR_STORE (-8)
/* FieldDiff bytes were not canonical or did not decode. */
#define PROTOARC_ERR_BAD_DIFF (-9)
/* The tree descriptor was malformed or names an unsupported algorithm. */
#define PROTOARC_ERR_BAD_DESC (-10)
/* The edit cannot apply: an index past the end of a list, a path through a non-message, or a
   value the tree refuses (such as a list nested directly in a list). */
#define PROTOARC_ERR_EDIT_REFUSED (-11)
/* A path step names a set of positions (PROTOARC_SUB_WILDCARD or PROTOARC_SUB_RANGE) where the
   operation needs exactly one target: every read, draft edit and fork here. Wildcards and
   ranges are for reading through a mask. */
#define PROTOARC_ERR_INEXACT_PATH (-12)
/* A bug inside protoarc (including a caught panic, or a state protoarc should never reach). */
#define PROTOARC_ERR_INTERNAL (-99)

/* Static, NUL-terminated name of a status code ("PROTOARC_OK", ...). Never NULL. */
const char* protoarc_status_name(int32_t status);

/* ---- Shared types ------------------------------------------------------------------- */

/* A borrowed byte range. Who owns it, and for how long, is stated where it is returned. */
typedef struct ProtoarcSlice {
  const uint8_t* ptr;
  size_t len;
} ProtoarcSlice;

/* Lends stored blocks by hash.
   read_chunk returns the stored block for hash, or {NULL, 0} when it is not held or is
   refused. The returned bytes must stay valid and unchanged until every view opened on this
   reader is closed. protoarc never writes through the pointer and never frees it.
   read_chunk may be called again for the same hash; returning the same pointer each time is
   what makes reads zero-copy across calls. */
typedef struct ProtoarcChunkReader {
  void* ctx;
  ProtoarcSlice (*read_chunk)(void* ctx, const uint8_t hash[32]);
} ProtoarcChunkReader;

/* Allocates the buffer a result is written into.
   alloc returns a writable buffer of at least len bytes, or NULL to refuse. protoarc writes
   exactly len bytes into it and keeps no reference after the call returns; the caller owns
   the buffer. alloc is called at most once per protoarc call, with len > 0. */
typedef struct ProtoarcAllocator {
  void* ctx;
  uint8_t* (*alloc)(void* ctx, size_t len);
} ProtoarcAllocator;

/* One step of a field path: a field number with an optional subscript. */
#define PROTOARC_SUB_NONE 0u       /* the field itself */
#define PROTOARC_SUB_INDEX 1u      /* list element `index` */
#define PROTOARC_SUB_KEY_BOOL 2u   /* map entry with bool key `index` (0 or 1) */
#define PROTOARC_SUB_KEY_INT 3u    /* map entry with signed integer key `key_int` */
#define PROTOARC_SUB_KEY_UINT 4u   /* map entry with unsigned integer key `index` */
#define PROTOARC_SUB_KEY_STRING 5u /* map entry with UTF-8 key `key_str`[0..key_str_len] */
#define PROTOARC_SUB_WILDCARD 6u   /* every element of a list or entry of a map */
/* List positions range_start up to range_end (including range_end when range_inclusive is 1).
   An absent start is 0 and an absent end is the list length; a negative bound counts from
   the end; both are clamped to the list. */
#define PROTOARC_SUB_RANGE 7u

typedef struct ProtoarcPathStep {
  uint32_t field_number; /* >= 1 */
  uint32_t subscript;    /* PROTOARC_SUB_* */
  uint64_t index;
  int64_t key_int;
  const char* key_str; /* not NUL-terminated; read only during the call */
  size_t key_str_len;
  /* PROTOARC_SUB_RANGE only; write 0 otherwise (a non-zero value on another kind is
     PROTOARC_ERR_INVALID_ARG). */
  int64_t range_start;
  int64_t range_end;
  uint8_t range_has_start; /* 0 or 1 */
  uint8_t range_has_end;   /* 0 or 1 */
  uint8_t range_inclusive; /* 0 or 1 */
  uint8_t reserved[5];     /* write 0 */
} ProtoarcPathStep;

/* A path of len >= 1 steps. The steps are read only during the call. */
typedef struct ProtoarcPath {
  const ProtoarcPathStep* steps;
  size_t len;
} ProtoarcPath;

static inline ProtoarcPathStep protoarc_step_field(uint32_t field_number) {
  ProtoarcPathStep s = {field_number, PROTOARC_SUB_NONE, 0u, 0, NULL, 0u, 0, 0, 0u, 0u, 0u, {0u}};
  return s;
}

static inline ProtoarcPathStep protoarc_step_index(uint32_t field_number, uint64_t index) {
  ProtoarcPathStep s = {field_number, PROTOARC_SUB_INDEX, index, 0, NULL, 0u, 0, 0, 0u, 0u, 0u, {0u}};
  return s;
}

static inline ProtoarcPathStep protoarc_step_wildcard(uint32_t field_number) {
  ProtoarcPathStep s = {field_number, PROTOARC_SUB_WILDCARD, 0u, 0, NULL, 0u, 0, 0, 0u, 0u, 0u, {0u}};
  return s;
}

/* A range step; pass has_start / has_end as 0 to leave that bound absent. */
static inline ProtoarcPathStep protoarc_step_range(uint32_t field_number, uint8_t has_start,
                                                   int64_t start, uint8_t has_end, int64_t end,
                                                   uint8_t inclusive) {
  ProtoarcPathStep s = {field_number, PROTOARC_SUB_RANGE, 0u, 0, NULL, 0u,
                        start, end, has_start, has_end, inclusive, {0u}};
  return s;
}

/* A field value passed into or out of protoarc. */
#define PROTOARC_VALUE_BOOL 1u   /* u: 0 or 1 */
#define PROTOARC_VALUE_INT32 2u  /* i */
#define PROTOARC_VALUE_INT64 3u  /* i */
#define PROTOARC_VALUE_UINT32 4u /* u */
#define PROTOARC_VALUE_UINT64 5u /* u */
#define PROTOARC_VALUE_FLOAT 6u  /* f64, narrowed to float */
#define PROTOARC_VALUE_DOUBLE 7u /* f64 */
#define PROTOARC_VALUE_ENUM 8u   /* i */
#define PROTOARC_VALUE_BYTES 16u /* ptr[0..len] */
#define PROTOARC_VALUE_STRING 17u /* ptr[0..len], UTF-8 */

typedef struct ProtoarcValue {
  uint32_t kind; /* PROTOARC_VALUE_* */
  uint32_t reserved; /* write 0 */
  int64_t i;
  uint64_t u;
  double f64;
  const uint8_t* ptr; /* bytes and strings: read only during the call; protoarc copies them */
  size_t len;
} ProtoarcValue;

/* ---- Tree descriptor ---------------------------------------------------------------- */

/* Stored blocks do not record the chunk configuration or hash algorithm a tree was built
   with, so a view and a fork are told by a descriptor: canonical bytes of at most
   PROTOARC_DESC_MAX_LEN. A host passes the descriptor along with the root hash. */
#define PROTOARC_DESC_MAX_LEN 56u
#define PROTOARC_ALGORITHM_SHA256 1u

/* The redaction mode a tree was created with, fixed for its life (core/E5.1.1). Node blocks
   name their mode in their magic, and a view or fork whose descriptor names another mode is
   refused with PROTOARC_ERR_BAD_DESC. NONE keeps scalars and small values inline; PLAIN_HASH
   commits every field entry, element, chunk and map entry through its own digest. */
#define PROTOARC_REDACTION_NONE 0u
#define PROTOARC_REDACTION_PLAIN_HASH 1u

/* Commitment format v3 keeps a list of at most PROTOARC_LIST_THRESHOLD elements inline in its
   node; a longer list is a list collection whose scalar leaves hold PROTOARC_LIST_CHUNK_SIZE
   elements each. Both are constants of the format. */
#define PROTOARC_LIST_THRESHOLD 16u
#define PROTOARC_LIST_CHUNK_SIZE 16u

/* Write the descriptor for (algorithm, redaction_mode, inline_bytes_threshold, chunk_size,
   arity, list_threshold, list_chunk_size) into out[0..out_cap] and its length into *out_len.
   The descriptor is TreeDesc version 2 (commitment format v3). Requires redaction_mode to be
   a PROTOARC_REDACTION_* value, chunk_size >= 1, arity >= 2,
   list_threshold == PROTOARC_LIST_THRESHOLD, list_chunk_size == PROTOARC_LIST_CHUNK_SIZE and
   out_cap >= PROTOARC_DESC_MAX_LEN (otherwise PROTOARC_ERR_INVALID_ARG). */
int32_t protoarc_desc_encode(uint8_t algorithm,
                             uint8_t redaction_mode,
                             uint64_t inline_bytes_threshold,
                             uint64_t chunk_size,
                             uint64_t arity,
                             uint64_t list_threshold,
                             uint64_t list_chunk_size,
                             uint8_t* out,
                             size_t out_cap,
                             size_t* out_len);

/* ---- Layer 1: read ------------------------------------------------------------------ */

typedef struct ProtoarcView ProtoarcView;

/* Open a read-only view of the tree rooted at root_hash.
   reader: copied; reader->ctx and the chunks it lends must stay valid until the view is
     closed.
   desc_ptr[0..desc_len]: the tree descriptor; read only during the call.
   The root node block is read and verified now. On PROTOARC_OK, *out_view owns the view;
   release it with protoarc_view_close. */
int32_t protoarc_view_open(const ProtoarcChunkReader* reader,
                           const uint8_t root_hash[32],
                           const uint8_t* desc_ptr,
                           size_t desc_len,
                           ProtoarcView** out_view);

/* Close a view. NULL is accepted. Every draft made from the view must be freed first, and
   every slice the view returned becomes invalid. */
void protoarc_view_close(ProtoarcView* view);

/* Read the bytes or string value at path into *out.
   A chunked value (larger than the inline threshold) is lent straight from the reader's
   chunk: out->ptr points inside the block read_chunk returned, with zero copies. It is
   verified against its hash on first read. It stays valid while the reader's chunk does.
   An inline value points into a node the view decoded; it stays valid until the view is
   closed.
   PROTOARC_ERR_NOT_CONTIGUOUS when a chunked value spans more than one chunk leaf. */
int32_t protoarc_view_get_bytes(ProtoarcView* view, ProtoarcPath path, ProtoarcSlice* out);

/* Read the scalar value at path into *out (kind and one of i, u, f64). */
int32_t protoarc_view_get_scalar(ProtoarcView* view, ProtoarcPath path, ProtoarcValue* out);

/* Write the element count of the list or map at path, or the byte length of the bytes or
   string value at path, into *out. A chunked value's length is read from its chunk root. A
   list collection's length is read from its parent node, and a path may step into one with
   PROTOARC_SUB_INDEX: only the collection blocks from its root to that element are read. */
int32_t protoarc_view_get_len(ProtoarcView* view, ProtoarcPath path, size_t* out);

/* Write the structural hash of the bytes, string, message or list collection value at path
   into out. For a chunked value this is its chunk-tree root hash, and for a list collection
   its collection root, both read from the reference without touching the chunks. An inline
   list (PROTOARC_LIST_THRESHOLD elements or fewer) is committed inside its node and has no
   hash of its own: PROTOARC_ERR_WRONG_KIND. A path may step into a list collection with
   PROTOARC_SUB_INDEX. */
int32_t protoarc_view_get_hash(ProtoarcView* view, ProtoarcPath path, uint8_t out[32]);

/* ---- Layer 1: draft ----------------------------------------------------------------- */

typedef struct ProtoarcDraft ProtoarcDraft;

/* Start a draft over the view's tree. The draft borrows the view: free the draft before
   closing the view. On PROTOARC_OK, *out_draft owns the draft; release it with
   protoarc_draft_free.
   Each edit is checked when it is made, against the tree with every earlier edit applied;
   a refused edit leaves the draft unchanged. Edits beneath a child message decode that
   message's node block from the reader; chunked values are never read. */
int32_t protoarc_draft_new(ProtoarcView* view, ProtoarcDraft** out_draft);

/* Free a draft. NULL is accepted. */
void protoarc_draft_free(ProtoarcDraft* draft);

/* Set the value at path. A last step with PROTOARC_SUB_INDEX sets an existing list
   element; with a key subscript it sets a map entry. Bytes and strings are copied. */
int32_t protoarc_draft_set(ProtoarcDraft* draft, ProtoarcPath path, const ProtoarcValue* value);

int32_t protoarc_draft_set_bool(ProtoarcDraft* draft, ProtoarcPath path, int value);
int32_t protoarc_draft_set_int32(ProtoarcDraft* draft, ProtoarcPath path, int32_t value);
int32_t protoarc_draft_set_int64(ProtoarcDraft* draft, ProtoarcPath path, int64_t value);
int32_t protoarc_draft_set_uint32(ProtoarcDraft* draft, ProtoarcPath path, uint32_t value);
int32_t protoarc_draft_set_uint64(ProtoarcDraft* draft, ProtoarcPath path, uint64_t value);
int32_t protoarc_draft_set_float(ProtoarcDraft* draft, ProtoarcPath path, float value);
int32_t protoarc_draft_set_double(ProtoarcDraft* draft, ProtoarcPath path, double value);
int32_t protoarc_draft_set_enum(ProtoarcDraft* draft, ProtoarcPath path, int32_t value);
/* ptr[0..len] is copied. */
int32_t protoarc_draft_set_bytes(ProtoarcDraft* draft,
                                 ProtoarcPath path,
                                 const uint8_t* ptr,
                                 size_t len);
/* ptr[0..len] must be UTF-8; it is copied. */
int32_t protoarc_draft_set_string(ProtoarcDraft* draft,
                                  ProtoarcPath path,
                                  const char* ptr,
                                  size_t len);

/* Append value to the list at path (last step without subscript), creating the list when the
   field is absent. A list collection is read from the view's reader to append to it, and a
   list pushed past PROTOARC_LIST_THRESHOLD becomes a list collection when the diff is
   applied. Recorded as a set of the whole list: the FieldDiff carries every element of it,
   so a list that grows on every fork grows its diffs too. */
int32_t protoarc_draft_push(ProtoarcDraft* draft, ProtoarcPath path, const ProtoarcValue* value);

/* Remove the value at path. With PROTOARC_SUB_INDEX on the last step, the element is removed
   and later elements shift down. Removing an absent field or map entry records nothing. */
int32_t protoarc_draft_remove(ProtoarcDraft* draft, ProtoarcPath path);

/* Encode the draft's canonical FieldDiff: one alloc call of exactly the encoded length
   (never 0), then *out = {buffer, length}. The buffer belongs to the caller. The draft is
   unchanged and may record more edits. */
int32_t protoarc_draft_finish_diff(ProtoarcDraft* draft,
                                   const ProtoarcAllocator* alloc,
                                   ProtoarcSlice* out);

/* ---- Layer 2: fork ------------------------------------------------------------------ */

/* A chunk store protoarc reads from and writes new blocks into.
   read_chunk: as in ProtoarcChunkReader; slices must stay valid for the protoarc_fork call.
   put_chunk: store block ptr[0..len] under hash and return 0, or non-zero to fail the fork.
     ptr is valid only during the call: a store that keeps the block copies it.
   desc_ptr[0..desc_len]: the tree descriptor; read only during each call. */
typedef struct ProtoarcChunkStore {
  void* ctx;
  ProtoarcSlice (*read_chunk)(void* ctx, const uint8_t hash[32]);
  int32_t (*put_chunk)(void* ctx, const uint8_t hash[32], const uint8_t* ptr, size_t len);
  const uint8_t* desc_ptr;
  size_t desc_len;
} ProtoarcChunkStore;

/* Apply diff_bytes (a canonical FieldDiff) to the tree rooted at root_hash in store, and
   write the new root hash into new_root_out.
   Only node blocks along edited paths are read; values the diff does not touch, including
   chunked values, are neither read nor written, so their chunks are reused as they are.
   New blocks go to put_chunk. diff_bytes is read only during the call. */
int32_t protoarc_fork(const ProtoarcChunkStore* store,
                      const uint8_t root_hash[32],
                      ProtoarcSlice diff_bytes,
                      uint8_t new_root_out[32]);

#ifdef __cplusplus
}
#endif

#endif /* PROTOARC_C_H */
