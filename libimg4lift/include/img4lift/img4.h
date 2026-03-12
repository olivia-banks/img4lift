/* clang-format Language: C */
#ifndef IMG4VERIFY_IMG4_H
#define IMG4VERIFY_IMG4_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

struct MachOImage;

struct IMG4Implementation;
struct IMG4Context;
struct PropertyItem;
struct DERItem;

typedef int (*img4_property_fn)(uint32_t, const struct PropertyItem *, uint32_t, void *);

typedef int (*img4_digest_fn)(const void *, size_t, void *, size_t, const struct IMG4Implementation *);
typedef int (*img4_signature_fn)(const void *, size_t, const void *, size_t, const void *, size_t, const struct IMG4Implementation *, void *);
typedef int (*img4_chain_fn)(const void *, size_t, const void **, size_t *, const void **, size_t *, const struct IMG4Implementation *, void *);
typedef int (*img4_certificate_fn)(struct IMG4Context *, void *);

#include "img4lift/abi_generated.h"

enum IMG4Status {
	IMG4_VALID,
	IMG4_INVALID,
	IMG4_UNSIGNED,
	IMG4_INPUT_ERROR,
};

struct IMG4Buffer {
	const void *data;
	size_t length;
};

struct IMG4Options {
	const char *implementation;
	FILE *output;
	bool verbose;
};

struct IMG4Result {
	enum IMG4Status status;
	char container[5];
	size_t signature_size;
	const char *implementation;
	int apple_result;
};

struct IMG4Verifier;

struct IMG4Verifier *img4_verifier_create(const struct MachOImage *image);

void img4_verifier_destroy(struct IMG4Verifier *verifier);
bool img4_implementation_exists(const struct IMG4Verifier *verifier, const char *name);

struct IMG4Result img4_verify_buffer(const struct IMG4Verifier *verifier, struct IMG4Buffer input, struct IMG4Buffer manifest, const struct IMG4Options *options);
struct IMG4Result img4_verify_file(const struct IMG4Verifier *verifier, const char *path, const char *manifest_path, const struct IMG4Options *options);

const char *img4_status_string(enum IMG4Status status);
void img4_list_implementations(void);

int img4_verify_hybrid_signature(const struct IMG4Verifier *verifier, const char *key_path, const char *signature_path, const char *digest_path);
int img4_verify_test_buffer(const struct IMG4Verifier *verifier, const void *data, size_t length, const struct DERItem *root);

#endif
