/* clang-format Language: C */
#ifndef IMG4VERIFY_MACHO_H
#define IMG4VERIFY_MACHO_H

#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct MachOImage {
	const char *path;
	uint8_t *file;
	size_t file_size;
	const uint8_t *slice;
	size_t slice_size;
	uint8_t *base;
	size_t mapped_size;
	size_t image_size;
	size_t trampoline_offset;
	const struct mach_header_64 *header;
	const struct symtab_command *symtab;
	const struct dysymtab_command *dysymtab;
	const struct nlist_64 *symbols;
	const char *strings;
};

typedef void *(*macho_resolver)(void *context, const char *name);

void macho_open(struct MachOImage *image, const char *path);
void macho_bind(struct MachOImage *image, macho_resolver resolve, void *context);
void *macho_symbol(const struct MachOImage *image, const char *name);
void *macho_require(const struct MachOImage *image, const char *name);
void macho_require_uuid(const struct MachOImage *image, const char *expected);
bool macho_contains_range(const struct MachOImage *image, const void *address, size_t size, int protection);
void macho_close(struct MachOImage *image);

#endif
