#include "img4lift/macho.h"
#include "img4lift/runtime.h"

#include <err.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/fat.h>
#include <mach-o/reloc.h>
#include <mach-o/x86_64/reloc.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uuid/uuid.h>

static size_t
round_page(size_t size)
{
	size_t page = (size_t)getpagesize();

	if (size > SIZE_MAX - page) {
		errx(2, "Mach-O size overflow");
	}

	return (size + page - 1) & ~(page - 1);
}

static const void *
slice_at(const struct MachOImage *image, uint64_t offset, size_t size)
{
	if (offset > image->slice_size || size > image->slice_size - offset) {
		errx(2, "%s: invalid Mach-O file range", image->path);
	}

	return image->slice + offset;
}

static void *
mapped_at(const struct MachOImage *image, uint64_t offset, size_t size)
{
	if (offset > image->image_size || size > image->image_size - offset) {
		errx(2, "%s: invalid Mach-O virtual range", image->path);
	}

	return image->base + offset;
}

static void
select_slice(struct MachOImage *image)
{
	if (image->file_size < sizeof(struct mach_header_64)) {
		errx(2, "%s: truncated Mach-O", image->path);
	}

	const struct fat_header *fat = (const void *)image->file;

	image->slice = image->file;
	image->slice_size = image->file_size;
	if (fat->magic != FAT_CIGAM) {
		return;
	}

	uint32_t count = __builtin_bswap32(fat->nfat_arch);

	if (count > (image->file_size - sizeof(*fat)) / sizeof(struct fat_arch)) {
		errx(2, "%s: truncated fat header", image->path);
	}

	const struct fat_arch *arch = (const void *)(fat + 1);

	for (uint32_t i = 0; i < count; i++) {
		if (__builtin_bswap32(arch[i].cputype) != CPU_TYPE_X86_64) {
			continue;
		}

		uint32_t offset = __builtin_bswap32(arch[i].offset);
		uint32_t size = __builtin_bswap32(arch[i].size);

		if (offset > image->file_size || size > image->file_size - offset) {
			errx(2, "%s: truncated x86-64 slice", image->path);
		}

		image->slice = image->file + offset;
		image->slice_size = size;
		return;
	}

	errx(2, "%s: no x86-64 slice", image->path);
}

static const struct load_command *
next_command(const struct MachOImage *image, const struct load_command *command)
{
	uint64_t offset = (const uint8_t *)command - image->slice;

	slice_at(image, offset, sizeof(*command));
	if (command->cmdsize < sizeof(*command)) {
		errx(2, "%s: invalid load command", image->path);
	}

	return (const void *)((const uint8_t *)command + command->cmdsize);
}

void
macho_open(struct MachOImage *image, const char *path)
{
	*image = (struct MachOImage) { .path = path };
	int fd = open(path, O_RDONLY);

	if (fd < 0) {
		err(2, "%s", path);
	}

	struct stat statbuf;

	if (fstat(fd, &statbuf) < 0) {
		err(2, "%s", path);
	}

	image->file_size = statbuf.st_size;
	image->file = mmap(NULL, image->file_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (image->file == MAP_FAILED) {
		err(2, "mmap %s", path);
	}

	close(fd);
	select_slice(image);
	image->header = slice_at(image, 0, sizeof(*image->header));
	if (image->header->magic != MH_MAGIC_64 || image->header->cputype != CPU_TYPE_X86_64) {
		errx(2, "%s: expected x86-64 Mach-O", path);
	}

	const struct load_command *command = (const void *)(image->header + 1);

	for (uint32_t i = 0; i < image->header->ncmds; i++) {
		next_command(image, command);
		if (command->cmd == LC_SYMTAB) {
			image->symtab = (const void *)command;
		}
		if (command->cmd == LC_DYSYMTAB) {
			image->dysymtab = (const void *)command;
		}
		if (command->cmd == LC_SEGMENT_64) {
			const struct segment_command_64 *segment = (const void *)command;

			if (strncmp(segment->segname, "__LINKEDIT", 16) != 0) {
				if (segment->vmaddr > SIZE_MAX - segment->vmsize) {
					errx(2, "%s: segment size overflow", path);
				}

				size_t end = segment->vmaddr + segment->vmsize;

				if (end > image->image_size) {
					image->image_size = end;
				}
			}
		}

		command = next_command(image, command);
	}

	if (!image->symtab || !image->dysymtab || !image->image_size) {
		errx(2, "%s: missing symbols or segments", path);
	}

	image->symbols = slice_at(image, image->symtab->symoff,
	    image->symtab->nsyms * sizeof(*image->symbols));
	image->strings = slice_at(image, image->symtab->stroff, image->symtab->strsize);
	image->image_size = round_page(image->image_size);
	image->trampoline_offset = image->image_size;
	image->mapped_size = image->image_size +
	    round_page((size_t)image->dysymtab->nextrel * 64 + 4096);
	image->base = mmap(NULL, image->mapped_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON,
	    -1, 0);
	if (image->base == MAP_FAILED) {
		err(2, "map %s", path);
	}

	command = (const void *)(image->header + 1);
	for (uint32_t i = 0; i < image->header->ncmds; i++) {
		if (command->cmd == LC_SEGMENT_64) {
			const struct segment_command_64 *segment = (const void *)command;

			if (strncmp(segment->segname, "__LINKEDIT", 16) != 0) {
				if (segment->filesize > segment->vmsize) {
					errx(2, "%s: invalid segment size", path);
				}

				memcpy(mapped_at(image, segment->vmaddr, segment->filesize),
				    slice_at(image, segment->fileoff, segment->filesize),
				    segment->filesize);
			}
		}

		command = next_command(image, command);
	}
}

static const char *
symbol_name(const struct MachOImage *image, size_t index)
{
	if (index >= image->symtab->nsyms) {
		errx(2, "%s: invalid symbol index", image->path);
	}

	uint32_t offset = image->symbols[index].n_un.n_strx;

	if (offset >= image->symtab->strsize ||
	    !memchr(image->strings + offset, 0, image->symtab->strsize - offset)) {
		errx(2, "%s: invalid symbol name", image->path);
	}

	return image->strings + offset;
}

void *
macho_symbol(const struct MachOImage *image, const char *name)
{
	for (uint32_t i = 0; i < image->symtab->nsyms; i++) {
		const struct nlist_64 *symbol = &image->symbols[i];

		if ((symbol->n_type & N_STAB) || (symbol->n_type & N_TYPE) != N_SECT) {
			continue;
		}

		if (strcmp(symbol_name(image, i), name) == 0) {
			return mapped_at(image, symbol->n_value, 1);
		}
	}

	return NULL;
}

void *
macho_require(const struct MachOImage *image, const char *name)
{
	void *address = macho_symbol(image, name);

	if (!address) {
		errx(2, "%s: missing symbol %s", image->path, name);
	}

	return address;
}

static uint8_t *
trampoline(struct MachOImage *image)
{
	if (image->mapped_size - image->trampoline_offset < 32) {
		errx(2, "%s: ran out of trampolines", image->path);
	}

	uint8_t *address = image->base + image->trampoline_offset;

	image->trampoline_offset += 32;

	return address;
}

static void *
jump_to(struct MachOImage *image, void *target)
{
	uint8_t *address = trampoline(image);
	/* jmpq *0(%rip), followed by the absolute target. No argument registers are clobbered. */
	const uint8_t instruction[] = { 0xff, 0x25, 0, 0, 0, 0 };

	memcpy(address, instruction, sizeof(instruction));
	memcpy(address + sizeof(instruction), &target, sizeof(target));

	return address;
}

static void *
missing_symbol(struct MachOImage *image, const char *name)
{
	uint8_t *address = trampoline(image);
	/* movabs name,%rdi; movabs runtime_unresolved,%rax; jmpq *%rax */
	address[0] = 0x48;
	address[1] = 0xbf;
	memcpy(address + 2, &name, sizeof(name));
	address[10] = 0x48;
	address[11] = 0xb8;
	void *target = (void *)runtime_unresolved;

	memcpy(address + 12, &target, sizeof(target));
	address[20] = 0xff;
	address[21] = 0xe0;

	return address;
}

static void
rebase(struct MachOImage *image)
{
	const struct relocation_info *relocs = slice_at(image, image->dysymtab->locreloff,
	    image->dysymtab->nlocrel * sizeof(*relocs));

	for (uint32_t i = 0; i < image->dysymtab->nlocrel; i++) {
		const struct relocation_info *reloc = &relocs[i];

		if (reloc->r_type != X86_64_RELOC_UNSIGNED || reloc->r_length != 3 ||
		    reloc->r_pcrel || reloc->r_extern) {
			errx(2, "%s: unsupported local relocation", image->path);
		}

		uint64_t *slot = mapped_at(image, reloc->r_address, sizeof(*slot));

		*slot += (uintptr_t)image->base;
	}
}

void
macho_bind(struct MachOImage *image, macho_resolver resolve, void *context)
{
	rebase(image);
	const struct relocation_info *relocs = slice_at(image, image->dysymtab->extreloff,
	    image->dysymtab->nextrel * sizeof(*relocs));

	for (uint32_t i = 0; i < image->dysymtab->nextrel; i++) {
		const struct relocation_info *reloc = &relocs[i];
		const char *name = symbol_name(image, reloc->r_symbolnum);
		void *target = resolve(context, name);
		bool weak = image->symbols[reloc->r_symbolnum].n_desc & N_WEAK_REF;

		if (!target && (!weak || reloc->r_pcrel)) {
			target = missing_symbol(image, name);
		}

		if (reloc->r_type == X86_64_RELOC_UNSIGNED && reloc->r_length == 3 &&
		    !reloc->r_pcrel) {
			uint64_t *slot = mapped_at(image, reloc->r_address, sizeof(*slot));
			*slot += (uintptr_t)target;
		} else if (reloc->r_type == X86_64_RELOC_BRANCH && reloc->r_length == 2 &&
		    reloc->r_pcrel) {
			int32_t *slot = mapped_at(image, reloc->r_address, sizeof(*slot));
			void *stub = jump_to(image, target);
			intptr_t displacement = (uint8_t *)stub - ((uint8_t *)slot + 4);
			if (displacement < INT32_MIN || displacement > INT32_MAX) {
				errx(2, "%s: branch relocation out of range", image->path);
			}

			*slot = (int32_t)displacement;
		} else {
			errx(2, "%s: unsupported external relocation for %s", image->path, name);
		}
	}

	const struct load_command *command = (const void *)(image->header + 1);

	for (uint32_t i = 0; i < image->header->ncmds; i++) {
		if (command->cmd == LC_SEGMENT_64) {
			const struct segment_command_64 *segment = (const void *)command;

			if (strncmp(segment->segname, "__LINKEDIT", 16) != 0) {
				if (mprotect(image->base + segment->vmaddr, segment->vmsize,
					segment->initprot) < 0) {
					err(2, "protect %s %.16s", image->path, segment->segname);
				}
			}
		}

		command = next_command(image, command);
	}

	if (mprotect(image->base + image->image_size, image->mapped_size - image->image_size,
		PROT_READ | PROT_EXEC) < 0) {
		err(2, "protect trampolines");
	}
}

void
macho_require_uuid(const struct MachOImage *image, const char *expected)
{
	const struct load_command *command = (const void *)(image->header + 1);

	for (uint32_t i = 0; i < image->header->ncmds; i++) {
		if (command->cmd == LC_UUID && command->cmdsize >= sizeof(struct uuid_command)) {
			const struct uuid_command *uuid = (const void *)command;
			char actual[37];

			uuid_unparse_upper(uuid->uuid, actual);
			if (strcmp(actual, expected) != 0) {
				errx(2,
				    "%s: ABI was generated for %s, found %s; regenerate with make abi KDK=PATH",
				    image->path, expected, actual);
			}

			return;
		}

		command = next_command(image, command);
	}

	errx(2, "%s: missing Mach-O UUID", image->path);
}

bool
macho_contains_range(const struct MachOImage *image, const void *address, size_t size,
    int protection)
{
	if (!image || !image->base || (uintptr_t)address < (uintptr_t)image->base) {
		return false;
	}

	uintptr_t offset = (uintptr_t)address - (uintptr_t)image->base;
	const struct load_command *command = (const void *)(image->header + 1);

	for (uint32_t i = 0; i < image->header->ncmds; i++) {
		if (command->cmd == LC_SEGMENT_64) {
			const struct segment_command_64 *segment = (const void *)command;

			if ((segment->initprot & protection) == protection &&
			    segment->vmaddr < image->image_size && offset >= segment->vmaddr &&
			    offset - segment->vmaddr < segment->vmsize &&
			    size <= segment->vmsize - (offset - segment->vmaddr)) {
				return true;
			}
		}

		command = (const void *)((const uint8_t *)command + command->cmdsize);
	}

	return false;
}

void
macho_close(struct MachOImage *image)
{
	munmap(image->base, image->mapped_size);
	munmap(image->file, image->file_size);
	*image = (struct MachOImage) { 0 };
}
