#include "coverage.h"

#include <frida-gum.h>

#include <err.h>
#include <stdint.h>
#include <string.h>

#define MAX_REGIONS 16

struct RegionState {
	struct CoverageRegion info;
	GHashTable *blocks; /* block start address -> instructions retired */
	uintptr_t low;
	uintptr_t high;
};

static struct RegionState regions[MAX_REGIONS];
static size_t region_count;
static GumStalker *stalker;
static GumStalkerTransformer *transformer;
static uint8_t *afl_map;
static size_t afl_map_size;
static uint32_t afl_prev_loc;

static struct RegionState *
region_containing(gconstpointer address, size_t *index)
{
	uintptr_t value = (uintptr_t)address;

	for (size_t i = 0; i < region_count; i++) {
		struct RegionState *region = &regions[i];

		if (value >= (uintptr_t)region->info.base &&
		    value < (uintptr_t)region->info.base + region->info.size) {
			if (index) {
				*index = i;
			}

			return region;
		}
	}

	return NULL;
}

/* ASLR-stable block ID calcuation. */
static uint32_t
block_id(size_t region_index, const struct RegionState *region, uintptr_t block_start)
{
	uint32_t offset = (uint32_t)(block_start - (uintptr_t)region->info.base);

	return ((uint32_t)region_index * 0x9e3779b1u) ^ offset;
}

static void
record_edge(uint32_t id)
{
	uint32_t edge = (id ^ afl_prev_loc) & (uint32_t)(afl_map_size - 1);

	if (afl_map[edge] != 0xff) {
		afl_map[edge]++;
	}

	afl_prev_loc = (id >> 1) & (uint32_t)(afl_map_size - 1);
}

static void
record_block(struct RegionState *region, uintptr_t block_start, guint instructions)
{
	gpointer key = (gpointer)block_start;
	gpointer existing = g_hash_table_lookup(region->blocks, key);
	guint total = existing ? GPOINTER_TO_UINT(existing) + instructions : instructions;

	g_hash_table_insert(region->blocks, key, GUINT_TO_POINTER(total));

	if (block_start < region->low) {
		region->low = block_start;
	}

	if (block_start > region->high) {
		region->high = block_start;
	}
}

/* Coverage tracking for each basic block through Stalker transformation. */
static void
on_transform(GumStalkerIterator *iterator, GumStalkerOutput *output, gpointer user_data)
{
	(void)output;
	(void)user_data;

	const cs_insn *insn;
	struct RegionState *region = NULL;
	size_t region_index = 0;
	uintptr_t block_start = 0;
	guint instructions = 0;

	while (gum_stalker_iterator_next(iterator, &insn)) {
		if (instructions == 0) {
			block_start = (uintptr_t)insn->address;
			region = region_containing((gconstpointer)block_start, &region_index);
		}

		instructions++;
		gum_stalker_iterator_keep(iterator);
	}

	if (region) {
		record_block(region, block_start, instructions);
		if (afl_map) {
			record_edge(block_id(region_index, region, block_start));
		}
	}
}

void
coverage_init(void)
{
	gum_init_embedded();
	stalker = gum_stalker_new();
	transformer = gum_stalker_transformer_make_from_callback(on_transform, NULL, NULL);
}

void
coverage_add_region(const char *label, const void *base, size_t size)
{
	if (region_count >= MAX_REGIONS) {
		errx(2, "too many coverage regions");
	}

	regions[region_count++] = (struct RegionState) {
		.info = { .label = label, .base = base, .size = size },
		.blocks = g_hash_table_new(g_direct_hash, g_direct_equal),
		.low = UINTPTR_MAX,
		.high = 0,
	};
}

int
coverage_supported(void)
{
	return gum_stalker_is_supported();
}

void
coverage_begin(void)
{
	gum_stalker_follow_me(stalker, transformer, NULL);
}

void
coverage_end(void)
{
	gum_stalker_unfollow_me(stalker);
}

size_t
coverage_block_count(void)
{
	size_t total = 0;

	for (size_t i = 0; i < region_count; i++) {
		total += g_hash_table_size(regions[i].blocks);
	}

	return total;
}

void
coverage_report(FILE *out)
{
	for (size_t i = 0; i < region_count; i++) {
		struct RegionState *region = &regions[i];
		guint blocks = g_hash_table_size(region->blocks);
		GHashTableIter iter;

		gpointer key, value;
		size_t instructions = 0;

		g_hash_table_iter_init(&iter, region->blocks);
		while (g_hash_table_iter_next(&iter, &key, &value)) {
			instructions += GPOINTER_TO_UINT(value);
		}

		fprintf(out, "%-12s blocks=%-6u instructions=%-8zu", region->info.label, blocks, instructions);
		if (blocks) {
			fprintf(out, " span=+0x%zx..+0x%zx (region +0x0..+0x%zx)",
			    region->low - (uintptr_t)region->info.base,
			    region->high - (uintptr_t)region->info.base, region->info.size);
		}

		fprintf(out, "\n");
	}
}

void
coverage_reset(void)
{
	for (size_t i = 0; i < region_count; i++) {
		struct RegionState *region = &regions[i];

		g_hash_table_remove_all(region->blocks);
		region->low = UINTPTR_MAX;
		region->high = 0;
	}

	afl_prev_loc = 0;
	if (afl_map) {
		memset(afl_map, 0, afl_map_size);
	}
}

void
coverage_set_afl_map(uint8_t *map, size_t size)
{
	if (size == 0 || (size & (size - 1)) != 0) {
		errx(2, "AFL coverage map size must be a nonzero power of two");
	}

	afl_map = map;
	afl_map_size = size;
	afl_prev_loc = 0;
	memset(afl_map, 0, afl_map_size);
}

void
coverage_clear_afl_map(void)
{
	afl_map = NULL;
	afl_map_size = 0;
	afl_prev_loc = 0;
}

void
coverage_shutdown(void)
{
	for (size_t i = 0; i < region_count; i++) {
		g_hash_table_destroy(regions[i].blocks);
	}

	region_count = 0;
	coverage_clear_afl_map();
	g_object_unref(transformer);
	g_object_unref(stalker);
	transformer = NULL;
	stalker = NULL;
	gum_deinit_embedded();
}
