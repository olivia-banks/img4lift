/* clang-format Language: C */
#ifndef IMG4TRACE_COVERAGE_H
#define IMG4TRACE_COVERAGE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

struct CoverageRegion {
	const char *label;
	const void *base;
	size_t size;
};

void coverage_init(void);
void coverage_add_region(const char *label, const void *base, size_t size);
int coverage_supported(void);
void coverage_begin(void);
void coverage_end(void);

size_t coverage_block_count(void);
void coverage_report(FILE *out);
void coverage_reset(void);

void coverage_set_afl_map(uint8_t *map, size_t size);
void coverage_clear_afl_map(void);

void coverage_shutdown(void);

#endif
