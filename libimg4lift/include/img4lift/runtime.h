/* clang-format Language: C */
#ifndef IMG4VERIFY_RUNTIME_H
#define IMG4VERIFY_RUNTIME_H

#include <stdbool.h>
#include <stddef.h>

struct MachOImage;

void *runtime_symbol(void *context, const char *name);
_Noreturn void runtime_unresolved(const char *name);
void runtime_set_input(const char *name);
void runtime_clear_diagnostics(void);
_Noreturn void runtime_harness_error(const char *reason);
void runtime_abi_read(void *destination, const void *source, size_t size, const char *field);
const char *runtime_harness_operation(const char *operation);
void runtime_initialize(const struct MachOImage *crypto, const struct MachOImage *img4, bool diagnostics);

#endif
