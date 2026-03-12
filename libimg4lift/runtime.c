#include "img4lift/runtime.h"
#include "img4lift/macho.h"

#include <dlfcn.h>
#include <err.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_prot.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ucontext.h>
#include <unistd.h>

static const struct MachOImage *diagnostic_crypto;
static const struct MachOImage *diagnostic_img4;
static uintptr_t stack_guard;
static const char *diagnostic_input;
static const char *volatile harness_operation;
static const int diagnostic_signals[] = { SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGABRT };
static struct sigaction previous_actions[sizeof(diagnostic_signals) / sizeof(*diagnostic_signals)];
static bool diagnostics_installed;

_Noreturn void
runtime_unresolved(const char *name)
{
	errx(2, "harness error: unimplemented kernel import: %s", name);
}

static void *
kernel_alloc(size_t length)
{
	return calloc(1, length);
}

static void
kernel_free(void *pointer, size_t length)
{
	(void)length;
	free(pointer);
}

static void
kernel_random(void *buffer, size_t size)
{
	arc4random_buf(buffer, size);
}

static uint64_t
kernel_cpu_features(void)
{
	/* Select the generic crypto implementations. */
	return 0;
}

static const void *
kernel_cpu_info(void)
{
	static const uint64_t generic_features[128];
	return generic_features;
}

static int
kernel_boot_arg(const char *name, void *value, int size)
{
	(void)name;
	(void)value;
	(void)size;

	return 0;
}

static void
kernel_log(const char *format, ...)
{
	va_list args;
	va_start(args, format);
	vfprintf(stderr, format, args);
	va_end(args);
}

static _Noreturn void
kernel_panic(const char *format, ...)
{
	fputs(harness_operation ? "Harness diagnostic panic: " : "Apple panic: ", stderr);
	va_list args;
	va_start(args, format);
	vfprintf(stderr, format, args);
	va_end(args);
	fputc('\n', stderr);
	_Exit(harness_operation ? 2 : 3);
}

void *
runtime_symbol(void *context, const char *name)
{
	const struct MachOImage *crypto = context;
	if (crypto) {
		void *address = macho_symbol(crypto, name);
		if (address)
			return address;
	}

	/* TODO(liv): I really doubt this is a performance issue but I haven't checked... */
	if (strcmp(name, "___stack_chk_guard") == 0) {
		return &stack_guard;
	}

	if (strcmp(name, "_IOMallocData") == 0 || strcmp(name, "_IOMalloc") == 0) {
		return (void*)kernel_alloc;
	}

	if (strcmp(name, "_IOFreeData") == 0 || strcmp(name, "_IOFree") == 0) {
		return (void*)kernel_free;
	}

	if (strcmp(name, "_read_random") == 0) {
		return (void*)kernel_random;
	}

	if (strcmp(name, "_cpuid_features") == 0 || strcmp(name, "_panic_active") == 0 || strcmp(name, "_pmap_in_ppl") == 0) {
		return (void*)kernel_cpu_features;
	}

	if (strcmp(name, "_cpuid_info") == 0) {
		return (void*)kernel_cpu_info;
	}

	if (strcmp(name, "_PE_parse_boot_argn") == 0) {
		return (void*)kernel_boot_arg;
	}

	if (strcmp(name, "_kprintf") == 0 || strcmp(name, "_printf") == 0) {
		return (void*)kernel_log;
	}

	if (strcmp(name, "_panic") == 0) {
		return (void*)kernel_panic;
	}

	/* Ditto. */
	const char *libc_symbols[] = {
		"_bzero",
		"___bzero",
		"_memcpy",
		"___memcpy_chk",
		"_memmove",
		"___memmove_chk",
		"_memset",
		"___memset_chk",
		"_memset_s",
		"_memcmp",
		"_strlen",
		"_strcmp",
		"_strncmp",
		"_strtoul",
		"_snprintf",
		"___stack_chk_fail",
		"_mach_absolute_time",
	};

	for (size_t i = 0; i < sizeof(libc_symbols) / sizeof(*libc_symbols); i++) {
		if (strcmp(name, libc_symbols[i]) == 0) {
			if (strcmp(name, "___bzero") == 0)
				return bzero;

			return dlsym(RTLD_DEFAULT, name + 1);
		}
	}

	return NULL;
}

void
runtime_set_input(const char *name)
{
	diagnostic_input = name;
}

void
runtime_clear_diagnostics(void)
{
	if (diagnostics_installed) {
		for (size_t i = 0; i < sizeof(diagnostic_signals) / sizeof(*diagnostic_signals);
		    i++)
			sigaction(diagnostic_signals[i], &previous_actions[i], NULL);

		diagnostics_installed = false;
	}

	diagnostic_input = NULL;
	harness_operation = NULL;
	diagnostic_crypto = NULL;
	diagnostic_img4 = NULL;
}

_Noreturn void
runtime_harness_error(const char *reason)
{
	errx(2, "harness ABI/boundary error (%s): %s",
	    diagnostic_input ? diagnostic_input : "buffer", reason);
}

const char *
runtime_harness_operation(const char *operation)
{
	const char *previous = harness_operation;
	harness_operation = operation;
	return previous;
}

void
runtime_abi_read(void *destination, const void *source, size_t size, const char *field)
{
	/* Foreign ABI pointers can be wrong even when they look like valid addresses.
	 * Ask the VM to perform the read so an inaccessible page is a checked error. */
	mach_vm_size_t copied = 0;
	if (!source || size > UINTPTR_MAX - (uintptr_t)source) {
		runtime_harness_error(field);
	}

	const char *previous = runtime_harness_operation(field);
	kern_return_t result = mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)source,
	    size, (mach_vm_address_t)destination, &copied);
	runtime_harness_operation(previous);
	if (result != KERN_SUCCESS || copied != size) {
		errx(2,
		    "harness ABI/boundary error (%s): cannot read %s at %p (%zu bytes, Mach result %d)",
		    diagnostic_input ? diagnostic_input : "buffer", field, source, size, result);
	}
}

static void
signal_text(const char *text)
{
	size_t length = 0;
	while (text[length])
		length++;

	(void)write(STDERR_FILENO, text, length);
}

static void
signal_hex(uintptr_t value)
{
	char text[2 + sizeof(value) * 2];
	const char digits[] = "0123456789abcdef";
	text[0] = '0';
	text[1] = 'x';
	for (size_t i = sizeof(text); i > 2; i--) {
		text[i - 1] = digits[value & 15];
		value >>= 4;
	}

	(void)write(STDERR_FILENO, text, sizeof(text));
}

static void
crash_handler(int signal, siginfo_t *info, void *context)
{
	ucontext_t *uc = context;
	uintptr_t pc = uc->uc_mcontext->__ss.__rip;
	const struct MachOImage *apple = NULL;
	if (macho_contains_range(diagnostic_crypto, (const void *)pc, 1, VM_PROT_EXECUTE)) {
		apple = diagnostic_crypto;
	} else if (macho_contains_range(diagnostic_img4, (const void *)pc, 1, VM_PROT_EXECUTE)) {
		apple = diagnostic_img4;
	}

	const char *operation = harness_operation;
	signal_text(operation ?
		"Harness diagnostic fault" :
		(apple ? "Apple instruction fault" : "Harness/host instruction fault"));
	if (operation) {
		signal_text(" (operation: ");
		signal_text(operation);
		signal_text(")");
	}
	if (diagnostic_input) {
		signal_text(" (input: ");
		signal_text(diagnostic_input);
		signal_text(")");
	}

	signal_text(": signal ");
	signal_hex((uintptr_t)signal);
	signal_text(", address=");
	signal_hex((uintptr_t)info->si_addr);
	signal_text(", rip=");
	signal_hex(pc);
	if (apple) {
		signal_text(" (");
		signal_text(apple->path);
		signal_text(" + ");
		signal_hex(pc - (uintptr_t)apple->base);
		signal_text(")");
	}

	signal_text("\n");
	_Exit(apple && !operation ? 3 : 2);
}

void
runtime_initialize(const struct MachOImage *crypto, const struct MachOImage *img4,
    bool diagnostics)
{
	arc4random_buf(&stack_guard, sizeof(stack_guard));
	diagnostic_crypto = crypto;
	diagnostic_img4 = img4;
	if (!diagnostics) {
		return;
	}

	struct sigaction action = { 0 };
	action.sa_sigaction = crash_handler;
	action.sa_flags = SA_SIGINFO;
	for (size_t i = 0; i < sizeof(diagnostic_signals) / sizeof(*diagnostic_signals); i++) {
		if (sigaction(diagnostic_signals[i], &action, &previous_actions[i]) != 0) {
			err(2, "install crash diagnostics");
		}
	}

	diagnostics_installed = true;
}
