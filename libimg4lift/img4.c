#include "img4lift/img4.h"
#include "img4lift/macho.h"
#include "img4lift/runtime.h"

#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/vm_prot.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define TAG_DGST 0x44475354u

_Static_assert(IMG4_ABI_CONTEXT_PAYLOAD_RAW + IMG4_ABI_DER_ITEM_SIZE <= IMG4_ABI_CONTEXT_SIZE,
    "payload raw context bounds");
_Static_assert(IMG4_ABI_CONTEXT_PAYLOAD + IMG4_ABI_CONTEXT_PAYLOAD_SIZE <= IMG4_ABI_CONTEXT_SIZE,
    "payload context bounds");
_Static_assert(IMG4_ABI_CONTEXT_MANIFEST_SIGNATURE + IMG4_ABI_DER_ITEM_SIZE <=
	IMG4_ABI_CONTEXT_SIZE,
    "manifest signature context bounds");
_Static_assert(IMG4_ABI_CONTEXT_PAYLOAD_DIGEST + IMG4_ABI_SHA384_SIZE <= IMG4_ABI_CONTEXT_SIZE,
    "payload digest context bounds");
_Static_assert(IMG4_ABI_CONTEXT_MANIFEST_DIGEST + IMG4_ABI_SHA384_SIZE <= IMG4_ABI_CONTEXT_SIZE,
    "manifest digest context bounds");
_Static_assert(IMG4_ABI_CONTEXT_PROPERTIES_DIGEST + IMG4_ABI_SHA384_SIZE <= IMG4_ABI_CONTEXT_SIZE,
    "properties digest context bounds");
_Static_assert(IMG4_ABI_CONTEXT_PAYLOAD_DIGEST_VALID < IMG4_ABI_CONTEXT_SIZE &&
	IMG4_ABI_CONTEXT_MANIFEST_DIGEST_VALID < IMG4_ABI_CONTEXT_SIZE,
    "digest flag bounds");
_Static_assert(IMG4_ABI_HYBRID_RSA_KEY_OFFSET + IMG4_ABI_HYBRID_RSA_KEY_SIZE <=
	    IMG4_ABI_HYBRID_KEY_SIZE &&
	IMG4_ABI_HYBRID_RSA_SIGNATURE_OFFSET + IMG4_ABI_HYBRID_RSA_SIGNATURE_SIZE <=
	    IMG4_ABI_HYBRID_SIGNATURE_SIZE,
    "hybrid RSA component bounds");

struct ImplementationInfo {
	const char *name;
	const char *symbol;
};

static const struct ImplementationInfo implementations[] = {
	{ "secure-boot-g2-hybrid", "_kImg4DecodeAppleSecureBootG2HybridScheme3Sha384IM4C" },
	{ "secure-boot-global-hybrid", "_kImg4DecodeAppleSecureBootGlobalG1Hybrid3Sha384IM4C" },
	{ "cryptex1-hybrid", "_kImg4DecodeCryptex1G1HybridScheme3Sha384IM4C" },
	{ "cryptex1-global-hybrid", "_kImg4DecodeCryptex1GlobalG1HybridScheme3Sha384IM4C" },
	{ "wireless-hybrid", "_kImg4DecodeWirelessG1HybridScheme3Sha384IM4C" },
	{ "secure-boot-g7-rsa", "_kImg4DecodeSecureBootG7Rsa4kSha384IM4C" },
	{ "secure-boot-global-rsa", "_kImg4DecodeSecureBootGlobalG1Rsa4kSha384IM4C" },
	{ "secure-boot-rsa-im4c", "_kImg4DecodeSecureBootRsa4kSha384IM4C" },
	{ "secure-boot-rsa-x509", "_kImg4DecodeSecureBootRsa4kSha384" },
	{ "x86-rsa-x509", "_kImg4DecodeSecureBootRsa4kSha384X86" },
	{ "ddi-rsa-x509", "_kImg4DecodeSecureBootRsa4kSha384DDI" },
	{ "ddi-global-rsa-x509", "_kImg4DecodeSecureBootRsa4kSha384DDIGlobal" },
	{ "wireless-rsa-x509", "_kImg4DecodeSecureBootRsa4kSha384AWG1" },
	{ "avp-rsa-x509", "_kImg4DecodeSecureBootRsa4kSha384AVP" },
	{ "local-policy-rsa-x509", "_kImg4DecodeLocalPolicyRsa4kSha384" },
	{ "repair-rsa-im4c", "_kImg4DecodeRepairG1Rsa4kSha384IM4C" },
	{ "ped-rsa-x509", "_kImg4DecodePEDRsa4kSha384" },
	{ "cryptex-rsa", "_kImg4DecodeCryptexG1Rsa4kSha384IM4C" },
	{ "cryptex-global-rsa", "_kImg4DecodeCryptexGlobalG1Rsa4kSha384IM4C" },
	{ "avp-rsa", "_kImg4DecodeAVPSecureBootG2Rsa4kSha384IM4C" },
	{ "local-policy-hybrid", "_kImg4DecodeAppleLocalPolicyG1HybridScheme3Sha384IM4C" },
	{ "local-policy-rsa", "_kImg4DecodeLocalPolicyTatsuG8Rsa4kSha384IM4C" },
};

struct BoundImplementation {
	const struct ImplementationInfo *info;
	struct IMG4Implementation original;
	size_t digest_size;
	bool hybrid;
};

struct IMG4Verifier {
	const struct MachOImage *image;
	struct BoundImplementation
	    implementations[sizeof(implementations) / sizeof(*implementations)];
	int (*decode)(const struct DERItem *, struct DERDecoded *);
	int (*init_sequence)(const struct DERItem *, struct DERSequence *);
	int (*next)(struct DERSequence *, struct DERDecoded *);
	int (*init_img4)(const void *, size_t, struct IMG4Context *);
	int (*init_manifest)(const void *, size_t, struct IMG4Context *);
	int (*init_payload)(const void *, size_t, struct IMG4Context *);
	int (*get_type)(const struct IMG4Context *, uint32_t *);
	int (*manifest_exists)(const struct IMG4Context *, bool *);
	int (*decode_property)(const struct DERItem *, uint64_t, struct DERProperty *);
	int (*perform)(uint32_t, struct IMG4Context *, const struct TrustCallbacks *,
	    const struct IMG4Implementation *, void *);
	int (*perform_manifest)(struct IMG4Context *, const struct TrustCallbacks *,
	    const struct IMG4Implementation *, void *);
	int (*verify_chain)(const void *, size_t, const void *, size_t, const void **, size_t *,
	    const void **, size_t *, const struct IMG4Implementation *, void *);
	img4_signature_fn hybrid_signature;
	img4_signature_fn rsa_signature;
	const uint8_t *(*cast_key)(const void *, size_t);
	const uint8_t *(*cast_signature)(const void *, size_t);
};

static void report(FILE *output, const char *format, ...) __attribute__((format(printf, 2, 3)));

static void
report(FILE *output, const char *format, ...)
{
	if (!output) {
		return;
	}

	va_list args;

	va_start(args, format);
	vfprintf(output, format, args);
	va_end(args);
}

static bool
buffer_contains(struct IMG4Buffer buffer, const void *pointer, size_t length)
{
	if (!buffer.data || !pointer || (uintptr_t)pointer < (uintptr_t)buffer.data) {
		return false;
	}

	uintptr_t offset = (uintptr_t)pointer - (uintptr_t)buffer.data;

	return offset <= buffer.length && length <= buffer.length - offset;
}

static struct DERItem
context_item(const struct IMG4Context *context, size_t offset, const char *field)
{
	struct DERItem item;

	if (offset > sizeof(context->bytes) || sizeof(item) > sizeof(context->bytes) - offset) {
		runtime_harness_error(field);
	}

	memcpy(&item, context->bytes + offset, sizeof(item));

	return item;
}

static void
validate_context(const struct IMG4Context *context, struct IMG4Buffer input)
{
	/* The recovered fields are views into the borrowed input. Check every parser
	 * output used by subsequent KDK calls before handing the context back to them. */
	static const struct {
		size_t offset;
		const char *field;
	} fields[] = {
		{ IMG4_ABI_CONTEXT_PAYLOAD_RAW, "context.payload_raw" },
		{ IMG4_ABI_CONTEXT_MANIFEST_RAW, "context.manifest_raw" },
		{ IMG4_ABI_CONTEXT_MANIFEST_BODY, "context.manifest_body" },
		{ IMG4_ABI_CONTEXT_MANIFEST_DICTIONARY, "context.manifest_dictionary" },
		{ IMG4_ABI_CONTEXT_OBJECT_DICTIONARY, "context.object_dictionary" },
		{ IMG4_ABI_CONTEXT_PAYLOAD_MAGIC, "context.payload.magic" },
		{ IMG4_ABI_CONTEXT_PAYLOAD_TYPE, "context.payload.type" },
		{ IMG4_ABI_CONTEXT_PAYLOAD_VERSION, "context.payload.version" },
		{ IMG4_ABI_CONTEXT_PAYLOAD_DATA, "context.payload.data" },
		{ IMG4_ABI_CONTEXT_PAYLOAD_KEYBAG, "context.payload.keybag" },
		{ IMG4_ABI_CONTEXT_PAYLOAD_COMPRESSION, "context.payload.compression" },
		{ IMG4_ABI_CONTEXT_MANIFEST_MAGIC, "context.manifest.magic" },
		{ IMG4_ABI_CONTEXT_MANIFEST_VERSION, "context.manifest.version" },
		{ IMG4_ABI_CONTEXT_MANIFEST_PROPERTIES, "context.manifest.properties" },
		{ IMG4_ABI_CONTEXT_MANIFEST_SIGNATURE, "context.manifest.signature" },
		{ IMG4_ABI_CONTEXT_MANIFEST_CERTIFICATES, "context.manifest.certificates" },
		{ IMG4_ABI_CONTEXT_CERTIFICATE_PROPERTIES, "context.certificate_properties" },
		{ IMG4_ABI_CONTEXT_RESTORE_MAGIC, "context.restore.magic" },
		{ IMG4_ABI_CONTEXT_RESTORE_INFO, "context.restore.info" },
	};

	for (size_t i = 0; i < sizeof(fields) / sizeof(*fields); i++) {
		struct DERItem item = context_item(context, fields[i].offset, fields[i].field);

		if (!item.data && !item.length) {
			continue;
		}

		if (!buffer_contains(input, item.data, item.length)) {
			runtime_harness_error(fields[i].field);
		}
	}
}

struct TrustState {
	const struct IMG4Verifier *verifier;
	const struct IMG4Implementation *original;
	const struct IMG4Implementation *callback_implementation;
	FILE *output;
	struct IMG4Buffer input;
	struct IMG4Buffer manifest;
	struct IMG4Buffer diagnostic_digest;
	struct IMG4Context *context;
	bool verbose;
	bool has_payload;
	bool digest_seen;
	bool digest_matches;
	bool chain_active;
	bool chain_called;
	bool manifest_signature_called;
	bool certificate_called;
	bool hybrid;
	bool hybrid_encoding_valid;
	bool hybrid_rsa_called;
	bool hybrid_mldsa_called;
	int hybrid_rsa_result;
	int hybrid_mldsa_result;
	int chain_result;
	int manifest_signature_result;
	int certificate_result;
	size_t digest_size;
	const struct DERItem *test_root;
};

static struct TrustState *active_state;

static struct TrustState *
require_active_state(void)
{
	if (!active_state) {
		runtime_harness_error("Apple callback outside a verifier invocation");
	}

	return active_state;
}

static bool
state_contains(const struct TrustState *state, const void *pointer, size_t length)
{
	return buffer_contains(state->input, pointer, length) ||
	    buffer_contains(state->manifest, pointer, length);
}

static const char *
der_error(int result)
{
	switch (result) {
	case 0:
		return "success";
	case 1:
		return "end of sequence";
	case 2:
		return "unexpected tag";
	case 3:
		return "decode error";
	case 4:
		return "unimplemented";
	case 5:
		return "incomplete sequence";
	case 6:
		return "parameter error";
	case 7:
		return "buffer overflow";
	default:
		return "verification error";
	}
}

static void
print_hex(FILE *output, const uint8_t *data, size_t size)
{
	for (size_t i = 0; i < size; i++) {
		report(output, "%02x", data[i]);
	}
}

static void
tag_string(uint32_t tag, char text[5])
{
	for (int i = 0; i < 4; i++) {
		unsigned char byte = tag >> (24 - i * 8);
		text[i] = isprint(byte) ? byte : '?';
	}

	text[4] = '\0';
}

static int
trace_signature(const void *key, size_t key_size, const void *signature, size_t signature_size,
    const void *digest, size_t digest_size, const struct IMG4Implementation *implementation,
    void *context)
{
	struct TrustState *state = require_active_state();

	if (implementation != state->callback_implementation) {
		runtime_harness_error("unexpected signature callback implementation");
	}

	int result = state->original->signature(key, key_size, signature, signature_size, digest,
	    digest_size, implementation, context);

	if (!state->chain_active) {
		state->manifest_signature_called = true;
		state->manifest_signature_result = result;
		state->hybrid = state->original->signature == state->verifier->hybrid_signature;
		if (state->hybrid && state->output) {
			if (result == 0) {
				state->hybrid_encoding_valid = true;
				state->hybrid_rsa_called = true;
				state->hybrid_mldsa_called = true;
			} else if (key_size == IMG4_ABI_HYBRID_KEY_SIZE &&
			    signature_size == IMG4_ABI_HYBRID_SIGNATURE_SIZE &&
			    digest_size == IMG4_ABI_SHA384_SIZE) {
				struct IMG4Buffer digest_span = state->context ?
				    (struct IMG4Buffer) { state->context->bytes,
					    sizeof(state->context->bytes) } :
				    state->diagnostic_digest;
				if ((!state_contains(state, key, key_size) &&
					!macho_contains_range(state->verifier->image, key, key_size,
					    VM_PROT_READ)) ||
				    !state_contains(state, signature, signature_size) ||
				    !buffer_contains(digest_span, digest, digest_size)) {
					runtime_harness_error(
					    "hybrid diagnostic buffers outside known storage");
				}

				const char *previous = runtime_harness_operation(
				    "hybrid component diagnostics");
				const uint8_t *hybrid_key = state->verifier->cast_key(key,
				    key_size);
				const uint8_t *hybrid_signature =
				    state->verifier->cast_signature(signature, signature_size);
				state->hybrid_encoding_valid = hybrid_key && hybrid_signature;
				if (state->hybrid_encoding_valid) {
					/* The casts are checked before applying the extracted
					 * component offsets. */
					if (hybrid_key != key || hybrid_signature != signature ||
					    key_size != IMG4_ABI_HYBRID_KEY_SIZE ||
					    signature_size != IMG4_ABI_HYBRID_SIGNATURE_SIZE) {
						runtime_harness_error(
						    "hybrid cast returned an unexpected layout");
					}

					state->hybrid_rsa_called = true;
					state->hybrid_rsa_result = state->verifier->rsa_signature(
					    hybrid_key + IMG4_ABI_HYBRID_RSA_KEY_OFFSET,
					    IMG4_ABI_HYBRID_RSA_KEY_SIZE,
					    hybrid_signature + IMG4_ABI_HYBRID_RSA_SIGNATURE_OFFSET,
					    IMG4_ABI_HYBRID_RSA_SIGNATURE_SIZE, digest, digest_size,
					    implementation, context);
					if (state->hybrid_rsa_result == 0) {
						state->hybrid_mldsa_called = true;
						state->hybrid_mldsa_result = result;
					}
				}

				runtime_harness_operation(previous);
			}
		}
	}

	if (state->verbose) {
		report(state->output, "  %s signature (%zu-byte key, %zu-byte signature): %d\n",
		    state->chain_active ? "Certificate" : "Manifest", key_size, signature_size,
		    result);
	}

	return result;
}

static int
trace_chain(const void *certificates, size_t length, const void **key, size_t *key_length,
    const void **properties, size_t *properties_length,
    const struct IMG4Implementation *implementation, void *context)
{
	struct TrustState *state = require_active_state();

	if (implementation != state->callback_implementation || context != state) {
		runtime_harness_error("unexpected chain callback implementation or context");
	}

	state->chain_active = true;
	state->chain_called = true;
	int result;

	if (state->test_root) {
		/* A root generated for the self-test is passed explicitly to Apple's chain
		 * verifier. */
		result = state->verifier->verify_chain(state->test_root->data,
		    state->test_root->length, certificates, length, key, key_length, properties,
		    properties_length, implementation, context);
	} else {
		result = state->original->chain(certificates, length, key, key_length, properties,
		    properties_length, implementation, context);
	}

	state->chain_result = result;
	state->chain_active = false;

	return result;
}

static int
trace_certificate(struct IMG4Context *context, void *opaque)
{
	struct TrustState *state = require_active_state();

	if (opaque != state || context != state->context) {
		runtime_harness_error("unexpected certificate callback context");
	}

	state->certificate_called = true;
	int result = state->original->certificate(context, opaque);

	state->certificate_result = result;

	return result;
}

static int
property_callback(uint32_t tag, const struct PropertyItem *item, uint32_t section, void *opaque)
{
	struct TrustState *state = require_active_state();

	if (opaque != state || section > 1) {
		runtime_harness_error("unexpected property callback context or section");
	}

	bool check_digest = section == 1 && tag == TAG_DGST && state->has_payload;

	if (!check_digest && (!state->verbose || !state->output)) {
		return 0;
	}

	struct PropertyItem snapshot;

	runtime_abi_read(&snapshot, item, sizeof(snapshot), "property callback item");
	struct DERItem encoded = { .data = snapshot.data, .length = snapshot.length };

	if (!state_contains(state, encoded.data, encoded.length)) {
		runtime_harness_error("property callback item data outside input");
	}

	struct DERProperty decoded = { 0 };
	const char *previous = runtime_harness_operation("property callback re-decode");
	int result = state->verifier->decode_property(&encoded,
	    IMG4_ABI_DER_TAG_PRIVATE_CONSTRUCTED | tag, &decoded);

	runtime_harness_operation(previous);
	if (result != 0) {
		return result;
	}

	if (!buffer_contains((struct IMG4Buffer) { encoded.data, encoded.length },
		decoded.value.data, decoded.value.length)) {
		runtime_harness_error("decoded property points outside its DER input");
	}

	if (state->verbose && state->output) {
		char name[5];

		tag_string(tag, name);
		report(state->output, "  %s %s: ", section == 0 ? "MANP" : "OBJP", name);
		size_t displayed = decoded.value.length > 64 ? 64 : decoded.value.length;

		print_hex(state->output, decoded.value.data, displayed);
		if (displayed != decoded.value.length) {
			report(state->output, "... (%zu bytes)", decoded.value.length);
		}

		report(state->output, "\n");
	}

	/* The KDK computes the digest of the full IM4P before invoking this callback. */
	if (check_digest) {
		if (state->digest_seen) {
			state->digest_matches = false;
			return 6;
		}

		state->digest_seen = true;
		state->digest_matches = decoded.value_tag == 4 &&
		    decoded.value.length == state->digest_size &&
		    memcmp(decoded.value.data,
			state->context->bytes + IMG4_ABI_CONTEXT_PAYLOAD_DIGEST,
			state->digest_size) == 0;
		if (!state->digest_matches) {
			return 6;
		}
	}

	return 0;
}

struct IMG4Verifier *
img4_verifier_create(const struct MachOImage *image)
{
	struct IMG4Verifier *verifier = calloc(1, sizeof(*verifier));

	if (!verifier) {
		err(2, "allocate verifier");
	}

	verifier->image = image;
	void (*initialize)(void) = macho_require(image, "_kmod_crypto_init");

	initialize();
	verifier->decode = macho_require(image, "_DERDecodeItem");
	verifier->init_sequence = macho_require(image, "_DERDecodeSeqContentInit");
	verifier->next = macho_require(image, "_DERDecodeSeqNext");
	verifier->init_img4 = macho_require(image, "_Img4DecodeInit");
	verifier->init_manifest = macho_require(image, "_Img4DecodeInitManifest");
	verifier->init_payload = macho_require(image, "_Img4DecodeInitPayload");
	verifier->get_type = macho_require(image, "_Img4DecodeGetPayloadType");
	verifier->manifest_exists = macho_require(image, "_Img4DecodeManifestExists");
	verifier->decode_property = macho_require(image, "_DERImg4DecodeProperty");
	verifier->perform = macho_require(image, "_Img4DecodePerformTrustEvaluationWithCallbacks");
	verifier->perform_manifest = macho_require(image,
	    "_Img4DecodePerformManifestTrustEvaluationWithCallbacks");
	verifier->verify_chain = macho_require(image, "_Img4DecodeVerifyChainIM4C");
	verifier->hybrid_signature = macho_require(image, "_verify_signature_hybrid_scheme3");
	verifier->rsa_signature = macho_require(image, "_verify_signature_rsa4096_fixed");
	verifier->cast_key = macho_require(image, "_hybrid_scheme3_pubkey_cast");
	verifier->cast_signature = macho_require(image, "_hybrid_scheme3_signature_cast");
	for (size_t i = 0; i < sizeof(implementations) / sizeof(*implementations); i++) {
		struct BoundImplementation *bound = &verifier->implementations[i];

		bound->info = &implementations[i];
		const void *address = macho_require(image, bound->info->symbol);

		if (!macho_contains_range(image, address, sizeof(bound->original), VM_PROT_READ)) {
			runtime_harness_error("implementation descriptor outside mapped image");
		}

		runtime_abi_read(&bound->original, address, sizeof(bound->original),
		    bound->info->symbol);
		const struct IMG4Implementation *original = &bound->original;

		if (!macho_contains_range(image, original->digest_spec,
			IMG4_ABI_DIGEST_SPEC_SIZE_OFFSET + sizeof(bound->digest_size),
			VM_PROT_READ)) {
			runtime_harness_error("digest specification outside mapped image");
		}

		if (!macho_contains_range(image, original->digest, 1, VM_PROT_EXECUTE) ||
		    !macho_contains_range(image, original->chain, 1, VM_PROT_EXECUTE) ||
		    !macho_contains_range(image, original->signature, 1, VM_PROT_EXECUTE) ||
		    !macho_contains_range(image, original->certificate, 1, VM_PROT_EXECUTE)) {
			runtime_harness_error("implementation function pointer outside Apple code");
		}

		runtime_abi_read(&bound->digest_size,
		    (const uint8_t *)original->digest_spec + IMG4_ABI_DIGEST_SPEC_SIZE_OFFSET,
		    sizeof(bound->digest_size), "implementation digest_spec.size");
		if (!bound->digest_size || bound->digest_size > IMG4_ABI_SHA384_SIZE) {
			runtime_harness_error("unsupported implementation digest size");
		}

		bound->hybrid = original->signature == verifier->hybrid_signature;
	}

	return verifier;
}

void
img4_verifier_destroy(struct IMG4Verifier *verifier)
{
	free(verifier);
}

bool
img4_implementation_exists(const struct IMG4Verifier *verifier, const char *name)
{
	for (size_t i = 0;
	    i < sizeof(verifier->implementations) / sizeof(*verifier->implementations); i++) {
		if (strcmp(name, verifier->implementations[i].info->name) == 0) {
			return true;
		}
	}

	return false;
}

void
img4_list_implementations(void)
{
	for (size_t i = 0; i < sizeof(implementations) / sizeof(*implementations); i++) {
		puts(implementations[i].name);
	}
}

static const char *
stage_result(bool called, int result)
{
	if (!called) {
		return "not reached";
	}

	return result == 0 ? "PASS" : "FAIL";
}

static void
print_hybrid_results(FILE *output, const struct TrustState *state)
{
	report(output, "  Hybrid encoding: %s\n", state->hybrid_encoding_valid ? "PASS" : "FAIL");
	report(output, "  RSA-4096: %s\n",
	    stage_result(state->hybrid_rsa_called, state->hybrid_rsa_result));
	report(output, "  ML-DSA-87: %s\n",
	    stage_result(state->hybrid_mldsa_called, state->hybrid_mldsa_result));
}

static int
evaluate(const struct IMG4Verifier *verifier, const struct IMG4Context *parsed, uint32_t type,
    bool has_payload, const struct IMG4Options *options, const struct BoundImplementation *bound,
    struct IMG4Buffer input, struct IMG4Buffer manifest, const struct DERItem *test_root)
{
	struct IMG4Context context = *parsed;
	FILE *output = options->output;
	const struct IMG4Implementation *original = &bound->original;
	struct IMG4Implementation implementation = *original;

	implementation.chain = trace_chain;
	implementation.signature = trace_signature;
	implementation.certificate = trace_certificate;
	struct TrustState state = {
		.verifier = verifier,
		.output = output,
		.input = input,
		.manifest = manifest,
		.original = original,
		.callback_implementation = &implementation,
		.context = &context,
		.verbose = options->verbose,
		.has_payload = has_payload,
		.digest_size = bound->digest_size,
		.test_root = test_root,
	};

	struct TrustCallbacks callbacks = { .property = property_callback };

	report(output, "Implementation: %s%s\n", bound->info->name,
	    test_root ? " (self-test root)" : "");
	int result;

	if (active_state) {
		runtime_harness_error("verifier is already active");
	}

	active_state = &state;
	if (has_payload) {
		result = verifier->perform(type, &context, &callbacks, &implementation, &state);
	} else {
		result = verifier->perform_manifest(&context, &callbacks, &implementation, &state);
	}

	active_state = NULL;
	report(output, "  Certificate chain: %s",
	    stage_result(state.chain_called, state.chain_result));
	if (state.chain_called) {
		report(output, " (%d)", state.chain_result);
	}

	report(output, "\n  Manifest signature: %s",
	    stage_result(state.manifest_signature_called, state.manifest_signature_result));
	if (state.manifest_signature_called) {
		report(output, " (%d)", state.manifest_signature_result);
	}

	report(output, "\n");
	if (state.hybrid) {
		print_hybrid_results(output, &state);
	}

	report(output, "  Certificate properties: %s",
	    stage_result(state.certificate_called, state.certificate_result));
	if (state.certificate_called) {
		report(output, " (%d)", state.certificate_result);
	}

	if (has_payload) {
		report(output, "\n  Payload digest: %s",
		    state.digest_seen ? (state.digest_matches ? "PASS" : "FAIL") : "not reached");
	}

	report(output, "\n  Trust evaluation: %d (%s)\n", result, der_error(result));
	if (options->verbose && output && context.bytes[IMG4_ABI_CONTEXT_MANIFEST_DIGEST_VALID]) {
		report(output, "  Manifest digest: ");
		print_hex(output, context.bytes + IMG4_ABI_CONTEXT_MANIFEST_DIGEST,
		    state.digest_size);
		report(output, "\n");
	}

	if (options->verbose && output && state.manifest_signature_called) {
		report(output, "  Signed properties digest: ");
		print_hex(output, context.bytes + IMG4_ABI_CONTEXT_PROPERTIES_DIGEST,
		    state.digest_size);
		report(output, "\n");
	}

	if (options->verbose && output && context.bytes[IMG4_ABI_CONTEXT_PAYLOAD_DIGEST_VALID]) {
		report(output, "  Computed IM4P digest: ");
		print_hex(output, context.bytes + IMG4_ABI_CONTEXT_PAYLOAD_DIGEST,
		    state.digest_size);
		report(output, "\n");
	}

	if (result == 0 && has_payload && !state.digest_seen) {
		report(output, "  Missing DGST property\n");
		return 6;
	}

	if (result == 0 &&
	    (!state.chain_called || !state.manifest_signature_called || !state.certificate_called)) {
		return 6;
	}

	return result;
}

static bool
map_input(const char *path, struct IMG4Buffer *buffer)
{
	int fd = open(path, O_RDONLY);

	if (fd < 0) {
		return false;
	}

	struct stat statbuf;

	if (fstat(fd, &statbuf) < 0 || statbuf.st_size < 0 || !S_ISREG(statbuf.st_mode)) {
		close(fd);
		errno = EINVAL;
		return false;
	}

	size_t length = statbuf.st_size;

	if (length == 0) {
		close(fd);
		*buffer = (struct IMG4Buffer) { NULL, 0 };
		return true;
	}

	const void *data = mmap(NULL, length, PROT_READ, MAP_PRIVATE, fd, 0);
	int saved_errno = errno;

	close(fd);
	if (data == MAP_FAILED) {
		errno = saved_errno;
		return false;
	}

	*buffer = (struct IMG4Buffer) { data, length };

	return true;
}

static void
unmap_input(struct IMG4Buffer buffer)
{
	if (buffer.data) {
		munmap((void *)buffer.data, buffer.length);
	}
}

static int
parse_input(const struct IMG4Verifier *verifier, struct IMG4Buffer file,
    struct IMG4Context *context, char container[5])
{
	if (!file.data || file.length == 0) {
		return 3;
	}

	struct DERItem input = { .data = file.data, .length = file.length };
	struct DERDecoded outer = { 0 };
	int result = verifier->decode(&input, &outer);

	if (result != 0) {
		return result;
	}

	if (outer.tag != IMG4_ABI_DER_TAG_SEQUENCE) {
		return 2;
	}

	if (!buffer_contains(file, outer.content.data, outer.content.length)) {
		runtime_harness_error("decoded outer DER item is outside its input");
	}

	if ((uintptr_t)outer.content.data - (uintptr_t)file.data + outer.content.length !=
	    file.length) {
		return 7;
	}

	struct DERSequence sequence = { 0 };

	result = verifier->init_sequence(&outer.content, &sequence);
	if (result != 0) {
		return result;
	}

	struct IMG4Buffer outer_span = { outer.content.data, outer.content.length };

	if (!buffer_contains(outer_span, sequence.next, 0) ||
	    !buffer_contains(outer_span, sequence.end, 0) ||
	    (uintptr_t)sequence.next > (uintptr_t)sequence.end) {
		runtime_harness_error("DER sequence cursor outside decoded content");
	}

	struct DERDecoded magic = { 0 };

	result = verifier->next(&sequence, &magic);
	if (result != 0) {
		return result;
	}

	if (magic.tag != 0x16 || magic.content.length != 4) {
		return 2;
	}

	if (!buffer_contains(file, magic.content.data, magic.content.length)) {
		runtime_harness_error("decoded magic is outside its input");
	}

	memcpy(container, magic.content.data, 4);
	container[4] = '\0';
	int (*init)(const void *, size_t, struct IMG4Context *);

	if (strcmp(container, "IMG4") == 0) {
		init = verifier->init_img4;
	} else if (strcmp(container, "IM4M") == 0) {
		init = verifier->init_manifest;
	} else if (strcmp(container, "IM4P") == 0) {
		init = verifier->init_payload;
	} else {
		return 2;
	}

	result = init(file.data, file.length, context);
	if (result == 0) {
		validate_context(context, file);
	}

	return result;
}

static void
verify_parsed(const struct IMG4Verifier *verifier, struct IMG4Context *context,
    struct IMG4Buffer input, struct IMG4Buffer manifest, const struct IMG4Options *options,
    struct IMG4Result *outcome)
{
	FILE *output = options->output;
	uint32_t type = 0;
	struct DERItem payload_raw = context_item(context, IMG4_ABI_CONTEXT_PAYLOAD_RAW,
	    "context.payload_raw");
	bool has_payload = payload_raw.data != NULL;

	if (has_payload && !buffer_contains(input, payload_raw.data, payload_raw.length)) {
		runtime_harness_error("decoded payload is outside its input");
	}

	int type_result = verifier->get_type(context, &type);

	if (has_payload && type_result != 0) {
		report(output, "Payload type: FAIL (%d, %s)\n", type_result,
		    der_error(type_result));
		outcome->apple_result = type_result;
		return;
	}

	if (has_payload) {
		char name[5];

		tag_string(type, name);
		report(output, "Payload type: %s\n", name);
	}

	bool has_manifest = false;
	int result = verifier->manifest_exists(context, &has_manifest);

	if (result != 0 || !has_manifest) {
		report(output, "Manifest: absent\nResult: unsigned\n");
		outcome->status = result == 0 ? IMG4_UNSIGNED : IMG4_INVALID;
		outcome->apple_result = result;
		return;
	}

	report(output, "Manifest: present\n");
	struct DERItem signature = context_item(context, IMG4_ABI_CONTEXT_MANIFEST_SIGNATURE,
	    "context.manifest.signature");

	if (signature.length && !buffer_contains(input, signature.data, signature.length) &&
	    !buffer_contains(manifest, signature.data, signature.length)) {
		runtime_harness_error("decoded manifest signature is outside its input");
	}

	outcome->signature_size = signature.length;
	report(output, "Manifest signature size: %zu bytes\n", signature.length);
	bool attempted = false;

	for (size_t i = 0;
	    i < sizeof(verifier->implementations) / sizeof(*verifier->implementations); i++) {
		const struct BoundImplementation *bound = &verifier->implementations[i];
		if (options->implementation &&
		    strcmp(bound->info->name, options->implementation) != 0) {
			continue;
		}

		if (!options->implementation &&
		    signature.length !=
			(bound->hybrid ? IMG4_ABI_HYBRID_SIGNATURE_SIZE :
					 IMG4_ABI_RSA_MODULUS_SIZE)) {
			continue;
		}

		attempted = true;
		outcome->apple_result = evaluate(verifier, context, type, has_payload, options,
		    bound, input, manifest, NULL);
		if (outcome->apple_result == 0) {
			outcome->status = IMG4_VALID;
			outcome->implementation = bound->info->name;
			break;
		}
	}

	if (!attempted) {
		report(output, "No matching signature scheme in the implemented candidate set.\n");
		return;
	}

	report(output, "Environment properties: inspected only (no device context supplied)\n");
	report(output, "Result: %s\n",
	    outcome->status == IMG4_VALID ?
		(has_payload ? "CRYPTOGRAPHICALLY VALID" : "MANIFEST CRYPTOGRAPHICALLY VALID") :
		"VALIDATION FAILED");
}

const char *
img4_status_string(enum IMG4Status status)
{
	switch (status) {
	case IMG4_VALID:
		return "VALID";
	case IMG4_INVALID:
		return "INVALID";
	case IMG4_UNSIGNED:
		return "UNSIGNED";
	case IMG4_INPUT_ERROR:
		return "INPUT ERROR";
	}

	return "UNKNOWN";
}

struct IMG4Result
img4_verify_buffer(const struct IMG4Verifier *verifier, struct IMG4Buffer input,
    struct IMG4Buffer detached, const struct IMG4Options *options)
{
	struct IMG4Options quiet = { 0 };

	if (!options) {
		options = &quiet;
	}

	struct IMG4Result outcome = { .status = IMG4_INVALID };

	if (options->implementation &&
	    !img4_implementation_exists(verifier, options->implementation)) {
		outcome.status = IMG4_INPUT_ERROR;
		report(options->output, "Unknown implementation: %s\n", options->implementation);
		return outcome;
	}

	struct IMG4Context context = { 0 };
	int result = parse_input(verifier, input, &context, outcome.container);

	if (result != 0) {
		report(options->output, "Parse: FAIL (%d, %s)\n", result, der_error(result));
		outcome.apple_result = result;
		return outcome;
	}

	report(options->output, "Container: %s\n", outcome.container);
	if (detached.data || detached.length) {
		if (strcmp(outcome.container, "IM4P") != 0) {
			report(options->output, "--manifest expects a standalone IM4P\n");
			outcome.status = IMG4_INPUT_ERROR;
			return outcome;
		}

		struct IMG4Context manifest = { 0 };
		char manifest_type[5] = { 0 };

		result = parse_input(verifier, detached, &manifest, manifest_type);
		if (result != 0 || strcmp(manifest_type, "IM4M") != 0) {
			report(options->output, "Invalid detached manifest (%d)\n", result);
			outcome.apple_result = result;
			return outcome;
		}

		memcpy(manifest.bytes + IMG4_ABI_CONTEXT_PAYLOAD_RAW,
		    context.bytes + IMG4_ABI_CONTEXT_PAYLOAD_RAW, IMG4_ABI_DER_ITEM_SIZE);
		memcpy(manifest.bytes + IMG4_ABI_CONTEXT_PAYLOAD,
		    context.bytes + IMG4_ABI_CONTEXT_PAYLOAD, IMG4_ABI_CONTEXT_PAYLOAD_SIZE);
		context = manifest;
		report(options->output, "Attached manifest: IM4M\n");
	}

	verify_parsed(verifier, &context, input, detached, options, &outcome);

	return outcome;
}

struct IMG4Result
img4_verify_file(const struct IMG4Verifier *verifier, const char *path, const char *manifest_path,
    const struct IMG4Options *options)
{
	struct IMG4Buffer file = { 0 };
	struct IMG4Buffer detached = { 0 };
	struct IMG4Result result = { .status = IMG4_INPUT_ERROR };

	if (!map_input(path, &file)) {
		warn("%s", path);
		return result;
	}

	if (manifest_path && (!map_input(manifest_path, &detached) || !detached.data)) {
		warnx("%s: unable to map nonempty manifest", manifest_path);
		unmap_input(file);
		return result;
	}

	runtime_set_input(path);
	result = img4_verify_buffer(verifier, file, detached, options);
	runtime_set_input(NULL);
	unmap_input(detached);
	unmap_input(file);

	return result;
}

int
img4_verify_test_buffer(const struct IMG4Verifier *verifier, const void *data, size_t length,
    const struct DERItem *root)
{
	struct IMG4Context context = { 0 };
	int result = verifier->init_img4(data, length, &context);

	if (result != 0) {
		printf("Synthetic IMG4 parser: %d (%s)\n", result, der_error(result));
		return result;
	}

	validate_context(&context, (struct IMG4Buffer) { data, length });
	uint32_t type = 0;

	result = verifier->get_type(&context, &type);
	if (result != 0) {
		return result;
	}

	const struct IMG4Options options = { .output = stdout };

	return evaluate(verifier, &context, type, true, &options, &verifier->implementations[0],
	    (struct IMG4Buffer) { data, length }, (struct IMG4Buffer) { 0 }, root);
}

int
img4_verify_hybrid_signature(const struct IMG4Verifier *verifier, const char *key_path,
    const char *signature_path, const char *digest_path)
{
	struct IMG4Buffer key, signature, digest;
	if (!map_input(key_path, &key)) {
		err(2, "%s", key_path);
	}
	if (!map_input(signature_path, &signature)) {
		err(2, "%s", signature_path);
	}
	if (!map_input(digest_path, &digest)) {
		err(2, "%s", digest_path);
	}

	const struct IMG4Implementation *implementation = &verifier->implementations[0].original;
	struct TrustState state = { .verifier = verifier,
		.original = implementation,
		.callback_implementation = implementation,
		.output = stdout,
		.input = key,
		.manifest = signature,
		.diagnostic_digest = digest };

	active_state = &state;
	int result = trace_signature(key.data, key.length, signature.data, signature.length,
	    digest.data, digest.length, implementation, NULL);

	active_state = NULL;
	printf("Hybrid Scheme 3 signature under supplied public key:\n");
	print_hybrid_results(stdout, &state);
	printf("  Return code: %d\n", result);
	printf("Result: %s\n", result == 0 ? "SIGNATURE VALID" : "SIGNATURE INVALID");
	unmap_input(digest);
	unmap_input(signature);
	unmap_input(key);

	return result != 0;
}
