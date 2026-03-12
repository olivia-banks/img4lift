#include "selftest.h"
#include "img4lift/img4.h"
#include "img4lift/macho.h"

#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct TestRng {
	int (*generate)(void *, size_t, void *);
};

struct TestSigner {
	_Alignas(16) uint64_t rsa[1024];
	_Alignas(16) uint8_t mldsa[IMG4_ABI_MLDSA_FULL_CONTEXT_SIZE];
	uint8_t public_key[IMG4_ABI_HYBRID_KEY_SIZE];
};

struct DERBuffer {
	uint8_t data[32768];
	size_t length;
};

static int
test_random(void *context, size_t length, void *output)
{
	(void)context;
	arc4random_buf(output, length);

	return 0;
}

static struct TestRng random_state = { .generate = test_random };

static void
require_success(const char *operation, int result)
{
	if (result != 0) {
		errx(2, "%s failed: %d", operation, result);
	}
}

static void
prepare_rsa(const struct MachOImage *crypto, const char *path, struct TestSigner *signer)
{
	int (*import_key)(void *, size_t, const void *) =
	    macho_require(crypto, "_ccrsa_import_priv");
	int (*components)(const void *, void *, size_t *, void *, size_t *) =
	    macho_require(crypto, "_ccrsa_get_pubkey_components");
	uint8_t private_der[8192];
	uint8_t exponent[IMG4_ABI_RSA_EXPONENT_SIZE] = { 0 };
	size_t modulus_length = IMG4_ABI_RSA_MODULUS_SIZE;
	size_t exponent_length = sizeof(exponent);
	uint8_t *rsa_context = (uint8_t *)signer->rsa;
	uint8_t *public_key = signer->public_key + IMG4_ABI_HYBRID_RSA_KEY_OFFSET;
	uint8_t *public_exponent = public_key + IMG4_ABI_HYBRID_RSA_KEY_SIZE;
	uint64_t units = IMG4_ABI_RSA_CONTEXT_N;
	size_t length;
	FILE *file = fopen(path, "rb");

	if (!file) {
		err(2, "%s", path);
	}

	length = fread(private_der, 1, sizeof(private_der), file);
	if (ferror(file) || !feof(file)) {
		errx(2, "RSA private key exceeds test buffer");
	}

	fclose(file);
	memcpy(rsa_context + IMG4_ABI_RSA_CONTEXT_N_OFFSET, &units,
	    IMG4_ABI_CORECRYPTO_UNIT_SIZE);

	puts("Importing RSA-4096 test key");
	require_success("RSA private key import", import_key(signer->rsa, length, private_der));
	require_success("RSA public key export",
	    components(signer->rsa, public_key, &modulus_length, exponent, &exponent_length));
	if (modulus_length != IMG4_ABI_RSA_MODULUS_SIZE ||
	    exponent_length > IMG4_ABI_RSA_EXPONENT_SIZE) {
		errx(2, "test key must be RSA-4096");
	}

	memcpy(public_exponent - exponent_length, exponent, exponent_length);
	memset_s(private_der, sizeof(private_der), 0, sizeof(private_der));
}

static void
prepare_mldsa(const struct MachOImage *crypto, struct TestSigner *signer)
{
	const void *(*parameters)(void) = macho_require(crypto, "_ccmldsa87");
	void (*initialize)(void *, const void *) =
	    macho_require(crypto, "_ccmldsa_full_ctx_init");
	int (*generate)(void *, size_t, void *, void *) =
	    macho_require(crypto, "_ccmldsa_generate_key_with_seed");
	void *(*public_context)(void *) = macho_require(crypto, "_ccmldsa_public_ctx");
	int (*export)(void *, size_t, void *) = macho_require(crypto, "_ccmldsa_export_pubkey");
	uint8_t seed[IMG4_ABI_MLDSA_SEED_SIZE] = { 0 };
	uint8_t *public_key = signer->public_key + IMG4_ABI_HYBRID_MLDSA_KEY_OFFSET;

	initialize(signer->mldsa, parameters());
	puts("Generating ML-DSA-87 test key");
	require_success("ML-DSA key generation",
	    generate(signer->mldsa, sizeof(seed), seed, &random_state));
	require_success("ML-DSA public key export",
	    export(public_context(signer->mldsa), IMG4_ABI_HYBRID_MLDSA_KEY_SIZE, public_key));
	memset_s(seed, sizeof(seed), 0, sizeof(seed));
}

static void
sign_digest(const struct MachOImage *crypto, const struct MachOImage *img4,
    struct TestSigner *signer, const uint8_t digest[IMG4_ABI_SHA384_SIZE],
    uint8_t signature[IMG4_ABI_HYBRID_SIGNATURE_SIZE])
{
	const void *(*sha384)(void) = macho_require(crypto, "_ccsha384_di");
	int (*rsa_sign)(void *, void *, const void *, size_t, const void *, size_t *, void *) =
	    macho_require(crypto, "_ccrsa_sign_pkcs1v15_blinded");
	int (*mldsa_sign)(void *, size_t, void *, size_t, const void *, void *) =
	    macho_require(crypto, "_ccmldsa_sign");
	const void *pad1 = macho_require(img4, "_hybrid_scheme3_signature_pad1");
	const void *pad2 = macho_require(img4, "_hybrid_scheme3_signature_pad2");
	uint8_t *rsa_signature = signature + IMG4_ABI_HYBRID_RSA_SIGNATURE_OFFSET;
	uint8_t *mldsa_signature = signature + IMG4_ABI_HYBRID_MLDSA_SIGNATURE_OFFSET;
	size_t signature_length = IMG4_ABI_HYBRID_RSA_SIGNATURE_SIZE;
	const void *oid;

	memcpy(signature + IMG4_ABI_HYBRID_SIGNATURE_PAD1_OFFSET, pad1,
	    IMG4_ABI_HYBRID_SIGNATURE_PAD1_SIZE);
	memcpy(signature + IMG4_ABI_HYBRID_SIGNATURE_PAD2_OFFSET, pad2,
	    IMG4_ABI_HYBRID_SIGNATURE_PAD2_SIZE);
	memcpy(&oid, (const uint8_t *)sha384() + IMG4_ABI_CORECRYPTO_DIGEST_OID_OFFSET,
	    sizeof(oid));

	require_success("RSA signature generation",
	    rsa_sign(&random_state, signer->rsa, oid, IMG4_ABI_SHA384_SIZE, digest,
		&signature_length, rsa_signature));
	if (signature_length != IMG4_ABI_HYBRID_RSA_SIGNATURE_SIZE) {
		errx(2, "unexpected RSA signature length");
	}

	require_success("ML-DSA signature generation",
	    mldsa_sign(signer->mldsa, IMG4_ABI_HYBRID_MLDSA_SIGNATURE_SIZE, mldsa_signature,
		IMG4_ABI_SHA384_SIZE, digest, &random_state));
}

static void
digest_data(const struct MachOImage *crypto, const struct DERBuffer *buffer,
    uint8_t digest[IMG4_ABI_SHA384_SIZE])
{
	const void *(*sha384)(void) = macho_require(crypto, "_ccsha384_di");
	void (*hash)(const void *, size_t, const void *, void *) =
	    macho_require(crypto, "_ccdigest");

	hash(sha384(), buffer->length, buffer->data, digest);
}

static void
append(struct DERBuffer *buffer, const void *bytes, size_t length)
{
	if (length > sizeof(buffer->data) - buffer->length) {
		errx(2, "synthetic DER buffer overflow");
	}

	memcpy(buffer->data + buffer->length, bytes, length);
	buffer->length += length;
}

static void
append_tlv(struct DERBuffer *buffer, uint32_t tag, const void *bytes, size_t length)
{
	if (tag < 256) {
		uint8_t identifier = tag;

		append(buffer, &identifier, 1);
	} else {
		uint8_t private_tag[6] = { 0xff };

		for (int i = 5; i > 0; i--) {
			private_tag[i] = (tag & 0x7f) | (i != 5 ? 0x80 : 0);
			tag >>= 7;
		}

		append(buffer, private_tag, sizeof(private_tag));
	}

	if (length < 128) {
		uint8_t size = length;

		append(buffer, &size, 1);
	} else if (length < 256) {
		uint8_t size[] = { 0x81, length };

		append(buffer, size, sizeof(size));
	} else if (length < 65536) {
		uint8_t size[] = { 0x82, length >> 8, length };

		append(buffer, size, sizeof(size));
	} else {
		errx(2, "synthetic DER item too large");
	}

	append(buffer, bytes, length);
}

static void
append_item(struct DERBuffer *buffer, uint32_t tag, const struct DERBuffer *child)
{
	append_tlv(buffer, tag, child->data, child->length);
}

static void
append_text(struct DERBuffer *buffer, const char *text)
{
	append_tlv(buffer, 0x16, text, strlen(text));
}

static void
append_property(struct DERBuffer *buffer, const char name[4], const struct DERBuffer *value)
{
	const uint8_t *bytes = (const uint8_t *)name;
	struct DERBuffer sequence = { 0 };
	struct DERBuffer wrapped = { 0 };
	uint32_t tag = (uint32_t)bytes[0] << 24 | (uint32_t)bytes[1] << 16 |
	    (uint32_t)bytes[2] << 8 | bytes[3];

	append_tlv(&sequence, 0x16, name, 4);
	append(&sequence, value->data, value->length);
	append_item(&wrapped, 0x30, &sequence);
	append_item(buffer, tag, &wrapped);
}

static void
append_version(struct DERBuffer *buffer)
{
	uint8_t version = 0;

	append_tlv(buffer, 2, &version, 1);
}

static void
create_payload(struct DERBuffer *payload)
{
	struct DERBuffer fields = { 0 };

	append_text(&fields, "IM4P");
	append_text(&fields, "test");
	append_text(&fields, "synthetic");
	append_tlv(&fields, 4, "test payload", 12);
	append_item(payload, 0x30, &fields);
}

static void
create_certificate(const struct MachOImage *crypto, const struct MachOImage *img4,
    struct TestSigner *signer, struct DERBuffer *certificate)
{
	struct DERBuffer properties = { 0 };
	struct DERBuffer constraints = { 0 };
	struct DERBuffer key = { 0 };
	struct DERBuffer signed_properties = { 0 };
	struct DERBuffer fields = { 0 };
	uint8_t digest[IMG4_ABI_SHA384_SIZE];
	uint8_t signature[IMG4_ABI_HYBRID_SIGNATURE_SIZE];

	append_tlv(&constraints, 0x31, "", 0);
	append_property(&properties, "CRTP", &constraints);
	append_tlv(&key, 4, signer->public_key, sizeof(signer->public_key));
	/* The certificate parser expects a raw OCTET STRING inside the PUBK tag. */
	append_item(&properties, 0x5055424b, &key);
	append_item(&signed_properties, 0x31, &properties);
	digest_data(crypto, &signed_properties, digest);
	sign_digest(crypto, img4, signer, digest, signature);

	append_text(&fields, "IM4C");
	append_version(&fields);
	append(&fields, signed_properties.data, signed_properties.length);
	append_tlv(&fields, 4, signature, sizeof(signature));
	append_item(certificate, 0x30, &fields);
}

static void
create_manifest(const struct MachOImage *crypto, const struct MachOImage *img4,
    struct TestSigner *signer, const struct DERBuffer *payload,
    const struct DERBuffer *certificate, struct DERBuffer *manifest)
{
	struct DERBuffer digest_value = { 0 };
	struct DERBuffer object = { 0 };
	struct DERBuffer object_set = { 0 };
	struct DERBuffer empty = { 0 };
	struct DERBuffer properties = { 0 };
	struct DERBuffer body = { 0 };
	struct DERBuffer manifest_body = { 0 };
	struct DERBuffer signed_properties = { 0 };
	struct DERBuffer fields = { 0 };
	uint8_t digest[IMG4_ABI_SHA384_SIZE];
	uint8_t signature[IMG4_ABI_HYBRID_SIGNATURE_SIZE];

	digest_data(crypto, payload, digest);
	append_tlv(&digest_value, 4, digest, sizeof(digest));
	append_property(&object, "DGST", &digest_value);
	append_item(&object_set, 0x31, &object);

	append_tlv(&empty, 0x31, "", 0);
	append_property(&properties, "MANP", &empty);
	append_property(&properties, "test", &object_set);
	append_item(&body, 0x31, &properties);
	append_property(&manifest_body, "MANB", &body);
	append_item(&signed_properties, 0x31, &manifest_body);
	digest_data(crypto, &signed_properties, digest);
	sign_digest(crypto, img4, signer, digest, signature);

	append_text(&fields, "IM4M");
	append_version(&fields);
	append(&fields, signed_properties.data, signed_properties.length);
	append_tlv(&fields, 4, signature, sizeof(signature));
	append_item(&fields, 0x30, certificate);
	append_item(manifest, 0x30, &fields);
}

static int
verify_container(const struct IMG4Verifier *verifier, const struct DERBuffer *container,
    const struct DERItem *root)
{
	return img4_verify_test_buffer(verifier, container->data, container->length, root);
}

static int
verify_synthetic(const struct MachOImage *crypto, const struct MachOImage *img4,
    const struct IMG4Verifier *verifier, struct TestSigner *signer)
{
	const uint8_t *padding = macho_require(img4, "_hybrid_scheme3_signature_pad1");
	struct DERBuffer payload = { 0 };
	struct DERBuffer certificate = { 0 };
	struct DERBuffer manifest = { 0 };
	struct DERBuffer fields = { 0 };
	struct DERBuffer container = { 0 };
	struct IMG4Buffer empty = { 0 };
	struct DERItem root = { .data = signer->public_key, .length = sizeof(signer->public_key) };
	uint8_t *payload_data;
	uint8_t *manifest_signature;
	uint8_t *certificate_signature;
	uint8_t *search_start;
	size_t search_length;
	int valid;
	int invalid;
	int bad_rsa;
	int bad_mldsa;
	int bad_certificate;

	create_payload(&payload);
	create_certificate(crypto, img4, signer, &certificate);
	create_manifest(crypto, img4, signer, &payload, &certificate, &manifest);
	append_text(&fields, "IMG4");
	append(&fields, payload.data, payload.length);
	append_item(&fields, 0xa0, &manifest);
	append_item(&container, 0x30, &fields);

	struct IMG4Buffer unsigned_payload = { payload.data, payload.length };
	struct IMG4Buffer synthetic = { container.data, container.length };

	if (img4_verify_buffer(verifier, empty, empty, NULL).status != IMG4_INVALID ||
	    img4_verify_buffer(verifier, unsigned_payload, empty, NULL).status != IMG4_UNSIGNED ||
	    img4_verify_buffer(verifier, synthetic, empty, NULL).status != IMG4_INVALID) {
		errx(2, "persistent buffer self-test failed");
	}

	puts("Persistent buffer checks: PASS");
	puts("Synthetic hybrid IMG4 with test-generated root:");
	valid = verify_container(verifier, &container, &root);
	if (valid != 0) {
		return 1;
	}

	payload_data = memmem(container.data, container.length, "test payload", 12);
	if (!payload_data) {
		errx(2, "test payload missing");
	}

	*payload_data ^= 1;
	puts("Synthetic hybrid IMG4 with altered payload:");
	invalid = verify_container(verifier, &container, &root);
	*payload_data ^= 1;

	manifest_signature = memmem(container.data, container.length, padding,
	    IMG4_ABI_HYBRID_SIGNATURE_PAD1_SIZE);
	if (!manifest_signature) {
		errx(2, "test manifest signature missing");
	}

	manifest_signature[IMG4_ABI_HYBRID_RSA_SIGNATURE_OFFSET] ^= 1;
	puts("Synthetic hybrid IMG4 with altered manifest RSA signature:");
	bad_rsa = verify_container(verifier, &container, &root);
	manifest_signature[IMG4_ABI_HYBRID_RSA_SIGNATURE_OFFSET] ^= 1;

	manifest_signature[IMG4_ABI_HYBRID_MLDSA_SIGNATURE_OFFSET] ^= 1;
	puts("Synthetic hybrid IMG4 with altered manifest ML-DSA signature:");
	bad_mldsa = verify_container(verifier, &container, &root);
	manifest_signature[IMG4_ABI_HYBRID_MLDSA_SIGNATURE_OFFSET] ^= 1;

	search_start = manifest_signature + IMG4_ABI_HYBRID_SIGNATURE_SIZE;
	search_length = container.data + container.length - search_start;
	certificate_signature = memmem(search_start, search_length, padding,
	    IMG4_ABI_HYBRID_SIGNATURE_PAD1_SIZE);
	if (!certificate_signature) {
		errx(2, "test certificate signature missing");
	}

	certificate_signature[IMG4_ABI_HYBRID_MLDSA_SIGNATURE_OFFSET] ^= 1;
	puts("Synthetic hybrid IMG4 with altered certificate ML-DSA signature:");
	bad_certificate = verify_container(verifier, &container, &root);
	certificate_signature[IMG4_ABI_HYBRID_MLDSA_SIGNATURE_OFFSET] ^= 1;

	return invalid == 0 || bad_rsa == 0 || bad_mldsa == 0 || bad_certificate == 0;
}

static int
verify_hybrid(img4_signature_fn verify, const struct TestSigner *signer,
    const uint8_t signature[IMG4_ABI_HYBRID_SIGNATURE_SIZE],
    const uint8_t digest[IMG4_ABI_SHA384_SIZE], const struct IMG4Implementation *implementation)
{
	return verify(signer->public_key, sizeof(signer->public_key), signature,
	    IMG4_ABI_HYBRID_SIGNATURE_SIZE, digest, IMG4_ABI_SHA384_SIZE, implementation, NULL);
}

int
hybrid_selftest(const struct MachOImage *crypto, const struct MachOImage *img4,
    const struct IMG4Verifier *verifier, const char *rsa_key_path)
{
	const void *key_pad1 = macho_require(img4, "_hybrid_scheme3_pubkey_pad1");
	const void *key_pad2 = macho_require(img4, "_hybrid_scheme3_pubkey_pad2");
	const struct IMG4Implementation *implementation =
	    macho_require(img4, "_kImg4DecodeAppleSecureBootG2HybridScheme3Sha384IM4C");
	img4_signature_fn verify = macho_require(img4, "_verify_signature_hybrid_scheme3");
	struct TestSigner signer = { 0 };
	uint8_t signature[IMG4_ABI_HYBRID_SIGNATURE_SIZE] = { 0 };
	uint8_t digest[IMG4_ABI_SHA384_SIZE] = { 1 };
	int valid;
	int bad_rsa;
	int bad_mldsa;
	int bad_digest;
	int result;

	memcpy(signer.public_key + IMG4_ABI_HYBRID_KEY_PAD1_OFFSET, key_pad1,
	    IMG4_ABI_HYBRID_KEY_PAD1_SIZE);
	memcpy(signer.public_key + IMG4_ABI_HYBRID_KEY_PAD2_OFFSET, key_pad2,
	    IMG4_ABI_HYBRID_KEY_PAD2_SIZE);
	prepare_rsa(crypto, rsa_key_path, &signer);
	prepare_mldsa(crypto, &signer);
	sign_digest(crypto, img4, &signer, digest, signature);

	valid = verify_hybrid(verify, &signer, signature, digest, implementation);
	printf("Hybrid Scheme 3 valid signature: %d\n", valid);

	signature[IMG4_ABI_HYBRID_RSA_SIGNATURE_OFFSET] ^= 1;
	bad_rsa = verify_hybrid(verify, &signer, signature, digest, implementation);
	printf("Altered RSA signature: %d\n", bad_rsa);
	signature[IMG4_ABI_HYBRID_RSA_SIGNATURE_OFFSET] ^= 1;

	signature[IMG4_ABI_HYBRID_MLDSA_SIGNATURE_OFFSET] ^= 1;
	bad_mldsa = verify_hybrid(verify, &signer, signature, digest, implementation);
	printf("Altered ML-DSA signature: %d\n", bad_mldsa);
	signature[IMG4_ABI_HYBRID_MLDSA_SIGNATURE_OFFSET] ^= 1;

	digest[0] ^= 1;
	bad_digest = verify_hybrid(verify, &signer, signature, digest, implementation);
	printf("Altered digest: %d\n", bad_digest);

	result = valid != 0 || bad_rsa == 0 || bad_mldsa == 0 || bad_digest == 0;
	if (result == 0) {
		result = verify_synthetic(crypto, img4, verifier, &signer);
	}

	memset_s(&signer, sizeof(signer), 0, sizeof(signer));

	return result;
}
