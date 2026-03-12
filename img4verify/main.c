#include "img4lift/img4.h"
#include "img4lift/runtime.h"
#include "img4lift/session.h"
#include "selftest.h"

#include <err.h>
#include <getopt.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CRYPTO_PATH "System/Library/Extensions/corecrypto.kext/Contents/MacOS/corecrypto"

static void
usage(FILE *stream)
{
	fprintf(stream,
	    "Usage: img4verify [-k KDK] [-v] [-i IMPLEMENTATION] [-m IM4M] FILE\n"
	    "       img4verify [-k KDK] [-v] --batch FILE...\n"
	    "       img4verify [-k KDK] [-v] --batch-list FILE\n"
	    "       img4verify [-k KDK] selftest [mldsa|rsa]\n"
	    "       img4verify [-k KDK] hybrid-selftest RSA-4096-PKCS1.der\n"
	    "       img4verify [-k KDK] hybrid-verify PUBLIC-KEY SIGNATURE DIGEST\n"
	    "       img4verify implementations\n"
	    "Options: --kdk/-k, --verbose/-v, --implementation/-i, --manifest/-m, --help/-h\n");
}

static const char *
default_kdk(char buffer[PATH_MAX])
{
	if (access("kdk/" CRYPTO_PATH, R_OK) == 0) {
		return "kdk";
	}
	if (access(CRYPTO_PATH, R_OK) == 0) {
		return ".";
	}

	uint32_t size = PATH_MAX;
	char executable[PATH_MAX];

	if (_NSGetExecutablePath(executable, &size) != 0 || !realpath(executable, buffer)) {
		errx(2, "cannot determine KDK root; use --kdk");
	}

	/* The executable may live several levels below the workspace. */
	for (char *slash = strrchr(buffer, '/'); slash; slash = strrchr(buffer, '/')) {
		*slash = '\0';
		if (strlen(buffer) + sizeof("/kdk/" CRYPTO_PATH) > PATH_MAX) {
			continue;
		}

		strcat(buffer, "/kdk/" CRYPTO_PATH);
		if (access(buffer, R_OK) == 0) {
			strcpy(slash, "/kdk");
			return buffer;
		}

		*slash = '\0';
	}

	errx(2, "cannot determine KDK root; use --kdk");
}

static int
selftest(const struct MachOImage *crypto, const char *symbol)
{
	int (*test)(uint32_t) = macho_require(crypto, symbol);
	int result = test(0);

	printf("%s: %d\n", symbol, result);

	return result != 0;
}

struct BatchCounts {
	size_t valid;
	size_t invalid;
	size_t unsigned_inputs;
	size_t errors;
};

static void
batch_input(const struct IMG4Verifier *verifier, const char *path,
    const struct IMG4Options *options, struct BatchCounts *counts)
{
	struct IMG4Result result = img4_verify_file(verifier, path, NULL, options);

	switch (result.status) {
	case IMG4_VALID:
		counts->valid++;
		break;
	case IMG4_INVALID:
		counts->invalid++;
		break;
	case IMG4_UNSIGNED:
		counts->unsigned_inputs++;
		break;
	case IMG4_INPUT_ERROR:
		counts->errors++;
		break;
	}

	printf("%s\t%s\t%zu\t%s\t%s\n", img4_status_string(result.status),
	    result.container[0] ? result.container : "-", result.signature_size,
	    result.implementation ? result.implementation : "-", path);
}

static int
batch_verify(const struct IMG4Verifier *verifier, const struct IMG4Options *options,
    const char *list, int count, char **paths)
{
	struct BatchCounts counts = { 0 };

	if (list) {
		FILE *stream = strcmp(list, "-") == 0 ? stdin : fopen(list, "r");

		if (!stream) {
			err(2, "%s", list);
		}

		char *line = NULL;
		size_t capacity = 0;
		ssize_t length;

		while ((length = getline(&line, &capacity, stream)) >= 0) {
			while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r')) {
				line[--length] = '\0';
			}

			if (length) {
				batch_input(verifier, line, options, &counts);
			}
		}

		if (ferror(stream)) {
			err(2, "reading %s", list);
		}

		free(line);
		if (stream != stdin) {
			fclose(stream);
		}
	} else {
		for (int i = 0; i < count; i++) {
			batch_input(verifier, paths[i], options, &counts);
		}
	}

	printf("Batch summary: %zu valid, %zu invalid, %zu unsigned, %zu input errors\n", counts.valid, counts.invalid, counts.unsigned_inputs, counts.errors);
	if (counts.errors) {
		return 2;
	}

	return counts.invalid || counts.unsigned_inputs ? 1 : 0;
}

int
main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	const char *kdk = NULL;
	const char *manifest = NULL;
	const char *list = NULL;
	bool batch = false;
	struct IMG4Options options = { .output = stdout };
	static const struct option long_options[] = {
		{ "kdk", required_argument, NULL, 'k' },
		{ "verbose", no_argument, NULL, 'v' },
		{ "implementation", required_argument, NULL, 'i' },
		{ "manifest", required_argument, NULL, 'm' },
		{ "batch", no_argument, NULL, 'b' },
		{ "batch-list", required_argument, NULL, 'l' },
		{ "help", no_argument, NULL, 'h' },
		{ 0, 0, 0, 0 },
	};

	int option;

	while ((option = getopt_long(argc, argv, "k:vi:m:bl:h", long_options, NULL)) != -1) {
		switch (option) {
		case 'k':
			kdk = optarg;
			break;
		case 'v':
			options.verbose = true;
			break;
		case 'i':
			options.implementation = optarg;
			break;
		case 'm':
			manifest = optarg;
			break;
		case 'b':
			batch = true;
			break;
		case 'l':
			list = optarg;
			batch = true;
			break;
		case 'h':
			usage(stdout);
			return 0;
		default:
			usage(stderr);
			return 2;
		}
	}

	int count = argc - optind;
	char **paths = argv + optind;

	if ((!list && count == 0) || (list && count != 0) || (batch && manifest)) {
		usage(stderr);
		return 2;
	}

	const char *path = count ? paths[0] : NULL;

	if (!batch && strcmp(path, "implementations") == 0) {
		img4_list_implementations();
		return count == 1 ? 0 : 2;
	}

	char kdk_buffer[PATH_MAX];

	if (!kdk) {
		kdk = default_kdk(kdk_buffer);
	}

	struct IMG4Session session;

	img4_session_open(&session, kdk, true);
	if (options.implementation && !img4_implementation_exists(session.verifier, options.implementation)) {
		errx(2, "unknown implementation: %s", options.implementation);
	}

	int result;

	if (batch) {
		if (!options.verbose) {
			options.output = NULL;
		}

		result = batch_verify(session.verifier, &options, list, count, paths);
	} else if (strcmp(path, "hybrid-selftest") == 0) {
		if (count != 2) {
			errx(2, "hybrid-selftest requires an RSA-4096 PKCS#1 DER test key");
		}

		result = hybrid_selftest(&session.crypto, &session.img4, session.verifier,
		    paths[1]);
	} else if (strcmp(path, "hybrid-verify") == 0) {
		if (count != 4) {
			errx(2, "hybrid-verify requires a public key, signature, and digest file");
		}

		result = img4_verify_hybrid_signature(session.verifier, paths[1], paths[2],
		    paths[3]);
	} else if (strcmp(path, "selftest") == 0) {
		if (count == 1) {
			result = selftest(&session.crypto, "_fipspost_post_rsa_sig");
			result |= selftest(&session.crypto, "_fipspost_post_mldsa");
		} else if (count == 2 && strcmp(paths[1], "mldsa") == 0) {
			result = selftest(&session.crypto, "_fipspost_post_mldsa");
		} else if (count == 2 && strcmp(paths[1], "rsa") == 0) {
			result = selftest(&session.crypto, "_fipspost_post_rsa_sig");
		} else {
			errx(2, "selftest expects rsa or mldsa");
		}
	} else {
		if (count != 1) {
			errx(2, "expected one input file; use --batch for multiple files");
		}

		struct IMG4Result verification = img4_verify_file(session.verifier, path, manifest, &options);
		result = verification.status == IMG4_VALID ? EXIT_SUCCESS : (verification.status == IMG4_INPUT_ERROR ? 2 : 1);
	}

	img4_session_close(&session);

	return result;
}
