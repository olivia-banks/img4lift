#include "coverage.h"
#include "img4lift/img4.h"
#include "img4lift/session.h"

#include <err.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void
usage(FILE *stream)
{
	fprintf(stream, "Usage: img4trace [-k KDK] FILE...\n");
}

static int
trace_one(const struct IMG4Verifier *verifier, const char *path)
{
	struct IMG4Options options = { .output = stdout, .verbose = true };
	struct IMG4Result result = img4_verify_file(verifier, path, NULL, &options);

	printf("%s\t%s\n", img4_status_string(result.status), path);

	return result.status == IMG4_VALID ? 0 : (result.status == IMG4_INPUT_ERROR ? 2 : 1);
}

int
main(int argc, char **argv)
{
	const char *kdk = "kdk";
	int argi = 1;

	if (argc > 2 && strcmp(argv[1], "-k") == 0) {
		kdk = argv[2];
		argi = 3;
	}

	if (argi >= argc) {
		usage(stderr);
		return 2;
	}

	coverage_init();
	if (!coverage_supported()) {
		errx(2, "Frida Gum Stalker is not supported on this process/CPU combination");
	}

	struct IMG4Session session;

	img4_session_open(&session, kdk, true);
	coverage_add_region("AppleImage4", session.img4.base, session.img4.mapped_size);
	coverage_add_region("corecrypto", session.crypto.base, session.crypto.mapped_size);

	printf("Tracking %s (%zu bytes at %p) and %s (%zu bytes at %p)\n", "AppleImage4",
	    session.img4.mapped_size, (void *)session.img4.base, "corecrypto",
	    session.crypto.mapped_size, (void *)session.crypto.base);

	/* fyi: the verifier and anything it calls is a candidate for recording. */
	coverage_begin();

	int result = 0;

	for (int i = argi; i < argc; i++) {
		result |= trace_one(session.verifier, argv[i]);
	}

	coverage_end();

	size_t blocks = coverage_block_count();

	printf("\nExecution coverage (%zu basic blocks total):\n", blocks);
	coverage_report(stdout);

	img4_session_close(&session);
	coverage_shutdown();

	if (blocks == 0) {
		errx(2,
		    "no coverage recorded inside the mapped KDK images, Gum did not "
		    "observe the rehosted code");
	}

	return result;
}
