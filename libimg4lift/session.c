#include "img4lift/session.h"
#include "img4lift/img4.h"
#include "img4lift/runtime.h"

#include <err.h>
#include <stdio.h>

#define CRYPTO_PATH "System/Library/Extensions/corecrypto.kext/Contents/MacOS/corecrypto"
#define IMG4_PATH "System/Library/Extensions/AppleImage4.kext/Contents/MacOS/AppleImage4"

void
img4_session_open(struct IMG4Session *session, const char *kdk, bool diagnostics)
{
	*session = (struct IMG4Session) { 0 };
	if (snprintf(session->crypto_path, sizeof(session->crypto_path), "%s/%s", kdk, CRYPTO_PATH) >= PATH_MAX || snprintf(session->img4_path, sizeof(session->img4_path), "%s/%s", kdk, IMG4_PATH) >= PATH_MAX) {
		errx(2, "KDK path too long");
	}

	macho_open(&session->crypto, session->crypto_path);
	macho_open(&session->img4, session->img4_path);
	macho_require_uuid(&session->crypto, IMG4_ABI_CORECRYPTO_UUID);
	macho_require_uuid(&session->img4, IMG4_ABI_IMAGE4_UUID);
	runtime_initialize(&session->crypto, &session->img4, diagnostics);
	macho_bind(&session->crypto, runtime_symbol, NULL);
	macho_bind(&session->img4, runtime_symbol, &session->crypto);
	session->verifier = img4_verifier_create(&session->img4);
}

void
img4_session_close(struct IMG4Session *session)
{
	img4_verifier_destroy(session->verifier);
	runtime_clear_diagnostics();
	macho_close(&session->img4);
	macho_close(&session->crypto);
}
