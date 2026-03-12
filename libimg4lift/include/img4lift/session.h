/* clang-format Language: C */
#ifndef IMG4VERIFY_SESSION_H
#define IMG4VERIFY_SESSION_H

#include "macho.h"

#include <limits.h>

struct IMG4Verifier;

struct IMG4Session {
	struct MachOImage crypto;
	struct MachOImage img4;
	struct IMG4Verifier *verifier;
	char crypto_path[PATH_MAX];
	char img4_path[PATH_MAX];
};

void img4_session_open(struct IMG4Session *session, const char *kdk, bool diagnostics);
void img4_session_close(struct IMG4Session *session);

#endif
