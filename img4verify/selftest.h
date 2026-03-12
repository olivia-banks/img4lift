/* clang-format Language: C */
#ifndef IMG4VERIFY_SELFTEST_H
#define IMG4VERIFY_SELFTEST_H

struct MachOImage;
struct IMG4Verifier;

int hybrid_selftest(const struct MachOImage *crypto, const struct MachOImage *img4, const struct IMG4Verifier *verifier, const char *rsa_key_path);

#endif
