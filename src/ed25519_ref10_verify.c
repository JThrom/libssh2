/*
 * Ed25519 verification adapter for libssh2 mbedTLS backend.
 *
 * Uses vendored ref10-derived code from orlp/ed25519.
 * Upstream license: zlib, see
 * src/third_party/ed25519_ref10/LICENSE.zlib
 */

#include "libssh2_priv.h"

#include "third_party/ed25519_ref10/ge.h"
#include "third_party/ed25519_ref10/sc.h"

static int
ref10_consttime_equal32(const unsigned char *x, const unsigned char *y)
{
    unsigned char r = 0;
    size_t i;

    for(i = 0; i < 32; i++) {
        r |= (unsigned char)(x[i] ^ y[i]);
    }

    return (r == 0);
}

int
libssh2_ref10_ed25519_verify(const uint8_t *signature,
                             const uint8_t *message,
                             size_t message_len,
                             const uint8_t *public_key)
{
    unsigned char h[64];
    unsigned char checker[32];
    ge_p3 A;
    ge_p2 R;
    libssh2_sha512_ctx hash;

    if(!signature || !message || !public_key) {
        return -1;
    }

    if(signature[63] & 224) {
        return -1;
    }

    if(ge_frombytes_negate_vartime(&A, public_key) != 0) {
        return -1;
    }

    if(!libssh2_sha512_init(&hash)) {
        return -1;
    }
    if(!libssh2_sha512_update(hash, signature, 32)) {
        return -1;
    }
    if(!libssh2_sha512_update(hash, public_key, 32)) {
        return -1;
    }
    if(!libssh2_sha512_update(hash, message, message_len)) {
        return -1;
    }
    if(!libssh2_sha512_final(hash, h)) {
        return -1;
    }

    sc_reduce(h);
    ge_double_scalarmult_vartime(&R, h, &A, signature + 32);
    ge_tobytes(checker, &R);

    return ref10_consttime_equal32(checker, signature) ? 0 : -1;
}
