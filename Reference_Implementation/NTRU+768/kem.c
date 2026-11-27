#include <stddef.h>
#include <stdint.h>
#include "alloc.h"
#include "api.h"
#include "fips202/fips202.h"
#include "params.h"
#include "poly.h"
#include "randombytes.h"
#include "symmetric.h"
#include "util.h"

/*************************************************
* Name:        genf_derand
*
* Description: Deterministically generates a secret polynomial f and its
*              multiplicative inverse finv in the NTT domain.
*
* Arguments:   - poly *f: output polynomial f (NTT domain)
*              - poly *finv: output multiplicative inverse of f
*                              in the NTT domain
*              - uint8_t *buf: workspace of NTRUPLUS_N/4 bytes
*              - const uint8_t *coins: 32-byte deterministic seed
*
* Returns:     NTRUPLUS_SUCCESS if f is invertible in the NTT domain;
*              NTRUPLUS_FAILURE otherwise.
**************************************************/
static inline int genf_derand(poly *f, poly *finv,
                              uint8_t buf[NTRUPLUS_N/4],
                              const uint8_t *coins)
{
    shake256(buf, NTRUPLUS_N/4, coins, 32);

    poly_cbd1(f, buf);
    poly_triple(f);
    f->coeffs[0] += 1;

    poly_ntt(f);

    return poly_baseinv(finv, f);
}

/*************************************************
* Name:        geng_derand
*
* Description: Deterministically generates a secret polynomial g and its
*              multiplicative inverse ginv in the NTT domain.
*
* Arguments:   - poly *g: output polynomial g (NTT domain)
*              - poly *ginv: output multiplicative inverse of g
*                               in the NTT domain
*              - uint8_t *buf: workspace of NTRUPLUS_N/4 bytes
*              - const uint8_t *coins: 32-byte deterministic seed
*
* Returns:     NTRUPLUS_SUCCESS if g is invertible in the NTT domain;
*              NTRUPLUS_FAILURE otherwise.
**************************************************/
static inline int geng_derand(poly *g, poly *ginv,
                              uint8_t buf[NTRUPLUS_N/4],
                              const uint8_t *coins)
{
    shake256(buf, NTRUPLUS_N/4, coins, 32);

    poly_cbd1(g, buf);
    poly_triple(g);

    poly_ntt(g);

    return poly_baseinv(ginv, g);
}

/*************************************************
* Name:        crypto_kem_keypair_derand
*
* Description: Computes the deterministic public and secret key pair from
*              the secret polynomials f and g and their multiplicative
*              inverses finv and ginv in the NTT domain.
*
* Arguments:   - uint8_t *pk: output public key
*              - uint8_t *sk: output secret key
*              - const poly *f: secret polynomial f (NTT domain)
*              - const poly *finv: multiplicative inverse of f (NTT domain)
*              - const poly *g: secret polynomial g (NTT domain)
*              - const poly *ginv: multiplicative inverse of g (NTT domain)
*
* Returns:     none.
**************************************************/
static inline int crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk,
                                            const poly *f,  const poly *finv,
                                            const poly *g,  const poly *ginv
#ifdef NTRUPLUS_CONFIG_CONTEXT_PARAMETER
                                            ,
                                            NTRUPLUS_CONFIG_CONTEXT_PARAMETER_TYPE context
#endif
                                            )
{
    int ret = NTRUPLUS_SUCCESS;
    NTRUPLUS_ALLOC(h, poly, 1, context);
    NTRUPLUS_ALLOC(hinv, poly, 1, context);

    if (h == NULL || hinv == NULL)
    {
        ret = NTRUPLUS_OUT_OF_MEMORY;
        goto cleanup;
    }

    poly_basemul(h, g, finv);
    poly_basemul(hinv, f, ginv);

    poly_tobytes(pk, h);
    poly_tobytes(sk, f);
    poly_tobytes(sk + NTRUPLUS_POLYBYTES, hinv);
    hash_f(sk + 2*NTRUPLUS_POLYBYTES, pk);

cleanup:
    NTRUPLUS_FREE(hinv, poly, 1, context);
    NTRUPLUS_FREE(h, poly, 1, context);

    return ret;
}

/*************************************************
* Name:        crypto_kem_keypair
*
* Description: Generates an NTRU+ public/secret key pair for the
*              CCA-secure key encapsulation mechanism. Secret
*              polynomials f and g and their NTT-domain inverses
*              are sampled internally using fresh randomness.
*
* Arguments:   - uint8_t *pk: output public key
*                (array of CRYPTO_PUBLICKEYBYTES bytes)
*              - uint8_t *sk: output secret key
*                (array of CRYPTO_SECRETKEYBYTES bytes)
*
* Returns:     NTRUPLUS_SUCCESS.
**************************************************/
int crypto_kem_keypair(unsigned char *pk, unsigned char *sk
#ifdef NTRUPLUS_CONFIG_CONTEXT_PARAMETER
                       ,
                       NTRUPLUS_CONFIG_CONTEXT_PARAMETER_TYPE context
#endif
                       )
{
    int r;
    NTRUPLUS_ALLOC(coins, uint8_t, NTRUPLUS_SYMBYTES, context);
    NTRUPLUS_ALLOC(buf, uint8_t, NTRUPLUS_N/4, context);
    NTRUPLUS_ALLOC(f, poly, 1, context);
    NTRUPLUS_ALLOC(finv, poly, 1, context);
    NTRUPLUS_ALLOC(g, poly, 1, context);
    NTRUPLUS_ALLOC(ginv, poly, 1, context);

    if (coins == NULL || buf == NULL || f == NULL || finv == NULL ||
        g == NULL || ginv == NULL)
    {
        r = NTRUPLUS_OUT_OF_MEMORY;
        goto cleanup;
    }

    do {
        randombytes(coins, NTRUPLUS_SYMBYTES);
        r = genf_derand(f, finv, buf, coins);
        ntruplus_declassify(&r, sizeof r);
    } while (r);

    do {
        randombytes(coins, NTRUPLUS_SYMBYTES);
        r = geng_derand(g, ginv, buf, coins);
        ntruplus_declassify(&r, sizeof r);
    } while (r);

    r = crypto_kem_keypair_derand NTRUPLUS_CONTEXT_PARAMETERS_6(pk, sk, f, finv, g, ginv, context);

cleanup:
    NTRUPLUS_FREE(ginv, poly, 1, context);
    NTRUPLUS_FREE(g, poly, 1, context);
    NTRUPLUS_FREE(finv, poly, 1, context);
    NTRUPLUS_FREE(f, poly, 1, context);
    NTRUPLUS_FREE(buf, uint8_t, NTRUPLUS_N/4, context);
    NTRUPLUS_FREE(coins, uint8_t, NTRUPLUS_SYMBYTES, context);

    return r;
}

/*************************************************
* Name:        crypto_kem_enc_derand
*
* Description: Deterministically performs NTRU+ KEM encapsulation using
*              the public key pk and the supplied randomness coins,
*              producing a ciphertext ct and shared secret ss.
*
* Arguments:   - uint8_t *ct: output ciphertext
*              - uint8_t *ss: output shared secret
*              - const uint8_t *pk: input public key
*              - const uint8_t *coins: input randomness for
*                                      deterministic encapsulation
*
* Returns:     NTRUPLUS_SUCCESS on success; NTRUPLUS_FAILURE if pk
*              contains a non-canonical coefficient, with ct and ss
*              cleared to zero.
**************************************************/
static inline int crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss,
                                        const uint8_t *pk,
                                        const uint8_t *coins
#ifdef NTRUPLUS_CONFIG_CONTEXT_PARAMETER
                                        ,
                                        NTRUPLUS_CONFIG_CONTEXT_PARAMETER_TYPE context
#endif
                                        )
{
    int ret = NTRUPLUS_SUCCESS;
    NTRUPLUS_ALLOC(msg, uint8_t, HASH_H_INBYTES, context);
    NTRUPLUS_ALLOC(buf0, uint8_t, HASH_H_OUTBYTES, context);
    NTRUPLUS_ALLOC(buf1, uint8_t, HASH_G_INBYTES, context);
    NTRUPLUS_ALLOC(c, poly, 1, context);
    NTRUPLUS_ALLOC(h, poly, 1, context);
    NTRUPLUS_ALLOC(r, poly, 1, context);
    NTRUPLUS_ALLOC(m, poly, 1, context);

    if (msg == NULL || buf0 == NULL || buf1 == NULL || c == NULL ||
        h == NULL || r == NULL || m == NULL)
    {
        ret = NTRUPLUS_OUT_OF_MEMORY;
        goto cleanup;
    }

    if (poly_frombytes(h, pk))
    {
        u8_clear(ct, NTRUPLUS_CIPHERTEXTBYTES);
        u8_clear(ss, NTRUPLUS_SSBYTES);

        ret = NTRUPLUS_FAILURE;
        goto cleanup;
    }

    for (size_t i = 0; i < NTRUPLUS_N/8; i++)
        msg[i] = coins[i];

    hash_f(msg + NTRUPLUS_N/8, pk);
    hash_h(buf0, msg);

    poly_cbd1(r, buf0 + NTRUPLUS_SYMBYTES);
    poly_ntt(r);

    poly_tobytes(buf1, r);
    hash_g(buf1, buf1);
    poly_sotp_encode(m, msg, buf1);
    poly_ntt(m);

    poly_basemul(c, h, r);
    poly_add(c, c, m);
    poly_tobytes(ct, c);

    for (size_t i = 0; i < NTRUPLUS_SSBYTES; i++)
        ss[i] = buf0[i];

cleanup:
    NTRUPLUS_FREE(m, poly, 1, context);
    NTRUPLUS_FREE(r, poly, 1, context);
    NTRUPLUS_FREE(h, poly, 1, context);
    NTRUPLUS_FREE(c, poly, 1, context);
    NTRUPLUS_FREE(buf1, uint8_t, HASH_G_INBYTES, context);
    NTRUPLUS_FREE(buf0, uint8_t, HASH_H_OUTBYTES, context);
    NTRUPLUS_FREE(msg, uint8_t, HASH_H_INBYTES, context);

    return ret;
}

/*************************************************
* Name:        crypto_kem_enc
*
* Description: Generates an NTRU+ KEM ciphertext ct and shared secret ss
*              using the public key pk. Fresh randomness is internally
*              sampled and used for encapsulation.
*
* Arguments:   - uint8_t *ct: output ciphertext
*                (array of CRYPTO_CIPHERTEXTBYTES bytes)
*              - uint8_t *ss: output shared secret
*                (array of CRYPTO_BYTES bytes)
*              - const uint8_t *pk: input public key
*                (array of CRYPTO_PUBLICKEYBYTES bytes)
*
* Returns:     NTRUPLUS_SUCCESS on success; NTRUPLUS_FAILURE if pk
*              contains a non-canonical coefficient, with ct and ss
*              cleared to zero.
**************************************************/
int crypto_kem_enc(unsigned char *ct, unsigned char *ss,
                   const unsigned char *pk
#ifdef NTRUPLUS_CONFIG_CONTEXT_PARAMETER
                   ,
                   NTRUPLUS_CONFIG_CONTEXT_PARAMETER_TYPE context
#endif
                   )
{
    int ret;
    NTRUPLUS_ALLOC(coins, uint8_t, NTRUPLUS_N/8, context);

    if (coins == NULL)
    {
        ret = NTRUPLUS_OUT_OF_MEMORY;
        goto cleanup;
    }

    randombytes(coins, NTRUPLUS_N/8);
    ret = crypto_kem_enc_derand NTRUPLUS_CONTEXT_PARAMETERS_4(ct, ss, pk, coins, context);

cleanup:
    NTRUPLUS_FREE(coins, uint8_t, NTRUPLUS_N/8, context);
    return ret;
}

/*************************************************
* Name:        crypto_kem_dec
*
* Description: Performs NTRU+ KEM decapsulation. Given a ciphertext ct
*              and a secret key sk, computes the shared secret ss. If
*              decapsulation fails, ss is set to all zero bytes.
*
* Arguments:   - uint8_t *ss: output shared secret
*                (array of CRYPTO_BYTES bytes)
*              - const uint8_t *ct: input ciphertext
*                (array of CRYPTO_CIPHERTEXTBYTES bytes)
*              - const uint8_t *sk: input secret key
*                (array of CRYPTO_SECRETKEYBYTES bytes)
*
* Returns:     NTRUPLUS_SUCCESS on success; NTRUPLUS_FAILURE otherwise.
**************************************************/
int crypto_kem_dec(unsigned char *ss, const unsigned char *ct,
                   const unsigned char *sk
#ifdef NTRUPLUS_CONFIG_CONTEXT_PARAMETER
                   ,
                   NTRUPLUS_CONFIG_CONTEXT_PARAMETER_TYPE context
#endif
                   )
{
    int8_t fail = NTRUPLUS_FAILURE;
    NTRUPLUS_ALLOC(msg, uint8_t, HASH_H_INBYTES, context);
    NTRUPLUS_ALLOC(buf0, uint8_t, HASH_G_INBYTES, context);
    NTRUPLUS_ALLOC(buf1, uint8_t, HASH_G_INBYTES, context);
    NTRUPLUS_ALLOC(buf2, uint8_t, HASH_H_OUTBYTES, context);
    NTRUPLUS_ALLOC(c, poly, 1, context);
    NTRUPLUS_ALLOC(f, poly, 1, context);
    NTRUPLUS_ALLOC(hinv, poly, 1, context);
    NTRUPLUS_ALLOC(r0, poly, 1, context);
    NTRUPLUS_ALLOC(r1, poly, 1, context);
    NTRUPLUS_ALLOC(m0, poly, 1, context);
    NTRUPLUS_ALLOC(m1, poly, 1, context);

    if (msg == NULL || buf0 == NULL || buf1 == NULL || buf2 == NULL ||
        c == NULL || f == NULL || hinv == NULL || r0 == NULL ||
        r1 == NULL || m0 == NULL || m1 == NULL)
    {
        u8_clear(ss, NTRUPLUS_SSBYTES);
        fail = NTRUPLUS_OUT_OF_MEMORY;

        goto cleanup;
    }

    if (poly_frombytes(c, ct) ||
        poly_frombytes(f, sk) ||
        poly_frombytes(hinv, sk + NTRUPLUS_POLYBYTES))
    {
        u8_clear(ss, NTRUPLUS_SSBYTES);

        goto cleanup;
    }

    poly_basemul(m0, c, f);
    poly_invntt(m0);
    poly_crepmod3(m0);

    *m1 = *m0;
    poly_ntt(m1);
    poly_sub(c, c, m1);
    poly_basemul(r1, c, hinv);

    poly_tobytes(buf0, r1);
    hash_g(buf1, buf0);
    fail = poly_sotp_decode(msg, m0, buf1);

    for (size_t i = 0; i < HASH_F_OUTBYTES; i++)
        msg[i + NTRUPLUS_N/8] = sk[i + 2*NTRUPLUS_POLYBYTES];

    hash_h(buf2, msg);

    poly_cbd1(r0, buf2 + NTRUPLUS_SSBYTES);
    poly_ntt(r0);
    poly_tobytes(buf1, r0);

    fail |= u8_verify(buf0, buf1, NTRUPLUS_POLYBYTES);

    for (size_t i = 0; i < NTRUPLUS_SSBYTES; i++)
        ss[i] = buf2[i] & ~(-fail);

cleanup:
    NTRUPLUS_FREE(m1, poly, 1, context);
    NTRUPLUS_FREE(m0, poly, 1, context);
    NTRUPLUS_FREE(r1, poly, 1, context);
    NTRUPLUS_FREE(r0, poly, 1, context);
    NTRUPLUS_FREE(hinv, poly, 1, context);
    NTRUPLUS_FREE(f, poly, 1, context);
    NTRUPLUS_FREE(c, poly, 1, context);
    NTRUPLUS_FREE(buf2, uint8_t, HASH_H_OUTBYTES, context);
    NTRUPLUS_FREE(buf1, uint8_t, HASH_G_INBYTES, context);
    NTRUPLUS_FREE(buf0, uint8_t, HASH_G_INBYTES, context);
    NTRUPLUS_FREE(msg, uint8_t, HASH_H_INBYTES, context);

    return fail;
}
