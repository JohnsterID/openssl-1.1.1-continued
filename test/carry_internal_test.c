/*
 * Copyright 2026 JohnsterID (1.1.1zi-carry). Not part of OpenSSL's own tests.
 *
 * Licensed under the OpenSSL license (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Regression tests for the fixes carried on 1.1.1zi-carry that OpenSSL's
 * own 1.1.1 test suite does not cover:
 *
 *  - CVE-2025-69419 (alternate fix, upstream 4191043c36): OPENSSL_uni2utf8()
 *    and PKCS#12 friendly names must convert BMP strings whose characters
 *    need three UTF-8 bytes, wherever such a character appears.  The
 *    upstream test only covers a lone U+2192.
 *  - CVE-2026-35189 (1.1.1 port of upstream c72ae182ca): caching a
 *    certificate's extensions must not build the full name of each
 *    nameRelativeToCRLIssuer distribution point, and CRL matching against
 *    such a distribution point must still work.
 *  - CVE-2026-107493 (1.1.1 port of upstream c8f6d04f8e): a failing
 *    PEM_X509_INFO_read_bio() must leave the entries of a caller-supplied
 *    stack alone and remove the ones it added.  Upstream's test, reading
 *    its certificate from memory instead of a file.
 *  - CVE-2026-121482 (Amazon Linux's 1.1.1 port of upstream 468c287cf4): the
 *    full names of a certificate's relative distribution points are built
 *    once for all candidate CRLs, and at most 16 of them.  Upstream's test
 *    relies on an error reason and on calls that 1.1.1 does not have.
 *
 * This is an internal test because the deferred-name check looks at the
 * cached distribution points in struct x509_st.
 */

#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include "crypto/x509.h"
#include "testutil.h"
#include "internal/nelem.h"

/* CVE-2025-69419 */

static const struct {
    const char *label;
    const unsigned char bmp[4];
    int len;
    const char *utf8;
} uni2utf8_cases[] = {
    { "U+2192 alone", { 0x21, 0x92 }, 2, "\xe2\x86\x92" },
    { "x then U+20AC", { 0x00, 'x', 0x20, 0xac }, 4, "x\xe2\x82\xac" },
    { "U+20AC then x", { 0x20, 0xac, 0x00, 'x' }, 4, "\xe2\x82\xac" "x" },
};

static int test_uni2utf8(int idx)
{
    char *out = OPENSSL_uni2utf8(uni2utf8_cases[idx].bmp,
                                 uni2utf8_cases[idx].len);
    int ok;

    TEST_info("%s", uni2utf8_cases[idx].label);
    ok = TEST_ptr(out) && TEST_str_eq(out, uni2utf8_cases[idx].utf8);
    OPENSSL_free(out);
    return ok;
}

static const char *friendly_names[] = {
    "plain",
    "x\xe2\x82\xac",            /* x, EURO SIGN */
    ("\xe2\x82\xac" "x"),       /* EURO SIGN, x */
    "\xe2\x86\x92",             /* RIGHTWARDS ARROW */
};

static int test_p12_friendlyname(int idx)
{
    X509 *x = NULL;
    PKCS12_SAFEBAG *bag = NULL;
    char *got = NULL;
    int ok = 0;

    if (!TEST_ptr(x = X509_new())
        || !TEST_ptr(bag = PKCS12_SAFEBAG_create_cert(x))
        || !TEST_true(PKCS12_add_friendlyname_utf8(bag, friendly_names[idx],
                                                   -1)))
        goto err;
    got = PKCS12_get_friendlyname(bag);
    ok = TEST_ptr(got) && TEST_str_eq(got, friendly_names[idx]);
 err:
    OPENSSL_free(got);
    PKCS12_SAFEBAG_free(bag);
    X509_free(x);
    return ok;
}

/* CVE-2026-35189 */

static EVP_PKEY *make_key(void)
{
    EVP_PKEY_CTX *kctx = NULL;
    EVP_PKEY *key = NULL;

#ifndef OPENSSL_NO_EC
    kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (kctx == NULL
        || EVP_PKEY_keygen_init(kctx) <= 0
        || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx,
                                                  NID_X9_62_prime256v1) <= 0
        || EVP_PKEY_keygen(kctx, &key) <= 0)
        key = NULL;
#else
    kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (kctx == NULL
        || EVP_PKEY_keygen_init(kctx) <= 0
        || EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0
        || EVP_PKEY_keygen(kctx, &key) <= 0)
        key = NULL;
#endif
    EVP_PKEY_CTX_free(kctx);
    return key;
}

/* A stack holding one relative distribution point name "CN=<cn>". */
static DIST_POINT_NAME *relative_dpname(const char *cn)
{
    DIST_POINT_NAME *dpn = DIST_POINT_NAME_new();
    X509_NAME_ENTRY *ne = NULL;

    if (dpn == NULL)
        return NULL;
    dpn->type = 1;
    if ((dpn->name.relativename = sk_X509_NAME_ENTRY_new_null()) == NULL
        || (ne = X509_NAME_ENTRY_create_by_txt(NULL, "CN", MBSTRING_ASC,
                                               (const unsigned char *)cn,
                                               -1)) == NULL
        || !sk_X509_NAME_ENTRY_push(dpn->name.relativename, ne)) {
        X509_NAME_ENTRY_free(ne);
        DIST_POINT_NAME_free(dpn);
        return NULL;
    }
    return dpn;
}

/* A distribution point name that is a full name, a URI. */
static DIST_POINT_NAME *uri_dpname(const char *uri)
{
    DIST_POINT_NAME *dpn = DIST_POINT_NAME_new();
    GENERAL_NAME *gen = NULL;
    ASN1_IA5STRING *ia5 = NULL;

    if (dpn == NULL)
        return NULL;
    dpn->type = 0;
    if ((dpn->name.fullname = sk_GENERAL_NAME_new_null()) == NULL
        || (ia5 = ASN1_IA5STRING_new()) == NULL
        || !ASN1_STRING_set(ia5, uri, -1)
        || (gen = GENERAL_NAME_new()) == NULL)
        goto err;
    GENERAL_NAME_set0_value(gen, GEN_URI, ia5);
    ia5 = NULL;
    if (!sk_GENERAL_NAME_push(dpn->name.fullname, gen))
        goto err;
    return dpn;
 err:
    GENERAL_NAME_free(gen);
    ASN1_IA5STRING_free(ia5);
    DIST_POINT_NAME_free(dpn);
    return NULL;
}

/* |nuri| distribution points with a URI, then |ndp| with a relative name */
static int add_crldp(X509 *x, int nuri, int ndp)
{
    CRL_DIST_POINTS *crldp = sk_DIST_POINT_new_null();
    char cn[32];
    int i, ok = 0;

    if (crldp == NULL)
        return 0;
    for (i = 0; i < nuri + ndp; i++) {
        DIST_POINT *dp = DIST_POINT_new();

        if (i < nuri)
            BIO_snprintf(cn, sizeof(cn), "http://crl.example/%d", i);
        else
            BIO_snprintf(cn, sizeof(cn), "dp-%d", i - nuri);
        if (dp == NULL
            || (dp->distpoint = i < nuri ? uri_dpname(cn)
                                         : relative_dpname(cn)) == NULL
            || !sk_DIST_POINT_push(crldp, dp)) {
            DIST_POINT_free(dp);
            goto err;
        }
    }
    ok = X509_add1_ext_i2d(x, NID_crl_distribution_points, crldp, 0, 0);
 err:
    sk_DIST_POINT_pop_free(crldp, DIST_POINT_free);
    return ok;
}

/* Re-parse a certificate, so that its extension cache starts empty. */
static X509 *reparse(X509 *x)
{
    unsigned char *der = NULL;
    const unsigned char *p;
    int len = i2d_X509(x, &der);
    X509 *ret = NULL;

    if (len > 0) {
        p = der;
        ret = d2i_X509(NULL, &p, len);
    }
    OPENSSL_free(der);
    return ret;
}

static X509 *make_cert(X509_NAME *subject, X509_NAME *issuer, EVP_PKEY *pub,
                       EVP_PKEY *signer, long serial, int is_ca, int nuri,
                       int ndp)
{
    X509 *x = X509_new(), *ret = NULL;
    X509_EXTENSION *ext = NULL;

    if (x == NULL
        || !X509_set_version(x, 2)
        || !ASN1_INTEGER_set(X509_get_serialNumber(x), serial)
        || !X509_set_subject_name(x, subject)
        || !X509_set_issuer_name(x, issuer)
        || X509_gmtime_adj(X509_getm_notBefore(x), -86400L) == NULL
        || X509_gmtime_adj(X509_getm_notAfter(x), 30 * 86400L) == NULL
        || !X509_set_pubkey(x, pub))
        goto err;
    if (is_ca) {
        if ((ext = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                                       "critical,CA:TRUE")) == NULL
            || !X509_add_ext(x, ext, -1))
            goto err;
    }
    if (nuri + ndp > 0 && !add_crldp(x, nuri, ndp))
        goto err;
    if (X509_sign(x, signer, EVP_sha256()) <= 0)
        goto err;
    ret = reparse(x);
 err:
    X509_EXTENSION_free(ext);
    X509_free(x);
    return ret;
}

static X509_NAME *make_name(const char *cn, int extra_rdns)
{
    X509_NAME *nm = X509_NAME_new();
    char ou[64];
    int i;

    if (nm == NULL)
        return NULL;
    for (i = 0; i < extra_rdns; i++) {
        BIO_snprintf(ou, sizeof(ou), "unit-%03d-xxxxxxxxxxxxxxxxxxxxxxxx", i);
        if (!X509_NAME_add_entry_by_txt(nm, "OU", MBSTRING_ASC,
                                        (unsigned char *)ou, -1, -1, 0))
            goto err;
    }
    if (X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC,
                                   (const unsigned char *)cn, -1, -1, 0))
        return nm;
 err:
    X509_NAME_free(nm);
    return NULL;
}

/*
 * Caching the extensions of a certificate with many relative distribution
 * points under a long issuer name must not build their full names: before
 * the fix every entry got its own copy of the issuer name here, on every
 * parse, whether or not a CRL was ever checked.
 */
static int test_crldp_names_deferred(void)
{
    EVP_PKEY *key = NULL;
    X509_NAME *name = NULL;
    X509 *x = NULL;
    X509_NAME *full = NULL;
    DIST_POINT *dp;
    int i, built = 0, ok = 0;

    if (!TEST_ptr(key = make_key())
        || !TEST_ptr(name = make_name("crldp-many", 60))
        || !TEST_ptr(x = make_cert(name, name, key, key, 1, 0, 0,
                                   400)))
        goto err;
    X509_check_purpose(x, -1, 0);
    if (!TEST_int_eq(sk_DIST_POINT_num(x->crldp), 400))
        goto err;
    for (i = 0; i < sk_DIST_POINT_num(x->crldp); i++) {
        dp = sk_DIST_POINT_value(x->crldp, i);
        if (dp->distpoint != NULL && dp->distpoint->type == 1
            && dp->distpoint->dpname != NULL)
            built++;
    }
    if (!TEST_int_eq(built, 0))
        goto err;

    /* The exported DIST_POINT_set_dpname() still builds the name on request */
    dp = sk_DIST_POINT_value(x->crldp, 0);
    if (!TEST_true(DIST_POINT_set_dpname(dp->distpoint, name))
        || !TEST_ptr(full = dp->distpoint->dpname)
        || !TEST_int_eq(X509_NAME_entry_count(full),
                        X509_NAME_entry_count(name) + 1))
        goto err;
    ok = 1;
 err:
    X509_free(x);
    X509_NAME_free(name);
    EVP_PKEY_free(key);
    return ok;
}

/* |idp_cn| NULL: no issuing distribution point, the CRL covers everything */
static X509_CRL *make_crl(X509_NAME *issuer, EVP_PKEY *signer,
                          const char *idp_cn, long revoked_serial, int expired)
{
    X509_CRL *crl = X509_CRL_new(), *ret = NULL;
    X509_REVOKED *rev = NULL;
    ISSUING_DIST_POINT *idp = NULL;
    ASN1_TIME *t = NULL;
    ASN1_INTEGER *serial = NULL;
    unsigned char *der = NULL;
    const unsigned char *p;
    int len;

    if (crl == NULL
        || !X509_CRL_set_version(crl, 1)
        || !X509_CRL_set_issuer_name(crl, issuer)
        || (t = X509_gmtime_adj(NULL, -7200L)) == NULL
        || !X509_CRL_set1_lastUpdate(crl, t)
        || X509_gmtime_adj(t, expired ? -3600L : 7 * 86400L) == NULL
        || !X509_CRL_set1_nextUpdate(crl, t)
        || (rev = X509_REVOKED_new()) == NULL
        || (serial = ASN1_INTEGER_new()) == NULL
        || !ASN1_INTEGER_set(serial, revoked_serial)
        || !X509_REVOKED_set_serialNumber(rev, serial)
        || X509_gmtime_adj(t, -60L) == NULL
        || !X509_REVOKED_set_revocationDate(rev, t)
        || !X509_CRL_add0_revoked(crl, rev))
        goto err;
    rev = NULL;
    if (idp_cn != NULL
        && ((idp = ISSUING_DIST_POINT_new()) == NULL
            || (idp->distpoint = relative_dpname(idp_cn)) == NULL
            || !X509_CRL_add1_ext_i2d(crl, NID_issuing_distribution_point,
                                      idp, 1, 0)))
        goto err;
    if (!X509_CRL_sort(crl)
        || X509_CRL_sign(crl, signer, EVP_sha256()) <= 0
        || (len = i2d_X509_CRL(crl, &der)) <= 0)
        goto err;
    p = der;
    ret = d2i_X509_CRL(NULL, &p, len);   /* sets the cached IDP name */
 err:
    OPENSSL_free(der);
    ISSUING_DIST_POINT_free(idp);
    ASN1_INTEGER_free(serial);
    ASN1_TIME_free(t);
    X509_REVOKED_free(rev);
    X509_CRL_free(crl);
    return ret;
}

/*
 * A leaf with relative distribution points "CN=dp-0", "CN=dp-1", ... under
 * its issuer, checked against CRLs whose issuing distribution point is one
 * of these or another relative name.  The matching CRL must find the leaf
 * revoked; another one is out of scope.  This exercises the names that are
 * built on demand during CRL matching.
 */
typedef struct {
    int use;                    /* 0: end of the list */
    const char *idp_cn;
    int revokes;                /* lists the leaf's serial number */
    int expired;
} TEST_CRL;

#define LEAF_SERIAL 7
#define MAX_TEST_CRLS 4

static int verify_with_crls(int nuri, int ndp, const TEST_CRL *given,
                            const TEST_CRL *stored,
                            X509_STORE_CTX_lookup_crls_fn lookup, int *err)
{
    EVP_PKEY *cakey = NULL, *leafkey = NULL;
    X509_NAME *caname = NULL, *leafname = NULL;
    X509 *ca = NULL, *leaf = NULL;
    X509_CRL *crl = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    STACK_OF(X509_CRL) *crls = NULL;
    int i, ok = 0;

    if (!TEST_ptr(cakey = make_key())
        || !TEST_ptr(leafkey = make_key())
        || !TEST_ptr(caname = make_name("Carry Test CA", 0))
        || !TEST_ptr(leafname = make_name("carry-leaf", 0))
        || !TEST_ptr(ca = make_cert(caname, caname, cakey, cakey, 1, 1, 0, 0))
        || !TEST_ptr(leaf = make_cert(leafname, caname, leafkey, cakey,
                                      LEAF_SERIAL, 0, nuri, ndp))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, ca))
        || !TEST_ptr(crls = sk_X509_CRL_new_null()))
        goto err;
    for (i = 0; i < MAX_TEST_CRLS && given[i].use; i++) {
        if (!TEST_ptr(crl = make_crl(caname, cakey, given[i].idp_cn,
                                     given[i].revokes ? LEAF_SERIAL : 99,
                                     given[i].expired))
            || !TEST_true(sk_X509_CRL_push(crls, crl)))
            goto err;
        crl = NULL;
    }
    for (i = 0; i < MAX_TEST_CRLS && stored[i].use; i++) {
        if (!TEST_ptr(crl = make_crl(caname, cakey, stored[i].idp_cn,
                                     stored[i].revokes ? LEAF_SERIAL : 99,
                                     stored[i].expired))
            || !TEST_true(X509_STORE_add_crl(store, crl)))
            goto err;
        X509_CRL_free(crl);
        crl = NULL;
    }
    if (lookup != NULL)
        X509_STORE_set_lookup_crls(store, lookup);
    if (!TEST_ptr(ctx = X509_STORE_CTX_new())
        || !TEST_true(X509_STORE_CTX_init(ctx, store, leaf, NULL)))
        goto err;
    X509_STORE_CTX_set0_crls(ctx, crls);
    X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_CRL_CHECK);
    (void)X509_verify_cert(ctx);
    *err = X509_STORE_CTX_get_error(ctx);
    ok = 1;
 err:
    X509_STORE_CTX_free(ctx);
    sk_X509_CRL_pop_free(crls, X509_CRL_free);
    X509_STORE_free(store);
    X509_CRL_free(crl);
    X509_free(leaf);
    X509_free(ca);
    X509_NAME_free(leafname);
    X509_NAME_free(caname);
    EVP_PKEY_free(leafkey);
    EVP_PKEY_free(cakey);
    return ok;
}

/* Two distribution points, dp-0 and dp-1, and one CRL that revokes the leaf */
static int verify_with_crl(const char *idp_cn, int *err)
{
    TEST_CRL given[MAX_TEST_CRLS] = { { 1, NULL, 1, 0 } };
    static const TEST_CRL none[MAX_TEST_CRLS] = { { 0, NULL, 0, 0 } };

    given[0].idp_cn = idp_cn;
    return verify_with_crls(0, 2, given, none, NULL, err);
}

static int test_crldp_relative_match(void)
{
    int err = -1;

    /* "dp-1" is the leaf's second distribution point (dp-0, dp-1) */
    return verify_with_crl("dp-1", &err)
           && TEST_int_eq(err, X509_V_ERR_CERT_REVOKED);
}

static int test_crldp_relative_mismatch(void)
{
    int err = -1;

    if (!verify_with_crl("dp-9", &err))
        return 0;
    TEST_info("out-of-scope CRL: verify error %d (%s)", err,
              X509_verify_cert_error_string(err));
    return TEST_int_ne(err, X509_V_OK)
           && TEST_int_ne(err, X509_V_ERR_CERT_REVOKED);
}

/* CVE-2026-121482 */

/*
 * X509_V_ERR_UNSPECIFIED is the report for too many relative names.  They are
 * only needed, and so only counted, for a CRL that has an issuing
 * distribution point.
 */
static const struct {
    const char *label;
    int nuri, ndp;
    TEST_CRL given[MAX_TEST_CRLS];      /* X509_STORE_CTX_set0_crls() */
    TEST_CRL stored[MAX_TEST_CRLS];     /* X509_STORE_add_crl() */
    int err;
} crldp_limit_cases[] = {
    { "16 relative names, the last one matches", 0, 16,
      { { 1, "dp-15", 1, 0 } }, { { 0 } }, X509_V_ERR_CERT_REVOKED },
    { "17 relative names", 0, 17,
      { { 1, "dp-16", 1, 0 } }, { { 0 } }, X509_V_ERR_UNSPECIFIED },
    { "17 relative names, the CRL is in the store", 0, 17,
      { { 0 } }, { { 1, "dp-16", 1, 0 } }, X509_V_ERR_UNSPECIFIED },
    { "17 relative names, after an expired CRL was kept as a near match", 0, 17,
      { { 1, NULL, 0, 1 } }, { { 1, "dp-16", 1, 0 } },
      X509_V_ERR_UNSPECIFIED },
    { "17 relative names, a CRL without an issuing distribution point", 0, 17,
      { { 1, NULL, 1, 0 } }, { { 0 } }, X509_V_ERR_CERT_REVOKED },
    { "URIs do not count and do not shift the names; the third CRL matches",
      20, 16,
      { { 1, "dp-98", 0, 0 }, { 1, "dp-99", 0, 0 }, { 1, "dp-0", 1, 0 } },
      { { 0 } }, X509_V_ERR_CERT_REVOKED },
    { "the caller's CRL is out of scope, the one in the store matches", 1, 2,
      { { 1, "dp-98", 0, 0 } }, { { 1, "dp-1", 1, 0 } },
      X509_V_ERR_CERT_REVOKED },
};

static int test_crldp_limit(int idx)
{
    int err = -1;

    TEST_info("%s", crldp_limit_cases[idx].label);
    return verify_with_crls(crldp_limit_cases[idx].nuri,
                            crldp_limit_cases[idx].ndp,
                            crldp_limit_cases[idx].given,
                            crldp_limit_cases[idx].stored, NULL, &err)
           && TEST_int_eq(err, crldp_limit_cases[idx].err);
}

/*
 * The store's CRLs are looked up after the caller's CRLs were scored, so the
 * full names exist by now.  Changing the relative names in the certificate's
 * extension cache shows whether they are built again: only names that were
 * kept still match.
 */
static int lookups;

static STACK_OF(X509_CRL) *lookup_after_rename(X509_STORE_CTX *ctx,
                                               X509_NAME *nm)
{
    X509 *x = X509_STORE_CTX_get_current_cert(ctx);
    int i;

    lookups++;
    for (i = 0; i < sk_DIST_POINT_num(x->crldp); i++) {
        DIST_POINT_NAME *dpn = sk_DIST_POINT_value(x->crldp, i)->distpoint;
        X509_NAME_ENTRY *ne = sk_X509_NAME_ENTRY_value(dpn->name.relativename,
                                                       0);

        if (!TEST_true(X509_NAME_ENTRY_set_data(ne, MBSTRING_ASC,
                                                (unsigned char *)"renamed",
                                                -1)))
            return NULL;
    }
    return X509_STORE_CTX_get1_crls(ctx, nm);
}

static int test_crldp_names_reused(void)
{
    static const TEST_CRL given[MAX_TEST_CRLS] = { { 1, "dp-98", 0, 0 } };
    static const TEST_CRL stored[MAX_TEST_CRLS] = { { 1, "dp-1", 1, 0 } };
    int err = -1;

    lookups = 0;
    return verify_with_crls(0, 2, given, stored, lookup_after_rename, &err)
           && TEST_int_eq(lookups, 1)
           && TEST_int_eq(err, X509_V_ERR_CERT_REVOKED);
}

/* CVE-2026-107493 */

/*
 * Counts the X509 objects that were tagged via X509_set_ex_data() and have
 * since been freed, i.e. whose last reference was dropped.
 */
static int x509_ex_idx = -1;
static int tagged_freed;

static void tagged_free_cb(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
                           int idx, long argl, void *argp)
{
    if (ptr != NULL)
        (*(int *)argp)++;
}

/* A memory BIO holding one self-signed certificate in PEM form. */
static BIO *pem_cert_bio(void)
{
    EVP_PKEY *key = NULL;
    X509_NAME *name = NULL;
    X509 *cert = NULL;
    BIO *mem = NULL;

    if (!TEST_ptr(key = make_key())
        || !TEST_ptr(name = make_name("Carry PEM Test", 0))
        || !TEST_ptr(cert = make_cert(name, name, key, key, 1, 1, 0, 0))
        || !TEST_ptr(mem = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_X509(mem, cert))) {
        BIO_free(mem);
        mem = NULL;
    }
    X509_free(cert);
    X509_NAME_free(name);
    EVP_PKEY_free(key);
    return mem;
}

/*
 * Build the PEM input for one append test:
 *
 * 0: a single malformed certificate (valid PEM armour, invalid DER)
 * 1: the certificate in |pem|, then a malformed certificate
 * 2: the certificate in |pem| only
 */
static BIO *append_input(int idx, BIO *pem)
{
    static const char malformed[] = "-----BEGIN CERTIFICATE-----\n"
                                    "MAA=\n"
                                    "-----END CERTIFICATE-----\n";
    BIO *mem = NULL;
    char *data = NULL;
    long len;

    if (!TEST_ptr(mem = BIO_new(BIO_s_mem())))
        return NULL;
    if (idx != 0) {
        if (!TEST_long_gt(len = BIO_get_mem_data(pem, &data), 0)
            || !TEST_int_eq(BIO_write(mem, data, (int)len), (int)len))
            goto err;
    }
    if (idx != 2 && !TEST_int_gt(BIO_puts(mem, malformed), 0))
        goto err;
    return mem;
 err:
    BIO_free(mem);
    return NULL;
}

/*
 * Appending to a caller-owned stack must leave the entries that were already
 * in the stack alone when the append fails, and must roll back any entries
 * added by the failed call.
 *
 * To check that the pre-existing entries are not freed, the test holds an
 * extra reference on the first certificate in the stack.  After the call the
 * stack must still own its reference, so dropping ours must not free the
 * certificate, and freeing the stack afterwards must.
 */
static int test_PEM_X509_INFO_read_bio_append(int idx)
{
    BIO *pem = NULL, *in = NULL, *mem = NULL;
    STACK_OF(X509_INFO) *sk = NULL, *ret;
    X509 *held = NULL;
    char *data = NULL;
    long len;
    int i, n0, tagged = 0, ok = 0;
    int expect_ok = (idx == 2);

    tagged_freed = 0;
    if (!TEST_ptr(pem = pem_cert_bio())
        || !TEST_long_gt(len = BIO_get_mem_data(pem, &data), 0)
        || !TEST_ptr(in = BIO_new_mem_buf(data, (int)len))
        || !TEST_ptr(sk = PEM_X509_INFO_read_bio(in, NULL, NULL, ""))
        || !TEST_int_eq(n0 = sk_X509_INFO_num(sk), 1))
        goto err;

    /* Hold a tagged reference on the first certificate, if there is one. */
    for (i = 0; i < n0; i++) {
        X509_INFO *it = sk_X509_INFO_value(sk, i);

        if (it->x509 != NULL) {
            held = it->x509;
            if (!TEST_true(X509_up_ref(held))
                || !TEST_true(X509_set_ex_data(held, x509_ex_idx, held)))
                goto err;
            tagged = 1;
            break;
        }
    }
    if (!TEST_true(tagged))
        goto err;

    if (!TEST_ptr(mem = append_input(idx, pem)))
        goto err;
    ret = PEM_X509_INFO_read_bio(mem, sk, NULL, "");

    if (expect_ok) {
        if (!TEST_ptr_eq(ret, sk)
            || !TEST_int_eq(sk_X509_INFO_num(sk), 2 * n0))
            goto err;
    } else {
        if (!TEST_ptr_null(ret)
            || !TEST_int_eq(sk_X509_INFO_num(sk), n0))
            goto err;
    }

    /* Our reference must not have been the stack's last one. */
    X509_free(held);
    held = NULL;
    if (!TEST_int_eq(tagged_freed, 0))
        goto err;
    sk_X509_INFO_pop_free(sk, X509_INFO_free);
    sk = NULL;
    if (!TEST_int_eq(tagged_freed, 1))
        goto err;
    ok = 1;
 err:
    X509_free(held);
    sk_X509_INFO_pop_free(sk, X509_INFO_free);
    BIO_free(in);
    BIO_free(mem);
    BIO_free(pem);
    return ok;
}

int setup_tests(void)
{
    ADD_ALL_TESTS(test_uni2utf8, OSSL_NELEM(uni2utf8_cases));
    ADD_ALL_TESTS(test_p12_friendlyname, OSSL_NELEM(friendly_names));
    ADD_TEST(test_crldp_names_deferred);
    ADD_TEST(test_crldp_relative_match);
    ADD_TEST(test_crldp_relative_mismatch);
    ADD_ALL_TESTS(test_crldp_limit, OSSL_NELEM(crldp_limit_cases));
    ADD_TEST(test_crldp_names_reused);
    x509_ex_idx = X509_get_ex_new_index(0, &tagged_freed, NULL, NULL,
                                        tagged_free_cb);
    if (!TEST_int_ge(x509_ex_idx, 0))
        return 0;
    ADD_ALL_TESTS(test_PEM_X509_INFO_read_bio_append, 3);
    return 1;
}
