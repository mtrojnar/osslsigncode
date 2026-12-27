/*
 * PE file support library
 *
 * Copyright (C) 2021-2023 Michał Trojnara <Michal.Trojnara@stunnel.org>
 * Author: Małgorzata Olszówka <Malgorzata.Olszowka@stunnel.org>
 *
 * MS PE/COFF documentation
 * https://docs.microsoft.com/en-us/windows/win32/debug/pe-format
 */

#include "osslsigncode.h"
#include "helpers.h"

const u_char classid_page_hash[] = {
    0xa6, 0xb5, 0x86, 0xd5, 0xb4, 0xa1, 0x24, 0x66,
    0xae, 0x05, 0xa2, 0x17, 0xda, 0x8e, 0x60, 0xd6
};

typedef struct {
    ASN1_BIT_STRING *flags;
    SpcLink *file;
} SpcPeImageData;

DECLARE_ASN1_FUNCTIONS(SpcPeImageData)

ASN1_SEQUENCE(SpcPeImageData) = {
    ASN1_SIMPLE(SpcPeImageData, flags, ASN1_BIT_STRING),
    ASN1_EXP_OPT(SpcPeImageData, file, SpcLink, 0)
} ASN1_SEQUENCE_END(SpcPeImageData)

IMPLEMENT_ASN1_FUNCTIONS(SpcPeImageData)

struct pe_ctx_st {
    uint32_t header_size;
    uint32_t pe32plus;
    uint16_t magic;
    uint32_t pe_checksum;
    uint32_t nrvas;
    uint32_t sigpos;
    uint32_t siglen;
    uint32_t fileend; /* logical end; may exclude an existing signature */
    uint32_t filesize; /* immutable mapping length, used by ctx_cleanup */
    uint64_t checksum_sum; /* sum of the 16-bit words written to the output file */
};

/* FILE_FORMAT method prototypes */
static FILE_FORMAT_CTX *pe_ctx_new(GLOBAL_OPTIONS *options, BIO *hash, BIO *outdata);
static ASN1_OBJECT *pe_spc_image_data_get(u_char **p, int *plen, FILE_FORMAT_CTX *ctx);
static PKCS7 *pe_pkcs7_contents_get(FILE_FORMAT_CTX *ctx, BIO *hash, const EVP_MD *md);
static int pe_hash_length_get(FILE_FORMAT_CTX *ctx);
static u_char *pe_digest_calc(FILE_FORMAT_CTX *ctx, const EVP_MD *md);
static int pe_verify_digests(FILE_FORMAT_CTX *ctx, PKCS7 *p7);
static int pe_verify_indirect_data(FILE_FORMAT_CTX *ctx, SpcAttributeTypeAndOptionalValue *obj);
static PKCS7 *pe_pkcs7_extract(FILE_FORMAT_CTX *ctx);
static PKCS7 *pe_pkcs7_extract_to_nest(FILE_FORMAT_CTX *ctx);
static int pe_remove_pkcs7(FILE_FORMAT_CTX *ctx, BIO *hash, BIO *outdata);
static int pe_process_data(FILE_FORMAT_CTX *ctx, BIO *hash, BIO *outdata);
static int pe_verify_processed_digest(FILE_FORMAT_CTX *ctx, BIO *hash, PKCS7 *p7);
static PKCS7 *pe_pkcs7_signature_new(FILE_FORMAT_CTX *ctx, BIO *hash);
static int pe_append_pkcs7(FILE_FORMAT_CTX *ctx, BIO *outdata, PKCS7 *p7);
static int pe_update_data_size(FILE_FORMAT_CTX *ctx, BIO *outdata, PKCS7 *p7);
static void pe_bio_free(BIO *hash, BIO *outdata);
static void pe_ctx_cleanup(FILE_FORMAT_CTX *ctx);
static int pe_is_detaching_supported(void);

FILE_FORMAT file_format_pe = {
    .ctx_new = pe_ctx_new,
    .data_blob_get = pe_spc_image_data_get,
    .pkcs7_contents_get = pe_pkcs7_contents_get,
    .hash_length_get = pe_hash_length_get,
    .digest_calc = pe_digest_calc,
    .verify_digests = pe_verify_digests,
    .verify_indirect_data = pe_verify_indirect_data,
    .pkcs7_extract = pe_pkcs7_extract,
    .pkcs7_extract_to_nest = pe_pkcs7_extract_to_nest,
    .remove_pkcs7 = pe_remove_pkcs7,
    .process_data = pe_process_data,
    .verify_processed_digest = pe_verify_processed_digest,
    .pkcs7_signature_new = pe_pkcs7_signature_new,
    .append_pkcs7 = pe_append_pkcs7,
    .update_data_size = pe_update_data_size,
    .bio_free = pe_bio_free,
    .ctx_cleanup = pe_ctx_cleanup,
    .is_detaching_supported = pe_is_detaching_supported
};

/* Prototypes */
static PE_CTX *pe_ctx_get(char *indata, uint32_t filesize);
static PKCS7 *pe_pkcs7_get_file(char *indata, PE_CTX *pe_ctx);
static uint64_t pe_checksum_sum(const u_char *data, size_t nwords, uint32_t offset, uint32_t header_size);
static uint64_t pe_checksum_add(uint64_t sum, const u_char *data, size_t len, uint32_t offset, uint32_t header_size);
static uint32_t pe_checksum_fold(uint64_t sum, uint32_t offset);
static int pe_cert_table_size(FILE_FORMAT_CTX *ctx, int len, uint32_t *size);
static uint32_t pe_calc_realchecksum(FILE_FORMAT_CTX *ctx);
static int pe_modify_header(FILE_FORMAT_CTX *ctx, BIO *writer, BIO *outdata);
static int pe_hash_image(FILE_FORMAT_CTX *ctx, BIO *hash, int align);
static BIO *pe_digest_calc_bio(FILE_FORMAT_CTX *ctx, const EVP_MD *md, int align);
static int pkcs7_get_page_hash(PKCS7 *p7, u_char **ph, int *phlen, int *phtype);
static int pe_page_hash_get(u_char **ph, int *phlen, int *phtype, SpcAttributeTypeAndOptionalValue *obj);
static u_char *pe_page_hash_calc(int *rphlen, FILE_FORMAT_CTX *ctx, int phtype);
static int pe_verify_page_hash(FILE_FORMAT_CTX *ctx, u_char *ph, int phlen, int phtype);
static SpcLink *pe_page_hash_link_get(FILE_FORMAT_CTX *ctx, int phtype);
static int pe_check_file(FILE_FORMAT_CTX *ctx);


/*
 * FILE_FORMAT method definitions
 */

/*
 * Allocate and return a PE file format context.
 * [in, out] options: structure holds the input data
 * [out] hash: message digest BIO
 * [in] outdata: outdata file BIO
 * [returns] pointer to PE file format context
 */
static FILE_FORMAT_CTX *pe_ctx_new(GLOBAL_OPTIONS *options, BIO *hash, BIO *outdata)
{
    FILE_FORMAT_CTX *ctx;
    PE_CTX *pe_ctx;
    uint32_t filesize;

    filesize = get_file_size(options->infile);
    if (filesize == 0)
        return NULL; /* FAILED */

    options->indata = map_file(options->infile, filesize);
    if (!options->indata) {
        return NULL; /* FAILED */
    }
    if (memcmp(options->indata, "MZ", 2)) {
        unmap_file(options->indata, filesize);
        return NULL; /* FAILED */
    }
    pe_ctx = pe_ctx_get(options->indata, filesize);
    if (!pe_ctx) {
        unmap_file(options->indata, filesize);
        return NULL; /* FAILED */
    }
    ctx = OPENSSL_malloc(sizeof(FILE_FORMAT_CTX));
    ctx->format = &file_format_pe;
    ctx->options = options;
    ctx->pe_ctx = pe_ctx;

    /* Push hash on outdata, if hash is NULL the function does nothing */
    BIO_push(hash, outdata);

    return ctx;
}

/*
 * Allocate and return SpcPeImageData object.
 * [out] p: SpcPeImageData data
 * [out] plen: SpcPeImageData data length
 * [in] ctx: structure holds input and output data
 * [returns] pointer to ASN1_OBJECT structure corresponding to SPC_PE_IMAGE_DATA_OBJID
 */
static ASN1_OBJECT *pe_spc_image_data_get(u_char **p, int *plen, FILE_FORMAT_CTX *ctx)
{
    int phtype;
    ASN1_OBJECT *dtype;
    SpcPeImageData *pid = SpcPeImageData_new();

    ASN1_BIT_STRING_set_bit(pid->flags, 0, 1);
    if (ctx->options->pagehash) {
        SpcLink *link;
        phtype = NID_sha1;
        if (EVP_MD_size(ctx->options->md) > EVP_MD_size(EVP_sha1()))
            phtype = NID_sha256;
        link = pe_page_hash_link_get(ctx, phtype);
        if (!link) {
            SpcPeImageData_free(pid);
            return NULL; /* FAILED */
        }
        pid->file = link;
    } else {
        pid->file = spc_link_obsolete_get();
    }
    *plen = i2d_SpcPeImageData(pid, NULL);
    *p = OPENSSL_malloc((size_t)*plen);
    i2d_SpcPeImageData(pid, p);
    *p -= *plen;
    dtype = OBJ_txt2obj(SPC_PE_IMAGE_DATA_OBJID, 1);
    SpcPeImageData_free(pid);
    return dtype; /* OK */
}

/*
 * Allocate and return a data content to be signed.
 * [in] ctx: structure holds input and output data
 * [in] hash: message digest BIO
 * [in] md: message digest algorithm
 * [returns] data content
 */
static PKCS7 *pe_pkcs7_contents_get(FILE_FORMAT_CTX *ctx, BIO *hash, const EVP_MD *md)
{
    ASN1_OCTET_STRING *content;
    BIO *bhash;

    /* squash the unused parameter warning */
    (void)hash;

    /* UEFI detached signing uses the same alignment as attach-signature. */
    bhash = pe_digest_calc_bio(ctx, md,
        !ctx->pe_ctx->sigpos || ctx->options->pe_digest == PE_DIGEST_UEFI);
    if (!bhash) {
        return NULL; /* FAILED */
    }
    content = spc_indirect_data_content_get(bhash, ctx);
    BIO_free_all(bhash);
    return pkcs7_set_content(content);
}

/*
 * [in] ctx: structure holds input and output data
 * [returns] the size of the message digest when passed an EVP_MD structure (the size of the hash)
 */
static int pe_hash_length_get(FILE_FORMAT_CTX *ctx)
{
    return EVP_MD_size(ctx->options->md);
}

/*
 * Returns a message digest value of a signed or unsigned PE file.
 * [in] ctx: structure holds input and output data
 * [in] md: message digest algorithm
 * [returns] pointer to calculated message digest
 */
static u_char *pe_digest_calc(FILE_FORMAT_CTX *ctx, const EVP_MD *md)
{
    u_char *mdbuf;
    BIO *bhash = pe_digest_calc_bio(ctx, md, !ctx->pe_ctx->sigpos);
    if (!bhash) {
         return 0; /* FAILED */
     }
    mdbuf = OPENSSL_malloc((size_t)EVP_MD_size(md));
    BIO_gets(bhash, (char*)mdbuf, EVP_MD_size(md));
    BIO_free_all(bhash);
    return mdbuf; /* OK */
}

/*
 * Calculate message digest and page_hash and compare to values retrieved
 * from PKCS#7 signedData.
 * [in] ctx: structure holds input and output data
 * [in] p7: PKCS#7 signature
 * [returns] 0 on error or 1 on success
 */
static int pe_verify_digests(FILE_FORMAT_CTX *ctx, PKCS7 *p7)
{
    int mdtype = -1, phtype = -1, phlen = 0;
    const EVP_MD *md;
    u_char mdbuf[EVP_MAX_MD_SIZE];
    u_char *cmdbuf = NULL;
    u_char *ph = NULL;

    if (!pkcs7_get_content_digest(p7, mdbuf, &mdtype)) {
        fprintf(stderr, "Failed to extract current message digest\n\n");
        return 0; /* FAILED */
    }
    md = EVP_get_digestbynid(mdtype);
    cmdbuf = pe_digest_calc(ctx, md);
    if (!cmdbuf) {
        fprintf(stderr, "Failed to calculate message digest\n\n");
        return 0; /* FAILED */
    }
    if (!compare_digests(mdbuf, cmdbuf, mdtype)) {
        uint16_t subsystem = GET_UINT16_LE(ctx->options->indata + ctx->pe_ctx->header_size + 92);

        /* PE subsystem values 10 through 13 denote EFI images. */
        if (ctx->options->pe_digest != PE_DIGEST_UEFI && subsystem >= 10 && subsystem <= 13)
            fprintf(stderr, "For a signature made with UEFI hashing, use --pe-digest uefi\n");
        fprintf(stderr, "Signature verification: failed\n\n");
        OPENSSL_free(cmdbuf);
        return 0; /* FAILED */
    }
    OPENSSL_free(cmdbuf);

	if (!pkcs7_get_page_hash(p7, &ph, &phlen, &phtype)) {
		fprintf(stderr, "Failed to extract page hash\n\n");
		return 0; /* FAILED */
	}
    if (!pe_verify_page_hash(ctx, ph, phlen, phtype)) {
        fprintf(stderr, "Signature verification: failed\n\n");
        OPENSSL_free(ph);
        return 0; /* FAILED */
    }
    OPENSSL_free(ph);

    return 1; /* OK */
}

/*
 * Verify page hash.
 * [in] ctx: structure holds input and output data
 * [in] obj: SPC_INDIRECT_DATA OID: 1.3.6.1.4.1.311.2.1.4 containing page hash
 * [returns] 0 on error or 1 on success
 */
static int pe_verify_indirect_data(FILE_FORMAT_CTX *ctx, SpcAttributeTypeAndOptionalValue *obj)
{
    int phtype = -1, phlen = 0;
    u_char *ph = NULL;

    if (!pe_page_hash_get(&ph, &phlen, &phtype, obj)) {
        fprintf(stderr, "Failed to extract a page hash\n\n");
        return 0; /* FAILED */
    }
    if (!pe_verify_page_hash(ctx, ph, phlen, phtype)) {
        fprintf(stderr, "Page hash verification: failed\n\n");
        OPENSSL_free(ph);
        return 0; /* FAILED */
    }
    OPENSSL_free(ph);
    return 1; /* OK */
}

/*
 * Extract existing signature in DER format.
 * [in] ctx: structure holds input and output data
 * [returns] pointer to PKCS#7 structure
 */
static PKCS7 *pe_pkcs7_extract(FILE_FORMAT_CTX *ctx)
{
    if (!pe_check_file(ctx)) {
        return NULL; /* FAILED */
    }
    return pe_pkcs7_get_file(ctx->options->indata, ctx->pe_ctx);
}

/*
 * Extract existing signature in DER format.
 * [in] ctx: structure holds input and output data
 * [returns] pointer to PKCS#7 structure
 */
static PKCS7 *pe_pkcs7_extract_to_nest(FILE_FORMAT_CTX *ctx)
{
    return pe_pkcs7_extract(ctx);
}

/*
 * Remove existing signature.
 * [in, out] ctx: structure holds input and output data
 * [out] hash: message digest BIO
 * [out] outdata: outdata file BIO
 * [returns] 1 on error or 0 on success
 */
static int pe_remove_pkcs7(FILE_FORMAT_CTX *ctx, BIO *hash, BIO *outdata)
{
    if (!pe_check_file(ctx)) {
        return 1; /* FAILED, no signature */
    }
    /* Strip current signature */
    ctx->pe_ctx->fileend = ctx->pe_ctx->sigpos;
    if (!pe_modify_header(ctx, hash, outdata)) {
        fprintf(stderr, "Unable to modify file header\n");
        return 1; /* FAILED */
    }
    return 0; /* OK */
}

/*
 * Prepare the output image and populate the digest BIO with its image digest.
 * [in, out] ctx: structure holds input and output data
 * [out] hash: message digest BIO
 * [out] outdata: outdata file BIO
 * [returns] 0 on error or 1 on success
 */
static int pe_process_data(FILE_FORMAT_CTX *ctx, BIO *hash, BIO *outdata)
{
    int uefi = ctx->options->pe_digest == PE_DIGEST_UEFI;
    BIO *writer = uefi ? outdata : hash;

    if (ctx->pe_ctx->sigpos > 0) {
        /* Strip current signature */
        ctx->pe_ctx->fileend = ctx->pe_ctx->sigpos;
    }
    if (!pe_modify_header(ctx, writer, outdata)) {
        fprintf(stderr, "Unable to modify file header\n");
        return 0; /* FAILED */
    }
    if (uefi) {
        BIO *sink = BIO_new(BIO_s_null());
        BIO *next;
        int ok;

        if (!sink)
            return 0; /* FAILED */
        /* Hash in UEFI section order without writing those bytes to the file. */
        next = BIO_pop(hash);
        BIO_push(hash, sink);
        ok = pe_hash_image(ctx, hash, 1);
        BIO_pop(hash);
        BIO_push(hash, next);
        BIO_free(sink);
        if (!ok)
            return 0; /* FAILED */
    }
    return 1; /* OK */
}

/*
 * Compare the message digest computed by pe_process_data() with the message
 * digest of the signature: pe_process_data() writes to the hash BIO exactly
 * the data covered by the Authenticode digest of the output file.
 * [in] ctx: structure holds input and output data
 * [in] hash: message digest BIO, set to the digest algorithm of p7
 * [in] p7: PKCS#7 signature
 * [returns] 0 on error, 1 if the digest matches, 2 if the digest matches,
 *           the readback is skipped and p7 has no page hash left to verify
 */
static int pe_verify_processed_digest(FILE_FORMAT_CTX *ctx, BIO *hash, PKCS7 *p7)
{
    int mdtype = -1, phtype = -1, phlen = 0;
    const EVP_MD *md = NULL;
    u_char mdbuf[EVP_MAX_MD_SIZE];
    u_char cmdbuf[EVP_MAX_MD_SIZE];
    u_char *ph = NULL;

    if (!pkcs7_get_content_digest(p7, mdbuf, &mdtype)) {
        fprintf(stderr, "Failed to extract current message digest\n\n");
        return 0; /* FAILED */
    }
    /* hash_md_set_from_pkcs7() set the hash BIO to this algorithm */
    md = EVP_get_digestbynid(mdtype);
    if (!md || BIO_gets(hash, (char *)cmdbuf, EVP_MAX_MD_SIZE) != EVP_MD_size(md)) {
        fprintf(stderr, "Failed to calculate message digest\n\n");
        return 0; /* FAILED */
    }
    if (memcmp(mdbuf, cmdbuf, (size_t)EVP_MD_size(md))) {
        compare_digests(mdbuf, cmdbuf, mdtype); /* print the mismatch */
        return 0; /* FAILED */
    }
    /* the readback prints the digests again, unless it is skipped */
    if (!ctx->options->skip_verify)
        return 1; /* OK, the output file is read back */
    if (!pkcs7_get_page_hash(p7, &ph, &phlen, &phtype))
        return 1; /* OK, but the output file has to be checked */
    if (ph) {
        OPENSSL_free(ph);
        return 1; /* OK, but the page hash has to be verified */
    }
    compare_digests(mdbuf, cmdbuf, mdtype);
    return 2; /* OK */
}

/*
 * Create a new PKCS#7 signature.
 * [in, out] ctx: structure holds input and output data
 * [out] hash: message digest BIO
 * [returns] pointer to PKCS#7 structure
 */
static PKCS7 *pe_pkcs7_signature_new(FILE_FORMAT_CTX *ctx, BIO *hash)
{
    ASN1_OCTET_STRING *content;
    PKCS7 *p7 = pkcs7_create(ctx);

    if (!p7) {
        fprintf(stderr, "Creating a new signature failed\n");
        return NULL; /* FAILED */
    }
    if (!add_indirect_data_object(p7)) {
        fprintf(stderr, "Adding SPC_INDIRECT_DATA_OBJID failed\n");
        PKCS7_free(p7);
        return NULL; /* FAILED */
    }
    content = spc_indirect_data_content_get(hash, ctx);
    if (!content) {
        fprintf(stderr, "Failed to get spcIndirectDataContent\n");
        PKCS7_free(p7);
        return NULL; /* FAILED */
    }
    if (!sign_spc_indirect_data_content(p7, content)) {
        fprintf(stderr, "Failed to set signed content\n");
        PKCS7_free(p7);
        ASN1_OCTET_STRING_free(content);
        return NULL; /* FAILED */
    }
    ASN1_OCTET_STRING_free(content);
    return p7;
}

/*
 * Append signature to the outfile.
 * [in, out] ctx: structure holds input and output data
 * [out] outdata: outdata file BIO
 * [in] p7: PKCS#7 signature
 * [returns] 1 on error or 0 on success
 */
static int pe_append_pkcs7(FILE_FORMAT_CTX *ctx, BIO *outdata, PKCS7 *p7)
{
    u_char *p = NULL;
    int len;          /* signature length */
    uint32_t size;    /* Certificate Table size, with the header and the padding */
    u_char buf[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    len = i2d_PKCS7(p7, NULL);
    if (!pe_cert_table_size(ctx, len, &size))
        return 1; /* FAILED */
    p = OPENSSL_malloc((size_t)len);
    if (p == NULL) {
        fprintf(stderr, "i2d_PKCS memory allocation failed: %d\n", len);
        return 1; /* FAILED */
    }
    i2d_PKCS7(p7, &p);
    p -= len;
    PUT_UINT32_LE(size, buf);
    PUT_UINT16_LE(WIN_CERT_REVISION_2_0, buf + 4);
    PUT_UINT16_LE(WIN_CERT_TYPE_PKCS_SIGNED_DATA, buf + 6);
    if (BIO_write(outdata, buf, 8) != 8 || BIO_write(outdata, p, len) != len) {
        OPENSSL_free(p);
        return 1; /* FAILED */
    }
    /* the zero padding adds nothing to the checksum */
    ctx->pe_ctx->checksum_sum = pe_checksum_add(ctx->pe_ctx->checksum_sum,
        buf, 8, ctx->pe_ctx->fileend, ctx->pe_ctx->header_size);
    ctx->pe_ctx->checksum_sum = pe_checksum_add(ctx->pe_ctx->checksum_sum,
        p, (size_t)len, ctx->pe_ctx->fileend + 8, ctx->pe_ctx->header_size);
    /* pad (with 0's) asn1 blob to 8 byte boundary */
    if (size - 8 > (uint32_t)len) {
        int padlen = (int)(size - 8 - (uint32_t)len);

        memset(p, 0, (size_t)padlen);
        if (BIO_write(outdata, p, padlen) != padlen) {
            OPENSSL_free(p);
            return 1; /* FAILED */
        }
    }
    OPENSSL_free(p);
    return 0; /* OK */
}

/*
 * Update signature position and size, write back new checksum.
 * The checksum is the one accumulated by pe_modify_header() and,
 * when p7 is set, by pe_append_pkcs7() with the same p7.
 * [in, out] ctx: structure holds input and output data
 * [out] outdata: outdata file BIO
 * [in] p7: PKCS#7 signature
 * [returns] 1 on error or 0 on success
 */
static int pe_update_data_size(FILE_FORMAT_CTX *ctx, BIO *outdata, PKCS7 *p7)
{
    uint32_t checksum, outsize = ctx->pe_ctx->fileend;
    u_char buf[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    if (p7) {
        uint32_t size;
        uint32_t sigdir = ctx->pe_ctx->header_size + 152 + ctx->pe_ctx->pe32plus * 16;

        if (!pe_cert_table_size(ctx, i2d_PKCS7(p7, NULL), &size))
            return 1; /* FAILED */
        /* Update signature position and size */
        if (BIO_seek(outdata, sigdir) < 0)
            return 1; /* FAILED */
        /* Previous file end = signature table start */
        PUT_UINT32_LE(ctx->pe_ctx->fileend, buf);
        PUT_UINT32_LE(size, buf + 4);
        if (BIO_write(outdata, buf, 8) != 8)
            return 1; /* FAILED */
        ctx->pe_ctx->checksum_sum = pe_checksum_add(ctx->pe_ctx->checksum_sum,
            buf, 8, sigdir, ctx->pe_ctx->header_size);
        outsize += size;
    } /* else CMD_REMOVE */

    /*
     * Write back the checksum, accumulated while the output file was written:
     * the file is padded to 8 bytes, so no last odd byte is left out.
     */
    checksum = pe_checksum_fold(ctx->pe_ctx->checksum_sum, outsize);
    if (BIO_seek(outdata, ctx->pe_ctx->header_size + 88) < 0)
        return 1; /* FAILED */
    PUT_UINT32_LE(checksum, buf);
    if (BIO_write(outdata, buf, 4) != 4 || BIO_flush(outdata) <= 0)
        return 1; /* FAILED */
    return 0; /* OK */
}

/*
 * Free up an entire message digest BIO chain.
 * [out] hash: message digest BIO
 * [out] outdata: outdata file BIO (unused)
 * [returns] none
 */
static void pe_bio_free(BIO *hash, BIO *outdata)
{
    /* squash the unused parameter warning */
    (void)outdata;
    BIO_free_all(hash);
}

/*
 * Deallocate a FILE_FORMAT_CTX structure and PE format specific structure,
 * unmap indata file.
 * [out] ctx: structure holds input and output data
 * [out] hash: message digest BIO
 * [in] outdata: outdata file BIO
 * [returns] none
 */
static void pe_ctx_cleanup(FILE_FORMAT_CTX *ctx)
{
    unmap_file(ctx->options->indata, ctx->pe_ctx->filesize);
    OPENSSL_free(ctx->pe_ctx);
    OPENSSL_free(ctx);
}

static int pe_is_detaching_supported(void)
{
    return 1; /* OK */
}

/*
 * PE helper functions
 */

/*
 * Verify mapped PE file and create PE format specific structure.
 * [in] indata: mapped PE file
 * [in] filesize: size of PE file
 * [returns] pointer to PE format specific structure
 */
static PE_CTX *pe_ctx_get(char *indata, uint32_t filesize)
{
    PE_CTX *pe_ctx;
    uint32_t header_size, pe32plus, pe_checksum, nrvas, sigpos, siglen;
    uint16_t magic;

    if (filesize < 64) {
        fprintf(stderr, "Corrupt DOS file - too short\n");
        return NULL; /* FAILED */
    }
    /* SizeOfHeaders field specifies the combined size of an MS-DOS stub, PE header,
     * and section headers rounded up to a multiple of FileAlignment.
     * SizeOfHeaders must be < filesize and cannot be < 0x0000002C (44) in Windows 7
     * because of a bug when checking section names for compatibility purposes */
    header_size = GET_UINT32_LE(indata + 60);
    if (header_size < 44 || header_size > filesize) {
        fprintf(stderr, "Unexpected SizeOfHeaders field: 0x%08X\n", header_size);
        return NULL; /* FAILED */
    }
    if (filesize - header_size < 176) { /* header_size <= filesize, no overflow */
        fprintf(stderr, "Corrupt PE file - too short\n");
        return NULL; /* FAILED */
    }
    if (memcmp(indata + header_size, "PE\0\0", 4)) {
        fprintf(stderr, "Unrecognized DOS file type\n");
        return NULL; /* FAILED */
    }
    /* Magic field identifies the state of the image file. The most common number is
     * 0x10B, which identifies it as a normal executable file,
     * 0x20B identifies it as a PE32+ executable,
     * 0x107 identifies it as a ROM image (not supported) */
    magic = GET_UINT16_LE(indata + header_size + 24);
    if (magic == 0x20b) {
        pe32plus = 1;
    } else if (magic == 0x10b) {
        pe32plus = 0;
    } else {
        fprintf(stderr, "Corrupt PE file - found unknown magic %04X\n", magic);
        return NULL; /* FAILED */
    }
    /* The image file checksum */
    pe_checksum = GET_UINT32_LE(indata + header_size + 88);
    /* NumberOfRvaAndSizes field specifies the number of data-directory entries
     * in the remainder of the optional header. Each describes a location and size. */
    nrvas = GET_UINT32_LE(indata + header_size + 116 + pe32plus * 16);
    if (nrvas < 5) {
        fprintf(stderr, "Can not handle PE files without certificate table resource\n");
        return NULL; /* FAILED */
    }
    /* Certificate Table field specifies the attribute certificate table address (4 bytes) and size (4 bytes) */
    sigpos = GET_UINT32_LE(indata + header_size + 152 + pe32plus * 16);
    siglen = GET_UINT32_LE(indata + header_size + 152 + pe32plus * 16 + 4);
    /* Since fix for MS Bulletin MS12-024 we can really assume
       that signature should be last part of file */
    if ((sigpos != 0 || siglen != 0) &&
            (sigpos == 0 || siglen == 0 || sigpos >= filesize || siglen != filesize - sigpos)) {
        printf("Warning: Ignoring PE signature not at the end of the file\n");
        sigpos = 0;
        siglen = 0;
    }
    /* The signature cannot overlap the headers up to the end of the
     * Certificate Table field, which are hashed and modified separately */
    if (sigpos != 0 && sigpos < header_size + 160 + pe32plus * 16) {
        printf("Warning: Ignoring PE signature overlapping the PE header\n");
        sigpos = 0;
        siglen = 0;
    }
    pe_ctx = OPENSSL_zalloc(sizeof(PE_CTX));
    pe_ctx->header_size = header_size;
    pe_ctx->pe32plus = pe32plus;
    pe_ctx->magic = magic;
    pe_ctx->pe_checksum = pe_checksum;
    pe_ctx->nrvas = nrvas;
    pe_ctx->sigpos = sigpos;
    pe_ctx->siglen = siglen;
    pe_ctx->fileend = filesize;
    pe_ctx->filesize = filesize;
    return pe_ctx; /* OK */
}

/*
 * Retrieve and verify a decoded PKCS#7 structure corresponding
 * to the existing signature of the PE file.
 * [in] indata: mapped PE file
 * [in] pe_ctx: PE format specific structures
 * [returns] pointer to PKCS#7 structure
 */
static PKCS7 *pe_pkcs7_get_file(char *indata, PE_CTX *pe_ctx)
{
    uint32_t pos = 0;

    if (pe_ctx->siglen == 0 || pe_ctx->siglen > pe_ctx->fileend) {
        fprintf(stderr, "Corrupted signature length: 0x%08X\n", pe_ctx->siglen);
        return NULL; /* FAILED */
    }
    while (pos < pe_ctx->siglen) {
        uint32_t len = GET_UINT32_LE(indata + pe_ctx->sigpos + pos);
        uint16_t certrev = GET_UINT16_LE(indata + pe_ctx->sigpos + pos + 4);
        uint16_t certtype = GET_UINT16_LE(indata + pe_ctx->sigpos + pos + 6);
        if (certrev == WIN_CERT_REVISION_2_0 && certtype == WIN_CERT_TYPE_PKCS_SIGNED_DATA) {
            /* skip 8 bytes from the attribute certificate table */
            const u_char *blob = (u_char *)indata + pe_ctx->sigpos + pos + 8;
            return d2i_PKCS7(NULL, &blob, len - 8);
        }
        /* quadword align data */
        len += len % 8 ? 8 - len % 8 : 0;
        pos += len;
    }
    return NULL; /* FAILED */
}

/*
 * Sum of the 16-bit little-endian words of a data block, excluding the four
 * bytes of the CheckSum field (header_size + 88 to header_size + 91).
 * [in] data: data block
 * [in] nwords: number of 16-bit words
 * [in] offset: file offset of the first word, even
 * [in] header_size: PE header size
 * [returns] sum of the words
 */
static uint64_t pe_checksum_sum(const u_char *data, size_t nwords, uint32_t offset, uint32_t header_size)
{
    uint64_t sum = 0;
    uint32_t pos = header_size + 88;
    size_t i;

    for (i = 0; i < nwords; i++)
        sum += (uint32_t)data[2 * i] | ((uint32_t)data[2 * i + 1] << 8);
    /* with an odd header_size, the CheckSum field spans three words */
    for (i = 0; i < 4; i++) {
        uint32_t bytepos = pos + (uint32_t)i;

        if (bytepos >= offset && (bytepos - offset) / 2 < nwords)
            sum -= (uint32_t)data[bytepos - offset] << ((bytepos % 2) * 8);
    }
    return sum;
}

/*
 * Fold the sum of words into a 16-bit value (one's complement sum)
 * and add the file length.
 * [in] sum: sum of 16-bit words
 * [in] offset: number of bytes summed
 * [returns] checksum
 */
static uint32_t pe_checksum_fold(uint64_t sum, uint32_t offset)
{
    uint32_t checkSum = sum == 0 ? 0 : (uint32_t)(1 + (sum - 1) % 0xFFFF);

    return checkSum + offset;
}

/*
 * Compute the size of a Certificate Table holding one signature, with its
 * WIN_CERTIFICATE header and the padding to 8 bytes, and check that the signed
 * file size still fits in 32 bits.
 * [in] ctx: structure holds input and output data
 * [in] len: DER signature length
 * [out] size: Certificate Table size
 * [returns] 0 on error or 1 on success
 */
static int pe_cert_table_size(FILE_FORMAT_CTX *ctx, int len, uint32_t *size)
{
    uint64_t total;

    if (len <= 0) {
        fprintf(stderr, "Unable to encode the PKCS#7 signature: %d\n", len);
        return 0; /* FAILED */
    }
    total = (uint64_t)len + 8 + (uint64_t)(len % 8 ? 8 - len % 8 : 0);
    if (total > UINT32_MAX - ctx->pe_ctx->fileend) {
        fprintf(stderr, "The signed file would be larger than 4 GB\n");
        return 0; /* FAILED */
    }
    *size = (uint32_t)total;
    return 1; /* OK */
}

/*
 * Add data written at a given file offset to a sum of 16-bit words.
 * A byte at an odd file offset is the high byte of its word, so the result
 * does not depend on where the data is split.
 * [in] sum: sum of the preceding data
 * [in] data: data block
 * [in] len: data length
 * [in] offset: file offset of the first byte of data
 * [in] header_size: PE header size
 * [returns] updated sum
 */
static uint64_t pe_checksum_add(uint64_t sum, const u_char *data, size_t len, uint32_t offset, uint32_t header_size)
{
    if (len > 0 && offset % 2) {
        sum += (uint64_t)data[0] << 8;
        data++;
        len--;
        offset++;
    }
    sum += pe_checksum_sum(data, len / 2, offset, header_size);
    if (len % 2)
        sum += data[len - 1];
    return sum;
}

/*
 * Compute a checkSum value of the signed or unsigned PE file.
 * [in] ctx: structure holds input and output data
 * [returns] checksum
 */
static uint32_t pe_calc_realchecksum(FILE_FORMAT_CTX *ctx)
{
    size_t nwords = ctx->pe_ctx->fileend / 2;
    uint64_t sum = pe_checksum_sum((const u_char *)ctx->options->indata, nwords, 0,
        ctx->pe_ctx->header_size);

    return pe_checksum_fold(sum, (uint32_t)(nwords * 2));
}

static uint32_t pe_alignment_padding(uint32_t fileend)
{
    return (8 - fileend % 8) % 8;
}

/* Sum each chunk right after writing it, while it is still in the CPU cache. */
static int pe_write_range(FILE_FORMAT_CTX *ctx, BIO *writer, uint32_t offset, uint32_t end)
{
    const char *indata = ctx->options->indata;

    while (offset < end) {
        size_t len = end - offset;
        size_t chunk = len > SIZE_64K ? SIZE_64K : len;
        size_t written;

        if (!BIO_write_ex(writer, indata + offset, chunk, &written) || written != chunk)
            return 0; /* FAILED */
        ctx->pe_ctx->checksum_sum = pe_checksum_add(ctx->pe_ctx->checksum_sum,
            (const u_char *)indata + offset, written, offset, ctx->pe_ctx->header_size);
        offset += (uint32_t)written;
    }
    return 1; /* OK */
}

/*
 * Copy the PE image with a zeroed checksum and Certificate Table entry.
 * [in, out] ctx: structure holds input and output data
 * [in] writer: image data BIO (may also hash the bytes it writes)
 * [in] outdata: output file BIO, bypasses hashing for the zeroed fields
 * [returns] 0 on error or 1 on success
 */
static int pe_modify_header(FILE_FORMAT_CTX *ctx, BIO *writer, BIO *outdata)
{
    static const char zeros[8] = {0};
    uint32_t checksum = ctx->pe_ctx->header_size + 88;
    uint32_t certdir = ctx->pe_ctx->header_size + 152 + ctx->pe_ctx->pe32plus * 16;
    uint32_t fileend = ctx->pe_ctx->fileend;
    uint32_t pad = pe_alignment_padding(fileend);

    if (pad > UINT32_MAX - fileend) {
        fprintf(stderr, "PE file is too large to align the certificate table\n");
        return 0; /* FAILED */
    }

    /* The zeroed fields and alignment padding add nothing to the checksum. */
    ctx->pe_ctx->checksum_sum = 0;
    if (!pe_write_range(ctx, writer, 0, checksum) || BIO_write(outdata, zeros, 4) != 4
        || !pe_write_range(ctx, writer, checksum + 4, certdir) || BIO_write(outdata, zeros, 8) != 8
        || !pe_write_range(ctx, writer, certdir + 8, fileend)
        || (pad && BIO_write(writer, zeros, (int)pad) != (int)pad)) {
        return 0; /* FAILED */
    }
    ctx->pe_ctx->fileend += pad;
    return 1; /* OK */
}

typedef struct {
    uint32_t offset;
    uint32_t size;
} PE_RAW_SECTION;

static int pe_raw_section_cmp(const void *p1, const void *p2)
{
    const PE_RAW_SECTION *a = p1, *b = p2;

    if (a->offset < b->offset)
        return -1;
    return a->offset > b->offset;
}

/* Hash the ranges after the Certificate Table entry as EDK2 does. */
static int pe_hash_uefi(FILE_FORMAT_CTX *ctx, BIO *hash, uint32_t idx, uint32_t fileend)
{
    char *indata = ctx->options->indata;
    uint32_t pe = ctx->pe_ctx->header_size;
    uint32_t headers = GET_UINT32_LE(indata + pe + 84);
    uint32_t optional_off = pe + 24;
    uint16_t optional_size = GET_UINT16_LE(indata + pe + 20);
    uint16_t nsections = GET_UINT16_LE(indata + pe + 6);
    uint32_t table, end, sum;
    size_t i, count = 0;
    PE_RAW_SECTION *sections;
    int ret = 0;

    if (headers > fileend || optional_size < idx - optional_off || optional_off > headers
        || optional_size > headers - optional_off) {
        fprintf(stderr, "Invalid PE header bounds for UEFI digest\n");
        return 0;
    }
    table = optional_off + optional_size;
    if (nsections > (headers - table) / 40) {
        fprintf(stderr, "Invalid PE section table bounds for UEFI digest\n");
        return 0;
    }
    if (!nsections)
        return bio_hash_data(hash, indata, idx, fileend);
    sections = OPENSSL_malloc((size_t)nsections * sizeof(*sections));
    if (!sections)
        return 0;
    for (i = 0; i < nsections; i++) {
        const char *entry = indata + table + i * 40;
        uint32_t size = GET_UINT32_LE(entry + 16);

        if (!size)
            continue;
        sections[count].size = size;
        sections[count++].offset = GET_UINT32_LE(entry + 20);
    }
    qsort(sections, count, sizeof(*sections), pe_raw_section_cmp);
    if (!bio_hash_data(hash, indata, idx, headers))
        goto cleanup;
    end = sum = headers;
    for (i = 0; i < count; i++) {
        uint32_t offset = sections[i].offset;
        uint32_t size = sections[i].size;

        if (offset < end || offset > fileend || size > fileend - offset) {
            fprintf(stderr, "Invalid or overlapping PE section for UEFI digest\n");
            goto cleanup;
        }
        end = offset + size;
        if (!bio_hash_data(hash, indata, offset, end))
            goto cleanup;
        sum += size; /* Bounded by end because the ranges do not overlap. */
    }
    /* The documented tail starts at SUM_OF_BYTES_HASHED, not at end. */
    ret = bio_hash_data(hash, indata, sum, fileend);

cleanup:
    OPENSSL_free(sections);
    return ret;
}

/*
 * Feed a signed or unsigned PE image to a caller-supplied digest BIO.
 * [in] ctx: structure holds input and output data
 * [out] hash: initialized message digest BIO with a null sink
 * [in] align: include zero padding up to the next certificate table boundary
 * [returns] 0 on error or 1 on success
 */
static int pe_hash_image(FILE_FORMAT_CTX *ctx, BIO *hash, int align)
{
    static const char zeros[8] = {0};
    char *indata = ctx->options->indata;
    uint32_t checksum = ctx->pe_ctx->header_size + 88;
    uint32_t certdir = ctx->pe_ctx->header_size + 152 + ctx->pe_ctx->pe32plus * 16;
    /* Use the mapped extent, not the output size (which can include padding). */
    uint32_t fileend = ctx->pe_ctx->sigpos ? ctx->pe_ctx->sigpos : ctx->pe_ctx->filesize;
    int pad = align ? (int)pe_alignment_padding(fileend) : 0;

    if (!bio_hash_data(hash, indata, 0, checksum)
        || !bio_hash_data(hash, indata, checksum + 4, certdir)
        || !(ctx->options->pe_digest == PE_DIGEST_UEFI
            ? pe_hash_uefi(ctx, hash, certdir + 8, fileend)
            : bio_hash_data(hash, indata, certdir + 8, fileend))
        || (pad && BIO_write(hash, zeros, pad) != pad)) {
        fprintf(stderr, "Unable to calculate digest\n");
        return 0; /* FAILED */
    }
    return 1; /* OK */
}

/*
 * Compute a message digest value of a signed or unsigned PE file.
 * [in] ctx: structure holds input and output data
 * [in] md: message digest algorithm
 * [in] align: include zero padding up to the next certificate table boundary
 * [returns] calculated message digest BIO
 */
static BIO *pe_digest_calc_bio(FILE_FORMAT_CTX *ctx, const EVP_MD *md, int align)
{
    BIO *sink, *bhash = BIO_new(BIO_f_md());

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-qual"
#endif
    if (!bhash || !BIO_set_md(bhash, md)) {
        fprintf(stderr, "Unable to set the message digest of BIO\n");
        BIO_free_all(bhash);
        return 0; /* FAILED */
    }
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    sink = BIO_new(BIO_s_null());
    if (!sink) {
        BIO_free_all(bhash);
        return NULL;
    }
    BIO_push(bhash, sink);

    if (!pe_hash_image(ctx, bhash, align)) {
        BIO_free_all(bhash);
        return NULL; /* FAILED */
    }
    return bhash;
}


/*
 * Page hash support
 */

/*
 * Retrieve a page hash from PKCS7 SPC_INDIRECT_DATA structure.
 * [in] p7: PKCS7 signature
 * [out] ph: page hash
 * [out] phlen: page hash length
 * [out] phtype: NID_sha1 or NID_sha256
 * [returns] 0 on error or 1 on success
 */
static int pkcs7_get_page_hash(PKCS7 *p7, u_char **ph, int *phlen, int *phtype)
{
    SpcIndirectDataContent *idc = pkcs7_get_indirect_data_content(p7);

    if (!idc) {
        fprintf(stderr, "Failed to decode SpcIndirectDataContent\n\n");
        return 0; /* FAILED */
    }
    if (!idc->data) {
        fprintf(stderr, "Missing SpcIndirectDataContent data\n\n");
        SpcIndirectDataContent_free(idc);
        return 0; /* FAILED */
    }
    if (!pe_page_hash_get(ph, phlen, phtype, idc->data)) {
        fprintf(stderr, "Failed to extract a page hash\n\n");
        SpcIndirectDataContent_free(idc);
        return 0; /* FAILED */
    }
    SpcIndirectDataContent_free(idc);
    return 1; /* OK */
}

/*
 * Retrieve a page hash from SPC_INDIRECT_DATA structure.
 * [out] ph: page hash
 * [out] phlen: page hash length
 * [out] phtype: NID_sha1 or NID_sha256
 * [in] obj: SPC_INDIRECT_DATA OID: 1.3.6.1.4.1.311.2.1.4 containing page hash
 * [returns] 0 on error or 1 on success
 */
static int pe_page_hash_get(u_char **ph, int *phlen, int *phtype,
    SpcAttributeTypeAndOptionalValue *obj)
{
    const unsigned char *blob;
    const unsigned char *sequence_data;
    const unsigned char *classid_data;
    const unsigned char *serialized_data;
    SpcPeImageData *id;
    SpcSerializedObject *so;
    int sequence_len, classid_len, serialized_len, l, l2;
    char buf[128];

    /* Validate input object, value.sequence is only an ASN1_STRING for some types */
    if (!obj || !obj->value || obj->value->type != V_ASN1_SEQUENCE
        || !obj->value->value.sequence)
        return 0; /* FAILED */

    /* Decode SpcPeImageData from ASN.1 sequence */
    sequence_data = ASN1_STRING_get0_data(obj->value->value.sequence);
    sequence_len = ASN1_STRING_length(obj->value->value.sequence);

    /* d2i_* modifies the input pointer, so use a temporary variable */
    blob = sequence_data;
    id = d2i_SpcPeImageData(NULL, &blob, sequence_len);
    if (!id)
        return 0; /* FAILED */

    /* Validate SpcPeImageData contents */
    if (!id->file) {
        SpcPeImageData_free(id);
        return 0; /* FAILED */
    }

    /* Type 1 means SpcSerializedObject */
    if (id->file->type != 1) {
        SpcPeImageData_free(id);
        return 1; /* OK - no page hashes present */
    }

    so = id->file->value.moniker;

    /* Validate serialized object class ID */
    classid_data = ASN1_STRING_get0_data((ASN1_STRING *)so->classId);
    classid_len = ASN1_STRING_length((ASN1_STRING *)so->classId);

    if (classid_len != sizeof classid_page_hash ||
        memcmp(classid_data, classid_page_hash, sizeof classid_page_hash)) {
        SpcPeImageData_free(id);
        return 0; /* FAILED */
    }

    /*Get serialized ASN.1 blob */
    serialized_data = ASN1_STRING_get0_data((ASN1_STRING *)so->serializedData);
    serialized_len = ASN1_STRING_length((ASN1_STRING *)so->serializedData);

    /* Skip ASN.1 SET header */
    l = asn1_simple_hdr_len(serialized_data, serialized_len);
    if (l >= serialized_len) {
        SpcPeImageData_free(id);
        return 0; /* FAILED */
    }
    blob = serialized_data + l;

    /* Decode nested SpcAttributeTypeAndOptionalValue */
    obj = d2i_SpcAttributeTypeAndOptionalValue(NULL, &blob, serialized_len - l);
    SpcPeImageData_free(id);
    if (!obj)
        return 0; /* FAILED */

    /* Determine page hash algorithm */
    *phtype = 0;
    buf[0] = 0x00;
    OBJ_obj2txt(buf, sizeof buf, obj->type, 1);
    if (!strcmp(buf, SPC_PE_IMAGE_PAGE_HASHES_V1)) {
        *phtype = NID_sha1;
    } else if (!strcmp(buf, SPC_PE_IMAGE_PAGE_HASHES_V2)) {
        *phtype = NID_sha256;
    } else {
        SpcAttributeTypeAndOptionalValue_free(obj);
        return 0; /* FAILED */
    }

    /* IMPORTANT:
     * obj now points to the newly decoded structure,
     * so refresh sequence_data/sequence_len.
     * The page hashes are a SET, but also accept a SEQUENCE,
     * as both are stored with their ASN.1 header */
    if (!obj->value
        || (obj->value->type != V_ASN1_SET && obj->value->type != V_ASN1_SEQUENCE)
        || !obj->value->value.set) {
        SpcAttributeTypeAndOptionalValue_free(obj);
        return 0; /* FAILED */
    }
    sequence_data = ASN1_STRING_get0_data(obj->value->value.set);
    sequence_len = ASN1_STRING_length(obj->value->value.set);

    /* Skip ASN.1 SET header */
    l2 = asn1_simple_hdr_len(sequence_data, sequence_len);
    if (l2 >= sequence_len) {
        SpcAttributeTypeAndOptionalValue_free(obj);
        return 0; /* FAILED */
    }

    /* Skip ASN.1 OCTET STRING header */
    l = asn1_simple_hdr_len(sequence_data + l2, sequence_len - l2);
    l += l2;
    if (l >= sequence_len) {
        SpcAttributeTypeAndOptionalValue_free(obj);
        return 0; /* FAILED */
    }

    /* Extract raw page hash blob */
    *phlen = sequence_len - l;
    *ph = OPENSSL_malloc((size_t)*phlen);
    if (!*ph) {
        SpcAttributeTypeAndOptionalValue_free(obj);
        return 0; /* FAILED */
    }
    memcpy(*ph, sequence_data + l, (size_t)*phlen);
    SpcAttributeTypeAndOptionalValue_free(obj);

    return 1; /* OK */
}

/*
 * Calculate page hash for the PE file.
 * [out] rphlen: page hash length
 * [in] ctx: structure holds input and output data
 * [in] phtype: NID_sha1 or NID_sha256
 * [returns] pointer to calculated page hash
 */
static u_char *pe_page_hash_calc(int *rphlen, FILE_FORMAT_CTX *ctx, int phtype)
{
    uint16_t nsections, opthdr_size;
    uint32_t alignment, pagesize, hdrsize;
    uint32_t rs, ro, lastpos = 0;
    uint64_t l;  /* 64-bit: l += pagesize wraps to 0 for a section near 4 GB */
    int mdlen, pphlen, phlen, i, pi = 1;
    size_t written, off, sect_off, sect_tbl, need;
    u_char *res = NULL, *zeroes = NULL;
    char *sections;
    const EVP_MD *md = EVP_get_digestbynid(phtype);
    BIO *bhash = NULL;
    uint32_t filebound;
    size_t pphlen_sz, sections_factor;
    uint64_t pages;

    if (rphlen == NULL || ctx == NULL || ctx->options == NULL || ctx->pe_ctx == NULL
        || ctx->options->indata == NULL)
        return NULL;

    if (md == NULL)
        return NULL;

    mdlen = EVP_MD_size(md);
    if (mdlen <= 0)
        return NULL;

    /* NumberOfSections indicates the size of the section table,
     * which immediately follows the headers, can be up to 65535 under Vista and later */
    nsections = GET_UINT16_LE(ctx->options->indata + ctx->pe_ctx->header_size + 6);
    if (nsections == 0) {
        fprintf(stderr, "Corrupted number of sections: 0x%08X\n", nsections);
        return NULL; /* FAILED */
    }
    /* FileAlignment is the alignment factor (in bytes) that is used to align
     * the raw data of sections in the image file. The value should be a power
     * of 2 between 512 and 64 K, inclusive. The default is 512. */
    alignment = GET_UINT32_LE(ctx->options->indata + ctx->pe_ctx->header_size + 60);
    if (alignment < 512 || alignment > UINT16_MAX) {
        fprintf(stderr, "Corrupted file alignment factor: 0x%08X\n", alignment);
        return NULL; /* FAILED */
    }
    /* SectionAlignment is the alignment (in bytes) of sections when they are
     * loaded into memory. It must be greater than or equal to FileAlignment.
     * The default is the page size for the architecture.
     * The large page size is at most 4 MB.
     * https://devblogs.microsoft.com/oldnewthing/20210510-00/?p=105200 */
    pagesize = GET_UINT32_LE(ctx->options->indata + ctx->pe_ctx->header_size + 56);
    if (pagesize == 0 || pagesize < alignment || pagesize > 4194304) {
        fprintf(stderr, "Corrupted page size: 0x%08X\n", pagesize);
        return NULL; /* FAILED */
    }
    /* SizeOfHeaders is the combined size of an MS-DOS stub, PE header,
     * and section headers rounded up to a multiple of FileAlignment. */
    hdrsize = GET_UINT32_LE(ctx->options->indata + ctx->pe_ctx->header_size + 84);
    if (hdrsize < ctx->pe_ctx->header_size) {
        fprintf(stderr, "Corrupted headers size: 0x%08X\n", hdrsize);
        return NULL; /* FAILED */
    }
    /* SizeOfOptionalHeader is the size of the optional header, which is
     * required for executable files, but for object files should be zero,
     * and can't be bigger than the file */
    opthdr_size = GET_UINT16_LE(ctx->options->indata + ctx->pe_ctx->header_size + 20);
    if (opthdr_size == 0 || opthdr_size > ctx->pe_ctx->fileend) {
        fprintf(stderr, "Corrupted optional header size: 0x%08X\n", opthdr_size);
        return NULL; /* FAILED */
    }
    /* Validate that pagesize >= hdrsize to prevent integer underflow */
    if (pagesize < hdrsize) {
        fprintf(stderr, "Page size (0x%08X) is smaller than header size (0x%08X)\n",
                pagesize, hdrsize);
        return NULL; /* FAILED */
    }
    pphlen = 4 + mdlen;

    /* Determine the file boundary for section data validation */
    filebound = ctx->pe_ctx->sigpos ? ctx->pe_ctx->sigpos : ctx->pe_ctx->fileend;

    /* Validate section table bounds before reading section headers */
    sect_off = (size_t)ctx->pe_ctx->header_size + 24u + (size_t)opthdr_size;
    sect_tbl = (size_t)nsections * 40u;

    if (sect_off > (size_t)filebound || sect_tbl > (size_t)filebound - sect_off) {
        fprintf(stderr, "Section table out of bounds: off=%zu size=%zu filebound=%u\n",
            sect_off, sect_tbl, filebound);
        return NULL; /* FAILED */
    }
    sections = (char *)ctx->options->indata + sect_off;

    /* Compute an upper bound for result size from the pages of the sections.
     * Data outside the sections (e.g. an overlay appended to the file) is not
     * hashed, so the file size alone must not be used here */
    for (i = 0, pages = 0; i < (int)nsections; i++) {
        rs = GET_UINT32_LE(sections + (size_t)i * 40 + 16);
        ro = GET_UINT32_LE(sections + (size_t)i * 40 + 20);
        if (rs == 0)
            continue;
        /* Validate section bounds against file size before using its size */
        if (ro >= filebound || rs > filebound - ro) {
            fprintf(stderr, "Section %d has invalid bounds: offset=0x%08X, size=0x%08X, fileend=0x%08X\n",
                    i, ro, rs, filebound);
            return NULL; /* FAILED */
        }
        pages += ((uint64_t)rs + pagesize - 1) / pagesize;
    }
    /* Never more than the pages of the whole file, overlapping sections
     * that would need more are rejected while computing the page hash */
    if (pages > (uint64_t)nsections + ctx->pe_ctx->fileend / pagesize)
        pages = (uint64_t)nsections + ctx->pe_ctx->fileend / pagesize;
    /* header page + last entry (end of the last section) + 1 spare */
    sections_factor = 3 + (size_t)pages;
    pphlen_sz = (size_t)pphlen;
    /* Sanity limit - a PE file is at most 4 GB, so even with 512 byte pages
     * the page hash stays below 512 MB */
    if (sections_factor > SIZE_512M / pphlen_sz) {
        fprintf(stderr, "Page hash size exceeds limit: %zu\n", sections_factor * pphlen_sz);
        return NULL; /* FAILED */
    }
    phlen = (int)(pphlen_sz * sections_factor);

    bhash = BIO_new(BIO_f_md());
    if (bhash == NULL)
        return NULL;

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-qual"
#endif
    if (!BIO_set_md(bhash, md)) {
        fprintf(stderr, "Unable to set the message digest of BIO\n");
        BIO_free_all(bhash);
        return NULL;  /* FAILED */
    }
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    if (BIO_push(bhash, BIO_new(BIO_s_null())) == NULL) {
        BIO_free_all(bhash);
        return NULL;
    }
    if (!BIO_write_ex(bhash, ctx->options->indata, ctx->pe_ctx->header_size + 88, &written)
        || written != ctx->pe_ctx->header_size + 88) {
        BIO_free_all(bhash);
        return NULL;  /* FAILED */
    }
    if (!BIO_write_ex(bhash, ctx->options->indata + ctx->pe_ctx->header_size + 92,
        60 + ctx->pe_ctx->pe32plus*16, &written)
        || written != 60 + ctx->pe_ctx->pe32plus*16) {
        BIO_free_all(bhash);
        return NULL;  /* FAILED */
    }
    off = ctx->pe_ctx->header_size + 160 + (size_t)ctx->pe_ctx->pe32plus * 16;
    if (hdrsize < off || hdrsize > filebound) {
        BIO_free_all(bhash);
        return NULL;  /* FAILED: header too small */
    }
    if (!BIO_write_ex(bhash, ctx->options->indata + off, (size_t)hdrsize - off, &written)
        || written != hdrsize - off) {
        BIO_free_all(bhash);
        return NULL;  /* FAILED */
    }
    if (pagesize < hdrsize) {
        BIO_free_all(bhash);
        return NULL;  /* FAILED: header larger than page */
    }
    zeroes = OPENSSL_zalloc((size_t)pagesize);
    if (zeroes == NULL) {
        BIO_free_all(bhash);
        return NULL;  /* FAILED */
    }
    if (!BIO_write_ex(bhash, zeroes, (size_t)pagesize - (size_t)hdrsize, &written)
        || written != (size_t)pagesize - (size_t)hdrsize) {
        BIO_free_all(bhash);
        OPENSSL_free(zeroes);
        return NULL;  /* FAILED */
    }
    res = OPENSSL_malloc((size_t)phlen);
    if (res == NULL) {
        BIO_free_all(bhash);
        OPENSSL_free(zeroes);
        return NULL;  /* FAILED */
    }
    memset(res, 0, 4);
    if (BIO_gets(bhash, (char *)res + 4, mdlen) != mdlen) {
        BIO_free_all(bhash);
        OPENSSL_free(zeroes);
        OPENSSL_free(res);
        return NULL;  /* FAILED */
    }
    BIO_free_all(bhash);

    for (i = 0; i < (int)nsections; i++) {
        /* SizeOfRawData and PointerToRawData from section header */
        rs = GET_UINT32_LE(sections + 16);
        ro = GET_UINT32_LE(sections + 20);
        if (rs == 0) {
            sections += 40;
            continue;
        }
        /* Validate section bounds against file size to prevent OOB read */
        if (ro >= filebound || rs > filebound - ro) {
            fprintf(stderr, "Section %d has invalid bounds: offset=0x%08X, size=0x%08X, fileend=0x%08X\n",
                    i, ro, rs, filebound);
            OPENSSL_free(zeroes);
            OPENSSL_free(res);
            return NULL; /* FAILED */
        }
        for (l = 0; l < rs; l += pagesize, pi++) {
            need = (size_t)(pi + 1) * (size_t)pphlen;

            /* Prevent OOB write into res if pi grows beyond allocated factor */
            if (need > (size_t)phlen) {
                fprintf(stderr, "Page hash buffer overflow prevented: pi=%d need=%zu phlen=%d\n",
                    pi, need, phlen);
                OPENSSL_free(zeroes);
                OPENSSL_free(res);
                return NULL; /* FAILED */
            }

            PUT_UINT32_LE((uint32_t)(ro + l), res + (size_t)pi * (size_t)pphlen);

            bhash = BIO_new(BIO_f_md());
            if (bhash == NULL) {
                OPENSSL_free(zeroes);
                OPENSSL_free(res);
                return NULL;
            }

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-qual"
#endif
            if (!BIO_set_md(bhash, md)) {
                fprintf(stderr, "Unable to set the message digest of BIO\n");
                BIO_free_all(bhash);
                OPENSSL_free(zeroes);
                OPENSSL_free(res);
                return NULL;  /* FAILED */
            }
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
            if (BIO_push(bhash, BIO_new(BIO_s_null())) == NULL) {
                BIO_free_all(bhash);
                OPENSSL_free(zeroes);
                OPENSSL_free(res);
                return NULL;
            }
            if (l < rs && rs - l < pagesize) {
                size_t tail = (size_t)(rs - l);

                if (!BIO_write_ex(bhash, ctx->options->indata + ro + l, tail, &written)
                    || written != tail) {
                    BIO_free_all(bhash);
                    OPENSSL_free(zeroes);
                    OPENSSL_free(res);
                    return NULL;  /* FAILED */
                }
                if (!BIO_write_ex(bhash, zeroes, pagesize - tail, &written)
                    || written != pagesize - tail) {
                    BIO_free_all(bhash);
                    OPENSSL_free(zeroes);
                    OPENSSL_free(res);
                    return NULL;  /* FAILED */
                }
            } else {
                if (!BIO_write_ex(bhash, ctx->options->indata + ro + l, pagesize, &written)
                    || written != pagesize) {
                    BIO_free_all(bhash);
                    OPENSSL_free(zeroes);
                    OPENSSL_free(res);
                    return NULL;  /* FAILED */
                }
            }
            if (BIO_gets(bhash, (char *)res + (size_t)pi * (size_t)pphlen + 4, mdlen) != mdlen) {
                BIO_free_all(bhash);
                OPENSSL_free(zeroes);
                OPENSSL_free(res);
                return NULL;  /* FAILED */
            }
            BIO_free_all(bhash);
        }
        lastpos = ro + rs;
        sections += 40;
    }
    /* Final entry */
    need = (size_t)(pi + 1) * (size_t)pphlen;

    if (need > (size_t)phlen) {
        fprintf(stderr, "Page hash buffer overflow prevented at final entry: pi=%d need=%zu phlen=%d\n",
            pi, need, phlen);
        OPENSSL_free(zeroes);
        OPENSSL_free(res);
        return NULL; /* FAILED */
    }

    PUT_UINT32_LE(lastpos, res + (size_t)pi * (size_t)pphlen);
    memset(res + (size_t)pi * (size_t)pphlen + 4, 0, (size_t)mdlen);
    pi++;

    OPENSSL_free(zeroes);
    *rphlen = pi * pphlen;
    return res;
}

/*
 * Calculate page hash for the PE file, compare with the given value and print values.
 * [in] ctx: structure holds input and output data
 * [in] ph: page hash
 * [in] phlen: page hash length
 * [in] phtype: NID_sha1 or NID_sha256
 * [returns] 0 on error or 1 on success
 */
static int pe_verify_page_hash(FILE_FORMAT_CTX *ctx, u_char *ph, int phlen, int phtype)
{
    int mdok, cphlen = 0;
    u_char *cph;

    if (!ph)
        return 1; /* OK */
    cph = pe_page_hash_calc(&cphlen, ctx, phtype);
    if (!cph) {
        fprintf(stderr, "Page hash verification failed: could not calculate page hash\n");
        return 0; /* FAILED */
    }
    mdok = (phlen == cphlen) && !memcmp(ph, cph, (size_t)phlen);
    printf("Page hash algorithm  : %s\n", OBJ_nid2sn(phtype));
    if (ctx->options->verbose) {
        print_hash("Page hash            ", "", ph, phlen);
        print_hash("Calculated page hash ", mdok ? "\n" : "... MISMATCH!!!\n", cph, cphlen);
    } else {
        print_hash("Page hash            ", "...", ph, (phlen < 32) ? phlen : 32);
        print_hash("Calculated page hash ", mdok ? "...\n" : "... MISMATCH!!!\n", cph, (cphlen < 32) ? cphlen : 32);
    }
    OPENSSL_free(cph);
    return mdok;
}

/*
 * Create a new SpcLink structure.
 * [in] ctx: structure holds input and output data
 * [in] phtype: NID_sha1 or NID_sha256
 * [returns] pointer to SpcLink structure
 */
static SpcLink *pe_page_hash_link_get(FILE_FORMAT_CTX *ctx, int phtype)
{
    u_char *ph, *p, *tmp;
    int l, phlen;
    ASN1_TYPE *tostr;
    SpcAttributeTypeAndOptionalValue *aval;
    ASN1_TYPE *taval;
    SpcSerializedObject *so;
    SpcLink *link;
    STACK_OF(ASN1_TYPE) *oset, *aset;

    ph = pe_page_hash_calc(&phlen, ctx, phtype);
    if (!ph) {
        fprintf(stderr, "Failed to calculate page hash\n");
        return NULL; /* FAILED */
    }
    if (ctx->options->verbose)
        print_hash("Calculated page hash            ", "", ph, phlen);
    else
        print_hash("Calculated page hash            ", "...", ph, (phlen < 32) ? phlen : 32);

    tostr = ASN1_TYPE_new();
    tostr->type = V_ASN1_OCTET_STRING;
    tostr->value.octet_string = ASN1_OCTET_STRING_new();
    ASN1_OCTET_STRING_set(tostr->value.octet_string, ph, phlen);
    OPENSSL_free(ph);

    oset = sk_ASN1_TYPE_new_null();
    sk_ASN1_TYPE_push(oset, tostr);
    l = i2d_ASN1_SET_ANY(oset, NULL);
    tmp = p = OPENSSL_malloc((size_t)l);
    i2d_ASN1_SET_ANY(oset, &tmp);
    ASN1_TYPE_free(tostr);
    sk_ASN1_TYPE_free(oset);

    aval = SpcAttributeTypeAndOptionalValue_new();
    aval->type = OBJ_txt2obj((phtype == NID_sha1) ?
            SPC_PE_IMAGE_PAGE_HASHES_V1 : SPC_PE_IMAGE_PAGE_HASHES_V2, 1);
    aval->value = ASN1_TYPE_new();
    aval->value->type = V_ASN1_SET;
    aval->value->value.set = ASN1_STRING_new();
    ASN1_STRING_set(aval->value->value.set, p, l);
    OPENSSL_free(p);
    l = i2d_SpcAttributeTypeAndOptionalValue(aval, NULL);
    tmp = p = OPENSSL_malloc((size_t)l);
    i2d_SpcAttributeTypeAndOptionalValue(aval, &tmp);
    SpcAttributeTypeAndOptionalValue_free(aval);

    taval = ASN1_TYPE_new();
    taval->type = V_ASN1_SEQUENCE;
    taval->value.sequence = ASN1_STRING_new();
    ASN1_STRING_set(taval->value.sequence, p, l);
    OPENSSL_free(p);

    aset = sk_ASN1_TYPE_new_null();
    sk_ASN1_TYPE_push(aset, taval);
    l = i2d_ASN1_SET_ANY(aset, NULL);
    tmp = p = OPENSSL_malloc((size_t)l);
    l = i2d_ASN1_SET_ANY(aset, &tmp);
    ASN1_TYPE_free(taval);
    sk_ASN1_TYPE_free(aset);

    so = SpcSerializedObject_new();
    ASN1_OCTET_STRING_set(so->classId, classid_page_hash, sizeof classid_page_hash);
    ASN1_OCTET_STRING_set(so->serializedData, p, l);
    OPENSSL_free(p);

    link = SpcLink_new();
    link->type = 1;
    link->value.moniker = so;
    return link;
}

/*
 * Print current and calculated PE checksum,
 * check if the signature exists.
 * [in, out] ctx: structure holds input and output data
 * [returns] 0 on error or 1 on success
 */
static int pe_check_file(FILE_FORMAT_CTX *ctx)
{
    uint32_t real_pe_checksum, sum = 0;

    if (ctx == NULL || ctx->pe_ctx == NULL || ctx->options == NULL
        || ctx->options->indata == NULL) {
        fprintf(stderr, "Init error\n");
        return 0; /* FAILED */
    }
    real_pe_checksum = pe_calc_realchecksum(ctx);
    if (ctx->pe_ctx->pe_checksum == real_pe_checksum) {
        printf("PE checksum   : %08X\n", real_pe_checksum);
    } else {
        printf("Current PE checksum   : %08X\n", ctx->pe_ctx->pe_checksum);
        printf("Calculated PE checksum: %08X\n", real_pe_checksum);
        printf("Warning: invalid PE checksum\n");
    }
    /* Signature directory bounds */
    if (ctx->pe_ctx->sigpos == 0 || ctx->pe_ctx->siglen == 0
        || ctx->pe_ctx->sigpos > ctx->pe_ctx->fileend
        || ctx->pe_ctx->siglen > ctx->pe_ctx->fileend - ctx->pe_ctx->sigpos) {
        fprintf(stderr, "No signature found\n");
        return 0; /* FAILED */
    }
    /*
     * Validate WIN_CERTIFICATE chain.
     * If the sum of the rounded dwLength values does not equal the Size value,
     * then either the attribute certificate table or the Size field is corrupted.
     */
    while (sum < ctx->pe_ctx->siglen) {
        uint32_t len, off;

        /* Prevent overflow in sigpos + sum */
        if (sum > UINT32_MAX - ctx->pe_ctx->sigpos) {
            fprintf(stderr, "Corrupted attribute certificate table\n");
            return 0; /* FAILED */
        }
        off = ctx->pe_ctx->sigpos + sum;

        /* Need at least 4 bytes to read dwLength */
        if (off > ctx->pe_ctx->fileend || ctx->pe_ctx->fileend - off < 4) {
            fprintf(stderr, "Corrupted attribute certificate table\n");
            return 0; /* FAILED */
        }
        len = GET_UINT32_LE(ctx->options->indata + off);

        /* dwLength must include the 8-byte WIN_CERTIFICATE header */
        if (len < 8 || len > ctx->pe_ctx->siglen - sum || len > ctx->pe_ctx->fileend - off) {
            fprintf(stderr, "Corrupted attribute certificate table\n");
            return 0; /* FAILED */
        }

        /* Quadword align data */
        if (len % 8) {
            uint32_t pad = 8 - (len % 8);

            /* Ensure quadword alignment does not overflow or exceed remaining table size */
            if (pad > ctx->pe_ctx->siglen - sum - len) {
                fprintf(stderr, "Corrupted attribute certificate table\n");
                return 0; /* FAILED */
            }
            len += pad;
        }
        sum += len;
    }
    if (sum != ctx->pe_ctx->siglen) {
        fprintf(stderr, "Corrupted attribute certificate table\n");
        fprintf(stderr, "Attribute certificate table size  : %08X\n", ctx->pe_ctx->siglen);
        fprintf(stderr, "Sum of the rounded dwLength values: %08X\n\n", sum);
        return 0; /* FAILED */
    }
    return 1; /* OK */
}

/*
Local Variables:
   c-basic-offset: 4
   tab-width: 4
   indent-tabs-mode: nil
End:

  vim: set ts=4 expandtab:
*/
