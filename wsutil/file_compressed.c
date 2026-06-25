/* file_compressed.c
 * Code for writing compressed files.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * Derived from code in the Wiretap Library
 * Copyright (c) 1998 by Gilbert Ramirez <gram@alumni.rice.edu>
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <config.h>

#include <wireshark.h>

#include <errno.h>

#include <wsutil/file_util.h>
#include <wsutil/zlib_compat.h>

#ifdef HAVE_LZ4FRAME_H
#include <lz4frame.h>
#endif /* HAVE_LZ4FRAME_H */

#include "file_compressed.h"

/*
 * List of compression types supported.
 * This includes compression types that can only be read, not written.
 */
static const struct compression_type {
    ws_compression_type  type;
    const char          *extension;
    const char          *description;
    const char          *name;
    const bool           can_write_compressed;
} compression_types[] = {
#ifdef USE_ZLIB_OR_ZLIBNG
    { WS_FILE_GZIP_COMPRESSED, "gz", "gzip compressed", "gzip", true },
#endif /* USE_ZLIB_OR_ZLIBNG */
#ifdef HAVE_ZSTD
    { WS_FILE_ZSTD_COMPRESSED, "zst", "zstd compressed", "zstd", false },
#endif /* HAVE_ZSTD */
#ifdef HAVE_LZ4FRAME_H
    { WS_FILE_LZ4_COMPRESSED, "lz4", "lz4 compressed", "lz4", true },
#endif /* HAVE_LZ4FRAME_H */
    { WS_FILE_UNCOMPRESSED, NULL, NULL, "none", true },
    { WS_FILE_UNKNOWN_COMPRESSION, NULL, NULL, NULL, false },
};

ws_compression_type
ws_name_to_compression_type(const char *name)
{
    for (const struct compression_type *p = compression_types;
         p->type != WS_FILE_UNKNOWN_COMPRESSION; p++) {
        if (!g_strcmp0(name, p->name))
            return p->type;
    }
    return WS_FILE_UNKNOWN_COMPRESSION;
}

ws_compression_type
ws_extension_to_compression_type(const char *ext)
{
    for (const struct compression_type *p = compression_types;
         p->type != WS_FILE_UNKNOWN_COMPRESSION; p++) {
        if (g_strcmp0(ext, p->extension) == 0)
            return p->type;
    }
    return WS_FILE_UNKNOWN_COMPRESSION;
}

bool
ws_can_write_compression_type(ws_compression_type compression_type)
{
    for (const struct compression_type *p = compression_types;
         p->type != WS_FILE_UNKNOWN_COMPRESSION; p++) {
        if (compression_type == p->type)
            return p->can_write_compressed;
    }

    return false;
}

const char *
ws_compression_type_description(ws_compression_type compression_type)
{
    for (const struct compression_type *p = compression_types;
         p->type != WS_FILE_UNCOMPRESSED; p++) {
        if (p->type == compression_type)
            return p->description;
    }
    return NULL;
}

const char *
ws_compression_type_extension(ws_compression_type compression_type)
{
    for (const struct compression_type *p = compression_types;
         p->type != WS_FILE_UNCOMPRESSED; p++) {
        if (p->type == compression_type)
            return p->extension;
    }
    return NULL;
}

const char *
ws_compression_type_name(ws_compression_type compression_type)
{
    for (const struct compression_type *p = compression_types;
         p->type != WS_FILE_UNCOMPRESSED; p++) {
        if (p->type == compression_type)
            return p->name;
    }
    return NULL;
}

GSList *
ws_get_all_compression_type_extensions_list(void)
{
    GSList *extensions;

    extensions = NULL; /* empty list, to start with */

    for (const struct compression_type *p = compression_types;
         p->type != WS_FILE_UNCOMPRESSED; p++)
        extensions = g_slist_prepend(extensions, (void *)p->extension);

    return extensions;
}

GSList *
ws_get_all_output_compression_type_names_list(void)
{
    GSList *names;

    names = NULL; /* empty list, to start with */

    for (const struct compression_type *p = compression_types;
         p->type != WS_FILE_UNCOMPRESSED; p++) {
        if (p->can_write_compressed)
            names = g_slist_prepend(names, (void *)p->name);
    }

    return names;
}

static bool uncompressed_write(void *fh, const uint8_t* data, size_t data_length, int *err, const char **err_info);
static int64_t uncompressed_tell(void *fh, int *err);
static bool uncompressed_flush(void *fh, int *err, const char **err_info);
static bool uncompressed_close(void *fh, int *err, const char **err_info);

#ifdef USE_ZLIB_OR_ZLIBNG
static void *gzwfile_open(const char *path);
static void *gzwfile_fdopen(int fd);
static bool gzwfile_write(void *fh, const void *buf, unsigned len, int *err, const char **err_info);
static int64_t gzwfile_tell(void *fh, int *err);
static bool gzwfile_flush(void *fh, int *err, const char **err_info);
static bool gzwfile_close(void *fh, int *err, const char **err_info);
#endif

#ifdef HAVE_LZ4FRAME_H
static void *lz4wfile_open(const char *path);
static void *lz4wfile_fdopen(int fd);
static bool lz4wfile_write(void *fh, const void *buf, size_t len, int *err, const char **err_info);
static int64_t lz4wfile_tell(void *fh, int *err);
static bool lz4wfile_flush(void *fh, int *err, const char **err_info);
static bool lz4wfile_close(void *fh, int *err, const char **err_info);
#endif

struct ws_cwstream {
    void *fh;
    char* io_buffer;
    ws_compression_type ctype;
};

static ws_cwstream *
writecap_cwstream_alloc(int *err, ws_compression_type ctype)
{
    ws_cwstream* pfile;
    *err = 0;

    pfile = g_new0(struct ws_cwstream, 1);
    if (pfile == NULL) {
        *err = errno;
        return NULL;
    }
    pfile->ctype = ctype;
    return pfile;
}

/* Increase the size of the IO buffer if uncompressed.
 * Compression has its own buffer that reduces writes.
 */
static void *
writecap_set_bufsize(FILE *fh, int *err)
{
    size_t buffsize = IO_BUF_SIZE;
    void *io_buffer;
#ifdef HAVE_STRUCT_STAT_ST_BLKSIZE
    ws_statb64 statb;

    if (ws_fstat64(fileno(fh), &statb) == 0) {
        if (statb.st_blksize > IO_BUF_SIZE) {
            buffsize = (size_t)statb.st_blksize;
        }
    }
#endif
    io_buffer = (char *)g_malloc(buffsize);
    if (io_buffer == NULL) {
        *err = errno;
        return NULL;
    }

    if (setvbuf(fh, io_buffer, _IOFBF, buffsize) != 0) {
        /*
         * The call failed; free the buffer and return NULL.
         */
        g_free(io_buffer);
        return NULL;
    }
    return io_buffer;
}

ws_cwstream*
ws_cwstream_open(const char *filename, ws_compression_type ctype, int *err)
{
    ws_cwstream* pfile;
    void* fh;

    *err = 0;

    pfile = writecap_cwstream_alloc(err, ctype);
    if (pfile == NULL) {
        return NULL;
    }

    /*
     * Default to FILE_ERR_CANT_OPEN, in case an error occurs but
     * errno isn't set.
     *
     * XXX - some callers call g_strerror on failure; those need to be
     * fixed.
     */
    errno = FILE_ERR_CANT_OPEN;
    switch (pfile->ctype) {
#if defined (HAVE_ZLIB) || defined (HAVE_ZLIBNG)
        case WS_FILE_GZIP_COMPRESSED:
            fh = gzwfile_open(filename);
            break;
#endif /* defined (HAVE_ZLIB) || defined (HAVE_ZLIBNG) */
#ifdef HAVE_LZ4FRAME_H
        case WS_FILE_LZ4_COMPRESSED:
            fh = lz4wfile_open(filename);
            break;
#endif /* HAVE_LZ4FRAME_H */
        default:
            fh = ws_fopen(filename, "wb");
            /* Increase the size of the IO buffer if uncompressed.
             * Compression has its own buffer that reduces writes.
             */
            if (fh != NULL) {
                void *io_buffer;

                io_buffer = writecap_set_bufsize(fh, err);
                if (io_buffer != NULL) {
                    /* Remember the buffer, so we can free it when we close. */
                    pfile->io_buffer = io_buffer;
                }
            }
            break;
    }

    if (fh == NULL) {
        *err = errno;
        g_free(pfile);
        return NULL;
    }

    pfile->fh = fh;
    return pfile;
}

ws_cwstream*
ws_cwstream_fdopen(int fd, ws_compression_type ctype, int *err)
{
    ws_cwstream* pfile;
    void* fh;

    *err = 0;

    pfile = writecap_cwstream_alloc(err, ctype);
    if (pfile == NULL) {
        return NULL;
    }

    /*
     * Default to FILE_ERR_CANT_OPEN, in case an error occurs but
     * errno isn't set.
     *
     * XXX - some callers call g_strerror on failure; those need to be
     * fixed.
     */
    errno = FILE_ERR_CANT_OPEN;
    switch (pfile->ctype) {
#if defined (HAVE_ZLIB) || defined (HAVE_ZLIBNG)
        case WS_FILE_GZIP_COMPRESSED:
            fh = gzwfile_fdopen(fd);
            break;
#endif /* defined (HAVE_ZLIB) || defined (HAVE_ZLIBNG) */
#ifdef HAVE_LZ4FRAME_H
        case WS_FILE_LZ4_COMPRESSED:
            fh = lz4wfile_fdopen(fd);
            break;
#endif /* HAVE_LZ4FRAME_H */
        default:
            fh = ws_fdopen(fd, "wb");
            /* Increase the size of the IO buffer if uncompressed.
             * Compression has its own buffer that reduces writes.
             */
            if (fh != NULL) {
                void *io_buffer;

                io_buffer = writecap_set_bufsize(fh, err);
                if (io_buffer != NULL) {
                    /* Remember the buffer, so we can free it when we close. */
                    pfile->io_buffer = io_buffer;
                }
            }
            break;
    }

    if (fh == NULL) {
        *err = errno;
        g_free(pfile);
        return NULL;
    }

    pfile->fh = fh;
    return pfile;
}

ws_cwstream*
ws_cwstream_open_stdout(ws_compression_type ctype, int *err)
{
    int new_fd;
    ws_cwstream* pfile;

    new_fd = ws_dup(1);
    if (new_fd == -1) {
        *err = errno;
        return NULL;
    }
#ifdef _WIN32
    /*
     * Put the new descriptor into binary mode. Handling line endings
     * when writing text files must be done at a higher layer, *above*
     * the compreession layer.
     */
    if (_setmode(new_fd, O_BINARY) == -1) {
        /* "Should not happen" */
        *err = errno;
        ws_close(new_fd);
        return NULL;
    }
#endif

    pfile = ws_cwstream_fdopen(new_fd, ctype, err);
    if (pfile == NULL) {
        /* Failed; close the new fd */
        ws_close(new_fd);
        return NULL;
    }
    return pfile;
}

/* Write to file */
bool
ws_cwstream_write(ws_cwstream* pfile, const uint8_t* data, size_t data_length,
                  uint64_t *bytes_written, int *err, const char **err_info)
{
    switch (pfile->ctype) {
#if defined (HAVE_ZLIB) || defined (HAVE_ZLIBNG)
        case WS_FILE_GZIP_COMPRESSED:
            if (!gzwfile_write(pfile->fh, data, (unsigned)data_length,
                               err, err_info))
                return false;
            break;
#endif
#ifdef HAVE_LZ4FRAME_H
        case WS_FILE_LZ4_COMPRESSED:
            if (!lz4wfile_write(pfile->fh, data, data_length, err, err_info))
                return false;
            break;
#endif /* HAVE_LZ4FRAME_H */
        default:
            if (!uncompressed_write(pfile->fh, data, data_length, err, err_info))
                return false;
            break;
    }

    (*bytes_written) += data_length;
    return true;
}

int64_t
ws_cwstream_seek(ws_cwstream* pfile, int64_t offset, int whence, int *err)
{
    if (pfile->ctype != WS_FILE_UNCOMPRESSED) {
        /*
         * You can't seek when writing to a compressed file; either
         * you're seeking backward, in which case you'll probably
         * end up overwriting data, which will trash the compression
         * of existing data, or you're seeking forward, in which case
         * you're tiher going past the end of the file, in which case
         * you're writing a big blob of zeroes that would have to
         * be compressed, or you're not, in which case you're
         * overwriting something, for which see above.
         */
        if (err != NULL)
            *err = FILE_ERR_CANT_SEEK_COMPRESSED;
        return -1;
    }

    /* Uncompressed - just seek. */
    if (-1 == ws_fseek64((FILE *)(pfile->fh), offset, whence)) {
        if (err != NULL)
            *err = errno;
        return -1;
    }
    return 0; /* XXX - return value of ws_fseek64()? */
}

int64_t
ws_cwstream_tell(ws_cwstream* pfile, int *err)
{
    int64_t ret;

    switch (pfile->ctype) {
#if defined (HAVE_ZLIB) || defined (HAVE_ZLIBNG)
        case WS_FILE_GZIP_COMPRESSED:
            ret = gzwfile_tell(pfile->fh, err);
            break;
#endif
#ifdef HAVE_LZ4FRAME_H
        case WS_FILE_LZ4_COMPRESSED:
            ret = lz4wfile_tell(pfile->fh, err);
            break;
#endif /* HAVE_LZ4FRAME_H */
        default:
            ret = uncompressed_tell(pfile->fh, err);
            break;
    }
    return ret;
}

bool
ws_cwstream_flush(ws_cwstream* pfile, int *err, const char **err_info)
{
    switch (pfile->ctype) {
#if defined (HAVE_ZLIB) || defined (HAVE_ZLIBNG)
        case WS_FILE_GZIP_COMPRESSED:
            return gzwfile_flush(pfile->fh, err, err_info);
            break;
#endif
#ifdef HAVE_LZ4FRAME_H
        case WS_FILE_LZ4_COMPRESSED:
            return lz4wfile_flush(pfile->fh, err, err_info);
            break;
#endif /* HAVE_LZ4FRAME_H */
        default:
            return uncompressed_flush(pfile->fh, err, err_info);
            break;
    }
    return true;
}

ws_compression_type
ws_cwstream_compression_type(ws_cwstream* pfile)
{
    return pfile->ctype;
}

bool
ws_cwstream_can_seek(ws_cwstream* pfile)
{
    int fd;

    if (pfile->ctype != WS_FILE_UNCOMPRESSED) {
        /* You can't seek when writing a compressed file. */
        return false;
    }

    /*
     * XXX - on UNIX-like systems, should we just say "no" if it's
     * not a regular file, and do the equivalent on Windows?
     */
    fd = ws_fileno((FILE *)pfile->fh);
    if (ws_lseek64(fd, 1, SEEK_CUR) == (off_t) -1)
        return false;
    else {
        /* Undo the seek. */
        ws_lseek64(fd, 0, SEEK_SET);
        return true;
    }
}

bool
ws_cwstream_close(ws_cwstream* pfile, int *err, const char **err_info)
{
    bool ret;

    errno = FILE_ERR_CANT_CLOSE;
    switch (pfile->ctype) {
#if defined (HAVE_ZLIB) || defined (HAVE_ZLIBNG)
        case WS_FILE_GZIP_COMPRESSED:
            ret = gzwfile_close(pfile->fh, err, err_info);
            break;
#endif
#ifdef HAVE_LZ4FRAME_H
        case WS_FILE_LZ4_COMPRESSED:
            ret = lz4wfile_close(pfile->fh, err, err_info);
            break;
#endif /* HAVE_LZ4FRAME_H */
        default:
            ret = uncompressed_close(pfile->fh, err, err_info);
            break;
    }

    g_free(pfile->io_buffer);
    g_free(pfile);
    return ret;
}

static bool
uncompressed_write(void *fh, const uint8_t* data, size_t data_length,
                   int *err, const char **err_info)
{
    FILE *f = (FILE *)fh;
    size_t nwritten;
    int errval;

    nwritten = fwrite(data, 1, data_length, f);
    if (nwritten != data_length) {
        if (ferror(f)) {
            errval = errno;
        } else {
            errval = FILE_ERR_SHORT_WRITE;
        }
        if (err != NULL) {
            *err = errval;
            *err_info = NULL;
        }
        return false;
    }
    return true;
}

static int64_t
uncompressed_tell(void *fh, int *err)
{
    FILE *f = (FILE *)fh;
    int64_t ret;

    ret = ws_ftell64(f);
    if (-1 == ret) {
        if (err != NULL)
            *err = errno;
    }
    return ret;
}

static bool
uncompressed_flush(void *fh, int *err, const char **err_info)
{
    FILE *f = (FILE *)fh;

    if (fflush(f) == EOF) {
        if (err != NULL) {
            *err = errno;
            *err_info = NULL;
        }
        return false;
    }
    return true;
}

static bool
uncompressed_close(void *fh, int *err, const char **err_info)
{
    FILE *f = (FILE *)fh;

    if (fclose(f) == EOF) {
        if (err != NULL) {
            *err = errno;
            *err_info = NULL;
        }
        return false;
    }
    return true;
}

#ifdef USE_ZLIB_OR_ZLIBNG

#define GZBUFSIZE 4096

/* internal gzip file state data structure for writing */
struct gzip_writer {
    int fd;                 /* file descriptor */
    int64_t pos;            /* current position in uncompressed data */
    unsigned size;          /* buffer size, zero if not allocated yet */
    unsigned want;          /* requested buffer size, default is GZBUFSIZE */
    unsigned char *in;      /* input buffer */
    unsigned char *out;     /* output buffer (double-sized when reading) */
    unsigned char *next;    /* next output data to deliver or write */
    int level;              /* compression level */
    int strategy;           /* compression strategy */
    int err;                /* error code */
    const char *err_info;   /* additional error information string for some errors */
    /* zlib deflate stream */
    zlib_stream strm;          /* stream structure in-place (not a pointer) */
};

static void *
gzwfile_open(const char *path)
{
    int fd;
    struct gzip_writer *state;
    int save_errno;

    fd = ws_open(path, O_BINARY|O_WRONLY|O_CREAT|O_TRUNC, 0666);
    if (fd == -1)
        return NULL;
    state = gzwfile_fdopen(fd);
    if (state == NULL) {
        save_errno = errno;
        ws_close(fd);
        errno = save_errno;
    }
    return state;
}

static void *
gzwfile_fdopen(int fd)
{
    struct gzip_writer *state;

    /* allocate zlib_writer structure to return */
    state = (struct gzip_writer *)g_try_malloc(sizeof *state);
    if (state == NULL)
        return NULL;
    state->fd = fd;
    state->size = 0;            /* no buffers allocated yet */
    state->want = GZBUFSIZE;    /* requested buffer size */

    state->level = Z_DEFAULT_COMPRESSION;
    state->strategy = Z_DEFAULT_STRATEGY;

    /* initialize stream */
    state->err = Z_OK;              /* clear error */
    state->err_info = NULL;         /* clear additional error information */
    state->pos = 0;                 /* no uncompressed data yet */
    state->strm.avail_in = 0;       /* no input data yet */

    /* return stream */
    return state;
}

/* Initialize state for writing a gzip file.  Mark initialization by setting
   state->size to non-zero.  Return -1, and set state->err and possibly
   state->err_info, on failure; return 0 on success. */
static int
gz_init(struct gzip_writer *state)
{
    int ret;
    zlib_streamp strm = &(state->strm);

    /* allocate input and output buffers */
    state->in = (unsigned char *)g_try_malloc(state->want);
    state->out = (unsigned char *)g_try_malloc(state->want);
    if (state->in == NULL || state->out == NULL) {
        g_free(state->out);
        g_free(state->in);
        state->err = ENOMEM;
        return -1;
    }

    /* allocate deflate memory, set up for gzip compression */
    strm->zalloc = Z_NULL;
    strm->zfree = Z_NULL;
    strm->opaque = Z_NULL;
    ret = ZLIB_PREFIX(deflateInit2)(strm, state->level, Z_DEFLATED,
                       15 + 16, 8, state->strategy);
    if (ret != Z_OK) {
        g_free(state->out);
        g_free(state->in);
        if (ret == Z_MEM_ERROR) {
            /* This means "not enough memory". */
            state->err = ENOMEM;
        } else {
            /* This "shouldn't happen". */
            state->err = FILE_ERR_INTERNAL;
            state->err_info = "Unknown error from deflateInit2()";
        }
        return -1;
    }

    /* mark state as initialized */
    state->size = state->want;

    /* initialize write buffer */
    strm->avail_out = state->size;
    strm->next_out = state->out;
    state->next = strm->next_out;
    return 0;
}

/* Compress whatever is at avail_in and next_in and write to the output file.
   Return -1, and set state->err and possibly state->err_info, if there is
   an error writing to the output file; return 0 on success.
   flush is assumed to be a valid deflate() flush value.  If flush is Z_FINISH,
   then the deflate() state is reset to start a new gzip stream. */
static int
gz_comp(struct gzip_writer *state, int flush)
{
    int ret;
    ssize_t got;
    ptrdiff_t have;
    zlib_streamp strm = &(state->strm);
    /* allocate memory if this is the first time through */
    if (state->size == 0 && gz_init(state) == -1)
        return -1;

    /* run deflate() on provided input until it produces no more output */
    ret = Z_OK;
    do {
        /* write out current buffer contents if full, or if flushing, but if
           doing Z_FINISH then don't write until we get to Z_STREAM_END */
        if (strm->avail_out == 0 || (flush != Z_NO_FLUSH &&
                                     (flush != Z_FINISH || ret == Z_STREAM_END))) {
            have = strm->next_out - state->next;
            if (have) {
                got = ws_write(state->fd, state->next, (unsigned int)have);
                if (got < 0) {
                    state->err = errno;
                    return -1;
                }
                if ((ptrdiff_t)got != have) {
                    state->err = FILE_ERR_SHORT_WRITE;
                    return -1;
                }
            }
            if (strm->avail_out == 0) {
                strm->avail_out = state->size;
                strm->next_out = state->out;
            }
            state->next = strm->next_out;
        }

        /* compress */
        have = strm->avail_out;
        ret = ZLIB_PREFIX(deflate)(strm, flush);
        if (ret == Z_STREAM_ERROR) {
            /* This "shouldn't happen". */
            state->err = FILE_ERR_CANT_COMPRESS;
            state->err_info = "Z_STREAM_ERROR from deflate()";
            return -1;
        }
        have -= strm->avail_out;
    } while (have);

    /* if that completed a deflate stream, allow another to start */
    if (flush == Z_FINISH)
        ZLIB_PREFIX(deflateReset)(strm);

    /* all done, no errors */
    return 0;
}

static bool
gzwfile_get_error(struct gzip_writer *state, int *err, const char **err_info)
{
    if (err != NULL) {
        *err = state->err;
        *err_info = state->err_info;
    }
    return false;
}

/* Write out len bytes from buf.  Return 0, and set state->err, on
   failure or on an attempt to write 0 bytes (in which case state->err
   is Z_OK); return the number of bytes written on success. */
static bool
gzwfile_write(void *fh, const void *buf, unsigned len, int *err, const char **err_info)
{
    struct gzip_writer *state = (struct gzip_writer *)fh;
    unsigned n;
    zlib_streamp strm;

    strm = &(state->strm);

    /* check that there's no error */
    if (state->err != Z_OK)
        return gzwfile_get_error(state, err, err_info);

    /* if len is zero, avoid unnecessary operations */
    if (len == 0)
        return 0;

    /* allocate memory if this is the first time through */
    if (state->size == 0 && gz_init(state) == -1)
        return gzwfile_get_error(state, err, err_info);

    /* for small len, copy to input buffer, otherwise compress directly */
    if (len < state->size) {
        /* copy to input buffer, compress when full */
        do {
            if (strm->avail_in == 0)
                strm->next_in = state->in;
            n = state->size - strm->avail_in;
            if (n > len)
                n = len;
#ifdef z_const
DIAG_OFF(cast-qual)
            memcpy((Bytef *)strm->next_in + strm->avail_in, buf, n);
DIAG_ON(cast-qual)
#else /* z_const */
            memcpy(strm->next_in + strm->avail_in, buf, n);
#endif /* z_const */
            strm->avail_in += n;
            state->pos += n;
            buf = (const char *)buf + n;
            len -= n;
            if (len && gz_comp(state, Z_NO_FLUSH) == -1)
                return gzwfile_get_error(state, err, err_info);
        } while (len);
    }
    else {
        /* consume whatever's left in the input buffer */
        if (strm->avail_in != 0 && gz_comp(state, Z_NO_FLUSH) == -1)
            return gzwfile_get_error(state, err, err_info);

        /* directly compress user buffer to file */
        strm->avail_in = len;
#ifdef z_const
        strm->next_in = (z_const Bytef *)buf;
#else /* z_const */
DIAG_OFF(cast-qual)
        strm->next_in = (Bytef *)buf;
DIAG_ON(cast-qual)
#endif /* z_const */
        state->pos += len;
        if (gz_comp(state, Z_NO_FLUSH) == -1)
            return gzwfile_get_error(state, err, err_info);
    }

    /* input was all buffered or compressed */
    return true;
}

static int64_t
gzwfile_tell(void *fh, int *err _U_)
{
    struct gzip_writer *state = (struct gzip_writer *)fh;

    return state->pos;
}

/* Flush out what we've written so far.  Returns -1, and sets state->err,
   on failure; returns 0 on success. */
static bool
gzwfile_flush(void *fh, int *err, const char **err_info)
{
    struct gzip_writer *state = (struct gzip_writer *)fh;

    /* check that there's no error */
    if (state->err != Z_OK)
        return gzwfile_get_error(state, err, err_info);

    /* compress remaining data with Z_SYNC_FLUSH */
    gz_comp(state, Z_SYNC_FLUSH);
    if (state->err != Z_OK)
        return gzwfile_get_error(state, err, err_info);
    return true;
}

/* Flush out all data written, and close the file.  Returns a Wiretap
   error on failure; returns 0 on success. */
static bool
gzwfile_close(void *fh, int *err, const char **err_info)
{
    struct gzip_writer *state = (struct gzip_writer *)fh;
    bool ret = true;

    /* flush, free memory, and close file */
    if (gz_comp(state, Z_FINISH) == -1) {
        if (err != NULL) {
            *err = state->err;
            *err_info = state->err_info;
        }
        ret = false;
    }
    (void)ZLIB_PREFIX(deflateEnd)(&(state->strm));
    g_free(state->out);
    g_free(state->in);
    state->err = Z_OK;
    if (ws_close(state->fd) == -11 && ret) {
        /* gz_comp() succeeded, but the close didn't. Save its result. */
        if (err != NULL) {
            *err = errno;
            *err_info = NULL;
        }
        ret = false;
    }
    g_free(state);
    return ret;
}
#endif /* USE_ZLIB_OR_ZLIBNG */

#ifdef HAVE_LZ4FRAME_H

#define LZ4BUFSIZE 4194304 // 4MiB, maximum block size

/* internal lz4 file state data structure for writing */
struct lz4_writer {
    int fd;                 /* file descriptor */
    int64_t pos;            /* current position in uncompressed data */
    int64_t pos_out;
    size_t size_out;      /* buffer size, zero if not allocated yet */
    size_t want;          /* requested buffer size, default is LZ4BUFSIZE */
    size_t want_out;      /* requested output buffer size, determined from want */
    unsigned char *out; /* output buffer, containing uncompressed data */
    int err;                /* error code */
    const char *err_info;   /* additional error information string for some errors */
    LZ4F_preferences_t lz4_prefs;
    LZ4F_cctx *lz4_cctx;
};

static void *
lz4wfile_open(const char *path)
{
    int fd;
    struct lz4_writer *state;
    int save_errno;

    fd = ws_open(path, O_BINARY|O_WRONLY|O_CREAT|O_TRUNC, 0666);
    if (fd == -1)
        return NULL;
    state = lz4wfile_fdopen(fd);
    if (state == NULL) {
        save_errno = errno;
        ws_close(fd);
        errno = save_errno;
    }
    return state;
}

static void *
lz4wfile_fdopen(int fd)
{
    struct lz4_writer *state;

    /* allocate lz4_writer structure to return */
    state = (struct lz4_writer *)g_try_malloc(sizeof *state);
    if (state == NULL)
        return NULL;
    state->fd = fd;
    state->size_out = 0;         /* no buffer allocated yet */
    state->want = LZ4BUFSIZE;    /* max input size (a block) */

    memset(&state->lz4_prefs, 0, sizeof(LZ4F_preferences_t));
    /* Use the same prefs as the lz4 command line utility defaults. */
    state->lz4_prefs.frameInfo.blockMode = LZ4F_blockIndependent;
    /* We could use LZ4F_blockLinked. Linked blocks have better compression
     * when blocks are small, as happens when flushing during live capture.
     * It's not as widely supported, though; libwiretap supports reading
     * linked blocks but not with fast seek until 4.6.0, and then only if
     * the version of LZ4 is 1.10.0 or later. */
    state->lz4_prefs.frameInfo.contentChecksumFlag = 1;
    state->lz4_prefs.frameInfo.blockSizeID = LZ4F_max4MB;
    /* XXX - What should we set state->lz4_prefs.compressionLevel to?
     * The command line utility uses 1, recommends 9 as another option, and
     * also there's 12 (max).
     *
     * We could provide an API call or perhaps two or three preset options.
     */
    state->lz4_prefs.compressionLevel = 1;

    state->want_out = LZ4F_compressBound(state->want, &state->lz4_prefs);
    /*
     * This size guarantees that we will always have enough room to
     * write the result of LZ4F_compressUpdate (or Flush or End),
     * so long as the output buffer is empty (i.e., we immediately
     * write to the output file anything the compressor hands back
     * instead of buffering.)
     */

    /* initialize stream */
    state->err = 0;                 /* clear error */
    state->err_info = NULL;         /* clear additional error information */
    state->pos = 0;                 /* no uncompressed data yet */
    state->pos_out = 0;

    /* return stream */
    return state;
}

/* Writes len bytes from the output buffer to the file.
 * Return true on success; returns false and sets state->err on failure.
 */
static bool
lz4_write_out(struct lz4_writer *state, size_t len)
{
    if (len > 0) {
        ssize_t got = ws_write(state->fd, state->out, (unsigned)len);
        if (got < 0) {
            state->err = errno;
            return false;
        }
        if ((unsigned)got != len) {
            state->err = FILE_ERR_SHORT_WRITE;
            return false;
        }
        state->pos_out += got;
    }
    return true;
}

/* Initialize state for writing an lz4 file.  Mark initialization by setting
   state->size to non-zero.  Return -1, and set state->err and possibly
   state->err_info, on failure; return 0 on success. */
static int
lz4_init(struct lz4_writer *state)
{
    LZ4F_errorCode_t ret;

    /* create Compression context */
    ret = LZ4F_createCompressionContext(&state->lz4_cctx, LZ4F_VERSION);
    if (LZ4F_isError(ret)) {
        state->err = FILE_ERR_CANT_COMPRESS;
        state->err_info = LZ4F_getErrorName(ret);
        return -1;
    }

    /* allocate buffer */
    state->out = (unsigned char *)g_try_malloc(state->want_out);
    if (state->out == NULL) {
        g_free(state->out);
        LZ4F_freeCompressionContext(state->lz4_cctx);
        state->err = ENOMEM;
        state->err_info = NULL;
        return -1;
    }

    ret = LZ4F_compressBegin(state->lz4_cctx, state->out, state->want_out, &state->lz4_prefs);
    if (LZ4F_isError(ret)) {
        /*
         * Most of these errors appear to be an error by the caller or the
         * library itself. When writing, it's not as if the file is bad,
         * so presumably the error is either "ran out of memory", a bug
         * in our code, or a bug in the library.
         *
         * Unfortunately, the codes are opaque outside the library - they
         * don't, for example, define LZ4F_ERROR_allocation_failed -
         * so if we were to try to determine what the underlying problem
         * is, in order to report them differently, we'd have to do a
         * string comparison on the results of LZ4F_getErrorName()..
         */
        state->err = FILE_ERR_CANT_COMPRESS;
        state->err_info = LZ4F_getErrorName(ret);
        return -1;
    }
    if (!lz4_write_out(state, ret)) {
        return -1;
    }

    /* mark state as initialized */
    state->size_out = state->want_out;

    return 0;
}

static bool
lz4wfile_get_error(struct lz4_writer *state, int *err, const char **err_info)
{
    *err = state->err;
    *err_info = state->err_info;
    return false;
}

/* Write out len bytes from buf.  Return false, and set state->err
   and state->err_info, returning both vaues, on failure. Return true
   on success. */
static bool
lz4wfile_write(void *fh, const void *buf, size_t len, int *err, const char **err_info)
{
    struct lz4_writer *state = (struct lz4_writer *)fh;
    size_t to_write;

    /* check that there's no error */
    if (state->err != 0)
        return lz4wfile_get_error(state, err, err_info);

    /* if len is zero, avoid unnecessary operations */
    if (len == 0)
        return true;

    /* allocate memory if this is the first time through */
    if (state->size_out == 0 && lz4_init(state) == -1)
        return lz4wfile_get_error(state, err, err_info);

    do {
        to_write = MIN(len, state->want);
        size_t bytesWritten = LZ4F_compressUpdate(state->lz4_cctx, state->out, state->size_out,
            buf, to_write, NULL);
        if (LZ4F_isError(bytesWritten)) {
            /*
             * Most of these errors appear to be an error by the caller or the
             * library itself. When writing, it's not as if the file is bad,
             * so presumably the error is either "ran out of memory", a bug
             * in our code, or a bug in the library.
             *
             * Unfortunately, the codes are opaque outside the library - they
             * don't, for example, define LZ4F_ERROR_allocation_failed -
             * so if we were to try to determine what the underlying problem
             * is, in order to report them differently, we'd have to do a
             * string comparison on the results of LZ4F_getErrorName()..
             */
            state->err = FILE_ERR_CANT_COMPRESS;
            state->err_info = LZ4F_getErrorName(bytesWritten);
            return lz4wfile_get_error(state, err, err_info);
        }
        if (!lz4_write_out(state, bytesWritten))
            return lz4wfile_get_error(state, err, err_info);
        state->pos += to_write;
        len -= to_write;
    } while (len);

    /* input was all buffered or compressed */
    return true;
}

static int64_t
lz4wfile_tell(void *fh, int *err _U_)
{
    struct lz4_writer *state = (struct lz4_writer *)fh;

    return state->pos;
}

/* Flush out what we've written so far.  Returns false, and sets state->err,
   on failure; returns true on success. */
static bool
lz4wfile_flush(void *fh, int *err, const char **err_info)
{
    struct lz4_writer *state = (struct lz4_writer *)fh;

    size_t bytesWritten;
    /* check that there's no error */
    if (state->err != 0)
        return lz4wfile_get_error(state, err, err_info);

    /* If not initialized yet, nothing to flush. */
    if (state->size_out == 0)
        return 0;

    bytesWritten = LZ4F_flush(state->lz4_cctx, state->out, state->size_out, NULL);
    if (LZ4F_isError(bytesWritten)) {
        // Should never happen if size_out >= LZ4F_compressBound(0, prefsPtr)
        state->err = FILE_ERR_CANT_COMPRESS;
        state->err_info = LZ4F_getErrorName(bytesWritten);
        return lz4wfile_get_error(state, err, err_info);
    }
    if (!lz4_write_out(state, bytesWritten)) {
        return lz4wfile_get_error(state, err, err_info);
    }
    return true;
}

/* Flush out all data written, and close the file.  Returns a Wiretap
   error on failure; returns 0 on success. */
static bool
lz4wfile_close(void *fh, int *err, const char **err_info)
{
    struct lz4_writer *state = (struct lz4_writer *)fh;
    bool ret = true;

    /* If not initialized yet, nothing to flush. */
    if (state->size_out != 0) {
        /* flush and free memory */
        size_t bytesWritten = LZ4F_compressEnd(state->lz4_cctx, state->out, state->size_out, NULL);
        if (LZ4F_isError(bytesWritten)) {
            // Should never happen if size_out >= LZ4F_compressBound(0, prefsPtr)
            if (err != NULL) {
                *err = FILE_ERR_CANT_COMPRESS;
                *err_info = LZ4F_getErrorName(bytesWritten);
            }
            ret = false;
        }
        if (!lz4_write_out(state, bytesWritten)) {
            if (err != NULL) {
                *err = state->err;
                *err_info = state->err_info;
            }
            ret = false;
        }
        g_free(state->out);
        LZ4F_freeCompressionContext(state->lz4_cctx);
    }

    /* Close file */
    if (ws_close(state->fd) == -1 && ret) {
        if (err != NULL) {
            *err = errno;
            *err_info = NULL;
        }
    }
    g_free(state);
    return ret;
}
#endif /* HAVE_LZ4FRAME_H */
