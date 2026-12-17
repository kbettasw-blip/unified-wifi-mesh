/* Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
 */

#ifndef STRLCPY_COMPAT_H
#define STRLCPY_COMPAT_H

#include <string.h>

#if defined(HAVE_CONFIG_H)
#include "config.h"
#endif

/*
 * strlcpy()/strlcat() were only added to glibc in 2.38 (Aug 2023); older
 * toolchains lack them. HAVE_DECL_STRLCPY/HAVE_DECL_STRLCAT are set by an
 * AC_CHECK_DECLS probe of the actual target sysroot in configure.ac -- the
 * autotools equivalent of the CMake check_symbol_exists() probe used for
 * this same problem in qmesh_agent's beerocks_backport.h.
 */
#if !HAVE_DECL_STRLCPY
static inline size_t strlcpy(char *dest, const char *src, size_t size)
{
    size_t src_len = strlen(src);

    if (size > 0) {
        size_t copy_len = (src_len < size - 1) ? src_len : size - 1;
        memcpy(dest, src, copy_len);
        dest[copy_len] = '\0';
    }

    return src_len;
}
#endif /* !HAVE_DECL_STRLCPY */

#if !HAVE_DECL_STRLCAT
static inline size_t strlcat(char *dest, const char *src, size_t size)
{
    size_t dest_len = strlen(dest);
    size_t src_len = strlen(src);

    if (dest_len < size) {
        size_t copy_len = (src_len < size - dest_len - 1) ? src_len : size - dest_len - 1;
        memcpy(dest + dest_len, src, copy_len);
        dest[dest_len + copy_len] = '\0';
    }

    return dest_len + src_len;
}
#endif /* !HAVE_DECL_STRLCAT */

#endif /* STRLCPY_COMPAT_H */
