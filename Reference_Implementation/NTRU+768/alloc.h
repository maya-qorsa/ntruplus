#ifndef ALLOC_H
#define ALLOC_H

#include <stddef.h>
#include "config.h"
#include "util.h"

#if defined(NTRUPLUS_CONFIG_CUSTOM_ALLOC_FREE) != \
    (defined(NTRUPLUS_CUSTOM_ALLOC) && defined(NTRUPLUS_CUSTOM_FREE))
#error Bad configuration: NTRUPLUS_CONFIG_CUSTOM_ALLOC_FREE must be set together with NTRUPLUS_CUSTOM_ALLOC and NTRUPLUS_CUSTOM_FREE
#endif

#if !defined(NTRUPLUS_CONFIG_CUSTOM_ALLOC_FREE)

#define NTRUPLUS_ALLOC(v, T, N, context) \
    T ntruplus_alloc_##v[N];             \
    T *v = ntruplus_alloc_##v

#define NTRUPLUS_FREE(v, T, N, context)                        \
    do                                                         \
    {                                                          \
        NTRUPLUS_CONTEXT_UNUSED(context);                      \
        u8_clear(ntruplus_alloc_##v, sizeof(ntruplus_alloc_##v)); \
        (v) = NULL;                                            \
    } while (0)

#else

#define NTRUPLUS_APPLY(f, args) f args

#define NTRUPLUS_ALLOC(v, T, N, context) \
    NTRUPLUS_APPLY(NTRUPLUS_CUSTOM_ALLOC, NTRUPLUS_CONTEXT_PARAMETERS_3(v, T, N, context))

#define NTRUPLUS_FREE(v, T, N, context)                                                     \
    do                                                                                      \
    {                                                                                       \
        if ((v) != NULL)                                                                    \
        {                                                                                   \
            u8_clear((v), sizeof(T) * (N));                                                 \
            NTRUPLUS_APPLY(NTRUPLUS_CUSTOM_FREE, NTRUPLUS_CONTEXT_PARAMETERS_3(v, T, N, context)); \
            (v) = NULL;                                                                     \
        }                                                                                   \
    } while (0)

#endif

#endif
