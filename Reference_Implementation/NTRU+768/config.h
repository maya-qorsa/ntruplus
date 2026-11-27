#ifndef CONFIG_H
#define CONFIG_H

#if defined(NTRUPLUS_CONFIG_FILE)
#include NTRUPLUS_CONFIG_FILE
#endif

#if defined(NTRUPLUS_CONFIG_CONTEXT_PARAMETER_TYPE) != \
    defined(NTRUPLUS_CONFIG_CONTEXT_PARAMETER)
#error NTRUPLUS_CONFIG_CONTEXT_PARAMETER_TYPE must be defined if and only if NTRUPLUS_CONFIG_CONTEXT_PARAMETER is defined
#endif

#ifdef NTRUPLUS_CONFIG_CONTEXT_PARAMETER
#define NTRUPLUS_CONTEXT_PARAMETERS_3(arg0, arg1, arg2, context) \
    (arg0, arg1, arg2, context)
#define NTRUPLUS_CONTEXT_PARAMETERS_4(arg0, arg1, arg2, arg3, context) \
    (arg0, arg1, arg2, arg3, context)
#define NTRUPLUS_CONTEXT_PARAMETERS_6(arg0, arg1, arg2, arg3, arg4, arg5, \
                                      context)                            \
    (arg0, arg1, arg2, arg3, arg4, arg5, context)
#define NTRUPLUS_CONTEXT_UNUSED(context) ((void)(context))
#else
#define NTRUPLUS_CONTEXT_PARAMETERS_3(arg0, arg1, arg2, context) \
    (arg0, arg1, arg2)
#define NTRUPLUS_CONTEXT_PARAMETERS_4(arg0, arg1, arg2, arg3, context) \
    (arg0, arg1, arg2, arg3)
#define NTRUPLUS_CONTEXT_PARAMETERS_6(arg0, arg1, arg2, arg3, arg4, arg5, \
                                      context)                            \
    (arg0, arg1, arg2, arg3, arg4, arg5)
#define NTRUPLUS_CONTEXT_UNUSED(context) ((void)0)
#endif

#endif
