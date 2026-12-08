#ifndef OPL_EE_TCP_INTRMAN_H
#define OPL_EE_TCP_INTRMAN_H
#include <kernel.h>

static inline void CpuSuspendIntr(int *previous)
{
    *previous = DIntr();
}

static inline void CpuResumeIntr(int previous)
{
    if (previous)
        EIntr();
}
#endif
