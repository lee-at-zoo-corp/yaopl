#ifndef OPL_EE_TCP_THBASE_H
#define OPL_EE_TCP_THBASE_H
#include <tamtypes.h>
#include <timer.h>

typedef struct
{
    u32 lo;
    u32 hi;
} iop_sys_clock_t;

static inline void GetSystemTime(iop_sys_clock_t *clock)
{
    clock->lo = cpu_ticks();
    clock->hi = 0;
}
#endif
