#ifndef OPL_EE_TCP_SYSCLIB_H
#define OPL_EE_TCP_SYSCLIB_H
#include <string.h>
/* These helpers avoid pulling in the EE C library during a game. */
void _strcpy(char *destination, const char *source);
int _toupper(int character);
#define strcpy _strcpy
#define toupper _toupper
#endif
