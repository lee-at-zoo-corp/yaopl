#include <stddef.h>

void *memcpy(void *destination, const void *source, size_t length);
void *memset(void *destination, int value, size_t length);
int memcmp(const void *first, const void *second, size_t length);
size_t strlen(const char *text);
char *strchr(const char *text, int character);
void *memmove(void *destination, const void *source, size_t length);
char *strcpy(char *destination, const char *source);
int strcmp(const char *first, const char *second);
