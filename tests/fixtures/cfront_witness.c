#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern int exercise(void);
/* Cfront may emit an allocation path even for a stack object. */
void *__nw__FUl(unsigned long size) { return malloc(size); }
void report(const void *primary, const void *secondary) {
  const void *parts[2] = {primary, secondary};
  unsigned i;
  for (i = 0; i < 2; i++) {
    const void *table;
    memcpy(&table, parts[i], sizeof(table));
    printf("%lx %ld\n", (unsigned long)table,
           (long)((const char *)parts[i] - (const char *)primary));
  }
}
int main(void) { return exercise(); }
