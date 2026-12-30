#include <stdio.h>
#include <string.h>

void safe_io(const char *name) {
    char buf[64];
    if (fgets(buf, sizeof(buf), stdin) != NULL) {
        printf("%s", buf);
    }
    char out[128];
    snprintf(out, sizeof(out), "Hello %s", name);
    puts(out);
}
