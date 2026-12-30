#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void read_unsafe(void) {
    char buf[64];
    gets(buf);
}

void copy_unsafe(char *input) {
    char dst[32];
    strcpy(dst, input);
}

void format_unsafe(int argc, char **argv) {
    char *msg = argv[1];
    printf(msg);
}

void cmd_unsafe(int argc, char **argv) {
    char cmd[128];
    sprintf(cmd, "ping -c 1 %s", argv[1]);
    system(cmd);
}

void open_unsafe(void) {
    char *path = getenv("REPORT_PATH");
    FILE *f = fopen(path, "r");
    if (f) fclose(f);
}

void sql_unsafe(char *buf, const char *name) {
    sprintf(buf, "SELECT * FROM users WHERE name = '%s'", name);
}
