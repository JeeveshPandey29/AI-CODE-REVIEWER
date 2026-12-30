#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

void run_cmd(int argc, char** argv) {
    char* host = argv[1];
    std::system(host);
}

void copy_buf(const char* src) {
    char dst[32];
    std::strcpy(dst, src);
}

void bad_fmt() {
    std::string line;
    std::getline(std::cin, line);
    std::printf(line.c_str());
}

void bad_double_free() {
    int* p = new int(42);
    delete p;
    delete p;
}

std::string build_sql(const std::string& name) {
    return "SELECT * FROM users WHERE name = '" + name + "'";
}
