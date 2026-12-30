#include <iostream>
#include <memory>
#include <string>

void safe_cpp(const std::string& name) {
    auto p = std::make_unique<int>(42);
    std::cout << "Hello " << name << " (" << *p << ")\n";
}
