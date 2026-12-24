#include "toastram.h"
#include <cstring>
int main() {
    const char* invalid = R"({"origin":"http://localhost"})";
    uint64_t id = 99;
    if (toastAccountOpen(reinterpret_cast<const uint8_t*>(invalid), std::strlen(invalid), &id) != TOAST_ORIGIN || id) return 1;
    if (toastAccountCall(42, nullptr, 0, &id) == TOAST_OK || id) return 2;
    size_t bytes = 1;
    if (toastCopy(42, nullptr, 0, &bytes) == TOAST_OK || bytes) return 3;
    return toastRelease(42) == TOAST_OK ? 4 : 0;
}
