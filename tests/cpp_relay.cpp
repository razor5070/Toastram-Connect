#include "toastram.hpp"
// Compile check for the C++ wrappers; invalid handles are refused.
int main() {
    toast::relay::client relay;
    if (toast::relay::client::open(42, relay) == TOAST_OK || relay) return 1;
    toast::relay::stream stream;
    std::string event;
    if (stream.next(10, event) == TOAST_OK) return 2;
    if (stream.cancel() == TOAST_OK) return 3;
    toast::account::client account;
    if (toast::account::client::open(R"({"origin":"http://localhost"})", account) != TOAST_ORIGIN || account) return 4;
    toast::op::operation op;
    if (toast::op::begin(42, R"({"service":"loopback","operation":"echo"})", op) == TOAST_OK || op) return 5;
    std::string version;
    if (toast::version(version) != TOAST_OK || version.find("schemaId") == std::string::npos) return 6;
    return 0;
}
