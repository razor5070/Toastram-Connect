#include "toastlink.hpp"
// Compile check for the relay wrapper; invalid handles are refused.
int main() {
    toastlink::relay::client relay;
    if (toastlink::relay::client::open(42, relay) == 0 || relay) return 1;
    toastlink::relay::stream stream;
    std::string event;
    if (stream.next(10, event) == 0) return 2;
    if (stream.cancel() == 0) return 3;
    return 0;
}
