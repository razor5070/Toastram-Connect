#pragma once
#include "toastlink.h"
#include <memory>
#include <string>
#include <vector>

namespace toastlink {
struct release_handle {
    void operator()(ToastLinkHandle* handle) const noexcept { toastlink_free(handle); }
};
using imported_file = std::unique_ptr<ToastLinkHandle, release_handle>;

// A failed replacement preserves the caller's previous import.
inline int32_t import_file(const uint8_t* bytes, size_t length, imported_file& output) {
    ToastLinkHandle* raw = nullptr;
    auto status = toastlink_import_json(bytes, length, &raw);
    imported_file next(raw);
    if (status == TOASTLINK_OK) output.swap(next);
    return status;
}

inline int32_t metadata(const imported_file& file, std::string& output) {
    size_t required = 0;
    auto status = toastlink_metadata_json(file.get(), nullptr, 0, &required);
    if (status != TOASTLINK_BUFFER_TOO_SMALL) return status;
    std::vector<char> buffer(required);
    status = toastlink_metadata_json(file.get(), buffer.data(), buffer.size(), &required);
    if (status == TOASTLINK_OK) output.assign(buffer.data(), required - 1);
    return status;
}
}

// Relay ABI v1 (toast_relay_v1.h): thin owning wrappers. Results are JSON
// text; every handle is released exactly once by its owner.
#include "toast_account_v2.h"
#include "toast_relay_v1.h"
#include <utility>

namespace toastlink::relay {
class handle {
    uint64_t id_ = 0;
public:
    handle() = default;
    explicit handle(uint64_t id) noexcept : id_(id) {}
    handle(const handle&) = delete;
    handle& operator=(const handle&) = delete;
    handle(handle&& other) noexcept : id_(std::exchange(other.id_, 0)) {}
    handle& operator=(handle&& other) noexcept {
        if (this != &other) { reset(); id_ = std::exchange(other.id_, 0); }
        return *this;
    }
    ~handle() { reset(); }
    void reset() noexcept { if (id_) toast_account_v2_release(std::exchange(id_, 0)); }
    uint64_t get() const noexcept { return id_; }
    explicit operator bool() const noexcept { return id_ != 0; }
};

// Copy a result handle's JSON into output and release it.
inline int32_t take(uint64_t result, std::string& output) {
    handle owned(result);
    size_t size = 0;
    auto status = toast_account_v2_copy(result, nullptr, 0, &size);
    if (status != 0) return status;
    std::string buffer(size, '\0');
    status = toast_account_v2_copy(result, reinterpret_cast<uint8_t*>(buffer.data()), size, &size);
    if (status == 0) output = std::move(buffer);
    return status;
}

class stream {
    handle h_;
public:
    stream() = default;
    explicit stream(uint64_t id) noexcept : h_(id) {}
    // 0 with one event in output, TOAST_RELAY_WAIT, TOAST_RELAY_END, or an error.
    int32_t next(uint32_t wait_ms, std::string& event) {
        uint64_t result = 0;
        auto status = toast_relay_v1_next(h_.get(), wait_ms, &result);
        return status == 0 ? take(result, event) : status;
    }
    // Safe from any thread while another thread waits in next().
    int32_t cancel() const { return toast_relay_v1_cancel(h_.get()); }
    uint64_t id() const noexcept { return h_.get(); }
    explicit operator bool() const noexcept { return static_cast<bool>(h_); }
};

class client {
    handle h_;
public:
    // A failed open leaves output unchanged.
    static int32_t open(uint64_t account, client& output) {
        uint64_t id = 0;
        auto status = toast_relay_v1_open(account, &id);
        if (status == 0) output.h_ = handle(id);
        return status;
    }
    int32_t call(const std::string& request, std::string& result) const {
        uint64_t id = 0;
        auto status = toast_relay_v1_call(h_.get(), reinterpret_cast<const uint8_t*>(request.data()),
                                          request.size(), &id);
        return status == 0 ? take(id, result) : status;
    }
    int32_t chat(const std::string& request, stream& output) const {
        uint64_t id = 0;
        auto status = toast_relay_v1_chat(h_.get(), reinterpret_cast<const uint8_t*>(request.data()),
                                          request.size(), &id);
        if (status == 0) output = stream(id);
        return status;
    }
    uint64_t id() const noexcept { return h_.get(); }
    explicit operator bool() const noexcept { return static_cast<bool>(h_); }
};
}
