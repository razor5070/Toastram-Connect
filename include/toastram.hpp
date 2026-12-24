#pragma once
// ToastRAM Connect for C++: thin owning wrappers over toastram.h. Results
// are JSON text (camelCase keys); every handle is released exactly once by
// its owner. Return codes are the TOAST_* values from toast.h.
#include "toastram.h"
#include <string>
#include <string_view>
#include <utility>

namespace toast {

// Owns one handle of any kind and releases it with toastRelease.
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
    void reset() noexcept { if (id_) toastRelease(std::exchange(id_, 0)); }
    uint64_t get() const noexcept { return id_; }
    explicit operator bool() const noexcept { return id_ != 0; }
};

// Copy a result handle's bytes into output and release it.
inline int32_t take(uint64_t result, std::string& output) {
    handle owned(result);
    size_t size = 0;
    auto status = toastCopy(result, nullptr, 0, &size);
    if (status != TOAST_OK) return status;
    std::string buffer(size, '\0');
    status = toastCopy(result, reinterpret_cast<uint8_t*>(buffer.data()), size, &size);
    if (status == TOAST_OK) output = std::move(buffer);
    return status;
}

inline const uint8_t* bytes(std::string_view text) noexcept {
    return reinterpret_cast<const uint8_t*>(text.data());
}

// The build's {"version","schemaId","transports"}.
inline int32_t version(std::string& output) {
    uint64_t id = 0;
    auto status = toastVersion(&id);
    return status == TOAST_OK ? take(id, output) : status;
}

// Detail of the last failed call on an account or relay handle, from this
// thread: {"code","httpStatus","error"} or "null".
inline int32_t last_error(uint64_t owner, std::string& output) {
    uint64_t id = 0;
    auto status = toastLastError(owner, &id);
    return status == TOAST_OK ? take(id, output) : status;
}

namespace account {
class client {
    handle h_;
public:
    // A failed open leaves output unchanged.
    static int32_t open(std::string_view options, client& output) {
        uint64_t id = 0;
        auto status = toastAccountOpen(bytes(options), options.size(), &id);
        if (status == TOAST_OK) output.h_ = handle(id);
        return status;
    }
    int32_t call(std::string_view request, std::string& result) const {
        uint64_t id = 0;
        auto status = toastAccountCall(h_.get(), bytes(request), request.size(), &id);
        return status == TOAST_OK ? take(id, result) : status;
    }
    int32_t conversation_events(uint64_t after, std::string& result) const {
        uint64_t id = 0;
        auto status = toastConversationEvents(h_.get(), after, &id);
        return status == TOAST_OK ? take(id, result) : status;
    }
    int32_t last_error(std::string& output) const { return toast::last_error(h_.get(), output); }
    uint64_t id() const noexcept { return h_.get(); }
    explicit operator bool() const noexcept { return static_cast<bool>(h_); }
};

inline int32_t forget_local(std::string_view options) {
    return toastAccountForgetLocal(bytes(options), options.size());
}
} // namespace account

namespace relay {
class stream {
    handle h_;
public:
    stream() = default;
    explicit stream(uint64_t id) noexcept : h_(id) {}
    // TOAST_OK with one event in output, TOAST_WAIT, TOAST_END, or an error.
    int32_t next(uint32_t waitMs, std::string& event) {
        uint64_t result = 0;
        auto status = toastRelayNext(h_.get(), waitMs, &result);
        return status == TOAST_OK ? take(result, event) : status;
    }
    // Safe from any thread while another thread waits in next().
    int32_t cancel() const { return toastRelayCancel(h_.get()); }
    uint64_t id() const noexcept { return h_.get(); }
    explicit operator bool() const noexcept { return static_cast<bool>(h_); }
};

class client {
    handle h_;
public:
    // A failed open leaves output unchanged.
    static int32_t open(uint64_t account, client& output) {
        uint64_t id = 0;
        auto status = toastRelayOpen(account, &id);
        if (status == TOAST_OK) output.h_ = handle(id);
        return status;
    }
    int32_t call(std::string_view request, std::string& result) const {
        uint64_t id = 0;
        auto status = toastRelayCall(h_.get(), bytes(request), request.size(), &id);
        return status == TOAST_OK ? take(id, result) : status;
    }
    int32_t chat(std::string_view request, stream& output) const {
        uint64_t id = 0;
        auto status = toastRelayChat(h_.get(), bytes(request), request.size(), &id);
        if (status == TOAST_OK) output = stream(id);
        return status;
    }
    int32_t last_error(std::string& output) const { return toast::last_error(h_.get(), output); }
    uint64_t id() const noexcept { return h_.get(); }
    explicit operator bool() const noexcept { return static_cast<bool>(h_); }
};
} // namespace relay

namespace op {
// One contract V2 operation (toast_op.h). Releasing it cancels it if open.
class operation {
    handle h_;
public:
    operation() = default;
    // A failed begin leaves output unchanged.
    static int32_t begin(uint64_t account, std::string_view meta, operation& output) {
        uint64_t id = 0;
        auto status = toastOpBegin(account, bytes(meta), meta.size(), &id);
        if (status == TOAST_OK) output.h_ = handle(id);
        return status;
    }
    int32_t write(std::string_view data, uint32_t flags, uint32_t waitMs, size_t& accepted) const {
        return toastOpWrite(h_.get(), bytes(data), data.size(), flags, waitMs, &accepted);
    }
    int32_t write_message(std::string_view message, uint32_t waitMs) const {
        size_t accepted = 0;
        return write(message, TOAST_OP_WRITE_MESSAGE, waitMs, accepted);
    }
    int32_t finish_input() const { return toastOpFinishInput(h_.get()); }
    // TOAST_OK with one piece and its kind, TOAST_WAIT, TOAST_END, or an error.
    int32_t read(uint32_t waitMs, std::string& piece, uint32_t& kind) const {
        uint64_t id = 0;
        auto status = toastOpRead(h_.get(), waitMs, &id, &kind);
        return status == TOAST_OK ? take(id, piece) : status;
    }
    // TOAST_OK with the terminal status JSON, TOAST_WAIT, or an error.
    int32_t status(uint32_t waitMs, std::string& output) const {
        uint64_t id = 0;
        auto code = toastOpStatus(h_.get(), waitMs, &id);
        return code == TOAST_OK ? take(id, output) : code;
    }
    // Any thread, any time.
    int32_t cancel() const { return toastOpCancel(h_.get()); }
    uint64_t id() const noexcept { return h_.get(); }
    explicit operator bool() const noexcept { return static_cast<bool>(h_); }
};

inline int32_t begin(uint64_t account, std::string_view meta, operation& output) {
    return operation::begin(account, meta, output);
}
} // namespace op

} // namespace toast
