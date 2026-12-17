#pragma once

// IT.Network fork: closes a test's uv loop only after every handle owner
// declared after it has been destroyed. Objects such as rpc::RpcHandlers
// uv_close() heap handles in their destructors; if the loop is closed first
// those close callbacks never run, uv_loop_close() returns UV_EBUSY and both
// the handles and the loop internals leak. Declare one right after
// uv_loop_init() and do not call uv_loop_close() on that loop yourself.

#include <uv.h>

struct LoopTeardown {
    uv_loop_t* loop;

    explicit LoopTeardown(uv_loop_t* l) : loop(l) {}
    ~LoopTeardown() {
        uv_run(loop, UV_RUN_DEFAULT);
        uv_loop_close(loop);
    }

    LoopTeardown(const LoopTeardown&) = delete;
    LoopTeardown& operator=(const LoopTeardown&) = delete;
};
