#pragma once

// IT.Network fork: a loopback UDP socket that is bound but never reads or
// replies. Used as the only bootstrap node when a test needs a query to stay
// in flight (e.g. to cancel it) without sending traffic off the machine.
// Queries no longer fall back to the public bootstrap nodes, so an
// unconfigured instance has nothing to query and finishes immediately.

#include "hyperdht/hyperdht.h"

#include <uv.h>

#include <string>

struct SilentSeed {
    uv_udp_t sock{};
    std::string addr;
    const char* nodes[1] = {nullptr};
    hyperdht_opts_t opts{};

    explicit SilentSeed(uv_loop_t* loop) {
        uv_udp_init(loop, &sock);
        sockaddr_in bind_addr{};
        uv_ip4_addr("127.0.0.1", 0, &bind_addr);
        uv_udp_bind(&sock, reinterpret_cast<const sockaddr*>(&bind_addr), 0);
        sockaddr_storage name{};
        int len = sizeof(name);
        uv_udp_getsockname(&sock, reinterpret_cast<sockaddr*>(&name), &len);
        const auto port = ntohs(reinterpret_cast<sockaddr_in*>(&name)->sin_port);
        addr = "127.0.0.1:" + std::to_string(port);
        nodes[0] = addr.c_str();
        hyperdht_opts_default(&opts);
        opts.nodes = nodes;
        opts.nodes_len = 1;
    }

    // Call before the final uv_run so the loop can close cleanly.
    void close() { uv_close(reinterpret_cast<uv_handle_t*>(&sock), nullptr); }
};
