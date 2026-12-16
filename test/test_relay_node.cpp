// IT.Network fork: blind-relay node C API (hyperdht_relay_*).
//
// Loopback testnet: bootstrapper + relay node + server + client, all bound to
// 127.0.0.1. Nothing here touches the public network. The server and client
// both name the relay node (`relay_through`), the server has holepunching
// disabled and the client skips fast-open and the LAN shortcut, as in JS
// hyperdht test/relaying.js, so the connection pairs through the relay.
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <vector>

#include <uv.h>

#include "hyperdht/hyperdht.h"

namespace {

uint16_t free_loopback_port(uv_loop_t* loop) {
    uv_udp_t probe;
    uv_udp_init(loop, &probe);
    sockaddr_in any{};
    uv_ip4_addr("127.0.0.1", 0, &any);
    EXPECT_EQ(uv_udp_bind(&probe, reinterpret_cast<const sockaddr*>(&any), 0), 0);
    sockaddr_storage name{};
    int len = sizeof(name);
    uv_udp_getsockname(&probe, reinterpret_cast<sockaddr*>(&name), &len);
    uv_close(reinterpret_cast<uv_handle_t*>(&probe), nullptr);
    uv_run(loop, UV_RUN_NOWAIT);
    return ntohs(reinterpret_cast<sockaddr_in*>(&name)->sin_port);
}

struct Testnet {
    uv_loop_t loop{};
    std::string boot_addr;
    hyperdht_t* boot = nullptr;
    std::vector<hyperdht_t*> nodes;
    std::vector<hyperdht_server_t*> servers;
    int bootstrapped = 0;

    Testnet() {
        uv_loop_init(&loop);
        const uint16_t port = free_loopback_port(&loop);
        boot_addr = "127.0.0.1:" + std::to_string(port);
        boot = hyperdht_create_bootstrapper(&loop, "127.0.0.1", port, nullptr);
        EXPECT_NE(boot, nullptr);
        EXPECT_EQ(hyperdht_bind(boot, 0), 0);
    }

    hyperdht_t* add_node() {
        const char* seeds[1] = {boot_addr.c_str()};
        hyperdht_opts_t opts;
        hyperdht_opts_default(&opts);
        opts.host = "127.0.0.1";
        opts.nodes = seeds;
        opts.nodes_len = 1;
        hyperdht_t* dht = hyperdht_create(&loop, &opts);
        EXPECT_NE(dht, nullptr);
        EXPECT_EQ(hyperdht_bind(dht, 0), 0);
        hyperdht_on_bootstrapped(dht, +[](void* ud) { ++*static_cast<int*>(ud); }, &bootstrapped);
        nodes.push_back(dht);
        return dht;
    }

    hyperdht_server_t* add_server(hyperdht_t* dht) {
        hyperdht_server_t* srv = hyperdht_server_create(dht);
        if (srv) servers.push_back(srv);
        return srv;
    }

    template <class Pred> bool run_until(Pred done, uint64_t seconds = 30) {
        const auto deadline = uv_hrtime() + seconds * 1000000000ULL;
        while (!done() && uv_hrtime() < deadline) uv_run(&loop, UV_RUN_ONCE);
        return done();
    }

    void shutdown() {
        for (auto* s : servers) hyperdht_server_close_force(s, nullptr, nullptr);
        for (auto* n : nodes) hyperdht_destroy(n, nullptr, nullptr);
        hyperdht_destroy(boot, nullptr, nullptr);
        uv_run(&loop, UV_RUN_DEFAULT);
        for (auto* n : nodes) hyperdht_free(n);
        hyperdht_free(boot);
        EXPECT_EQ(uv_loop_close(&loop), 0);
    }
};

struct RelayCtx {
    hyperdht_relay_t* relay = nullptr;
    int accepted = 0;
    int refused = 0;
    int listening = 0;
};

void relay_on_connection(const hyperdht_connection_t* conn, void* ud) {
    auto* c = static_cast<RelayCtx*>(ud);
    if (hyperdht_relay_accept(c->relay, conn) == 0) {
        ++c->accepted;
    } else {
        ++c->refused;
    }
}

struct EchoServer {
    hyperdht_t* dht = nullptr;
    hyperdht_stream_t* stream = nullptr;
    int listening = 0;
    int opened = 0;
    int closed = 0;
};

struct Client {
    hyperdht_t* dht = nullptr;
    hyperdht_stream_t* stream = nullptr;
    int connect_err = 1;
    int done = 0;
    int opened = 0;
    int closed = 0;
    std::vector<uint8_t> received;
};

// Relay node + echo server + client whose connection is paired by the relay.
struct RelayedPair {
    Testnet net;
    hyperdht_t* relay_dht = nullptr;
    hyperdht_t* server_dht = nullptr;
    hyperdht_t* client_dht = nullptr;
    hyperdht_keypair_t relay_kp{};
    hyperdht_keypair_t server_kp{};
    RelayCtx rctx;
    EchoServer sctx;
    Client cctx;

    void start(const hyperdht_relay_opts_t* opts) {
        relay_dht = net.add_node();
        server_dht = net.add_node();
        client_dht = net.add_node();
        ASSERT_TRUE(net.run_until([&] { return net.bootstrapped == 3; }));

        rctx.relay = hyperdht_relay_create(relay_dht, opts);
        ASSERT_NE(rctx.relay, nullptr);
        hyperdht_keypair_generate(&relay_kp);
        hyperdht_server_t* relay_srv = net.add_server(relay_dht);
        ASSERT_NE(relay_srv, nullptr);
        hyperdht_server_on_listening(relay_srv, +[](void* ud) { ++static_cast<RelayCtx*>(ud)->listening; }, &rctx);
        ASSERT_EQ(hyperdht_server_listen(relay_srv, &relay_kp, &relay_on_connection, &rctx), 0);

        // Echo server that proposes the relay and never holepunches.
        sctx.dht = server_dht;
        hyperdht_keypair_generate(&server_kp);
        hyperdht_server_t* srv = net.add_server(server_dht);
        ASSERT_NE(srv, nullptr);
        hyperdht_server_set_holepunch_enabled(srv, 0);
        hyperdht_server_set_relay_through(srv, relay_kp.public_key, 0);
        hyperdht_server_on_listening(srv, +[](void* ud) { ++static_cast<EchoServer*>(ud)->listening; }, &sctx);
        ASSERT_EQ(hyperdht_server_listen(srv, &server_kp,
            +[](const hyperdht_connection_t* conn, void* ud) {
                auto* s = static_cast<EchoServer*>(ud);
                s->stream = hyperdht_stream_open(s->dht, conn,
                    +[](void* u) { ++static_cast<EchoServer*>(u)->opened; },
                    +[](const uint8_t* data, size_t len, void* u) {
                        hyperdht_stream_write(static_cast<EchoServer*>(u)->stream, data, len);
                    },
                    +[](void* u) { ++static_cast<EchoServer*>(u)->closed; },
                    s);
            }, &sctx), 0);
        ASSERT_TRUE(net.run_until([&] { return rctx.listening == 1 && sctx.listening == 1; }));

        cctx.dht = client_dht;
        hyperdht_connect_opts_t copts;
        hyperdht_connect_opts_default(&copts);
        copts.relay_through = relay_kp.public_key;
        copts.fast_open = 0;
        copts.local_connection = 0;
        ASSERT_EQ(hyperdht_connect_ex(client_dht, server_kp.public_key, &copts,
            +[](int err, const hyperdht_connection_t* conn, void* ud) {
                auto* c = static_cast<Client*>(ud);
                c->connect_err = err;
                c->done = 1;
                if (err != 0) return;
                c->stream = hyperdht_stream_open(c->dht, conn,
                    +[](void* u) { ++static_cast<Client*>(u)->opened; },
                    +[](const uint8_t* data, size_t len, void* u) {
                        auto& r = static_cast<Client*>(u)->received;
                        r.insert(r.end(), data, data + len);
                    },
                    +[](void* u) { ++static_cast<Client*>(u)->closed; },
                    c);
            }, &cctx), 0);
        ASSERT_TRUE(net.run_until([&] { return cctx.done == 1; }));
        ASSERT_EQ(cctx.connect_err, 0) << hyperdht_connect_strerror(cctx.connect_err);
        ASSERT_TRUE(net.run_until([&] { return cctx.opened == 1 && sctx.opened == 1; }));

        // The connection went through the relay, not a direct path.
        ASSERT_EQ(hyperdht_relay_stats_successes(client_dht), 1);
        // Both ends report the relayed path (holepunching is disabled).
        ASSERT_EQ(hyperdht_stream_path(cctx.stream), HYPERDHT_STREAM_PATH_RELAYED);
        ASSERT_EQ(hyperdht_stream_path(sctx.stream), HYPERDHT_STREAM_PATH_RELAYED);
    }

    hyperdht_relay_stats_t stats() {
        hyperdht_relay_stats_t s;
        hyperdht_relay_get_stats(rctx.relay, &s);
        return s;
    }

    void finish() {
        if (rctx.relay) {
            int closed = 0;
            hyperdht_relay_close(rctx.relay, +[](void* ud) { ++*static_cast<int*>(ud); }, &closed);
            EXPECT_TRUE(net.run_until([&] { return closed == 1; }, 5));
            rctx.relay = nullptr;
        }
        hyperdht_keypair_zero(&relay_kp);
        hyperdht_keypair_zero(&server_kp);
        net.shutdown();
    }
};

std::vector<uint8_t> pattern(size_t n) {
    std::vector<uint8_t> payload(n);
    for (size_t i = 0; i < n; ++i) payload[i] = static_cast<uint8_t>((i * 31 + 7) & 0xff);
    return payload;
}

void write_all(hyperdht_stream_t* stream, const std::vector<uint8_t>& payload) {
    for (size_t off = 0; off < payload.size(); off += 16 * 1024) {
        const size_t n = std::min<size_t>(16 * 1024, payload.size() - off);
        ASSERT_GE(hyperdht_stream_write(stream, payload.data() + off, n), 0);
    }
}

std::array<uint8_t, 32> default_public_key(hyperdht_t* dht) {
    hyperdht_keypair_t kp;
    hyperdht_default_keypair(dht, &kp);
    std::array<uint8_t, 32> pk{};
    std::memcpy(pk.data(), kp.public_key, pk.size());
    hyperdht_keypair_zero(&kp);
    return pk;
}

}  // namespace

TEST(RelayNode, OptionsAreValidated) {
    Testnet net;
    hyperdht_t* dht = net.add_node();

    hyperdht_relay_opts_t opts;
    hyperdht_relay_opts_default(&opts);
    EXPECT_EQ(opts.pairing_timeout_ms, 15000u);
    EXPECT_EQ(opts.max_pair_bytes_per_sec, 0u);

    EXPECT_EQ(hyperdht_relay_create(nullptr, &opts), nullptr);
    opts.max_pairs = 0;
    EXPECT_EQ(hyperdht_relay_create(dht, &opts), nullptr);

    hyperdht_relay_t* relay = hyperdht_relay_create(dht, nullptr);
    ASSERT_NE(relay, nullptr);
    uint8_t key[32] = {1};
    EXPECT_EQ(hyperdht_relay_check(relay, key), 0);
    EXPECT_EQ(hyperdht_relay_check(relay, nullptr), -1);
    EXPECT_EQ(hyperdht_relay_accept(relay, nullptr), -1);

    hyperdht_relay_stats_t stats;
    hyperdht_relay_get_stats(relay, &stats);
    EXPECT_EQ(stats.sessions, 0u);
    EXPECT_EQ(stats.pairs_total, 0u);

    int closed = 0;
    hyperdht_relay_close(relay, +[](void* ud) { ++*static_cast<int*>(ud); }, &closed);
    EXPECT_EQ(closed, 0);  // later loop turn
    EXPECT_TRUE(net.run_until([&] { return closed == 1; }, 5));
    hyperdht_relay_close(nullptr, nullptr, nullptr);  // no crash
    EXPECT_EQ(hyperdht_stream_path(nullptr), -1);

    net.shutdown();
}

TEST(RelayNode, RelaysEncryptedTransferBetweenPeers) {
    RelayedPair p;
    ASSERT_NO_FATAL_FAILURE(p.start(nullptr));

    auto stats = p.stats();
    EXPECT_EQ(p.rctx.accepted, 2);  // one session each for client and server
    EXPECT_EQ(stats.sessions, 2u);
    EXPECT_EQ(stats.pairs_total, 1u);
    EXPECT_EQ(stats.active_pairs, 1u);

    // 256 KiB round trip, byte-exact.
    const auto payload = pattern(256 * 1024);
    ASSERT_NO_FATAL_FAILURE(write_all(p.cctx.stream, payload));
    ASSERT_TRUE(p.net.run_until([&] { return p.cctx.received.size() >= payload.size(); }));
    EXPECT_EQ(p.cctx.received, payload);
    EXPECT_GE(p.stats().bytes_relayed, 2 * payload.size());  // both directions, plus framing

    // A peer's destroy is forwarded through the relay to the other peer.
    hyperdht_stream_destroy(p.cctx.stream);
    ASSERT_TRUE(p.net.run_until([&] { return p.sctx.closed == 1 && p.cctx.closed == 1; }, 10));

    // Closing the relay with live sessions is clean.
    p.finish();
}

TEST(RelayNode, IdlePairIsClosed) {
    hyperdht_relay_opts_t opts;
    hyperdht_relay_opts_default(&opts);
    opts.idle_timeout_ms = 1500;
    RelayedPair p;
    ASSERT_NO_FATAL_FAILURE(p.start(&opts));
    ASSERT_EQ(p.stats().active_pairs, 1u);

    // Traffic keeps the pair alive past the idle timeout.
    const auto chunk = pattern(1024);
    for (int i = 0; i < 4; ++i) {
        const auto until = uv_hrtime() + 500 * 1000000ULL;
        ASSERT_NO_FATAL_FAILURE(write_all(p.cctx.stream, chunk));
        p.net.run_until([&] { return uv_hrtime() >= until; });
    }
    EXPECT_EQ(p.stats().active_pairs, 1u);
    EXPECT_EQ(p.stats().pairs_closed_idle, 0u);

    // Silence closes it.
    ASSERT_TRUE(p.net.run_until([&] { return p.stats().pairs_closed_idle == 1; }, 10));
    EXPECT_EQ(p.stats().active_pairs, 0u);
    p.finish();
}

TEST(RelayNode, RateCapClosesPairAndBansSender) {
    hyperdht_relay_opts_t opts;
    hyperdht_relay_opts_default(&opts);
    opts.max_pair_bytes_per_sec = 32 * 1024;  // burst capacity is 4 s worth = 128 KiB
    opts.ban_duration_ms = 60000;
    RelayedPair p;
    ASSERT_NO_FATAL_FAILURE(p.start(&opts));

    const auto payload = pattern(1024 * 1024);
    ASSERT_NO_FATAL_FAILURE(write_all(p.cctx.stream, payload));
    ASSERT_TRUE(p.net.run_until([&] { return p.stats().pairs_closed_rate == 1; }, 15));
    const auto stats = p.stats();
    EXPECT_EQ(stats.active_pairs, 0u);
    EXPECT_EQ(stats.bans, 1u);
    EXPECT_LT(p.cctx.received.size(), payload.size());

    // Exactly one of the two peers' relay keys is banned.
    const auto client_pk = default_public_key(p.client_dht);
    const auto server_pk = default_public_key(p.server_dht);
    const int c = hyperdht_relay_check(p.rctx.relay, client_pk.data());
    const int s = hyperdht_relay_check(p.rctx.relay, server_pk.data());
    EXPECT_TRUE((c == HYPERDHT_RELAY_ERR_BANNED) != (s == HYPERDHT_RELAY_ERR_BANNED))
        << "client=" << c << " server=" << s;
    p.finish();
}
TEST(RelayNode, RelayWideRateCapMarksSaturation) {
    hyperdht_relay_opts_t opts;
    hyperdht_relay_opts_default(&opts);
    opts.max_relay_bytes_per_sec = 16 * 1024;
    RelayedPair p;
    ASSERT_NO_FATAL_FAILURE(p.start(&opts));
    EXPECT_EQ(p.stats().saturated, 0u);

    const auto payload = pattern(512 * 1024);
    ASSERT_NO_FATAL_FAILURE(write_all(p.cctx.stream, payload));
    ASSERT_TRUE(p.net.run_until([&] { return p.stats().saturated == 1; }, 10));
    // Saturation refuses new pairs; it does not cut the existing one.
    ASSERT_TRUE(p.net.run_until([&] { return p.cctx.received.size() >= payload.size(); }));
    EXPECT_EQ(p.stats().active_pairs, 1u);

    // Once traffic stops, the next full window clears it.
    ASSERT_TRUE(p.net.run_until([&] { return p.stats().saturated == 0; }, 10));
    p.finish();
}

TEST(RelayNode, PerKeySessionLimitRefusesExtraConnections) {
    Testnet net;
    hyperdht_t* relay_dht = net.add_node();
    hyperdht_t* client_dht = net.add_node();
    ASSERT_TRUE(net.run_until([&] { return net.bootstrapped == 2; }));

    hyperdht_relay_opts_t opts;
    hyperdht_relay_opts_default(&opts);
    opts.max_sessions_per_key = 1;
    RelayCtx rctx;
    rctx.relay = hyperdht_relay_create(relay_dht, &opts);
    ASSERT_NE(rctx.relay, nullptr);
    hyperdht_keypair_t relay_kp;
    hyperdht_keypair_generate(&relay_kp);
    hyperdht_server_t* relay_srv = net.add_server(relay_dht);
    hyperdht_server_on_listening(relay_srv, +[](void* ud) { ++static_cast<RelayCtx*>(ud)->listening; }, &rctx);
    ASSERT_EQ(hyperdht_server_listen(relay_srv, &relay_kp, &relay_on_connection, &rctx), 0);
    ASSERT_TRUE(net.run_until([&] { return rctx.listening == 1; }));

    struct Conn {
        hyperdht_t* dht;
        hyperdht_stream_t* stream = nullptr;
        int done = 0;
        int closed = 0;
    };
    Conn first{client_dht}, second{client_dht};
    auto on_connect = +[](int err, const hyperdht_connection_t* conn, void* ud) {
        auto* c = static_cast<Conn*>(ud);
        c->done = 1;
        if (err != 0) {
            c->closed = 1;
            return;
        }
        c->stream = hyperdht_stream_open(c->dht, conn, nullptr, nullptr,
                                         +[](void* u) { static_cast<Conn*>(u)->closed = 1; }, c);
    };
    ASSERT_EQ(hyperdht_connect(client_dht, relay_kp.public_key, on_connect, &first), 0);
    ASSERT_TRUE(net.run_until([&] { return first.done == 1 && rctx.accepted == 1; }));
    ASSERT_EQ(hyperdht_connect(client_dht, relay_kp.public_key, on_connect, &second), 0);
    ASSERT_TRUE(net.run_until([&] { return rctx.refused == 1 && second.closed == 1; }));

    hyperdht_relay_stats_t stats;
    hyperdht_relay_get_stats(rctx.relay, &stats);
    EXPECT_EQ(stats.sessions, 1u);
    EXPECT_EQ(stats.sessions_refused, 1u);
    EXPECT_EQ(first.closed, 0);

    int relay_closed = 0;
    hyperdht_relay_close(rctx.relay, +[](void* ud) { ++*static_cast<int*>(ud); }, &relay_closed);
    ASSERT_TRUE(net.run_until([&] { return relay_closed == 1; }));
    hyperdht_keypair_zero(&relay_kp);
    net.shutdown();
}
