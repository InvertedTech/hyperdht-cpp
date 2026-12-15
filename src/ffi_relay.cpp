// FFI blind-relay node (IT.Network fork): runs BlindRelayServer on a live
// HyperDHT node. Mirrors JS `blind-relay` RelayServer as used by
// hyperdht/test relaying: every server connection becomes a SecretStream +
// Protomux session accepted with `id = remotePublicKey`, and relay streams are
// created on the node's own UDX socket (JS `dht.createRawStream`).
//
// Limits are C++ hardening (JS blind-relay has none): session and pair caps
// (relay-wide and per client key), the pairing timeout, an idle timeout,
// measured per-pair / relay-wide rate caps, and temporary bans.
//
// Threading: loop thread only, like the rest of the C API.
#include "ffi_internal.hpp"

#include <algorithm>
#include <chrono>
#include <string>
#include <unordered_map>
#include <vector>

#include "hyperdht/blind_relay.hpp"
#include "hyperdht/debug.hpp"
#include "hyperdht/protomux.hpp"
#include "hyperdht/udx.hpp"

namespace br = hyperdht::blind_relay;
using RelayClock = std::chrono::steady_clock;

namespace {

struct RelayConn {
    hyperdht_relay_s* relay = nullptr;
    hyperdht_stream_t* stream = nullptr;  // null once closed (wrapper frees itself)
    std::unique_ptr<hyperdht::protomux::Mux> mux;
    std::vector<uint8_t> key;
    bool closed = false;
};

struct PairAcct {
    std::unordered_map<uint32_t, uint64_t> last_rx;  // relay stream local_id -> bytes_rx
    double tokens = 0;
    RelayClock::time_point last_activity;
};

std::string key_hex(const std::vector<uint8_t>& key) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(key.size() * 2);
    for (uint8_t b : key) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0f]);
    }
    return out;
}

constexpr double kBurstSeconds = 4.0;

}  // namespace

struct hyperdht_relay_s {
    hyperdht_t* dht = nullptr;
    hyperdht_relay_opts_t opts{};
    std::unique_ptr<br::BlindRelayServer> server;
    std::vector<std::unique_ptr<RelayConn>> conns;  // open sessions
    std::vector<std::unique_ptr<RelayConn>> dead;   // closed, freed at a safe point
    std::unordered_map<std::string, PairAcct> pairs;
    std::unordered_map<std::string, RelayClock::time_point> bans;
    hyperdht_relay_stats_t stats{};
    uv_timer_t* timer = nullptr;
    RelayClock::time_point last_tick;
    RelayClock::time_point window_start;  // relay-wide rate window
    uint64_t window_bytes = 0;
    bool saturated = false;
    bool closing = false;
};

namespace {

bool is_banned(hyperdht_relay_s* r, const std::vector<uint8_t>& key, RelayClock::time_point now) {
    auto it = r->bans.find(key_hex(key));
    if (it == r->bans.end()) return false;
    if (now >= it->second) {
        r->bans.erase(it);
        return false;
    }
    return true;
}

void ban(hyperdht_relay_s* r, const std::vector<uint8_t>& key, RelayClock::time_point now) {
    r->bans[key_hex(key)] = now + std::chrono::milliseconds(r->opts.ban_duration_ms);
    r->stats.bans++;
}

int check_session(hyperdht_relay_s* r, const std::vector<uint8_t>& key) {
    if (r->closing) return HYPERDHT_RELAY_ERR_CLOSED;
    if (is_banned(r, key, RelayClock::now())) return HYPERDHT_RELAY_ERR_BANNED;
    size_t total = 0, per_key = 0;
    for (const auto& c : r->conns) {
        if (c->closed) continue;
        ++total;
        if (c->key == key) ++per_key;
    }
    if (total >= r->opts.max_sessions || per_key >= r->opts.max_sessions_per_key) {
        return HYPERDHT_RELAY_ERR_LIMIT;
    }
    return 0;
}

bool admit_pair(hyperdht_relay_s* r, br::BlindRelaySession& session) {
    bool ok = !r->closing && !r->saturated &&
              !is_banned(r, session.remote_id(), RelayClock::now());
    if (ok) {
        size_t links = 0, per_key = 0;
        r->server->for_each_session([&](br::BlindRelaySession& s) {
            links += s.active_streams();
            if (s.remote_id() == session.remote_id()) {
                per_key += s.pending_pairings() + s.active_streams();
            }
        });
        ok = per_key < r->opts.max_pairs_per_key && links / 2 < r->opts.max_pairs;
    }
    if (!ok) r->stats.pairs_refused++;
    return ok;
}

// Measure every relayed pair, enforce the idle timeout and rate caps.
void account(hyperdht_relay_s* r) {
    if (!r->server) return;
    const auto now = RelayClock::now();
    const double dt = std::chrono::duration<double>(now - r->last_tick).count();
    r->last_tick = now;

    struct Link {
        br::BlindRelaySession* session;
        uint32_t id;
        uint64_t rx;
    };
    std::unordered_map<std::string, std::vector<Link>> live;
    r->server->for_each_session([&](br::BlindRelaySession& s) {
        s.for_each_stream([&](const std::string& key, udx_stream_t* stream) {
            if (stream) live[key].push_back({&s, stream->local_id, stream->bytes_rx});
        });
    });

    for (auto it = r->pairs.begin(); it != r->pairs.end();) {
        it = live.count(it->first) ? std::next(it) : r->pairs.erase(it);
    }

    const double rate = static_cast<double>(r->opts.max_pair_bytes_per_sec);
    const double capacity = rate * kBurstSeconds;
    uint64_t total = 0;
    std::vector<std::string> close_keys;

    for (auto& [key, links] : live) {
        auto [it, inserted] = r->pairs.try_emplace(key);
        auto& acct = it->second;
        if (inserted) {
            acct.tokens = capacity;
            acct.last_activity = now;
        }

        uint64_t delta = 0, heaviest = 0;
        const std::vector<uint8_t>* heavy_key = nullptr;
        for (const auto& link : links) {
            auto& prev = acct.last_rx[link.id];
            const uint64_t d = link.rx >= prev ? link.rx - prev : 0;
            prev = link.rx;
            delta += d;
            if (!heavy_key || d > heaviest) {
                heaviest = d;
                heavy_key = &link.session->remote_id();
            }
        }
        total += delta;
        if (delta > 0) acct.last_activity = now;

        if (rate > 0) {
            acct.tokens = std::min(capacity, acct.tokens + rate * dt) - static_cast<double>(delta);
            if (acct.tokens < 0) {
                DHT_LOG("  [relay] pair %s exceeded rate cap, closing\n", key.substr(0, 8).c_str());
                r->stats.pairs_closed_rate++;
                if (heavy_key) ban(r, *heavy_key, now);
                close_keys.push_back(key);
                continue;
            }
        }
        if (now - acct.last_activity >= std::chrono::milliseconds(r->opts.idle_timeout_ms)) {
            DHT_LOG("  [relay] pair %s idle, closing\n", key.substr(0, 8).c_str());
            r->stats.pairs_closed_idle++;
            close_keys.push_back(key);
        }
    }

    r->stats.bytes_relayed += total;
    // Judge the relay-wide rate over windows of at least 1 s so frequent
    // stats calls (which also account) cannot turn a burst into saturation.
    r->window_bytes += total;
    const double window = std::chrono::duration<double>(now - r->window_start).count();
    if (window >= 1.0) {
        r->saturated = r->opts.max_relay_bytes_per_sec > 0 &&
                       static_cast<double>(r->window_bytes) / window >
                           static_cast<double>(r->opts.max_relay_bytes_per_sec);
        r->window_start = now;
        r->window_bytes = 0;
    }

    for (const auto& key : close_keys) {
        // Destroying one relay stream also destroys its partner (libudx
        // relaying_streams), whose close callback drops it from its session.
        for (auto* session : [&] {
                 std::vector<br::BlindRelaySession*> holders;
                 for (const auto& link : live[key]) holders.push_back(link.session);
                 return holders;
             }()) {
            session->destroy_stream(key);
        }
        r->pairs.erase(key);
    }

    for (auto it = r->bans.begin(); it != r->bans.end();) {
        it = now >= it->second ? r->bans.erase(it) : std::next(it);
    }
}

void reap(hyperdht_relay_s* r) { r->dead.clear(); }

// A link left its session: count the bytes it received since the last sample.
void link_closed(hyperdht_relay_s* r, const std::string& key, uint32_t id, uint64_t rx) {
    uint64_t prev = 0;
    auto pair = r->pairs.find(key);
    if (pair != r->pairs.end()) {
        auto link = pair->second.last_rx.find(id);
        if (link != pair->second.last_rx.end()) {
            prev = link->second;
            pair->second.last_rx.erase(link);
        }
    }
    const uint64_t delta = rx >= prev ? rx - prev : 0;
    r->stats.bytes_relayed += delta;
    r->window_bytes += delta;
}

void retire(RelayConn* c) {
    auto* r = c->relay;
    for (auto it = r->conns.begin(); it != r->conns.end(); ++it) {
        if (it->get() == c) {
            r->dead.push_back(std::move(*it));
            r->conns.erase(it);
            return;
        }
    }
}

void on_conn_open(void* ud) {
    auto* c = static_cast<RelayConn*>(ud);
    auto* r = c->relay;
    if (c->closed || r->closing || !r->server) return;
    auto* session = r->server->accept(c->mux.get(), c->key);
    if (!session) {
        hyperdht_stream_destroy(c->stream);
        return;
    }
    // Exactly one link per matched pair is the initiator.
    session->on_pair_event = [r](bool is_initiator, const br::Token&, udx_stream_t*, uint32_t) {
        if (is_initiator) r->stats.pairs_total++;
    };
}

void on_conn_data(const uint8_t* data, size_t len, void* ud) {
    auto* c = static_cast<RelayConn*>(ud);
    if (!c->closed && c->mux && !c->mux->is_destroyed()) c->mux->on_data(data, len);
}

void on_conn_close(void* ud) {
    auto* c = static_cast<RelayConn*>(ud);
    c->closed = true;
    c->stream = nullptr;
    if (c->mux) c->mux->destroy();  // closes the session's channel and its relay streams
    retire(c);
}

void detach_and_destroy(hyperdht_stream_t* stream) {
    // The wrapper may fire on_close on a later turn; detach first so it never
    // reaches a RelayConn we are about to free.
    stream->on_open = nullptr;
    stream->on_data = nullptr;
    stream->on_close = nullptr;
    stream->userdata = nullptr;
    hyperdht_stream_destroy(stream);
}

}  // namespace

void hyperdht_relay_opts_default(hyperdht_relay_opts_t* opts) {
    if (!opts) return;
    *opts = hyperdht_relay_opts_t{};
    opts->max_sessions = 1024;
    opts->max_sessions_per_key = 8;
    opts->max_pairs = 512;
    opts->max_pairs_per_key = 16;
    opts->max_pending_pairings = 1024;
    opts->pairing_timeout_ms = 15000;
    opts->idle_timeout_ms = 60000;
    opts->ban_duration_ms = 60000;
    opts->max_pair_bytes_per_sec = 0;
    opts->max_relay_bytes_per_sec = 0;
}

hyperdht_relay_t* hyperdht_relay_create(hyperdht_t* dht, const hyperdht_relay_opts_t* opts) {
    if (!dht || !dht->dht) return nullptr;
    hyperdht_relay_opts_t o;
    if (opts) {
        o = *opts;
    } else {
        hyperdht_relay_opts_default(&o);
    }
    if (!o.max_sessions || !o.max_sessions_per_key || !o.max_pairs || !o.max_pairs_per_key ||
        !o.max_pending_pairings || !o.pairing_timeout_ms || !o.idle_timeout_ms || !o.ban_duration_ms) {
        return nullptr;
    }

    auto* r = new (std::nothrow) hyperdht_relay_s;
    if (!r) return nullptr;
    r->dht = dht;
    r->opts = o;
    r->last_tick = RelayClock::now();
    r->window_start = r->last_tick;

    auto* raw_dht = dht->dht.get();
    r->server = std::make_unique<br::BlindRelayServer>(
        [raw_dht](udx_stream_close_cb close_cb, void* user_data) -> udx_stream_t* {
            auto* stream = new (std::nothrow) udx_stream_t{};
            if (!stream) return nullptr;
            uint32_t id = 0;
            do {
                randombytes_buf(&id, sizeof(id));
            } while (id == 0);
            if (udx_stream_init(raw_dht->socket().udx_handle(), stream, id, close_cb,
                                [](udx_stream_t* s) { delete s; }) != 0) {
                delete stream;
                return nullptr;
            }
            stream->data = user_data;
            return stream;
        });
    r->server->limits.max_pairings = o.max_pending_pairings;
    r->server->limits.pairing_ttl = std::chrono::milliseconds(o.pairing_timeout_ms);
    r->server->admit_pair = [r](br::BlindRelaySession& s) { return admit_pair(r, s); };
    r->server->on_link_closed = [r](const std::string& key, uint32_t id, uint64_t rx) {
        link_closed(r, key, id, rx);
    };

    r->timer = new uv_timer_t;
    uv_timer_init(dht->dht->loop(), r->timer);
    r->timer->data = r;
    const uint64_t interval = std::clamp<uint64_t>(o.idle_timeout_ms / 4, 20, 1000);
    uv_timer_start(r->timer, [](uv_timer_t* t) {
        auto* relay = static_cast<hyperdht_relay_s*>(t->data);
        reap(relay);
        account(relay);
    }, interval, interval);
    return r;
}

int hyperdht_relay_check(hyperdht_relay_t* relay, const uint8_t remote_pk[32]) {
    if (!relay || !remote_pk) return -1;
    return check_session(relay, std::vector<uint8_t>(remote_pk, remote_pk + 32));
}

int hyperdht_relay_accept(hyperdht_relay_t* relay, const hyperdht_connection_t* conn) {
    if (!relay || !conn || !relay->dht || !relay->dht->dht) return -1;
    reap(relay);

    auto c = std::make_unique<RelayConn>();
    c->relay = relay;
    c->key.assign(conn->remote_public_key, conn->remote_public_key + 32);
    const int admitted = check_session(relay, c->key);

    auto* raw = c.get();
    // Open even when refusing: stream_open owns the connection's socket
    // keepalive and raw stream, and destroying it is the clean way to drop it.
    raw->stream = hyperdht_stream_open(relay->dht, conn, &on_conn_open, &on_conn_data,
                                       &on_conn_close, raw);
    if (!raw->stream) return -1;

    if (admitted != 0) {
        relay->stats.sessions_refused++;
        detach_and_destroy(raw->stream);
        return admitted;
    }

    raw->mux = std::make_unique<hyperdht::protomux::Mux>(
        [raw](const uint8_t* data, size_t len) -> bool {
            return !raw->closed && raw->stream &&
                   hyperdht_stream_write(raw->stream, data, len) >= 0;
        });
    relay->conns.push_back(std::move(c));
    return 0;
}

void hyperdht_relay_get_stats(hyperdht_relay_t* relay, hyperdht_relay_stats_t* out) {
    if (!relay || !out) return;
    account(relay);
    auto stats = relay->stats;
    stats.sessions = 0;
    for (const auto& c : relay->conns) {
        if (!c->closed) ++stats.sessions;
    }
    stats.pending_pairings = relay->server ? relay->server->pairing_count() : 0;
    stats.active_pairs = relay->pairs.size();
    stats.saturated = relay->saturated ? 1 : 0;
    *out = stats;
}

void hyperdht_relay_close(hyperdht_relay_t* relay, hyperdht_close_cb cb, void* userdata) {
    if (!relay) {
        if (cb) cb(userdata);
        return;
    }
    relay->closing = true;
    uv_timer_stop(relay->timer);

    std::vector<RelayConn*> open;
    for (const auto& c : relay->conns) open.push_back(c.get());
    for (auto* c : open) {
        if (c->closed || !c->stream) continue;
        auto* stream = c->stream;
        c->closed = true;
        c->stream = nullptr;
        if (c->mux) c->mux->destroy();
        detach_and_destroy(stream);
    }
    // Hard destroy: drops remaining sessions, pairings and relay streams.
    relay->server.reset();
    relay->conns.clear();
    relay->dead.clear();
    relay->pairs.clear();

    struct Done {
        hyperdht_relay_s* relay;
        hyperdht_close_cb cb;
        void* userdata;
    };
    relay->timer->data = new Done{relay, cb, userdata};
    uv_close(reinterpret_cast<uv_handle_t*>(relay->timer), [](uv_handle_t* h) {
        auto* done = static_cast<Done*>(h->data);
        delete reinterpret_cast<uv_timer_t*>(h);
        auto cb = done->cb;
        auto ud = done->userdata;
        delete done->relay;
        delete done;
        if (cb) cb(ud);
    });
}
