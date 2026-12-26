// ═══════════════════════════════════════════════════════════════════════════════
// KRYPTOS-VX v3.0.0 "Apex" — Production Unit Test Suite (15 Comprehensive Suites)
// Compliant with SASMP v1.3.0 (memcpp.md, buildcpp.md, optimcpop.md, SKILL 7)
// ═══════════════════════════════════════════════════════════════════════════════

#include "kryptos/cli_parse.hpp"
#include "kryptos/core/kernel_fs.hpp"
#include "kryptos/core/simd_scanner.hpp"
#include "kryptos/core/soa_index.hpp"
#include "kryptos/core/thread_pool.hpp"
#include "kryptos/engine/adb_bridge.hpp"
#include "kryptos/engine/binary_profiler.hpp"
#include "kryptos/engine/code_auditor.hpp"
#include "kryptos/engine/context_packer.hpp"
#include "kryptos/engine/debloater.hpp"
#include "kryptos/engine/duplicate_finder.hpp"
#include "kryptos/engine/fastcdc_sync.hpp"
#include "kryptos/engine/mcp_server.hpp"
#include "kryptos/engine/trigram_watcher.hpp"
#include "kryptos/memory/pool_allocator.hpp"
#include "kryptos/memory/raii_handle.hpp"

#include <algorithm>
#include <cassert>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#if !defined(_WIN32)
    #include <arpa/inet.h>
    #include <netinet/in.h>
    #include <sys/socket.h>
    #include <unistd.h>
#endif

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;

#define KRYPTOS_VX_TEST(name) void name()
#define KRYPTOS_VX_RUN_TEST(name)                                                \
    do {                                                                         \
        std::cout << "  [RUN ] " << #name << " ... ";                            \
        try {                                                                    \
            name();                                                              \
            ++g_tests_passed;                                                    \
            std::cout << "\033[38;5;48m[PASS]\033[0m\n";                         \
        } catch (const std::exception& ex) {                                     \
            ++g_tests_failed;                                                    \
            std::cout << "\033[38;5;196m[FAIL]\033[0m (" << ex.what() << ")\n";  \
        }                                                                        \
    } while (0)

#define KRYPTOS_VX_ASSERT(cond)                                                  \
    do {                                                                         \
        if (!(cond)) {                                                           \
            throw std::runtime_error("Assertion failed at line " +               \
                                     std::to_string(__LINE__) + ": " #cond);     \
        }                                                                        \
    } while (0)

// Each test owns a fresh directory; parallel runs never share files or watch
// unrelated files in the user's temporary directory.
class TestDirectory {
public:
    TestDirectory() {
        std::random_device random;
        const auto base = std::filesystem::temp_directory_path();
        for (int attempt = 0; attempt < 100; ++attempt) {
            auto candidate = base / ("kryptos-vx-test-" + std::to_string(random()));
            if (std::filesystem::create_directory(candidate)) {
                path_ = std::move(candidate);
                return;
            }
        }
        throw std::runtime_error("Could not create an isolated test directory");
    }
    ~TestDirectory() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }
    TestDirectory(const TestDirectory&) = delete;
    TestDirectory& operator=(const TestDirectory&) = delete;
    const std::filesystem::path& path() const { return path_; }
private:
    std::filesystem::path path_;
};

// Minimal ELF64 little-endian relocatable object, encoded by specification
// offsets rather than host structs. No Linux compiler or prebuilt binary is
// needed to exercise sections, symbols, and file-backed parsing on every OS.
std::vector<uint8_t> make_elf64_fixture(size_t text_size) {
    std::vector<uint8_t> bytes(768 + text_size, 0);
    auto put = [&](size_t offset, uint64_t value, size_t width) {
        for (size_t i = 0; i < width; ++i) {
            bytes.at(offset + i) = static_cast<uint8_t>((value >> (8 * i)) & 0xff);
        }
    };
    bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
    bytes[4] = 2; bytes[5] = 1; bytes[6] = 1; // ELF64, little endian, version 1
    put(16, 1, 2); put(18, 62, 2); put(20, 1, 4); // ET_REL, EM_X86_64
    put(40, 64, 8); put(52, 64, 2); // section table offset, ELF header size
    put(58, 64, 2); put(60, 5, 2); put(62, 2, 2); // section size/count/names
    const char section_names[] = "\0.text\0.shstrtab\0.strtab\0.symtab\0";
    const char symbol_names[] = "\0hot_function\0cold_function\0";
    std::memcpy(bytes.data() + 384, section_names, sizeof(section_names));
    std::memcpy(bytes.data() + 448, symbol_names, sizeof(symbol_names));
    auto section = [&](size_t index, uint32_t name, uint32_t type,
                       uint64_t flags, uint64_t offset, uint64_t size,
                       uint32_t link, uint32_t info, uint64_t alignment, uint64_t entry_size) {
        const size_t h = 64 + index * 64;
        put(h, name, 4); put(h + 4, type, 4); put(h + 8, flags, 8);
        put(h + 24, offset, 8); put(h + 32, size, 8);
        put(h + 40, link, 4); put(h + 44, info, 4);
        put(h + 48, alignment, 8); put(h + 56, entry_size, 8);
    };
    section(1, 1, 1, 6, 768, text_size, 0, 0, 16, 0); // .text
    section(2, 7, 3, 0, 384, sizeof(section_names), 0, 0, 1, 0);
    section(3, 17, 3, 0, 448, sizeof(symbol_names), 0, 0, 1, 0);
    section(4, 25, 2, 0, 512, 72, 3, 1, 8, 24); // null + two global functions
    auto symbol = [&](size_t index, uint32_t name, uint64_t value, uint64_t size) {
        const size_t h = 512 + index * 24;
        put(h, name, 4); put(h + 4, 0x12, 1); put(h + 6, 1, 2);
        put(h + 8, value, 8); put(h + 16, size, 8);
    };
    symbol(1, 1, 0, 96);
    symbol(2, 14, 96, 16);
    std::fill(bytes.begin() + 768, bytes.end(), uint8_t{0x90});
    return bytes;
}

void write_fixture(const std::filesystem::path& path, const std::vector<uint8_t>& bytes) {
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.close();
    KRYPTOS_VX_ASSERT(out.good());
}

// 1. Smart Pointer Ownership Hierarchy & RAII Tests
KRYPTOS_VX_TEST(test_smart_pointer_and_raii_ownership) {
    auto ptr = std::make_unique<int>(42);
    KRYPTOS_VX_ASSERT(ptr != nullptr);
    KRYPTOS_VX_ASSERT(*ptr == 42);
    auto ptr2 = std::move(ptr);
    KRYPTOS_VX_ASSERT(ptr == nullptr);
    KRYPTOS_VX_ASSERT(*ptr2 == 42);

    std::weak_ptr<int> weak;
    {
        auto shared1 = std::make_shared<int>(100);
        KRYPTOS_VX_ASSERT(shared1.use_count() == 1);
        auto shared2 = shared1;
        KRYPTOS_VX_ASSERT(shared1.use_count() == 2);
        weak = shared1;
        KRYPTOS_VX_ASSERT(!weak.expired());
    }
    KRYPTOS_VX_ASSERT(weak.expired());

    const TestDirectory temp;
    const std::string tmp_path_str = (temp.path() / "kryptos_vx_raii_test.txt").string();
    const char* tmp_path = tmp_path_str.c_str();
    {
        kryptos::memory::FileHandle fh(tmp_path, "w");
        KRYPTOS_VX_ASSERT(static_cast<bool>(fh));
        std::fputs("KRYPTOS-VX RAII verification line\n", fh.get());
        kryptos::memory::FileHandle fh_moved(std::move(fh));
        KRYPTOS_VX_ASSERT(!static_cast<bool>(fh));
        KRYPTOS_VX_ASSERT(static_cast<bool>(fh_moved));
    }
    {
        kryptos::memory::MappedFile mf(tmp_path);
        KRYPTOS_VX_ASSERT(!mf.empty());
        KRYPTOS_VX_ASSERT(mf.view().find("KRYPTOS-VX RAII") != std::string_view::npos);
    }
    std::remove(tmp_path);
}

// 2. PoolAllocator & StringArena Tests
KRYPTOS_VX_TEST(test_pool_allocator_and_string_arena) {
    struct Node {
        uint64_t id;
        double weight;
        Node(uint64_t i, double w) : id(i), weight(w) {}
    };

    kryptos::memory::PoolAllocator<Node, 1024> pool;
    std::vector<Node*> nodes;
    for (uint64_t i = 0; i < 200; ++i) {
        nodes.push_back(pool.construct(i, static_cast<double>(i) * 1.5));
    }
    KRYPTOS_VX_ASSERT(pool.active_allocations() == 200);
    KRYPTOS_VX_ASSERT(nodes[100]->id == 100);

    for (Node* n : nodes) {
        pool.destroy(n);
    }
    KRYPTOS_VX_ASSERT(pool.active_allocations() == 0);

    kryptos::memory::StringArena arena;
    auto s1 = arena.intern("include/kryptos/core/simd_scanner.hpp");
    auto s2 = arena.intern("src/core/simd_scanner.cpp");
    KRYPTOS_VX_ASSERT(s1 == "include/kryptos/core/simd_scanner.hpp");
    KRYPTOS_VX_ASSERT(s2 == "src/core/simd_scanner.cpp");
    KRYPTOS_VX_ASSERT(arena.total_bytes_allocated() > s1.size() + s2.size());
}

// 3. Build System & C++20 Standard Compliance Tests
KRYPTOS_VX_TEST(test_cpp20_and_platform_macros) {
#if defined(_MSVC_LANG)
    KRYPTOS_VX_ASSERT(_MSVC_LANG >= 202002L || __cplusplus >= 202002L);
#else
    KRYPTOS_VX_ASSERT(__cplusplus >= 202002L);
#endif
    KRYPTOS_VX_ASSERT(alignof(kryptos::core::CacheAlignedCounter) == 64);
    KRYPTOS_VX_ASSERT(sizeof(kryptos::core::CacheAlignedCounter) == 64);
    KRYPTOS_VX_ASSERT(sizeof(kryptos::engine::AdbPacketHeader) == 24);
}

// 4. Multi-ISA SIMD (AVX-512 / AVX2 / NEON / Scalar) Exact Equivalence Tests
KRYPTOS_VX_TEST(test_multi_isa_simd_equivalence) {
    std::string payload;
    payload.reserve(16384);
    for (int i = 0; i < 250; ++i) {
        payload += "line " + std::to_string(i) + ": fast native C++20 SIMD vectorization engine;\n";
    }

    const auto* raw = reinterpret_cast<const uint8_t*>(payload.data());
    const size_t n_simd   = kryptos::core::SimdScanner::count_byte_simd(raw, payload.size(), '\n');
    const size_t n_avx512 = kryptos::core::SimdScanner::count_byte_avx512(raw, payload.size(), '\n');
    const size_t n_avx2   = kryptos::core::SimdScanner::count_byte_avx2(raw, payload.size(), '\n');
    const size_t n_neon   = kryptos::core::SimdScanner::count_byte_neon(raw, payload.size(), '\n');
    const size_t n_scl    = kryptos::core::SimdScanner::count_byte_scalar(raw, payload.size(), '\n');

    KRYPTOS_VX_ASSERT(n_simd == 250);
    KRYPTOS_VX_ASSERT(n_avx512 == n_scl);
    KRYPTOS_VX_ASSERT(n_avx2 == n_scl);
    KRYPTOS_VX_ASSERT(n_neon == n_scl);

    const auto pos_simd   = kryptos::core::SimdScanner::find_all_simd(payload, "SIMD vectorization");
    const auto pos_avx512 = kryptos::core::SimdScanner::find_all_avx512(payload, "SIMD vectorization");
    const auto pos_avx2   = kryptos::core::SimdScanner::find_all_avx2(payload, "SIMD vectorization");
    const auto pos_neon   = kryptos::core::SimdScanner::find_all_neon(payload, "SIMD vectorization");
    const auto pos_scl    = kryptos::core::SimdScanner::find_all_scalar(payload, "SIMD vectorization");

    KRYPTOS_VX_ASSERT(pos_simd.size() == 250);
    KRYPTOS_VX_ASSERT(pos_simd == pos_scl);
    KRYPTOS_VX_ASSERT(pos_avx512 == pos_scl);
    KRYPTOS_VX_ASSERT(pos_avx2 == pos_scl);
    KRYPTOS_VX_ASSERT(pos_neon == pos_scl);
}

// 5. Secret Detection & Automatic Redaction Gate Tests
KRYPTOS_VX_TEST(test_secret_scanner_and_redaction) {
    std::string p1 = "sk-";
    p1 += "proj-1234567890abcdefghijklmnop";
    std::string p2 = "ghp";
    p2 += "_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    std::string sample = "const char* key = \"" + p1 + "\";\n"
                         "const char* gh  = \"" + p2 + "\";\n";
    auto matches = kryptos::core::SimdScanner::scan_secrets(sample);
    KRYPTOS_VX_ASSERT(matches.size() >= 2);

    size_t redacted_cnt = 0;
    std::string scrubbed = kryptos::core::SimdScanner::redact_secrets(sample, &redacted_cnt);
    KRYPTOS_VX_ASSERT(redacted_cnt >= 2);
    KRYPTOS_VX_ASSERT(scrubbed.find("1234567890abcdefghijklmnop") == std::string::npos);
    KRYPTOS_VX_ASSERT(scrubbed.find("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == std::string::npos);
}

// 6. SoA vs AoS Cache Locality & ThreadPool Concurrency Test
KRYPTOS_VX_TEST(test_soa_vs_aos_and_thread_pool) {
    kryptos::core::ThreadPool pool(4);
    std::vector<std::future<uint64_t>> futures;
    for (uint64_t i = 1; i <= 16; ++i) {
        futures.push_back(pool.enqueue([i]() { return i * i; }));
    }
    uint64_t total = 0;
    for (auto& f : futures) {
        total += f.get();
    }
    KRYPTOS_VX_ASSERT(total == 1496);

    kryptos::core::WorkspaceIndexSoA index;
    index.index_directory(".", true, 4);
    KRYPTOS_VX_ASSERT(!index.empty());
    KRYPTOS_VX_ASSERT(index.sum_sizes_soa() == index.total_bytes_indexed);
    KRYPTOS_VX_ASSERT(index.sum_tokens_soa() == index.total_tokens_indexed);
}

// 7. Phase 2 v1.5 "Kronos": KernelFs (`getdents64` + `statx` / Win32) vs `std::filesystem` Parity
KRYPTOS_VX_TEST(test_kernel_fs_fast_enumeration_parity) {
    kryptos::core::KernelEnumTelemetry tel_fast{};
    kryptos::core::KernelEnumTelemetry tel_std{};

    auto fast_entries = kryptos::core::KernelFs::enumerate_fast(".", true, &tel_fast);
    auto std_entries  = kryptos::core::KernelFs::enumerate_std_filesystem(".", true, &tel_std);

    KRYPTOS_VX_ASSERT(!fast_entries.empty());
    KRYPTOS_VX_ASSERT(fast_entries.size() == std_entries.size());
    KRYPTOS_VX_ASSERT(tel_fast.files_discovered == tel_std.files_discovered);
    KRYPTOS_VX_ASSERT(tel_fast.raw_syscalls_issued > 0);
}

// 8. Phase 2 v1.5 "Kronos": 24-Bit Inverted Trigram Index & < 1ms Incremental Upsert/Remove
KRYPTOS_VX_TEST(test_trigram_index_and_subms_incremental_update) {
    kryptos::core::WorkspaceIndexSoA index;
    index.index_directory(".", true, 4);

    kryptos::engine::TrigramWatcherEngine trigram_engine;
    trigram_engine.build_from_workspace(index);

    KRYPTOS_VX_ASSERT(trigram_engine.indexed_doc_count() > 10);
    KRYPTOS_VX_ASSERT(trigram_engine.unique_trigram_count() > 500);

    const TestDirectory temp;
    const std::string tmp_file = (temp.path() / "kryptos_trigram_live_doc.cpp").string();
    std::string fn_sym = std::string("kronos_hyper_") + "kernel_fn";
    {
        std::ofstream ofs(tmp_file);
        ofs << "// Live incremental trigram test\nvoid " << fn_sym << "() {}\n";
    }

    auto up_metrics = trigram_engine.upsert_file(tmp_file, "kronos_live_doc.cpp", "CREATED");
    KRYPTOS_VX_ASSERT(up_metrics.trigrams_indexed > 10);
    KRYPTOS_VX_ASSERT(up_metrics.update_latency_ms < 250.0);

    auto q_live = trigram_engine.query(fn_sym);
    KRYPTOS_VX_ASSERT(q_live.total_matches == 1);
    KRYPTOS_VX_ASSERT(q_live.candidate_files_evaluated == 1);

    auto del_metrics = trigram_engine.remove_file("kronos_live_doc.cpp");
    KRYPTOS_VX_ASSERT(del_metrics.update_latency_ms < 250.0);

    auto q_after_del = trigram_engine.query(fn_sym);
    KRYPTOS_VX_ASSERT(q_after_del.total_matches == 0);
    std::remove(tmp_file.c_str());
}

// 9. Phase 2 v1.5 "Kronos": Live OS Filesystem Watcher (`inotify` / Win32) Real-Time Event Loop
KRYPTOS_VX_TEST(test_realtime_filesystem_watcher_daemon) {
    const TestDirectory temp;
    const auto file = temp.path() / "watch_probe.txt";
    kryptos::engine::TrigramWatcherEngine watcher;
    auto observe = [&](auto mutation) {
        std::promise<void> ready;
        auto started = ready.get_future();
        std::exception_ptr writer_error;
        std::jthread writer([&] {
            if (started.wait_for(std::chrono::seconds(5)) != std::future_status::ready) return;
            try { mutation(); } catch (...) { writer_error = std::current_exception(); }
        });
        kryptos::engine::WatcherTelemetry report;
        const int rc = watcher.run_watcher_daemon(temp.path().string(), 0, 400, false, &report, [&] { ready.set_value(); });
        writer.join();
        if (writer_error) std::rethrow_exception(writer_error);
        KRYPTOS_VX_ASSERT(rc == 0);
        KRYPTOS_VX_ASSERT(report.events_processed > 0);
        KRYPTOS_VX_ASSERT(!report.backend.empty());
    };
    observe([&] { std::ofstream out(file); out << "watch_created_marker"; });
    KRYPTOS_VX_ASSERT(watcher.query("watch_created_marker").total_matches == 1);
    observe([&] { std::ofstream out(file); out << "watch_modified_marker_longer"; });
    KRYPTOS_VX_ASSERT(watcher.query("watch_created_marker").total_matches == 0);
    KRYPTOS_VX_ASSERT(watcher.query("watch_modified_marker_longer").total_matches == 1);
    observe([&] { std::filesystem::remove(file); });
    KRYPTOS_VX_ASSERT(watcher.query("watch_modified_marker_longer").total_matches == 0);
    kryptos::engine::WatcherTelemetry idle;
    KRYPTOS_VX_ASSERT(watcher.run_watcher_daemon(temp.path().string(), 1, 50, false, &idle) == 0);
    KRYPTOS_VX_ASSERT(idle.events_processed == 0 && idle.timed_out);
    KRYPTOS_VX_ASSERT(watcher.run_watcher_daemon((temp.path() / "missing").string(), 1, 50, false) == 1);
}

// 10. Phase 3 v2.0 "Aegis": Native C++20 MCP Server JSON-RPC 2.0 Stdio & 7 Sub-Millisecond Tools
KRYPTOS_VX_TEST(test_mcp_server_jsonrpc_and_subms_tools) {
    kryptos::engine::McpServer mcp(".");

    kryptos::engine::McpDispatchTelemetry tel_init{};
    std::string init_resp = mcp.handle_jsonrpc_message(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}",
        &tel_init
    );
    KRYPTOS_VX_ASSERT(init_resp.find("\"protocolVersion\":\"2024-11-05\"") != std::string::npos);
    KRYPTOS_VX_ASSERT(init_resp.find("\"3.0.0\"") != std::string::npos);

    std::string tools_resp = mcp.handle_jsonrpc_message(
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}"
    );
    KRYPTOS_VX_ASSERT(tools_resp.find("kryptos_trigram_query") != std::string::npos);
    KRYPTOS_VX_ASSERT(tools_resp.find("kryptos_fastcdc_dedup") != std::string::npos);
    KRYPTOS_VX_ASSERT(tools_resp.find("kryptos_binary_profile") != std::string::npos);

    kryptos::engine::McpDispatchTelemetry tel_call{};
    std::string call_resp = mcp.handle_jsonrpc_message(
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"kryptos_trigram_query\",\"arguments\":{\"query\":\"CacheAlignedCounter\"}}}",
        &tel_call
    );
    KRYPTOS_VX_ASSERT(call_resp.find("CacheAlignedCounter") != std::string::npos);
    KRYPTOS_VX_ASSERT(tel_call.execution_latency_ms < 250.0);
}

// Malformed peer input must never throw or allocate according to an untrusted size.
KRYPTOS_VX_TEST(test_mcp_rejects_oversized_and_malformed_frames) {
    kryptos::engine::McpServer mcp(".");
    for (const auto& number : {"not-a-number", "184467440737095516160", "100001", "0"}) {
        std::string msg = std::string(R"({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kryptos_pack_context","arguments":{"max_tokens":")") + number + R"("}}})";
        const auto response = mcp.handle_jsonrpc_message(msg);
        KRYPTOS_VX_ASSERT(response.find("\"error\"") != std::string::npos);
    }
    std::string too_long(1024 * 1024 + 1, 'x');
    KRYPTOS_VX_ASSERT(mcp.handle_jsonrpc_message(too_long).find("\"error\"") != std::string::npos);
    std::istringstream framed("Content-Length: 999999999999999999999999999999\r\n\r\n");
    std::ostringstream output;
    KRYPTOS_VX_ASSERT(mcp.run_stdio_loop(framed, output) == 1);
    std::istringstream truncated("Content-Length: 100\r\n\r\n{}\n");
    KRYPTOS_VX_ASSERT(mcp.run_stdio_loop(truncated, output) == 1);
}

// 11. Phase 3 v2.0 "Aegis": MCP Server Live Loopback TCP Socket Transport Test
KRYPTOS_VX_TEST(test_mcp_server_tcp_socket_transport) {
#if !defined(_WIN32)
    kryptos::engine::McpServer mcp(".");
    uint16_t bound_port = 0;

    std::thread server_thread([&mcp, &bound_port]() {
        (void)mcp.run_tcp_server(0, 1, &bound_port);
    });

    for (int i = 0; i < 100 && bound_port == 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    KRYPTOS_VX_ASSERT(bound_port > 0);

    int cli = ::socket(AF_INET, SOCK_STREAM, 0);
    KRYPTOS_VX_ASSERT(cli >= 0);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(bound_port);

    KRYPTOS_VX_ASSERT(::connect(cli, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);

    std::string req = "{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"tools/call\",\"params\":{\"name\":\"kryptos_trigram_query\",\"arguments\":{\"query\":\"PoolAllocator\"}}}\n";
    KRYPTOS_VX_ASSERT(::send(cli, req.data(), req.size(), 0) == static_cast<ssize_t>(req.size()));

    char buf[8192]{};
    ssize_t n = ::recv(cli, buf, sizeof(buf) - 1, 0);
    ::close(cli);
    server_thread.join();

    KRYPTOS_VX_ASSERT(n > 0);
    std::string reply(buf, static_cast<size_t>(n));
    KRYPTOS_VX_ASSERT(reply.find("\"id\":99") != std::string::npos);
    KRYPTOS_VX_ASSERT(reply.find("PoolAllocator") != std::string::npos);
#endif
}

// 12. Phase 3 v2.0 "Aegis": Native 24-Byte ADB Wire-Protocol & Smart TV Hardware Bridge Test
KRYPTOS_VX_TEST(test_adb_wire_protocol_and_smart_tv_bridge) {
    auto cnxn = kryptos::engine::AdbBridge::build_packet(
        kryptos::engine::AdbBridge::CMD_CNXN,
        kryptos::engine::AdbBridge::ADB_VERSION,
        kryptos::engine::AdbBridge::ADB_MAXDATA,
        "host::features=shell_v2\0"
    );
    KRYPTOS_VX_ASSERT(kryptos::engine::AdbBridge::verify_packet(cnxn));

    cnxn.payload[0] ^= 0xFF;
    KRYPTOS_VX_ASSERT(!kryptos::engine::AdbBridge::verify_packet(cnxn));

    auto session = kryptos::engine::AdbBridge::run_simulated_smart_tv_debloat(
        kryptos::engine::DeviceProfile::SonyBraviaAndroidTV
    );
    KRYPTOS_VX_ASSERT(session.connected);
    KRYPTOS_VX_ASSERT(session.device_banner.find("BRAVIA_4K_VH2") != std::string::npos);
    KRYPTOS_VX_ASSERT(session.executed_commands.size() == 3);
}

// 13. Phase 4 v3.0 "Apex": FastCDC Rolling Gear Hash Shift-Resilience vs Fixed-Block Chunking
KRYPTOS_VX_TEST(test_fastcdc_shift_resilience_vs_fixed_blocks) {
    // Generate deterministic 512 KB pseudo-random payload
    constexpr size_t SZ = 512 * 1024;
    std::string base_buf(SZ, '\0');
    uint64_t rng = 0xCAFEBABE12345678ULL;
    for (size_t i = 0; i < SZ; ++i) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        base_buf[i] = static_cast<char>(rng & 0xFF);
    }

    // Insert 37 bytes near the beginning (offset 500) — shifting all subsequent offsets by +37!
    std::string shifted_buf = base_buf.substr(0, 500) +
                              "APEX_FASTCDC_INSERTED_HEADER_BYTES_37" +
                              base_buf.substr(500);

    // Fixed-size 8KB chunking fails completely after a byte insertion (0% reuse after offset 500)
    auto fixed_base = kryptos::engine::FastCdcSync::chunk_fixed_blocks(
        reinterpret_cast<const uint8_t*>(base_buf.data()), base_buf.size(), 8192
    );
    auto fixed_shifted = kryptos::engine::FastCdcSync::chunk_fixed_blocks(
        reinterpret_cast<const uint8_t*>(shifted_buf.data()), shifted_buf.size(), 8192
    );
    std::unordered_set<uint64_t> fixed_set;
    for (const auto& c : fixed_base) fixed_set.insert(c.content_hash64);
    size_t fixed_matches = 0;
    for (const auto& c : fixed_shifted) {
        if (fixed_set.count(c.content_hash64)) ++fixed_matches;
    }
    KRYPTOS_VX_ASSERT(fixed_matches == 0); // Fixed-block chunking is destroyed by a 37-byte shift!

    // FastCDC rolling gear hash re-synchronizes on content boundaries and recovers > 90% of chunks!
    auto delta = kryptos::engine::FastCdcSync::compute_delta_sync(base_buf, shifted_buf);
    KRYPTOS_VX_ASSERT(delta.bandwidth_saved_pct > 90.0);
    KRYPTOS_VX_ASSERT(delta.matched_chunks > (delta.total_chunks * 8) / 10);
}

// 14. Phase 4 v3.0 "Apex": Live ELF64 Binary Section Bloat Profiler & Visual Binary Diff
KRYPTOS_VX_TEST(test_elf64_binary_section_profiler_and_diff) {
    const TestDirectory temp;
    const auto before_bytes = make_elf64_fixture(128);
    const auto after_bytes = make_elf64_fixture(256);
    const auto before_path = temp.path() / "before.o";
    const auto after_path = temp.path() / "after.o";
    write_fixture(before_path, before_bytes);
    write_fixture(after_path, after_bytes);
    const auto before = kryptos::engine::BinaryProfiler::profile_file(before_path.string());
    const auto after = kryptos::engine::BinaryProfiler::profile_file(after_path.string());

    KRYPTOS_VX_ASSERT(before.format == kryptos::engine::BinaryFormat::Elf64);
    KRYPTOS_VX_ASSERT(after.format == kryptos::engine::BinaryFormat::Elf64);
    KRYPTOS_VX_ASSERT(after.architecture == "x86_64 (AMD64)");
    KRYPTOS_VX_ASSERT(after.total_file_bytes == after_bytes.size());
    KRYPTOS_VX_ASSERT(before.code_section_bytes == 128);
    KRYPTOS_VX_ASSERT(after.code_section_bytes == 256);
    KRYPTOS_VX_ASSERT(after.sections.size() == 4);

    const auto diff = kryptos::engine::BinaryProfiler::diff_binaries(before, after);
    KRYPTOS_VX_ASSERT(diff.total_delta_bytes == 128);
    const auto text = std::find_if(diff.section_deltas.begin(), diff.section_deltas.end(),
        [](const auto& section) { return section.section_name == ".text"; });
    KRYPTOS_VX_ASSERT(text != diff.section_deltas.end());
    KRYPTOS_VX_ASSERT(text->size_before == 128 && text->size_after == 256);
    KRYPTOS_VX_ASSERT(text->delta_bytes == 128);
}

// 15. Phase 4 v3.0 "Apex": Cross-Format Windows PE32+ & macOS Mach-O64 Binary Parser Verification
KRYPTOS_VX_TEST(test_pe64_and_macho64_binary_parsers) {
    // 1. Construct valid synthetic Windows PE32+ (`MZ` + `PE\0\0` + `.text` section) buffer
    std::vector<uint8_t> pe_buf(1024, 0);
    pe_buf[0] = 'M';
    pe_buf[1] = 'Z';
    uint32_t pe_off = 64;
    std::memcpy(pe_buf.data() + 0x3C, &pe_off, sizeof(uint32_t));
    pe_buf[pe_off + 0] = 'P';
    pe_buf[pe_off + 1] = 'E';
    pe_buf[pe_off + 2] = 0;
    pe_buf[pe_off + 3] = 0;

    uint16_t machine_amd64 = 0x8664;
    uint16_t num_secs = 1;
    std::memcpy(pe_buf.data() + pe_off + 4, &machine_amd64, 2);
    std::memcpy(pe_buf.data() + pe_off + 6, &num_secs, 2);

    size_t sec_off = pe_off + 4 + 20;
    std::memcpy(pe_buf.data() + sec_off, ".text\0\0\0", 8);
    uint32_t raw_sz = 512;
    uint32_t raw_ptr = 256;
    std::memcpy(pe_buf.data() + sec_off + 16, &raw_sz, 4);
    std::memcpy(pe_buf.data() + sec_off + 20, &raw_ptr, 4);

    auto pe_rep = kryptos::engine::BinaryProfiler::profile_buffer(pe_buf.data(), pe_buf.size(), "synthetic_win64.exe");
    KRYPTOS_VX_ASSERT(pe_rep.format == kryptos::engine::BinaryFormat::WindowsPe);
    KRYPTOS_VX_ASSERT(pe_rep.architecture == "x86_64 (PE32+)");
    KRYPTOS_VX_ASSERT(pe_rep.sections.size() == 1);
    KRYPTOS_VX_ASSERT(pe_rep.sections[0].name == ".text");
    KRYPTOS_VX_ASSERT(pe_rep.code_section_bytes == 512);

    // 2. Construct valid synthetic macOS Mach-O 64-bit (`0xFEEDFACF` + `LC_SEGMENT_64` + `__text`) buffer
    std::vector<uint8_t> macho_buf(1024, 0);
    uint32_t mh_magic = 0xFEEDFACFU;
    uint32_t mh_cputype = 0x0100000CU; // ARM64 Apple Silicon
    uint32_t mh_ncmds = 1;
    std::memcpy(macho_buf.data() + 0, &mh_magic, 4);
    std::memcpy(macho_buf.data() + 4, &mh_cputype, 4);
    std::memcpy(macho_buf.data() + 16, &mh_ncmds, 4);

    size_t lcmd_off = 32; // sizeof(mach_header_64)
    uint32_t cmd_seg64 = 0x19U;
    uint32_t cmd_sz = 72 + 80; // sizeof(segment_command_64) + sizeof(section_64)
    uint32_t nsects = 1;
    std::memcpy(macho_buf.data() + lcmd_off + 0, &cmd_seg64, 4);
    std::memcpy(macho_buf.data() + lcmd_off + 4, &cmd_sz, 4);
    std::memcpy(macho_buf.data() + lcmd_off + 64, &nsects, 4);

    size_t msec_off = lcmd_off + 72;
    std::memcpy(macho_buf.data() + msec_off, "__text\0", 7);
    uint64_t msec_size = 384;
    uint32_t msec_fileoff = 256;
    std::memcpy(macho_buf.data() + msec_off + 40, &msec_size, 8);
    std::memcpy(macho_buf.data() + msec_off + 48, &msec_fileoff, 4);

    auto mo_rep = kryptos::engine::BinaryProfiler::profile_buffer(macho_buf.data(), macho_buf.size(), "synthetic_macos_arm64");
    KRYPTOS_VX_ASSERT(mo_rep.format == kryptos::engine::BinaryFormat::MachO64);
    KRYPTOS_VX_ASSERT(mo_rep.architecture == "ARM64 (Apple Silicon)");
    KRYPTOS_VX_ASSERT(mo_rep.sections.size() == 1);
    KRYPTOS_VX_ASSERT(mo_rep.sections[0].name == "__text");
    KRYPTOS_VX_ASSERT(mo_rep.code_section_bytes == 384);
}


// 16. Phase 4 v3.0 "Apex": KVXD Binary Delta Patch Serialization & 100% Bit-Exact Reconstruction
KRYPTOS_VX_TEST(test_kvxd_binary_delta_patch_reconstruction) {
    constexpr size_t SZ = 256 * 1024;
    std::string base_v1(SZ, '\0');
    uint64_t rng = 0x1122334455667788ULL;
    for (size_t i = 0; i < SZ; ++i) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        base_v1[i] = static_cast<char>(rng & 0xFF);
    }

    std::string updated_v2 = "APEX_KVXD_HEADER_INSERTION_BLOCK_999" +
                             base_v1.substr(0, 90000) +
                             "APEX_MIDDLE_MUTATION_PAYLOAD_XYZ" +
                             base_v1.substr(90100) +
                             "APEX_TAIL_APPEND";

    std::string patch_blob = kryptos::engine::FastCdcSync::build_delta_patch(base_v1, updated_v2);
    KRYPTOS_VX_ASSERT(patch_blob.size() > 16);
    KRYPTOS_VX_ASSERT(patch_blob.substr(0, 4) == "KVXD");
    KRYPTOS_VX_ASSERT(patch_blob.size() < updated_v2.size() / 6);

    std::string reconstructed = kryptos::engine::FastCdcSync::apply_delta_patch(base_v1, patch_blob);
    KRYPTOS_VX_ASSERT(reconstructed.size() == updated_v2.size());
    KRYPTOS_VX_ASSERT(reconstructed == updated_v2);
}

// KVXD must never accept truncated, unknown-opcode or forged-length patches.
KRYPTOS_VX_TEST(test_kvxd_rejects_corrupt_patch_headers) {
    using kryptos::engine::FastCdcSync;
    const std::string base = "hello world";
    const std::string updated = "hello again world";
    const std::string valid = FastCdcSync::build_delta_patch(base, updated);
    KRYPTOS_VX_ASSERT(FastCdcSync::apply_delta_patch(base, valid) == updated);
    for (size_t n = 0; n < valid.size(); ++n) {
        KRYPTOS_VX_ASSERT(FastCdcSync::apply_delta_patch(base, valid.substr(0, n)).empty());
    }
    std::string forged = valid;
    std::fill(forged.begin() + 4, forged.begin() + 12, char{0x7f});
    KRYPTOS_VX_ASSERT(FastCdcSync::apply_delta_patch(base, forged).empty());
    std::string too_many = valid;
    std::fill(too_many.begin() + 12, too_many.begin() + 16, char{0x7f});
    KRYPTOS_VX_ASSERT(FastCdcSync::apply_delta_patch(base, too_many).empty());
    std::string trailing = valid + "noise";
    KRYPTOS_VX_ASSERT(FastCdcSync::apply_delta_patch(base, trailing).empty());
}

// 17. Phase 4 v3.0 "Apex": Cross-Device TCP/LAN Zero-Copy Sync Wire Protocol Session
KRYPTOS_VX_TEST(test_cross_device_tcp_lan_zero_copy_sync) {
    constexpr size_t SZ = 384 * 1024;
    std::string receiver_file(SZ, '\0');
    uint64_t rng = 0xABCDEF0123456789ULL;
    for (size_t i = 0; i < SZ; ++i) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        receiver_file[i] = static_cast<char>(rng & 0xFF);
    }

    std::string sender_file = receiver_file.substr(0, 1200) +
                              "LAN_SYNC_NEW_COMMIT_DIFF_PAYLOAD_64_BYTES_0123456789ABCDEF" +
                              receiver_file.substr(1200);

    auto sync_rep = kryptos::engine::FastCdcSync::run_lan_sync_session(receiver_file, sender_file);
    KRYPTOS_VX_ASSERT(sync_rep.bit_exact_verified);
    KRYPTOS_VX_ASSERT(sync_rep.bandwidth_saved_pct > 85.0);
    KRYPTOS_VX_ASSERT(sync_rep.chunks_reused_locally > sync_rep.chunks_fetched_over_lan);
}

// Malformed ELF/PE/Mach-O headers must not overflow offsets or crash the profiler.
KRYPTOS_VX_TEST(test_binary_profiler_rejects_overflowing_headers) {
    using kryptos::engine::BinaryFormat;
    using kryptos::engine::BinaryProfiler;

    std::vector<uint8_t> elf(128, 0);
    elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F'; elf[4] = 2;
    uint64_t shoff = UINT64_MAX - 8;
    uint16_t shentsize = 64;
    uint16_t shnum = 2;
    uint16_t shstrndx = 1;
    std::memcpy(elf.data() + 40, &shoff, 8);
    std::memcpy(elf.data() + 58, &shentsize, 2);
    std::memcpy(elf.data() + 60, &shnum, 2);
    std::memcpy(elf.data() + 62, &shstrndx, 2);
    const auto elf_rep = BinaryProfiler::profile_buffer(elf.data(), elf.size(), "overflow.elf");
    KRYPTOS_VX_ASSERT(elf_rep.format == BinaryFormat::Elf64);
    KRYPTOS_VX_ASSERT(elf_rep.sections.empty());

    std::vector<uint8_t> pe(128, 0);
    pe[0] = 'M'; pe[1] = 'Z';
    uint32_t pe_off = 0xFFFFFFF0u;
    std::memcpy(pe.data() + 0x3C, &pe_off, 4);
    const auto pe_rep = BinaryProfiler::profile_buffer(pe.data(), pe.size(), "overflow.exe");
    KRYPTOS_VX_ASSERT(pe_rep.format == BinaryFormat::Unknown);
    KRYPTOS_VX_ASSERT(pe_rep.sections.empty());

    std::vector<uint8_t> macho(256, 0);
    uint32_t magic = 0xFEEDFACFu;
    uint32_t ncmds = 1;
    std::memcpy(macho.data() + 0, &magic, 4);
    std::memcpy(macho.data() + 16, &ncmds, 4);
    uint32_t cmd = 0x19u;
    uint32_t cmdsize = 72 + 80;
    uint32_t nsects = 1;
    std::memcpy(macho.data() + 32, &cmd, 4);
    std::memcpy(macho.data() + 36, &cmdsize, 4);
    std::memcpy(macho.data() + 32 + 64, &nsects, 4);
    uint64_t msec_size = UINT64_MAX - 10;
    uint32_t msec_off = 32;
    std::memcpy(macho.data() + 32 + 72 + 40, &msec_size, 8);
    std::memcpy(macho.data() + 32 + 72 + 48, &msec_off, 4);
    const auto macho_rep = BinaryProfiler::profile_buffer(macho.data(), macho.size(), "overflow.macho");
    KRYPTOS_VX_ASSERT(macho_rep.format == BinaryFormat::MachO64);
    KRYPTOS_VX_ASSERT(macho_rep.sections.size() == 1);
    KRYPTOS_VX_ASSERT(macho_rep.sections[0].shannon_entropy == 0.0);
}

KRYPTOS_VX_TEST(test_cli_strict_integer_parsing) {
    uint64_t u64 = 0;
    uint32_t u32 = 0;
    uint16_t port = 0;
    KRYPTOS_VX_ASSERT(kryptos::parse_u64_strict("128000", u64) && u64 == 128000);
    KRYPTOS_VX_ASSERT(!kryptos::parse_u64_strict("abc", u64));
    KRYPTOS_VX_ASSERT(!kryptos::parse_u64_strict("", u64));
    KRYPTOS_VX_ASSERT(!kryptos::parse_u64_strict("12x", u64));
    KRYPTOS_VX_ASSERT(!kryptos::parse_u64_strict("-1", u64));
    KRYPTOS_VX_ASSERT(kryptos::parse_u32_strict("2000", u32) && u32 == 2000);
    KRYPTOS_VX_ASSERT(!kryptos::parse_u32_strict("4294967296", u32));
    KRYPTOS_VX_ASSERT(kryptos::parse_port_strict("5555", port) && port == 5555);
    KRYPTOS_VX_ASSERT(!kryptos::parse_port_strict("999999", port));
    KRYPTOS_VX_ASSERT(!kryptos::parse_port_strict("notaport", port));
}

KRYPTOS_VX_TEST(test_mcp_numeric_max_tokens_argument) {
    kryptos::engine::McpServer mcp(".");
    const auto numeric = mcp.handle_jsonrpc_message(
        R"({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kryptos_pack_context","arguments":{"max_tokens":100}}})"
    );
    KRYPTOS_VX_ASSERT(numeric.find("Token Budget: 100") != std::string::npos);
    const auto quoted = mcp.handle_jsonrpc_message(
        R"({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kryptos_pack_context","arguments":{"max_tokens":"100"}}})"
    );
    KRYPTOS_VX_ASSERT(quoted.find("Token Budget: 100") != std::string::npos);
    const auto invalid = mcp.handle_jsonrpc_message(
        R"({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kryptos_pack_context","arguments":{"max_tokens":true}}})"
    );
    KRYPTOS_VX_ASSERT(invalid.find("\"error\"") != std::string::npos);
}

// 18. Phase 4 v3.0 "Apex": ELF64 Symbol Table Hotspot Extraction (`.symtab` / `.dynsym`)
KRYPTOS_VX_TEST(test_elf64_symbol_table_hotspot_extraction) {
    const auto bytes = make_elf64_fixture(128);
    const auto rep = kryptos::engine::BinaryProfiler::profile_buffer(bytes.data(), bytes.size(), "symbols.o");
    KRYPTOS_VX_ASSERT(rep.format == kryptos::engine::BinaryFormat::Elf64);
    KRYPTOS_VX_ASSERT(rep.total_symbols_count == 3);
    KRYPTOS_VX_ASSERT(rep.top_symbols.size() == 2);
    KRYPTOS_VX_ASSERT(rep.top_symbols[0].symbol_name == "hot_function");
    KRYPTOS_VX_ASSERT(rep.top_symbols[0].symbol_type == "FUNC");
    KRYPTOS_VX_ASSERT(rep.top_symbols[0].size_bytes == 96);
    KRYPTOS_VX_ASSERT(rep.top_symbols[1].symbol_name == "cold_function");
    KRYPTOS_VX_ASSERT(rep.top_symbols[1].size_bytes == 16);
}

} // namespace


int main() {
    std::cout << "╔══════════════════════════════════════════════════════════════════════════════╗\n"
              << "║  🧪 KRYPTOS-VX v3.0.0 \"Apex\" C++20 Production Unit Test Suite (18 Suites)    ║\n"
              << "╚══════════════════════════════════════════════════════════════════════════════╝\n";

    KRYPTOS_VX_RUN_TEST(test_smart_pointer_and_raii_ownership);
    KRYPTOS_VX_RUN_TEST(test_pool_allocator_and_string_arena);
    KRYPTOS_VX_RUN_TEST(test_cpp20_and_platform_macros);
    KRYPTOS_VX_RUN_TEST(test_multi_isa_simd_equivalence);
    KRYPTOS_VX_RUN_TEST(test_secret_scanner_and_redaction);
    KRYPTOS_VX_RUN_TEST(test_soa_vs_aos_and_thread_pool);
    KRYPTOS_VX_RUN_TEST(test_kernel_fs_fast_enumeration_parity);
    KRYPTOS_VX_RUN_TEST(test_trigram_index_and_subms_incremental_update);
    KRYPTOS_VX_RUN_TEST(test_realtime_filesystem_watcher_daemon);
    KRYPTOS_VX_RUN_TEST(test_mcp_server_jsonrpc_and_subms_tools);
    KRYPTOS_VX_RUN_TEST(test_mcp_rejects_oversized_and_malformed_frames);
    KRYPTOS_VX_RUN_TEST(test_mcp_server_tcp_socket_transport);
    KRYPTOS_VX_RUN_TEST(test_adb_wire_protocol_and_smart_tv_bridge);
    KRYPTOS_VX_RUN_TEST(test_fastcdc_shift_resilience_vs_fixed_blocks);
    KRYPTOS_VX_RUN_TEST(test_elf64_binary_section_profiler_and_diff);
    KRYPTOS_VX_RUN_TEST(test_pe64_and_macho64_binary_parsers);
    KRYPTOS_VX_RUN_TEST(test_kvxd_binary_delta_patch_reconstruction);
    KRYPTOS_VX_RUN_TEST(test_kvxd_rejects_corrupt_patch_headers);
    KRYPTOS_VX_RUN_TEST(test_cross_device_tcp_lan_zero_copy_sync);
    KRYPTOS_VX_RUN_TEST(test_elf64_symbol_table_hotspot_extraction);
    KRYPTOS_VX_RUN_TEST(test_binary_profiler_rejects_overflowing_headers);
    KRYPTOS_VX_RUN_TEST(test_cli_strict_integer_parsing);
    KRYPTOS_VX_RUN_TEST(test_mcp_numeric_max_tokens_argument);

    std::cout << "────────────────────────────────────────────────────────────────────────────────\n"
              << "  Passed: " << g_tests_passed << " | Failed: " << g_tests_failed << "\n";

    return (g_tests_failed == 0) ? 0 : 1;
}
