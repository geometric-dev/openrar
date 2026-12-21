#include "openrar/openrar_dll.h"
#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>
#include <iostream>
#include <filesystem>
#include <doctest.h>
#include "../support/test_runner.hpp"
#ifdef _MSC_VER
#include <crtdbg.h>
#include <cstdlib>
#endif

#ifndef OPENRAR_SOURCE_DIR
#define OPENRAR_SOURCE_DIR "."
#endif

static void test_version() {
    REQUIRE(openrar_version() == OPENRAR_DLL_API_VERSION);
    REQUIRE(openrar_archive_version() == 1);
    REQUIRE(openrar_package_version_string() != nullptr);
    REQUIRE(std::string(openrar_package_version_string()) == OPENRAR_VERSION_STRING);
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_PACKAGE_VERSION) != 0);
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_SET_LIMITS) != 0);
    std::cout << "PASS test_version\n";
}

static void test_block_codec_roundtrip() {
    const char* msg = "Hello DLL block codec! Repeat. Hello DLL block codec! Repeat.";
    size_t len = std::strlen(msg);
    uint8_t* comp = nullptr;
    size_t comp_len = 0;
    int rc = openrar_compress2(reinterpret_cast<const uint8_t*>(msg), len, &comp, &comp_len, 3,
                               1024 * 1024);
    REQUIRE(rc == 1);
    REQUIRE((comp && comp_len > 0));
    uint8_t* decomp = nullptr;
    size_t decomp_len = 0;
    rc = openrar_decompress2(comp, comp_len, &decomp, &decomp_len, 1024 * 1024);
    REQUIRE(rc == 1);
    REQUIRE(decomp_len == len);
    REQUIRE(std::memcmp(decomp, msg, len) == 0);
    openrar_free(comp);
    openrar_free(decomp);
    std::cout << "PASS test_block_codec_roundtrip\n";
}

static void test_alloc_free_alias() {
    void* p = openrar_alloc(64);
    REQUIRE(p);
    std::memset(p, 0xAB, 64);
    openrar_free(p);
    void* q = openrar_archive_alloc(32);
    REQUIRE(q);
    openrar_archive_free(q);
    std::cout << "PASS test_alloc_free_alias\n";
}

static void test_buffer_archive_create_list_extract() {
    const char* paths[] = {"hello.txt", "dir/nested.txt"};
    const uint8_t data1[] = "hello world";
    const uint8_t data2[] = "nested content here";
    const uint8_t* datas[] = {data1, data2};
    size_t sizes[] = {sizeof(data1) - 1, sizeof(data2) - 1};
    const uint8_t* path_ptrs[] = {reinterpret_cast<const uint8_t*>(paths[0]),
                                  reinterpret_cast<const uint8_t*>(paths[1])};

    uint8_t* rar = nullptr;
    size_t rar_len = 0;
    int rc = openrar_archive_create(path_ptrs, datas, sizes, 2, 3, 4, &rar, &rar_len);
    REQUIRE(rc == 0);
    REQUIRE((rar && rar_len > 0));

    // list
    uint32_t count = 0;
    void* entries = nullptr;
    void* pbuf = nullptr;
    size_t psize = 0;
    rc = openrar_archive_list(rar, rar_len, &count, &entries, &pbuf, &psize);
    REQUIRE(rc == 0);
    REQUIRE(count == 2);
    auto* ents = static_cast<openrar_archive_entry_t*>(entries);
    const char* pstr = static_cast<const char*>(pbuf);
    REQUIRE(ents[0].path_len == std::strlen(paths[0]));
    REQUIRE(std::string(pstr + ents[0].path_offset, ents[0].path_len) == "hello.txt");
    openrar_archive_list_free(entries, pbuf, psize);

    // extract single
    uint8_t* out = nullptr;
    size_t out_len = 0;
    rc = openrar_archive_extract(rar, rar_len, 0, &out, &out_len);
    REQUIRE(rc == 0);
    REQUIRE(out_len == sizes[0]);
    REQUIRE(std::memcmp(out, data1, out_len) == 0);
    openrar_free(out);

    // extract_all
    uint8_t* buf = nullptr;
    size_t buf_sz = 0;
    uint64_t* offs = nullptr;
    uint32_t off_cnt = 0;
    rc = openrar_archive_extract_all(rar, rar_len, &buf, &buf_sz, &offs, &off_cnt);
    REQUIRE(rc == 0);
    REQUIRE(off_cnt == 2);
    REQUIRE(buf_sz == sizes[0] + sizes[1]);
    REQUIRE(offs[1] == sizes[0]);
    REQUIRE(std::memcmp(buf, data1, sizes[0]) == 0);
    REQUIRE(std::memcmp(buf + offs[2], data2, sizes[1]) == 0);
    openrar_free(buf);
    openrar_free(offs);

    // handle API
    uint32_t h = openrar_archive_open(rar, rar_len);
    REQUIRE(h != 0);
    uint32_t hc = 0;
    void* he = nullptr;
    void* hp = nullptr;
    size_t hps = 0;
    rc = openrar_archive_handle_list(h, &hc, &he, &hp, &hps);
    REQUIRE((rc == 0 && hc == 2));
    openrar_archive_list_free(he, hp, hps);
    uint8_t* hout = nullptr;
    size_t hlen = 0;
    rc = openrar_archive_handle_extract(h, 1, &hout, &hlen);
    REQUIRE((rc == 0 && hlen == sizes[1] && std::memcmp(hout, data2, hlen) == 0));
    openrar_free(hout);
    openrar_archive_close(h);

    openrar_free(rar);
    std::cout << "PASS test_buffer_archive_create_list_extract\n";
}

static void test_error_path() {
    // truncate detection
    const char* p = "a.txt";
    const uint8_t d[] = "hi";
    const uint8_t* pp[] = {reinterpret_cast<const uint8_t*>(p)};
    const uint8_t* dp[] = {d};
    size_t ss[] = {2};
    uint8_t* rar = nullptr;
    size_t rl = 0;
    int rc = openrar_archive_create(pp, dp, ss, 1, 3, 4, &rar, &rl);
    REQUIRE(rc == 0);
    // corrupt last byte
    uint32_t count = 0;
    void* e = nullptr;
    void* pb = nullptr;
    size_t ps = 0;
    std::vector<uint8_t> trunc(rar, rar + rl - 1);
    rc = openrar_archive_list(trunc.data(), trunc.size(), &count, &e, &pb, &ps);
    REQUIRE(rc != 0);
    char buf[256] = {};
    int n = openrar_archive_get_error(buf, sizeof(buf));
    (void)n;
    openrar_free(rar);
    std::cout << "PASS test_error_path\n";
}

static void test_stream_encoder() {
    uint32_t h = openrar_stream_create(3, 4);
    REQUIRE(h != 0);
    const char* chunk1 = "Hello ";
    const char* chunk2 = "stream ";
    const char* chunk3 = "world! Hello stream world! Hello stream world!";
    int rc = openrar_stream_feed(h, reinterpret_cast<const uint8_t*>(chunk1), std::strlen(chunk1));
    REQUIRE(rc == 0);
    rc = openrar_stream_feed(h, reinterpret_cast<const uint8_t*>(chunk2), std::strlen(chunk2));
    REQUIRE(rc == 0);
    rc = openrar_stream_feed(h, reinterpret_cast<const uint8_t*>(chunk3), std::strlen(chunk3));
    REQUIRE(rc == 0);
    uint8_t* out = nullptr;
    size_t out_len = 0;
    rc = openrar_stream_finish(h, &out, &out_len);
    REQUIRE(rc == 0);
    REQUIRE((out && out_len > 0));
    // decompress and verify
    uint8_t* dec = nullptr;
    size_t dec_len = 0;
    rc = openrar_decompress(out, out_len, &dec, &dec_len);
    // stream output is block codec; for non-empty input we expect decompress to yield original
    // Our stream_encoder uses one-shot compress_buffer internally, so output is valid block
    std::string orig = std::string(chunk1) + chunk2 + chunk3;
    REQUIRE(rc == 1);
    REQUIRE(dec_len == orig.size());
    REQUIRE(std::memcmp(dec, orig.data(), dec_len) == 0);
    openrar_free(out);
    openrar_free(dec);
    openrar_stream_free(h);
    std::cout << "PASS test_stream_encoder\n";
}

static int test_cancel_cb_fire(void*) {
    return 1;
}

static void test_stream_cancel() {
    uint32_t h = openrar_stream_create(3, 4);
    REQUIRE(h != 0);
    // A cancel callback that fires must abort feed() with RAR_ERR_ABORTED
    // (L12: the callback now runs outside the stream map mutex).
    REQUIRE(openrar_stream_set_cancel(h, test_cancel_cb_fire, nullptr) == RAR_OK);
    int rc = openrar_stream_feed(h, reinterpret_cast<const uint8_t*>("x"), 1);
    REQUIRE(rc == RAR_ERR_ABORTED);
    // The aborted feed consumed nothing; clear the callback and verify the
    // stream still works end-to-end.
    REQUIRE(openrar_stream_set_cancel(h, nullptr, nullptr) == RAR_OK);
    const char* msg = "cancel-after-abort still compresses";
    rc = openrar_stream_feed(h, reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));
    REQUIRE(rc == 0);
    uint8_t* out = nullptr;
    size_t out_len = 0;
    rc = openrar_stream_finish(h, &out, &out_len);
    REQUIRE((rc == 0 && out && out_len > 0));
    uint8_t* dec = nullptr;
    size_t dec_len = 0;
    rc = openrar_decompress(out, out_len, &dec, &dec_len);
    REQUIRE((rc == 1 && dec_len == std::strlen(msg)));
    REQUIRE(std::memcmp(dec, msg, dec_len) == 0);
    openrar_free(out);
    openrar_free(dec);
    openrar_stream_free(h);
    std::cout << "PASS test_stream_cancel\n";
}

static uint32_t g_reent_handle = 0;
static int test_cancel_cb_reent_free(void*) {
    // Re-enter the streaming API from inside the callback (L12 regression
    // guard: pre-fix this ran while g_stream_mutex was held and deadlocked
    // the non-recursive mutex).
    openrar_stream_free(g_reent_handle);
    return 1;
}

static void test_stream_cancel_reentrant() {
    uint32_t h = openrar_stream_create(3, 4);
    REQUIRE(h != 0);
    g_reent_handle = h;
    REQUIRE(openrar_stream_set_cancel(h, test_cancel_cb_reent_free, nullptr) == RAR_OK);
    int rc = openrar_stream_feed(h, reinterpret_cast<const uint8_t*>("x"), 1);
    REQUIRE(rc == RAR_ERR_ABORTED);
    // Handle already freed by the callback; nothing further to release.
    std::cout << "PASS test_stream_cancel_reentrant\n";
}

static struct {
    int calls;
    uint64_t done;
    uint64_t total;
} g_prog;
static void test_progress_cb(void*, uint64_t done, uint64_t total) {
    g_prog.calls++;
    g_prog.done = done;
    g_prog.total = total;
}

static void test_stream_progress() {
    uint32_t h = openrar_stream_create(3, 4);
    REQUIRE(h != 0);
    g_prog = {0, 0, 0};
    REQUIRE(openrar_stream_set_progress(h, test_progress_cb, nullptr) == RAR_OK);
    const char* msg = "progress callback payload";
    int rc = openrar_stream_feed(h, reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));
    REQUIRE(rc == 0);
    REQUIRE(g_prog.calls >= 1);
    REQUIRE((g_prog.done == std::strlen(msg) && g_prog.total == std::strlen(msg)));
    uint8_t* out = nullptr;
    size_t out_len = 0;
    rc = openrar_stream_finish(h, &out, &out_len);
    REQUIRE((rc == 0 && out && out_len > 0));
    openrar_free(out);
    openrar_stream_free(h);
    std::cout << "PASS test_stream_progress\n";
}

// ── Listing with progress / cancel (_ex) ─────────────────────────────────────

static void test_abi_features() {
    // Additive exports do not bump the ABI version; every feature bit is set.
    REQUIRE(openrar_version() == OPENRAR_DLL_API_VERSION);
    REQUIRE(openrar_version() == 1);
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_LIST_PROGRESS) != 0);
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_LIST_PASSWORD) != 0);
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_HANDLE_OPEN_PROGRESS) != 0);
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_REPAIR) != 0);
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_CREATE) != 0);
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_FILTERS) != 0);
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_VOL_ENCRYPT) != 0);
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_REC_VOL) != 0);
    std::cout << "PASS test_abi_features\n";
}

static void test_archive_repair() {
    // Null arc_path returns RAR_ERR_INVALID_ARG
    REQUIRE(openrar_archive_repair(nullptr, nullptr, nullptr, nullptr) == RAR_ERR_INVALID_ARG);
    // Non-existent path without .rev siblings returns RAR_ERR_IO
    REQUIRE(openrar_archive_repair("non_existent_archive_file_12345.rar", nullptr, nullptr,
                                   nullptr) == RAR_ERR_IO);
    // Cancelled callback returns RAR_ERR_ABORTED
    auto cancel_now = [](void*) -> int {
        return 1;
    };
    REQUIRE(openrar_archive_repair("non_existent_archive_file_12345.rar", nullptr, cancel_now,
                                   nullptr) == RAR_ERR_ABORTED);
    std::cout << "PASS test_archive_repair\n";
}

static void test_archive_recovery_volumes() {
    REQUIRE(openrar_archive_create_rev_volumes(nullptr, 1, 0, 1, nullptr, nullptr, nullptr) ==
            RAR_ERR_INVALID_ARG);
    REQUIRE(openrar_archive_add_recovery_record(nullptr, 5, 1, nullptr, nullptr, nullptr) ==
            RAR_ERR_INVALID_ARG);
    REQUIRE(openrar_archive_add_recovery_record("nonexistent.rar", 0, 1, nullptr, nullptr,
                                                nullptr) == RAR_ERR_INVALID_ARG);
    REQUIRE(openrar_archive_add_recovery_record("nonexistent.rar", 1001, 1, nullptr, nullptr,
                                                nullptr) == RAR_ERR_INVALID_ARG);
    std::cout << "PASS test_archive_recovery_volumes\n";
}

struct ExProgressLog {
    std::vector<uint64_t> dones;
    std::vector<uint64_t> totals;
};

static void OPENRAR_DLL_CALL ex_progress_cb(void* user, uint64_t done, uint64_t total) {
    auto* log = static_cast<ExProgressLog*>(user);
    log->dones.push_back(done);
    log->totals.push_back(total);
}

static int OPENRAR_DLL_CALL ex_cancel_after_two(void* user) {
    return ++(*static_cast<int*>(user)) >= 2 ? 1 : 0;
}

// Build a two-entry archive in memory and persist it for the file API.
static std::vector<uint8_t> make_two_entry_rar() {
    const char* paths[] = {"hello.txt", "dir/nested.txt"};
    const uint8_t data1[] = "hello world";
    const uint8_t data2[] = "nested content here";
    const uint8_t* datas[] = {data1, data2};
    size_t sizes[] = {sizeof(data1) - 1, sizeof(data2) - 1};
    const uint8_t* path_ptrs[] = {reinterpret_cast<const uint8_t*>(paths[0]),
                                  reinterpret_cast<const uint8_t*>(paths[1])};
    uint8_t* rar = nullptr;
    size_t rar_len = 0;
    int rc = openrar_archive_create(path_ptrs, datas, sizes, 2, 3, 4, &rar, &rar_len);
    REQUIRE((rc == 0 && rar && rar_len > 0));
    std::vector<uint8_t> out(rar, rar + rar_len);
    openrar_free(rar);
    return out;
}

static void test_list_file_ex_progress() {
    auto temp_dir = std::filesystem::temp_directory_path() / "openrar_dll_test_ex";
    std::error_code ec;
    std::filesystem::create_directories(temp_dir, ec);
    auto out_rar_path = (temp_dir / "ex_progress.rar").string();
    std::vector<uint8_t> rar = make_two_entry_rar();
    {
        FILE* f = std::fopen(out_rar_path.c_str(), "wb");
        REQUIRE(f);
        std::fwrite(rar.data(), 1, rar.size(), f);
        std::fclose(f);
    }

    // Null callbacks: _ex is equivalent to the non-_ex export.
    uint32_t c_ex = 0;
    void *e_ex = nullptr, *p_ex = nullptr;
    size_t ps_ex = 0;
    int rc = openrar_archive_list_file_ex(out_rar_path.c_str(), &c_ex, &e_ex, &p_ex, &ps_ex,
                                          nullptr, nullptr, nullptr);
    REQUIRE((rc == 0 && c_ex == 2));
    uint32_t c_plain = 0;
    void *e_plain = nullptr, *p_plain = nullptr;
    size_t ps_plain = 0;
    rc = openrar_archive_list_file(out_rar_path.c_str(), &c_plain, &e_plain, &p_plain, &ps_plain);
    REQUIRE((rc == 0 && c_plain == 2));
    REQUIRE(ps_ex == ps_plain);
    {
        const auto* a = static_cast<const openrar_archive_entry_t*>(e_ex);
        const auto* b = static_cast<const openrar_archive_entry_t*>(e_plain);
        for (uint32_t i = 0; i < c_ex; ++i) {
            REQUIRE((a[i].path_len == b[i].path_len && a[i].path_offset == b[i].path_offset));
            REQUIRE(std::memcmp(static_cast<const char*>(p_ex) + a[i].path_offset,
                                static_cast<const char*>(p_plain) + b[i].path_offset,
                                a[i].path_len) == 0);
        }
    }
    openrar_archive_list_free(e_ex, p_ex, ps_ex);
    openrar_archive_list_free(e_plain, p_plain, ps_plain);

    // Progress: byte-based, monotonic, one final (file_size, file_size).
    ExProgressLog log;
    uint32_t c2 = 0;
    void *e2 = nullptr, *p2 = nullptr;
    size_t ps2 = 0;
    rc = openrar_archive_list_file_ex(out_rar_path.c_str(), &c2, &e2, &p2, &ps2, ex_progress_cb,
                                      nullptr, &log);
    REQUIRE((rc == 0 && c2 == 2));
    openrar_archive_list_free(e2, p2, ps2);
    REQUIRE(log.dones.size() >= 2);
    for (size_t i = 1; i < log.dones.size(); ++i) {
        REQUIRE(log.dones[i] >= log.dones[i - 1]);
        REQUIRE(log.dones[i] <= log.totals[i]);
    }
    for (uint64_t t : log.totals) REQUIRE(t == rar.size());
    REQUIRE((log.dones.back() == rar.size() && log.totals.back() == rar.size()));

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "PASS test_list_file_ex_progress\n";
}

static void test_list_ex_buffer() {
    std::vector<uint8_t> rar = make_two_entry_rar();

    // Buffer variant: progress parity with the file variant.
    ExProgressLog log;
    uint32_t count = 0;
    void* e = nullptr;
    void* p = nullptr;
    size_t ps = 0;
    int rc = openrar_archive_list_ex(rar.data(), rar.size(), &count, &e, &p, &ps, ex_progress_cb,
                                     nullptr, &log);
    REQUIRE((rc == 0 && count == 2));
    openrar_archive_list_free(e, p, ps);
    REQUIRE((log.dones.back() == rar.size() && log.totals.back() == rar.size()));
    for (size_t i = 1; i < log.dones.size(); ++i) REQUIRE(log.dones[i] >= log.dones[i - 1]);

    // Cancel on the second poll: RAR_ERR_ABORTED, outputs untouched.
    int polls = 0;
    count = 99;
    e = nullptr;
    p = nullptr;
    ps = 42;
    rc = openrar_archive_list_ex(rar.data(), rar.size(), &count, &e, &p, &ps, nullptr,
                                 ex_cancel_after_two, &polls);
    REQUIRE(rc == RAR_ERR_ABORTED);
    REQUIRE((count == 0 && e == nullptr && p == nullptr && ps == 0));
    std::cout << "PASS test_list_ex_buffer\n";
}

static void test_list_file_ex_cancel() {
    auto temp_dir = std::filesystem::temp_directory_path() / "openrar_dll_test_ex";
    std::error_code ec;
    std::filesystem::create_directories(temp_dir, ec);
    auto out_rar_path = (temp_dir / "ex_cancel.rar").string();
    std::vector<uint8_t> rar = make_two_entry_rar();
    {
        FILE* f = std::fopen(out_rar_path.c_str(), "wb");
        REQUIRE(f);
        std::fwrite(rar.data(), 1, rar.size(), f);
        std::fclose(f);
    }

    // Cancel on the second poll: RAR_ERR_ABORTED (-11), outputs left
    // unallocated/untouched.
    int polls = 0;
    uint32_t count = 99;
    void* e = nullptr;
    void* p = nullptr;
    size_t ps = 42;
    int rc = openrar_archive_list_file_ex(out_rar_path.c_str(), &count, &e, &p, &ps, nullptr,
                                          ex_cancel_after_two, &polls);
    REQUIRE(rc == RAR_ERR_ABORTED);
    REQUIRE(polls == 2);
    REQUIRE((count == 0 && e == nullptr && p == nullptr && ps == 0));
    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "PASS test_list_file_ex_cancel\n";
}

static void test_list_file_ex_encrypted() {
    const std::filesystem::path fixtures = std::filesystem::path(OPENRAR_SOURCE_DIR) / "tests";

    // hello5_hp.rar (-hp secret): header-encrypted. The _ex listing returns
    // the dedicated early password signal; outputs stay untouched.
    auto hp = (fixtures / "hello5_hp.rar").string();
    uint32_t count = 0;
    void* e = nullptr;
    void* p = nullptr;
    size_t ps = 0;
    int rc =
        openrar_archive_list_file_ex(hp.c_str(), &count, &e, &p, &ps, nullptr, nullptr, nullptr);
    REQUIRE(rc == RAR_ERR_ENCRYPTED);
    REQUIRE((count == 0 && e == nullptr && p == nullptr && ps == 0));
    char msg[256] = {};
    openrar_archive_get_error(msg, sizeof(msg));
    REQUIRE(msg[0] != '\0');

    // Parity: the non-_ex export keeps its historical code for the same
    // archive.
    rc = openrar_archive_list_file(hp.c_str(), &count, &e, &p, &ps);
    REQUIRE(rc == RAR_ERR_UNSUPPORTED_FEATURE);

    // hello5_p.rar (-p secret): file-data encrypted, headers in clear —
    // rejected by both paths (no semantics relaxation in the _ex export).
    auto pp = (fixtures / "hello5_p.rar").string();
    rc = openrar_archive_list_file_ex(pp.c_str(), &count, &e, &p, &ps, nullptr, nullptr, nullptr);
    REQUIRE(rc == RAR_ERR_UNSUPPORTED_FEATURE);
    rc = openrar_archive_list_file(pp.c_str(), &count, &e, &p, &ps);
    REQUIRE(rc == RAR_ERR_UNSUPPORTED_FEATURE);
    std::cout << "PASS test_list_file_ex_encrypted\n";
}

static void test_list_file_pw() {
    const std::filesystem::path fixtures = std::filesystem::path(OPENRAR_SOURCE_DIR) / "tests";
    auto hp = (fixtures / "hello5_hp.rar").string(); // -hp secret
    auto pp = (fixtures / "hello5_p.rar").string();  // -p secret, headers clear

    // Correct password: headers decrypt, entries reported with is_encrypted
    // (the -hp contract), byte progress ends at (file_size, file_size).
    ExProgressLog log;
    uint32_t count = 0;
    void* e = nullptr;
    void* p = nullptr;
    size_t ps = 0;
    int rc = openrar_archive_list_file_pw(hp.c_str(), "secret", &count, &e, &p, &ps, ex_progress_cb,
                                          nullptr, &log);
    REQUIRE((rc == RAR_OK && count >= 1));
    {
        const auto* ents = static_cast<const openrar_archive_entry_t*>(e);
        uint32_t encrypted_files = 0;
        for (uint32_t i = 0; i < count; ++i) {
            if (ents[i].is_dir) continue;
            REQUIRE(ents[i].is_encrypted == 1);
            ++encrypted_files;
        }
        REQUIRE(encrypted_files >= 1);
    }
    openrar_archive_list_free(e, p, ps);
    REQUIRE(log.dones.size() >= 2);
    for (size_t i = 1; i < log.dones.size(); ++i) REQUIRE(log.dones[i] >= log.dones[i - 1]);
    REQUIRE(log.dones.back() == log.totals.back());

    // Wrong password: RAR_ERR_BAD_PASSWORD, outputs untouched.
    count = 99;
    e = nullptr;
    p = nullptr;
    ps = 42;
    rc = openrar_archive_list_file_pw(hp.c_str(), "nope", &count, &e, &p, &ps, nullptr, nullptr,
                                      nullptr);
    REQUIRE(rc == RAR_ERR_BAD_PASSWORD);
    REQUIRE((count == 0 && e == nullptr && p == nullptr && ps == 0));

    // No password: the early RAR_ERR_ENCRYPTED signal (null and empty alike).
    rc = openrar_archive_list_file_pw(hp.c_str(), nullptr, &count, &e, &p, &ps, nullptr, nullptr,
                                      nullptr);
    REQUIRE((rc == RAR_ERR_ENCRYPTED && count == 0 && e == nullptr));
    rc = openrar_archive_list_file_pw(hp.c_str(), "", &count, &e, &p, &ps, nullptr, nullptr,
                                      nullptr);
    REQUIRE((rc == RAR_ERR_ENCRYPTED && count == 0 && e == nullptr));

    // -p archive (headers clear, mixed data): lists even without a password,
    // flagging the encrypted entries; the frozen list_file_ex still rejects
    // it for parity.
    rc = openrar_archive_list_file_pw(pp.c_str(), nullptr, &count, &e, &p, &ps, nullptr, nullptr,
                                      nullptr);
    REQUIRE((rc == RAR_OK && count >= 2));
    {
        const auto* ents = static_cast<const openrar_archive_entry_t*>(e);
        uint32_t encrypted = 0;
        for (uint32_t i = 0; i < count; ++i) {
            if (ents[i].is_dir) continue;
            encrypted += ents[i].is_encrypted ? 1u : 0u;
        }
        REQUIRE(encrypted >= 1);
    }
    openrar_archive_list_free(e, p, ps);
    rc = openrar_archive_list_file_ex(pp.c_str(), &count, &e, &p, &ps, nullptr, nullptr, nullptr);
    REQUIRE(rc == RAR_ERR_UNSUPPORTED_FEATURE);
    std::cout << "PASS test_list_file_pw\n";
}

static void test_open_ex() {
    std::vector<uint8_t> rar = make_two_entry_rar();

    // Progress over the open-time scan; the handle then lists normally.
    ExProgressLog log;
    uint32_t h = openrar_archive_open_ex(rar.data(), rar.size(), ex_progress_cb, nullptr, &log);
    REQUIRE(h != 0);
    REQUIRE(log.dones.size() >= 2);
    REQUIRE(log.dones.back() == log.totals.back());
    for (size_t i = 1; i < log.dones.size(); ++i) REQUIRE(log.dones[i] >= log.dones[i - 1]);
    uint32_t count = 0;
    void* e = nullptr;
    void* p = nullptr;
    size_t ps = 0;
    int rc = openrar_archive_handle_list(h, &count, &e, &p, &ps);
    REQUIRE((rc == 0 && count == 2));
    openrar_archive_list_free(e, p, ps);
    openrar_archive_close(h);

    // Null callbacks: equivalent to openrar_archive_open.
    uint32_t h0 = openrar_archive_open(rar.data(), rar.size());
    uint32_t h1 = openrar_archive_open_ex(rar.data(), rar.size(), nullptr, nullptr, nullptr);
    REQUIRE((h0 != 0 && h1 != 0));
    openrar_archive_close(h0);
    openrar_archive_close(h1);

    // Cancel on the second poll: handle is 0, error string explains.
    int polls = 0;
    h = openrar_archive_open_ex(rar.data(), rar.size(), nullptr, ex_cancel_after_two, &polls);
    REQUIRE((h == 0 && polls == 2));
    char msg[256] = {};
    openrar_archive_get_error(msg, sizeof(msg));
    REQUIRE(std::string(msg).find("aborted") != std::string::npos);
    std::cout << "PASS test_open_ex\n";
}

static void test_file_helpers() {
    // Create a temp source file and use create_from_paths
    auto temp_dir = std::filesystem::temp_directory_path() / "openrar_dll_test";
    std::error_code ec;
    std::filesystem::create_directories(temp_dir, ec);
    auto src_path = (temp_dir / "dll_test_src.txt").string();
    auto out_rar_path = (temp_dir / "dll_test_out.rar").string();
    const char* src = src_path.c_str();
    const char* arc_name = "archived.txt";
    const char* out_rar = out_rar_path.c_str();
    {
        FILE* f = std::fopen(src, "wb");
        REQUIRE(f);
        std::fwrite("file helper content", 1, 19, f);
        std::fclose(f);
    }
    const char* srcs[] = {src};
    const char* arcs[] = {arc_name};
    uint8_t* buf = nullptr;
    size_t blen = 0;
    int rc = openrar_archive_create_from_paths(srcs, arcs, 1, 3, 4, &buf, &blen);
    REQUIRE((rc == 0 && buf && blen > 0));
    openrar_free(buf);
    rc = openrar_archive_create_to_file(srcs, arcs, 1, 3, 4, out_rar);
    REQUIRE(rc == 0);
    uint32_t count = 0;
    void* e = nullptr;
    void* p = nullptr;
    size_t ps = 0;
    rc = openrar_archive_list_file(out_rar, &count, &e, &p, &ps);
    REQUIRE((rc == 0 && count == 1));
    openrar_archive_list_free(e, p, ps);
    uint8_t* out = nullptr;
    size_t olen = 0;
    rc = openrar_archive_extract_file(out_rar, 0, &out, &olen);
    REQUIRE((rc == 0 && olen == 19 && std::memcmp(out, "file helper content", 19) == 0));
    openrar_free(out);
    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "PASS test_file_helpers\n";
}

static void test_b4_empty_archive_extract_all() {
    uint8_t* rar = nullptr;
    size_t rar_len = 0;
    int rc = openrar_archive_create(nullptr, nullptr, nullptr, 0, 3, 4, &rar, &rar_len);
    REQUIRE(rc == 0);
    REQUIRE((rar && rar_len > 0));

    uint8_t* buf = reinterpret_cast<uint8_t*>(0x1234);
    size_t buf_sz = 1234;
    uint64_t* offs = reinterpret_cast<uint64_t*>(0x5678);
    uint32_t off_cnt = 5678;
    rc = openrar_archive_extract_all(rar, rar_len, &buf, &buf_sz, &offs, &off_cnt);
    REQUIRE(rc == 0);
    REQUIRE(buf == nullptr);
    REQUIRE(buf_sz == 0);
    REQUIRE(offs == nullptr);
    REQUIRE(off_cnt == 0);

    openrar_free(rar);
    std::cout << "PASS test_b4_empty_archive_extract_all\n";
}

static void test_b1_durable_write() {
    std::error_code ec;
    std::filesystem::path temp_dir =
        std::filesystem::temp_directory_path() / "openrar_test_b1_durable";
    std::filesystem::create_directories(temp_dir, ec);
    std::filesystem::path src = temp_dir / "input.txt";
    std::filesystem::path out_rar = temp_dir / "out.rar";
    std::string src_str = src.string();
    std::string out_rar_str = out_rar.string();

    {
        FILE* f = std::fopen(src_str.c_str(), "wb");
        REQUIRE(f);
        std::fwrite("durable test", 1, 12, f);
        std::fclose(f);
    }

    // Pre-existing unrelated files in the destination directory must be
    // untouched by the durable write (no pattern-swept cleanup, v1.24 M1).
    std::filesystem::path bystander = temp_dir / "bystander.txt";
    {
        FILE* f = std::fopen(bystander.string().c_str(), "wb");
        REQUIRE(f);
        std::fwrite("bystander", 1, 9, f);
        std::fclose(f);
    }

    const char* srcs[] = {src_str.c_str()};
    const char* arcs[] = {"input.txt"};
    int rc = openrar_archive_create_to_file(srcs, arcs, 1, 3, 4, out_rar_str.c_str());
    REQUIRE(rc == 0);
    REQUIRE(std::filesystem::exists(out_rar, ec));

    // Temp hygiene: no leftover temps and no journal files after the run —
    // the crypto-random temp naming (v1.24 M1) removed the old
    // ".openrar-tmp.<pid>.<seq>" collision-retry scheme, so the collision
    // half of this test is obsolete by construction (128-bit random names).
    for (const auto& e : std::filesystem::directory_iterator(temp_dir)) {
        const std::string name = e.path().filename().string();
        REQUIRE(name.find(".openrar-tmp.") == std::string::npos);
        REQUIRE(name.find(".openrar_journal_") == std::string::npos);
    }
    REQUIRE(std::filesystem::exists(bystander, ec));

    // Fail-fast test on non-collision error (target parent is an existing file, not directory)
    std::filesystem::path block_file = temp_dir / "block.txt";
    std::string block_file_str = block_file.string();
    {
        FILE* bf = std::fopen(block_file_str.c_str(), "wb");
        REQUIRE(bf);
        std::fwrite("block", 1, 5, bf);
        std::fclose(bf);
    }
    std::filesystem::path invalid_rar = block_file / "out.rar";
    std::string invalid_rar_str = invalid_rar.string();
    rc = openrar_archive_create_to_file(srcs, arcs, 1, 3, 4, invalid_rar_str.c_str());
    REQUIRE(rc != 0);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "PASS test_b1_durable_write\n";
}

static void test_archive_handle_set_limits() {
    // Invalid handle returns RAR_ERR_INVALID_ARG (-9)
    REQUIRE(openrar_archive_handle_set_limits(0, 10, 100, 10, 1000) == RAR_ERR_INVALID_ARG);
    REQUIRE(openrar_archive_handle_set_limits(999999, 10, 100, 10, 1000) == RAR_ERR_INVALID_ARG);

    const char* paths[] = {"small.txt", "large.txt"};
    const uint8_t data1[] = "12345";                // 5 bytes
    const uint8_t data2[] = "12345678901234567890"; // 20 bytes
    const uint8_t* datas[] = {data1, data2};
    size_t sizes[] = {sizeof(data1) - 1, sizeof(data2) - 1};
    const uint8_t* path_ptrs[] = {reinterpret_cast<const uint8_t*>(paths[0]),
                                  reinterpret_cast<const uint8_t*>(paths[1])};

    uint8_t* rar = nullptr;
    size_t rar_len = 0;
    int rc = openrar_archive_create(path_ptrs, datas, sizes, 2, 0, 4, &rar, &rar_len);
    REQUIRE((rc == 0 && rar && rar_len > 0));

    uint32_t h = openrar_archive_open(rar, rar_len);
    REQUIRE(h != 0);

    // Set max member bytes to 10. Member 0 (5 bytes) succeeds, member 1 (20 bytes) fails with RAR_ERR_LIMIT_EXCEEDED (-15).
    rc = openrar_archive_handle_set_limits(h, 10, 100, 10, 1000);
    REQUIRE(rc == 0);

    uint8_t* out0 = nullptr;
    size_t len0 = 0;
    rc = openrar_archive_handle_extract(h, 0, &out0, &len0);
    REQUIRE((rc == 0 && len0 == 5));
    openrar_free(out0);

    uint8_t* out1 = nullptr;
    size_t len1 = 0;
    rc = openrar_archive_handle_extract(h, 1, &out1, &len1);
    REQUIRE(rc == RAR_ERR_LIMIT_EXCEEDED);
    REQUIRE(out1 == nullptr);

    // Now raise limit to 50 bytes and retry member 1
    rc = openrar_archive_handle_set_limits(h, 50, 100, 10, 1000);
    REQUIRE(rc == 0);

    rc = openrar_archive_handle_extract(h, 1, &out1, &len1);
    REQUIRE((rc == 0 && len1 == 20));
    openrar_free(out1);

    openrar_archive_close(h);
    openrar_free(rar);
    std::cout << "PASS test_archive_handle_set_limits\n";
}

static void test_archive_create() {
    auto temp_dir = std::filesystem::temp_directory_path() / "openrar_dll_create_test";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);

    auto src1 = temp_dir / "file1.txt";
    auto src2 = temp_dir / "file2.txt";
    {
        FILE* f1 = std::fopen(src1.string().c_str(), "wb");
        REQUIRE(f1);
        std::fputs("first test file payload for openrar create API", f1);
        std::fclose(f1);

        FILE* f2 = std::fopen(src2.string().c_str(), "wb");
        REQUIRE(f2);
        std::fputs("second test file payload with different contents", f2);
        std::fclose(f2);
    }

    auto out_rar = temp_dir / "created.rar";
    std::string s1 = src1.string();
    std::string s2 = src2.string();
    const char* src_paths[] = {s1.c_str(), s2.c_str()};
    const char* arc_names[] = {"file1.txt", "sub/file2.txt"};

    // 1. Basic create with method 3 and default dictionary
    int rc = openrar_archive_create_file(out_rar.string().c_str(), src_paths, arc_names, 2, 3, 0);
    REQUIRE(rc == RAR_OK);
    REQUIRE(std::filesystem::exists(out_rar));
    REQUIRE(std::filesystem::file_size(out_rar) > 0);

    // Verify using open_file handle
    uint32_t h =
        openrar_archive_open_file(out_rar.string().c_str(), nullptr, nullptr, nullptr, nullptr);
    REQUIRE(h != 0);
    uint32_t count = 0;
    void* entries = nullptr;
    void* paths = nullptr;
    size_t paths_sz = 0;
    rc = openrar_archive_handle_list(h, &count, &entries, &paths, &paths_sz);
    REQUIRE(rc == RAR_OK);
    REQUIRE(count == 2);
    openrar_archive_list_free(entries, paths, paths_sz);

    // CRIT-07: Verify entry_owner with nullptr username/groupname doesn't crash
    openrar_entry_owner_t owner{};
    rc = openrar_archive_handle_entry_owner(h, 0, &owner, nullptr, nullptr);
    REQUIRE(rc == RAR_OK);

    // Test extracting member 0 to path
    auto ext1 = temp_dir / "extracted1.txt";
    rc = openrar_archive_handle_extract_to_path(h, 0, ext1.string().c_str(), nullptr, nullptr,
                                                nullptr);
    REQUIRE(rc == RAR_OK);
    REQUIRE(std::filesystem::exists(ext1));
    REQUIRE(std::filesystem::file_size(ext1) == std::filesystem::file_size(src1));

    openrar_archive_close(h);

    // 2. Test create_file_ex with password and solid mode
    auto out_pw_rar = temp_dir / "created_pw.rar";
    rc = openrar_archive_create_file_ex(out_pw_rar.string().c_str(), src_paths, arc_names, 2, 3,
                                        1024 * 1024, "secret123", /*encrypt_headers=*/0,
                                        /*solid=*/1, nullptr, nullptr, nullptr);
    REQUIRE(rc == RAR_OK);
    REQUIRE(std::filesystem::exists(out_pw_rar));

    // Verify encrypted archive requires password
    uint32_t h_pw = openrar_archive_open_file(out_pw_rar.string().c_str(), "secret123", nullptr,
                                              nullptr, nullptr);
    REQUIRE(h_pw != 0);
    rc = openrar_archive_handle_test(h_pw, 0, nullptr, nullptr, nullptr);
    REQUIRE(rc == RAR_OK);
    openrar_archive_close(h_pw);

    // 3. Test add_files_file appending to an existing archive
    const char* add_srcs[] = {s1.c_str()};
    const char* add_names[] = {"added.txt"};
    rc = openrar_archive_add_files_file(out_rar.string().c_str(), add_srcs, add_names, 1, 3, 2);
    REQUIRE(rc == RAR_OK);

    // 4. Test openrar_archive_create_file_opts with filter options
    auto out_opts_rar = temp_dir / "created_opts.rar";
    rc = openrar_archive_create_file_opts(out_opts_rar.string().c_str(), src_paths, arc_names, 2, 3,
                                          0, nullptr, 0, 0, OPENRAR_FILTER_FORCE_E8, nullptr,
                                          nullptr, nullptr);
    REQUIRE(rc == RAR_OK);
    REQUIRE(std::filesystem::exists(out_opts_rar));
    uint32_t h_opts = openrar_archive_open_file(out_opts_rar.string().c_str(), nullptr, nullptr,
                                                nullptr, nullptr);
    REQUIRE(h_opts != 0);
    rc = openrar_archive_handle_test(h_opts, 0, nullptr, nullptr, nullptr);
    REQUIRE(rc == RAR_OK);
    openrar_archive_close(h_opts);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "PASS test_archive_create\n";
}


static void test_stateless_limits() {
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_STATELESS_LIMITS) != 0);

    // 1. Block codec decompress limits
    const uint8_t raw[] = "012345678901234567890123456789"; // 30 bytes
    uint8_t* comp = nullptr;
    size_t comp_len = 0;
    int rc = openrar_compress2(raw, sizeof(raw) - 1, &comp, &comp_len, 3, 2 * 1024 * 1024);
    REQUIRE(rc == 1);
    REQUIRE(comp != nullptr);

    uint8_t* dec_out = nullptr;
    size_t dec_len = 0;
    // Limit = 10 bytes -> must fail with RAR_ERR_LIMIT_EXCEEDED (-15)
    rc = openrar_decompress_limits(comp, comp_len, &dec_out, &dec_len, 2 * 1024 * 1024, 10);
    REQUIRE(rc == RAR_ERR_LIMIT_EXCEEDED);
    REQUIRE(dec_out == nullptr);

    // Limit = 50 bytes -> must succeed with RAR_OK (0)
    rc = openrar_decompress_limits(comp, comp_len, &dec_out, &dec_len, 2 * 1024 * 1024, 50);
    REQUIRE(rc == RAR_OK);
    REQUIRE(dec_len == 30);
    REQUIRE(std::memcmp(dec_out, raw, 30) == 0);
    openrar_free(dec_out);

    // 2. Thread-local limit fallback
    rc = openrar_set_thread_limits(10, 100);
    REQUIRE(rc == RAR_OK);
    uint64_t tm = 0, tt = 0;
    rc = openrar_get_thread_limits(&tm, &tt);
    REQUIRE(rc == RAR_OK);
    REQUIRE(tm == 10);
    REQUIRE(tt == 100);

    // Calling with max_output_bytes = 0 should inherit thread limit 10
    dec_out = nullptr;
    dec_len = 0;
    rc = openrar_decompress_limits(comp, comp_len, &dec_out, &dec_len, 2 * 1024 * 1024, 0);
    REQUIRE(rc == RAR_ERR_LIMIT_EXCEEDED);
    REQUIRE(dec_out == nullptr);

    // Reset thread limits
    openrar_set_thread_limits(0, 0);
    openrar_free(comp);

    // 3. Buffer archive extraction limits
    const char* paths[] = {"small.txt", "large.txt"};
    const uint8_t data1[] = "12345";                // 5 bytes
    const uint8_t data2[] = "12345678901234567890"; // 20 bytes
    const uint8_t* datas[] = {data1, data2};
    size_t sizes[] = {sizeof(data1) - 1, sizeof(data2) - 1};
    const uint8_t* path_ptrs[] = {reinterpret_cast<const uint8_t*>(paths[0]),
                                  reinterpret_cast<const uint8_t*>(paths[1])};

    uint8_t* rar = nullptr;
    size_t rar_len = 0;
    rc = openrar_archive_create(path_ptrs, datas, sizes, 2, 0, 4, &rar, &rar_len);
    REQUIRE(rc == 0);
    REQUIRE(rar != nullptr);

    // Single entry extraction: small.txt (5B) with limit 10 succeeds
    uint8_t* out = nullptr;
    size_t len = 0;
    rc = openrar_archive_extract_limits(rar, rar_len, 0, &out, &len, 10);
    REQUIRE(rc == RAR_OK);
    REQUIRE(len == 5);
    openrar_free(out);

    // Single entry extraction: large.txt (20B) with limit 10 fails
    out = nullptr;
    len = 0;
    rc = openrar_archive_extract_limits(rar, rar_len, 1, &out, &len, 10);
    REQUIRE(rc == RAR_ERR_LIMIT_EXCEEDED);
    REQUIRE(out == nullptr);

    // Single entry extraction: large.txt (20B) with limit 50 succeeds
    rc = openrar_archive_extract_limits(rar, rar_len, 1, &out, &len, 50);
    REQUIRE(rc == RAR_OK);
    REQUIRE(len == 20);
    openrar_free(out);

    // 4. Extract all limits: total limit 15 fails (5 + 20 = 25 > 15)
    uint8_t* all_buf = nullptr;
    size_t all_size = 0;
    uint64_t* offs = nullptr;
    uint32_t offs_count = 0;
    rc = openrar_archive_extract_all_limits(rar, rar_len, &all_buf, &all_size, &offs, &offs_count,
                                            100, 15);
    REQUIRE(rc == RAR_ERR_LIMIT_EXCEEDED);
    REQUIRE(all_buf == nullptr);

    // Extract all with total limit 50 succeeds
    rc = openrar_archive_extract_all_limits(rar, rar_len, &all_buf, &all_size, &offs, &offs_count,
                                            100, 50);
    REQUIRE(rc == RAR_OK);
    REQUIRE(all_size == 25);
    REQUIRE(offs_count == 2);
    openrar_free(all_buf);
    openrar_free(offs);

    // 5. File-based bounded extraction and atomic rollback to path
    auto temp_dir = std::filesystem::temp_directory_path() / "openrar_stateless_limits_test";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);

    auto arc_file = temp_dir / "test.rar";
    {
        FILE* fp = std::fopen(arc_file.string().c_str(), "wb");
        REQUIRE(fp);
        std::fwrite(rar, 1, rar_len, fp);
        std::fclose(fp);
    }

    // openrar_archive_extract_file_limits
    out = nullptr;
    len = 0;
    rc = openrar_archive_extract_file_limits(arc_file.string().c_str(), 1, &out, &len, 10);
    REQUIRE(rc == RAR_ERR_LIMIT_EXCEEDED);
    REQUIRE(out == nullptr);

    rc = openrar_archive_extract_file_limits(arc_file.string().c_str(), 1, &out, &len, 50);
    REQUIRE(rc == RAR_OK);
    REQUIRE(len == 20);
    openrar_free(out);

    // openrar_archive_extract_file_to_path_limits: limit breach must abort and unlink
    auto dest_fail = temp_dir / "should_not_exist.txt";
    rc = openrar_archive_extract_file_to_path_limits(arc_file.string().c_str(), 1,
                                                     dest_fail.string().c_str(), 10);
    REQUIRE(rc == RAR_ERR_LIMIT_EXCEEDED);
    REQUIRE(!std::filesystem::exists(dest_fail));

    // openrar_archive_extract_file_to_path_limits: permitted size writes atomically
    auto dest_ok = temp_dir / "extracted.txt";
    rc = openrar_archive_extract_file_to_path_limits(arc_file.string().c_str(), 1,
                                                     dest_ok.string().c_str(), 50);
    REQUIRE(rc == RAR_OK);
    REQUIRE(std::filesystem::exists(dest_ok));
    REQUIRE(std::filesystem::file_size(dest_ok) == 20);

    std::filesystem::remove_all(temp_dir, ec);
    openrar_free(rar);
    std::cout << "PASS test_stateless_limits\n";
}

static void test_create_file_opts2_budget_and_progress() {
    REQUIRE((openrar_abi_features() & OPENRAR_ABI_FEATURE_CREATE_BUDGET) != 0);

    auto temp_dir = std::filesystem::temp_directory_path() / "openrar_dll_opts2_test";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);

    // Deterministic pseudo-random buffer helper
    auto write_pattern_file = [](const std::filesystem::path& p, size_t sz, uint32_t seed) {
        FILE* f = std::fopen(p.string().c_str(), "wb");
        REQUIRE(f != nullptr);
        std::vector<uint8_t> buf(65536);
        uint32_t x = seed;
        size_t rem = sz;
        while (rem > 0) {
            size_t take = std::min(rem, buf.size());
            for (size_t i = 0; i < take; ++i) {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                buf[i] = static_cast<uint8_t>(x & 0xFF);
            }
            REQUIRE(std::fwrite(buf.data(), 1, take, f) == take);
            rem -= take;
        }
        std::fclose(f);
    };

    struct ProgState {
        uint64_t calls{0};
        uint64_t last_done{0};
        uint64_t last_total{0};
        bool monotonic{true};
        bool saw_intermediate{false};
        bool total_consistent{true};
    };
    auto prog_cb = [](void* user, uint64_t done, uint64_t total) {
        auto* s = static_cast<ProgState*>(user);
        if (s->calls > 0 && done < s->last_done) s->monotonic = false;
        if (s->calls > 0 && total != s->last_total) s->total_consistent = false;
        if (done > total) s->monotonic = false;
        if (done > 0 && done < total) s->saw_intermediate = true;
        s->last_done = done;
        s->last_total = total;
        ++s->calls;
    };

    // 1. Single 20 MiB file (> SPOOL_MEMORY_THRESHOLD): verify mid-file byte progress
    constexpr size_t BIG_SIZE = 20u * 1024u * 1024u;
    auto big_src = temp_dir / "big.bin";
    write_pattern_file(big_src, BIG_SIZE, 0x12345678u);

    auto big_arc = temp_dir / "big.rar";
    std::string big_src_s = big_src.string();
    const char* single_srcs[] = {big_src_s.c_str()};
    const char* single_names[] = {"big.bin"};

    ProgState big_prog;
    int rc = openrar_archive_create_file_opts2(
        big_arc.string().c_str(), single_srcs, single_names, 1, /*method=*/3, /*dict_size=*/0,
        /*password=*/nullptr, /*encrypt_headers=*/0, /*solid=*/0, OPENRAR_FILTER_DEFAULT,
        /*threads=*/2, /*memory_budget=*/32ULL * 1024ULL * 1024ULL, prog_cb, nullptr, &big_prog);
    REQUIRE(rc == RAR_OK);
    REQUIRE(big_prog.monotonic);
    REQUIRE(big_prog.total_consistent);
    REQUIRE(big_prog.calls >= 4);
    REQUIRE(big_prog.saw_intermediate);
    REQUIRE(big_prog.last_total == BIG_SIZE);
    REQUIRE(big_prog.last_done == BIG_SIZE);

    uint32_t h_big =
        openrar_archive_open_file(big_arc.string().c_str(), nullptr, nullptr, nullptr, nullptr);
    REQUIRE(h_big != 0);
    REQUIRE(openrar_archive_handle_test(h_big, 0, nullptr, nullptr, nullptr) == RAR_OK);
    openrar_archive_close(h_big);

    // 2. Multi-file batch under tight 16 MiB budget: plain, solid, encrypted, -hp solid -m5, store
    auto sub_dir = temp_dir / "empty_dir";
    std::filesystem::create_directories(sub_dir, ec);
    auto empty_file = temp_dir / "empty.bin";
    write_pattern_file(empty_file, 0, 1u);

    std::vector<std::string> batch_src_s;
    std::vector<std::string> batch_name_s;
    uint64_t expected_total = 0;
    constexpr size_t PART_SIZE = 3u * 1024u * 1024u;
    for (int i = 0; i < 4; ++i) {
        auto p = temp_dir / ("part_" + std::to_string(i) + ".bin");
        write_pattern_file(p, PART_SIZE, static_cast<uint32_t>(100 + i));
        batch_src_s.push_back(p.string());
        batch_name_s.push_back("part_" + std::to_string(i) + ".bin");
        expected_total += PART_SIZE;
    }
    batch_src_s.push_back(sub_dir.string());
    batch_name_s.push_back("empty_dir");
    batch_src_s.push_back(empty_file.string());
    batch_name_s.push_back("empty.bin");

    std::vector<const char*> batch_srcs;
    std::vector<const char*> batch_names;
    for (size_t i = 0; i < batch_src_s.size(); ++i) {
        batch_srcs.push_back(batch_src_s[i].c_str());
        batch_names.push_back(batch_name_s[i].c_str());
    }

    struct CaseCfg {
        const char* fname;
        int method;
        const char* pw;
        int hp;
        int solid;
        uint32_t threads;
        uint64_t budget;
    };
    const CaseCfg cfgs[] = {
        {"batch_m0.rar", 0, nullptr, 0, 0, 4, 16ULL * 1024ULL * 1024ULL},
        {"batch_m3.rar", 3, nullptr, 0, 0, 4, 16ULL * 1024ULL * 1024ULL},
        {"batch_m3_solid.rar", 3, nullptr, 0, 1, 4, 16ULL * 1024ULL * 1024ULL},
        {"batch_m3_pw.rar", 3, "pw123", 0, 0, 2, 16ULL * 1024ULL * 1024ULL},
        {"batch_m5_hp_solid.rar", 5, "pw123", 1, 1, 2, 16ULL * 1024ULL * 1024ULL},
    };
    for (const auto& c : cfgs) {
        auto arc_p = temp_dir / c.fname;
        ProgState ps;
        rc = openrar_archive_create_file_opts2(
            arc_p.string().c_str(), batch_srcs.data(), batch_names.data(),
            static_cast<uint32_t>(batch_srcs.size()), c.method, /*dict_size=*/0, c.pw, c.hp,
            c.solid, OPENRAR_FILTER_DEFAULT, c.threads, c.budget, prog_cb, nullptr, &ps);
        REQUIRE(rc == RAR_OK);
        REQUIRE(ps.monotonic);
        REQUIRE(ps.total_consistent);
        REQUIRE(ps.calls >= 2);
        REQUIRE(ps.last_total == expected_total);
        REQUIRE(ps.last_done == expected_total);

        uint32_t h =
            openrar_archive_open_file(arc_p.string().c_str(), c.pw, nullptr, nullptr, nullptr);
        REQUIRE(h != 0);
        uint32_t cnt = 0;
        void* ents = nullptr;
        void* paths = nullptr;
        size_t paths_sz = 0;
        REQUIRE(openrar_archive_handle_list(h, &cnt, &ents, &paths, &paths_sz) == RAR_OK);
        REQUIRE(cnt == batch_srcs.size());
        openrar_archive_list_free(ents, paths, paths_sz);
        for (uint32_t i = 0; i < cnt; ++i) {
            REQUIRE(openrar_archive_handle_test(h, i, nullptr, nullptr, nullptr) == RAR_OK);
        }
        openrar_archive_close(h);
    }

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "PASS test_create_file_opts2_budget_and_progress\n";
}

static void test_create_file_opts2_cancel() {
    auto temp_dir = std::filesystem::temp_directory_path() / "openrar_dll_opts2_cancel_test";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);

    auto write_file = [](const std::filesystem::path& p, size_t sz, uint32_t seed) {
        FILE* f = std::fopen(p.string().c_str(), "wb");
        REQUIRE(f != nullptr);
        std::vector<uint8_t> buf(65536);
        uint32_t x = seed;
        size_t rem = sz;
        while (rem > 0) {
            size_t take = std::min(rem, buf.size());
            for (size_t i = 0; i < take; ++i) {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                buf[i] = static_cast<uint8_t>(x & 0xFF);
            }
            REQUIRE(std::fwrite(buf.data(), 1, take, f) == take);
            rem -= take;
        }
        std::fclose(f);
    };

    auto count_temp_files = [&](const std::filesystem::path& dir) -> size_t {
        size_t n = 0;
        for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
            const std::string name = entry.path().filename().string();
            if (name.find("app_tmp") != std::string::npos ||
                name.find("spool_tmp") != std::string::npos) {
                ++n;
            }
        }
        return n;
    };

    struct CancelCtx {
        uint64_t trip_at_bytes{0};
        std::atomic<bool> tripped{false};
        uint64_t last_done{0};
    };
    auto prog_cb = [](void* user, uint64_t done, uint64_t) {
        auto* ctx = static_cast<CancelCtx*>(user);
        ctx->last_done = done;
        if (done >= ctx->trip_at_bytes) {
            ctx->tripped.store(true, std::memory_order_relaxed);
        }
    };
    auto cancel_cb = [](void* user) -> int {
        auto* ctx = static_cast<CancelCtx*>(user);
        return ctx->tripped.load(std::memory_order_relaxed) ? 1 : 0;
    };

    // 1. Mid-file cancel on a 24 MiB single file across direct-stream (-m3), deferred-CRC (-m0),
    //    and encrypted spool (-m3 -p); verify sentinel arc_path is untouched and no temps leak.
    constexpr size_t SINGLE_SZ = 24u * 1024u * 1024u;
    auto big_src = temp_dir / "cancel_big.bin";
    write_file(big_src, SINGLE_SZ, 0xCAFEBABEu);
    std::string big_src_s = big_src.string();
    const char* single_srcs[] = {big_src_s.c_str()};
    const char* single_names[] = {"cancel_big.bin"};

    // Create a valid pre-existing archive at sentinel_arc so write_batch_add_ex
    // enters the streaming write path, then confirm abort leaves it untouched.
    auto sentinel_src = temp_dir / "sentinel_src.txt";
    {
        FILE* f = std::fopen(sentinel_src.string().c_str(), "wb");
        REQUIRE(f != nullptr);
        const char msg[] = "EXISTING_ARCHIVE_SENTINEL";
        REQUIRE(std::fwrite(msg, 1, sizeof(msg) - 1, f) == sizeof(msg) - 1);
        std::fclose(f);
    }
    auto sentinel_arc = temp_dir / "sentinel.rar";
    std::string sentinel_src_s = sentinel_src.string();
    const char* sent_srcs[] = {sentinel_src_s.c_str()};
    const char* sent_names[] = {"sentinel.txt"};
    REQUIRE(openrar_archive_create_file(sentinel_arc.string().c_str(), sent_srcs, sent_names, 1, 0,
                                        0) == RAR_OK);
    const auto sentinel_orig_size = std::filesystem::file_size(sentinel_arc);
    std::vector<uint8_t> sentinel_orig_bytes(static_cast<size_t>(sentinel_orig_size));
    {
        FILE* f = std::fopen(sentinel_arc.string().c_str(), "rb");
        REQUIRE(f != nullptr);
        REQUIRE(std::fread(sentinel_orig_bytes.data(), 1, sentinel_orig_bytes.size(), f) ==
                sentinel_orig_bytes.size());
        std::fclose(f);
    }

    struct SingleCancelCase {
        int method;
        const char* pw;
    };
    const SingleCancelCase single_cases[] = {
        {3, nullptr},
        {0, nullptr},
        {3, "secret"},
    };
    for (const auto& sc : single_cases) {
        CancelCtx ctx;
        ctx.trip_at_bytes = 2ULL * 1024ULL * 1024ULL;
        int rc = openrar_archive_create_file_opts2(
            sentinel_arc.string().c_str(), single_srcs, single_names, 1, sc.method, 0, sc.pw, 0, 0,
            OPENRAR_FILTER_DEFAULT, /*threads=*/2, /*memory_budget=*/32ULL * 1024ULL * 1024ULL,
            prog_cb, cancel_cb, &ctx);
        REQUIRE(rc == RAR_ERR_ABORTED);
        REQUIRE(ctx.tripped.load());
        REQUIRE(ctx.last_done < SINGLE_SZ);
        REQUIRE(std::filesystem::file_size(sentinel_arc) == sentinel_orig_size);
        std::vector<uint8_t> after_bytes(static_cast<size_t>(sentinel_orig_size));
        FILE* f = std::fopen(sentinel_arc.string().c_str(), "rb");
        REQUIRE(f != nullptr);
        REQUIRE(std::fread(after_bytes.data(), 1, after_bytes.size(), f) == after_bytes.size());
        std::fclose(f);
        REQUIRE(after_bytes == sentinel_orig_bytes);
        REQUIRE(count_temp_files(temp_dir) == 0);
    }

    // 2. Mid-batch cancel on a multi-file batch (non-solid MT and solid ST)
    std::vector<std::string> batch_src_s;
    std::vector<std::string> batch_name_s;
    constexpr size_t PART_SZ = 4u * 1024u * 1024u;
    for (int i = 0; i < 6; ++i) {
        auto p = temp_dir / ("cpart_" + std::to_string(i) + ".bin");
        write_file(p, PART_SZ, static_cast<uint32_t>(500 + i));
        batch_src_s.push_back(p.string());
        batch_name_s.push_back("cpart_" + std::to_string(i) + ".bin");
    }
    std::vector<const char*> batch_srcs;
    std::vector<const char*> batch_names;
    for (size_t i = 0; i < batch_src_s.size(); ++i) {
        batch_srcs.push_back(batch_src_s[i].c_str());
        batch_names.push_back(batch_name_s[i].c_str());
    }

    for (int solid : {0, 1}) {
        auto fresh_arc = temp_dir / (solid ? "aborted_solid.rar" : "aborted_plain.rar");
        CancelCtx ctx;
        ctx.trip_at_bytes = PART_SZ;
        int rc = openrar_archive_create_file_opts2(
            fresh_arc.string().c_str(), batch_srcs.data(), batch_names.data(),
            static_cast<uint32_t>(batch_srcs.size()), /*method=*/3, 0, nullptr, 0, solid,
            OPENRAR_FILTER_DEFAULT, /*threads=*/2, /*memory_budget=*/32ULL * 1024ULL * 1024ULL,
            prog_cb, cancel_cb, &ctx);
        REQUIRE(rc == RAR_ERR_ABORTED);
        REQUIRE(!std::filesystem::exists(fresh_arc));
        REQUIRE(count_temp_files(temp_dir) == 0);
    }

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "PASS test_create_file_opts2_cancel\n";
}

static const openrar::test::Case k_cases[] = {
    {"test_version", test_version, false},
    {"test_block_codec_roundtrip", test_block_codec_roundtrip, false},
    {"test_alloc_free_alias", test_alloc_free_alias, false},
    {"test_buffer_archive_create_list_extract", test_buffer_archive_create_list_extract, false},
    {"test_error_path", test_error_path, false},
    {"test_stream_encoder", test_stream_encoder, false},
    {"test_stream_cancel", test_stream_cancel, false},
    {"test_stream_cancel_reentrant", test_stream_cancel_reentrant, false},
    {"test_stream_progress", test_stream_progress, false},
    {"test_abi_features", test_abi_features, false},
    {"test_list_file_ex_progress", test_list_file_ex_progress, false},
    {"test_list_ex_buffer", test_list_ex_buffer, false},
    {"test_list_file_ex_cancel", test_list_file_ex_cancel, false},
    {"test_list_file_ex_encrypted", test_list_file_ex_encrypted, false},
    {"test_list_file_pw", test_list_file_pw, false},
    {"test_open_ex", test_open_ex, false},
    {"test_file_helpers", test_file_helpers, false},
    {"test_b4_empty_archive_extract_all", test_b4_empty_archive_extract_all, false},
    {"test_b1_durable_write", test_b1_durable_write, false},
    {"test_archive_handle_set_limits", test_archive_handle_set_limits, false},
    {"test_archive_repair", test_archive_repair, false},
    {"test_archive_recovery_volumes", test_archive_recovery_volumes, false},
    {"test_archive_create", test_archive_create, false},
    {"test_stateless_limits", test_stateless_limits, false},
    {"test_create_file_opts2_budget_and_progress", test_create_file_opts2_budget_and_progress,
     false},
    {"test_create_file_opts2_cancel", test_create_file_opts2_cancel, false}};

int main(int argc, char* argv[]) {
    openrar::test::route_crt_asserts_to_stderr();
    int rc =
        openrar::test::openrar_test_main(k_cases, sizeof(k_cases) / sizeof(k_cases[0]), argc, argv);
    if (rc == 0 && !openrar::test::last_run_was_filtered()) std::cout << "ALL DLL TESTS PASSED\n";
    return rc;
}
