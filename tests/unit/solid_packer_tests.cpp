// M2b (v1.26 plan §1): encoder-side solid-window session. Pins that
// SolidPacker (a) round-trips byte-identically through the carried-window
// decoder and (b) actually REALIZES cross-file compression — the write side
// mirroring the reader's solid carry (until v1.26 the encoder started every
// file from an empty window, making solid archives header-solid only).

#include "../../src/compress/solid_packer.hpp"
#include "../../src/compress/compressor50.hpp"
#include "../../src/compress/decompressor50.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include <doctest.h>
#include "../support/test_runner.hpp"

#ifdef _MSC_VER
#include <crtdbg.h>
#endif

using namespace openrar;

namespace {

std::vector<core::byte> make_noise(size_t n, unsigned seed) {
    std::vector<core::byte> v(n);
    core::uint32 x = seed * 2654435761u + 1u;
    for (size_t i = 0; i < n; ++i) {
        x = x * 1103515245u + 12345u;
        v[i] = static_cast<core::byte>((x >> 16) & 0xFF);
    }
    return v;
}

// Deterministic LZ-friendly corpus: a shared "base" half plus per-file noise
// halves. With the window carried, the shared halves of files 2..N compress
// against file 1's copy; without carry they cannot.
std::vector<core::byte> make_member(size_t n, unsigned seed,
                                    const std::vector<core::byte>& shared) {
    std::vector<core::byte> v = make_noise(n / 2, seed);
    v.insert(v.end(), shared.begin(), shared.end());
    v.resize(n);
    return v;
}

} // namespace

static void run_suite_body() {
#ifdef _MSC_VER
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _CALL_REPORTFAULT);
#endif

    const size_t member_size = 512 * 1024;
    const std::vector<core::byte> shared = make_noise(member_size / 2, 7);
    std::vector<std::vector<core::byte>> members;
    for (unsigned s : {11u, 12u, 13u, 14u}) {
        members.push_back(make_member(member_size, s, shared));
    }

    // Pack a 4-file run: head, member, FILECOPY-gap stand-in (chain head
    // again), member. The gap exercises the chain-break reset path.
    compress::SolidPacker packer(3, 1 << 20); // -m3, 1 MiB window
    std::vector<std::vector<core::byte>> packed(4);
    REQUIRE(packer.pack_begin(false)); // run head: fresh window
    REQUIRE(packer.pack_feed(members[0].data(), members[0].size()));
    REQUIRE(packer.pack_end(&packed[0]));
    REQUIRE(packer.pack_begin(true)); // chain member: carry
    REQUIRE(packer.pack_feed(members[1].data(), members[1].size()));
    REQUIRE(packer.pack_end(&packed[1]));
    REQUIRE(packer.pack_begin(false)); // chain break: reset window
    REQUIRE(packer.pack_feed(members[2].data(), members[2].size()));
    REQUIRE(packer.pack_end(&packed[2]));
    REQUIRE(packer.pack_begin(true)); // carry again
    REQUIRE(packer.pack_feed(members[3].data(), members[3].size()));
    REQUIRE(packer.pack_end(&packed[3]));
    REQUIRE(packer.has_state());

    const auto total_packed = [](const std::vector<std::vector<core::byte>>& v) {
        size_t t = 0;
        for (const auto& p : v) t += p.size();
        return t;
    };
    // (b) Cross-file compression actually materialized: each carried member
    // matches its predecessor's copy of the shared half down to ~nothing and
    // keeps only its incompressible noise half (plus stream overhead), while
    // the head and the post-break entry have no carried source and stay near
    // the raw size.
    REQUIRE(packed[1].size() < member_size / 2 + 8192);
    REQUIRE(packed[3].size() < member_size / 2 + 8192);
    REQUIRE(packed[0].size() > member_size - 8192);
    REQUIRE(packed[2].size() > member_size - 8192);
    std::cout << "[PASS] carried members realize cross-file compression (" << total_packed(packed)
              << " packed vs " << 4 * member_size << " raw)\n";

    // (a) Round-trip: decode with the carried-window decoder in the same
    // chain structure (head resets, members continue) and require identity.
    compress::Decompressor50 dec(1 << 20);
    for (size_t i = 0; i < 4; ++i) {
        const bool solid_member = (i == 1 || i == 3);
        std::vector<core::byte> out;
        out.resize(member_size);
        size_t written = 0;
        bool finished = false;
        auto sink = [&](const core::byte* data, size_t n) -> bool {
            if (written + n > out.size()) return false;
            std::memcpy(out.data() + written, data, n);
            written += n;
            return true;
        };
        REQUIRE(dec.decompress(packed[i].data(), packed[i].size(), member_size, solid_member, sink,
                               &written, &finished));
        REQUIRE(written == member_size);
        REQUIRE(out == members[i]);
    }
    if (!openrar::test::last_run_was_filtered())
        std::cout << "[PASS] carried-window decode reproduces every byte\n";

    // v1.36.x regression: the E8/E8E9/ARM transform base resets PER MEMBER
    // even on solid chains. The decoder used to seed the transform base
    // with the accumulated solid position, corrupting every non-first
    // member whose stream carries filter tokens (CRC-rejected end to end).
    // Member 1 primes the carried window (no filter); members 2..3 are
    // PE-like so compress_buffer emits E8-filtered streams whose filter
    // tokens hold member-local offsets — the decoder must apply them with
    // the per-member base.
    {
        const size_t prime_size = 256 * 1024;
        const size_t exe_size = 256 * 1024;
        auto pe_like = [](size_t n, unsigned seed) {
            std::vector<core::byte> v = make_noise(n, seed);
            v[0] = 'M';
            v[1] = 'Z';
            v[0x3C] = 0x80;
            v[0x3C + 1] = 0;
            v[0x3C + 2] = 0;
            v[0x3C + 3] = 0;
            v[0x80] = 'P';
            v[0x81] = 'E';
            v[0x82] = 0;
            v[0x83] = 0;
            v[0x84] = 0x64; // machine 0x8664 (x64) — E8/E8E9 class
            v[0x85] = 0x86;
            // Dense call pattern so the pretransform has real work.
            for (size_t i = 0x100; i + 5 <= n; i += 24) {
                v[i] = 0xE8;
                v[i + 1] = static_cast<core::byte>((i * 13) & 0xFF);
                v[i + 2] = static_cast<core::byte>((i >> 8) & 0xFF);
                v[i + 3] = 0x01;
                v[i + 4] = 0x00;
            }
            return v;
        };
        const std::vector<core::byte> member1 = make_noise(prime_size, 21);
        const std::vector<core::byte> member2 = pe_like(exe_size, 22);
        const std::vector<core::byte> member3 = pe_like(exe_size, 23);

        std::vector<core::byte> packed1, packed2, packed3;
        REQUIRE(compress::Compressor50::compress_buffer(member1.data(), member1.size(), packed1, 3,
                                                        1 << 20));
        REQUIRE(compress::Compressor50::compress_buffer(member2.data(), member2.size(), packed2, 3,
                                                        1 << 20));
        REQUIRE(compress::Compressor50::compress_buffer(member3.data(), member3.size(), packed3, 3,
                                                        1 << 20));

        compress::Decompressor50 sdec(1 << 20);
        const std::vector<core::byte>* plain[] = {&member1, &member2, &member3};
        const std::vector<core::byte>* pk[] = {&packed1, &packed2, &packed3};
        const size_t szs[] = {prime_size, exe_size, exe_size};
        for (size_t i = 0; i < 3; ++i) {
            std::vector<core::byte> out(szs[i]);
            size_t written = 0;
            bool finished = false;
            auto sink = [&](const core::byte* data, size_t n) -> bool {
                if (written + n > out.size()) return false;
                std::memcpy(out.data() + written, data, n);
                written += n;
                return true;
            };
            // Member 1 is the chain head; 2..3 ride the carried window.
            REQUIRE(sdec.decompress(pk[i]->data(), pk[i]->size(), szs[i], i > 0, sink, &written,
                                    &finished));
            REQUIRE(written == szs[i]);
            REQUIRE(out == *plain[i]);
        }
        if (!openrar::test::last_run_was_filtered())
            std::cout << "[PASS] solid-chain E8 transform base resets per member\n";
    }

    // A fresh session's pack_begin(true) has nothing to carry and silently
    // packs fresh — the append-onto-existing-chain case (chain membership
    // without window state is always carry-neutral and safe).
    {
        compress::SolidPacker fresh(3, 1 << 20);
        std::vector<core::byte> out;
        REQUIRE(fresh.pack_begin(true));
        REQUIRE(fresh.pack_feed(members[0].data(), members[0].size()));
        REQUIRE(fresh.pack_end(&out));
        REQUIRE(out.size() > member_size - 8192); // head-like: nothing matched
    }

    // v1.31 M2: the binary-tree finder under the solid carry — m5 packs a
    // two-member chain through the tree (the child arrays ride the KEEP set
    // across pack_begin(true) exactly like head_/prev_); cross-file
    // compression must still materialize and every byte must roundtrip.
    {
        const size_t m5_size = 256 * 1024;
        const std::vector<core::byte> shared5 = make_noise(m5_size / 2, 21);
        std::vector<core::byte> a = make_noise(m5_size / 2, 31);
        a.insert(a.end(), shared5.begin(), shared5.end());
        std::vector<core::byte> b = make_noise(m5_size / 2, 32);
        b.insert(b.end(), shared5.begin(), shared5.end());

        compress::SolidPacker packer5(5, 1 << 19);
        std::vector<core::byte> pa, pb;
        REQUIRE(packer5.pack_begin(false));
        REQUIRE(packer5.pack_feed(a.data(), a.size()));
        REQUIRE(packer5.pack_end(&pa));
        REQUIRE(packer5.pack_begin(true));
        REQUIRE(packer5.pack_feed(b.data(), b.size()));
        REQUIRE(packer5.pack_end(&pb));
        // carried member realizes cross-file compression through the tree
        REQUIRE(pb.size() < m5_size / 2 + 8192);

        compress::Decompressor50 dec5(1 << 19);
        for (int which = 0; which < 2; ++which) {
            const auto& src = which == 0 ? a : b;
            const auto& pk = which == 0 ? pa : pb;
            std::vector<core::byte> out(m5_size);
            size_t written = 0;
            bool finished = false;
            auto sink = [&](const core::byte* data, size_t n) -> bool {
                if (written + n > out.size()) return false;
                std::memcpy(out.data() + written, data, n);
                written += n;
                return true;
            };
            REQUIRE(dec5.decompress(pk.data(), pk.size(), m5_size, which == 1, sink, &written,
                                    &finished));
            REQUIRE(written == m5_size);
            REQUIRE(out == src);
        }
    }

    if (!openrar::test::last_run_was_filtered()) std::cout << "All solid_packer_tests passed.\n";
    return;
}

namespace {

struct BitBuf {
    std::vector<core::byte> bytes;
    int bits_in_last{0};

    void put(core::uint32 val, int nbits) {
        for (int i = nbits - 1; i >= 0; --i) {
            if (bits_in_last == 0) {
                bytes.push_back(static_cast<core::byte>(0));
            }
            const core::uint32 bit = (val >> i) & 1u;
            bytes.back() = static_cast<core::byte>(bytes.back() | (bit << (7 - bits_in_last)));
            bits_in_last = (bits_in_last + 1) & 7;
        }
    }
};

std::vector<core::byte> wrap_rar5_block(const std::vector<core::byte>& payload, int last_bit_size,
                                        bool table_present, bool last_block) {
    const core::uint32 bsz = static_cast<core::uint32>(payload.size());
    const core::uint32 byte_cnt = bsz < 0x100 ? 1u : (bsz < 0x10000 ? 2u : 3u);
    core::uint32 flags = static_cast<core::uint32>((last_bit_size - 1) & 7);
    flags |= (byte_cnt - 1u) << 3;
    if (last_block) flags |= 0x40u;
    if (table_present) flags |= 0x80u;
    const core::uint32 chk = (0x5Au ^ flags ^ bsz ^ (bsz >> 8) ^ (bsz >> 16)) & 0xFFu;
    std::vector<core::byte> out;
    out.push_back(static_cast<core::byte>(flags));
    out.push_back(static_cast<core::byte>(chk));
    for (core::uint32 i = 0; i < byte_cnt; ++i) {
        out.push_back(static_cast<core::byte>((bsz >> (i * 8)) & 0xFFu));
    }
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

// Build a table-only block defining a complete 2-symbol LD table for literals
// sym0 and sym1 (code 0 and code 1), with all other 428 entries set to 0.
std::vector<core::byte> make_two_literal_table_block(unsigned sym0, unsigned sym1) {
    REQUIRE(sym1 == sym0 + 1);
    REQUIRE(sym0 >= 11);
    REQUIRE(sym0 <= 138);
    BitBuf bw;
    // BD bit-lengths: sym 0 = 2, sym 1 = 2, sym 2..18 = 0 (runs: 15,7 = 9 zeros;
    // 15,6 = 8 zeros -> 9 + 8 = 17 zeros), sym 19 = 1.
    // Canonical codes: sym 19 -> 0, sym 0 -> 10, sym 1 -> 11.
    bw.put(2, 4);
    bw.put(2, 4);
    bw.put(15, 4);
    bw.put(7, 4); // 9 zeros (entries 2..10)
    bw.put(15, 4);
    bw.put(6, 4); // 8 zeros (entries 11..18)
    bw.put(1, 4); // entry 19 = 1
    // Leading zeros before sym0 via BD symbol 19 (run of 11 + a zeros).
    bw.put(0, 1);
    bw.put(sym0 - 11, 7);
    // sym0 and sym1 get bit-length 1 (BD symbol 1 -> 11).
    bw.put(0b11, 2);
    bw.put(0b11, 2);
    // Trailing zeros to fill TABLE_SIZE (430).
    unsigned rem = 430 - (sym1 + 1);
    while (rem > 0) {
        const unsigned chunk = rem > 138 ? 138 : rem;
        REQUIRE(chunk >= 11);
        bw.put(0, 1);
        bw.put(chunk - 11, 7);
        rem -= chunk;
    }
    const int bit_sz = bw.bits_in_last == 0 ? 8 : bw.bits_in_last;
    return wrap_rar5_block(bw.bytes, bit_sz, /*table_present=*/true, /*last_block=*/true);
}

void test_solid_empty_member_tables() {
    const std::vector<core::byte> tbl_ab = make_two_literal_table_block('A', 'B');
    const std::vector<core::byte> tbl_cd = make_two_literal_table_block('C', 'D');
    // Flag-clear continuation blocks carrying only 4 literal bits (1 byte payload).
    const std::vector<core::byte> tok_abab =
        wrap_rar5_block({static_cast<core::byte>(0x50)}, 4, /*table_present=*/false,
                        /*last_block=*/true); // 0,1,0,1 -> "ABAB"
    const std::vector<core::byte> tok_cddc =
        wrap_rar5_block({static_cast<core::byte>(0x60)}, 4, /*table_present=*/false,
                        /*last_block=*/true); // 0,1,1,0 -> "CDDC"

    auto decode_bytes = [](compress::Decompressor50& dec, const std::vector<core::byte>& src,
                           size_t dest_size, bool solid, std::vector<core::byte>& out,
                           size_t& written, bool& finished, bool via_callback) {
        out.clear();
        written = 0;
        finished = false;
        auto sink = [&](const core::byte* data, size_t n) -> bool {
            out.insert(out.end(), data, data + n);
            return true;
        };
        if (via_callback) {
            size_t pos = 0;
            auto src_cb = [&](core::byte* dst, size_t want) -> size_t {
                const size_t avail = src.size() - pos;
                const size_t take = avail < want ? avail : want;
                if (take > 0) {
                    std::memcpy(dst, src.data() + pos, take);
                    pos += take;
                }
                return take;
            };
            return dec.decompress(src_cb, src.size(), dest_size, solid, sink, &written, &finished);
        }
        return dec.decompress(src.data(), src.size(), dest_size, solid, sink, &written, &finished);
    };

    for (bool via_callback : {false, true}) {
        compress::Decompressor50 dec(1 << 18);
        std::vector<core::byte> out;
        size_t written = 0;
        bool finished = false;

        // Leading empty member carries the tables for the next solid member.
        REQUIRE(
            decode_bytes(dec, tbl_ab, 0, /*solid=*/false, out, written, finished, via_callback));
        REQUIRE(written == 0);
        REQUIRE(finished);
        REQUIRE(out.empty());

        REQUIRE(
            decode_bytes(dec, tok_abab, 4, /*solid=*/true, out, written, finished, via_callback));
        REQUIRE(written == 4);
        REQUIRE(finished);
        REQUIRE(std::string(reinterpret_cast<const char*>(out.data()), out.size()) == "ABAB");

        // Intermediate empty member with 0 packed bytes keeps tables intact.
        const std::vector<core::byte> empty_src;
        REQUIRE(
            decode_bytes(dec, empty_src, 0, /*solid=*/true, out, written, finished, via_callback));

        // Intermediate empty member carrying new tables replaces them for the next member.
        REQUIRE(decode_bytes(dec, tbl_cd, 0, /*solid=*/true, out, written, finished, via_callback));
        REQUIRE(written == 0);
        REQUIRE(finished);

        REQUIRE(
            decode_bytes(dec, tok_cddc, 4, /*solid=*/true, out, written, finished, via_callback));
        REQUIRE(written == 4);
        REQUIRE(finished);
        REQUIRE(std::string(reinterpret_cast<const char*>(out.data()), out.size()) == "CDDC");

        // Corrupt block payload on an empty member must be rejected (solid and non-solid).
        const std::vector<core::byte> bad_block = {0xC0, 0x00, 0x01, 0xFF};
        REQUIRE(!decode_bytes(dec, bad_block, 0, /*solid=*/false, out, written, finished,
                              via_callback));
        REQUIRE(
            !decode_bytes(dec, bad_block, 0, /*solid=*/true, out, written, finished, via_callback));

        // Spec-legal empty terminator block (block_size=0, LastBlock=1, no tables) succeeds.
        const std::vector<core::byte> terminator = {0x40, 0x1A, 0x00};
        REQUIRE(decode_bytes(dec, terminator, 0, /*solid=*/false, out, written, finished,
                             via_callback));
        REQUIRE(written == 0);
        REQUIRE(finished);
    }

    // Non-empty src_size with null pointer and dest_size=0 must fail.
    {
        compress::Decompressor50 dec(1 << 18);
        REQUIRE(!dec.decompress(nullptr, 4, 0, false));
    }

    if (!openrar::test::last_run_was_filtered())
        std::cout << "[PASS] solid empty members carry and update Huffman tables\n";
}

} // namespace

static const openrar::test::Case k_cases[] = {
    {"run_suite_body", run_suite_body, false},
    {"test_solid_empty_member_tables", test_solid_empty_member_tables, false},
};

int main(int argc, char* argv[]) {
    openrar::test::route_crt_asserts_to_stderr();
    return openrar::test::openrar_test_main(k_cases, sizeof(k_cases) / sizeof(k_cases[0]), argc,
                                            argv);
}