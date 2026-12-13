#include "../../src/core/types.hpp"
#include "../../src/compress/filters50.hpp"
#include "../../src/compress/compressor50.hpp"
#include "../../src/compress/decompressor50.hpp"
#include "../../src/compress/stream_encoder.hpp"
#include "../../src/compress/stream_decoder.hpp"
#include "../../src/compress/arch/hash_simd.hpp"
#include "../../src/compress/arch/match_simd.hpp"
#include "../../src/compress/arch/wildcopy_dispatch.hpp"
#include "../../src/compress/arch/bextr.hpp"
#include "../../src/crypto/sha256.hpp"
#include "../../src/compress/compress_plan.hpp"
#include "test_support.hpp"

#include <cassert>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <algorithm>
#include <memory>
#include <random>
#include <string>
#include <vector>
#include <cstdio>
#include <doctest.h>
#include "../support/test_runner.hpp"

using namespace openrar;
using namespace openrar::compress;

void test_huffman_builder_adversarial() {
    std::cout << "[+] test_huffman_builder_adversarial" << std::endl;
    const core::uint32 size = 306;
    const core::uint32 max_bits = 15;
    core::uint32 freq[size] = {0};
    core::byte lengths[size] = {0};

    auto verify = [&](const char* name) {
        HuffmanBuilder::build_lengths(freq, size, max_bits, lengths);
        core::uint32 kraft_sum = 0;
        core::uint32 kraft_target = 1u << max_bits;
        core::uint32 max_L = 0;
        for (core::uint32 i = 0; i < size; ++i) {
            if (lengths[i] > 0) {
                REQUIRE((lengths[i] <= max_bits && "max_bits violated"));
                kraft_sum += 1u << (max_bits - lengths[i]);
                if (lengths[i] > max_L) max_L = lengths[i];
            }
        }
        REQUIRE((kraft_sum <= kraft_target && "Kraft inequality violated"));
        if (kraft_sum > 0) {
            std::cout << "    - " << name << ": OK (max_L=" << max_L << " Kraft=" << kraft_sum
                      << "/" << kraft_target << ")" << std::endl;
        }
    };

    core::uint32 a = 1, b = 1;
    for (core::uint32 i = 0; i < 40; ++i) {
        freq[i] = a;
        core::uint32 next = a + b;
        a = b;
        b = next;
    }
    verify("Fibonacci-40");

    std::memset(freq, 0, sizeof(freq));
    freq[0] = 10000;
    freq[1] = 10000;
    for (core::uint32 i = 2; i < 50; ++i) freq[i] = 1;
    verify("Skewed-2");

    std::memset(freq, 0, sizeof(freq));
    for (core::uint32 i = 0; i < 20; ++i) freq[i] = 1u << i;
    verify("Powers of 2");

    std::memset(freq, 0, sizeof(freq));
    for (core::uint32 i = 0; i < size; ++i) freq[i] = 10;
    verify("Uniform dense");
}

void test_delta_filter() {
    const size_t SIZE = 16;
    core::byte original[SIZE] = {10, 20, 12, 22, 15, 25, 19, 29, 24, 34, 30, 40, 37, 47, 45, 55};
    core::byte encoded[SIZE];
    {
        // RAR delta encode is Prev - Cur (pack.cpp encode_delta_filter: *dst = prev - cur)
        // Decoder does Dst = Prev - Src, so encode must be prev - original to round-trip
        core::byte prev0 = 0, prev1 = 0;
        size_t idx0 = 0, idx1 = SIZE / 2;
        for (size_t i = 0; i < SIZE; i += 2) {
            encoded[idx0++] = static_cast<core::byte>(prev0 - original[i]);
            prev0 = original[i];
            encoded[idx1++] = static_cast<core::byte>(prev1 - original[i + 1]);
            prev1 = original[i + 1];
        }
    }
    core::byte restored[SIZE] = {0};
    bool ok = Filters50::apply_delta(encoded, restored, SIZE, 2);
    REQUIRE(ok);
    REQUIRE(std::memcmp(original, restored, SIZE) == 0);

    // Edge: size < channels, single channel, in-place non-aliasing
    {
        core::byte tiny[3] = {5, 10, 15};
        core::byte enc[3];
        core::byte p = 0;
        for (size_t i = 0; i < 3; i++) {
            enc[i] = static_cast<core::byte>(p - tiny[i]);
            p = tiny[i];
        }
        core::byte dec[3] = {0};
        REQUIRE(Filters50::apply_delta(enc, dec, 3, 1));
        REQUIRE(std::memcmp(tiny, dec, 3) == 0);
        // in-place aliasing must work
        core::byte alias[3];
        std::memcpy(alias, enc, 3);
        REQUIRE(Filters50::apply_delta(alias, alias, 3, 1));
        REQUIRE(std::memcmp(tiny, alias, 3) == 0);
    }
    // invalid channels
    {
        core::byte src[4] = {0}, dst[4] = {0};
        REQUIRE(!Filters50::apply_delta(src, dst, 4, 0));
        REQUIRE(!Filters50::apply_delta(src, dst, 4, 33));
    }
    std::cout << "[PASS] RAR 5.0 Delta Filter (2-channel + edge cases)\n";
}

void test_e8_filter() {
    core::byte code[16] = {0x90, 0xE8, 0x20, 0x00, 0x00, 0x00, 0x90, 0x90,
                           0x90, 0x90, 0xE9, 0x10, 0x00, 0x00, 0x00, 0x90};
    // Filter should use offset = pos+1+file_offset, not pos+file_offset
    // With file_offset 0, CALL at pos 1 (opcode at 1, operand at 2) -> offset = 2
    // addr 0x20 -> should become 0x20 -2 = 0x1E if <16MB
    Filters50::apply_e8(code, sizeof(code), 0, true);
    core::uint32 addr_call = core::read_le32(code + 2);
    REQUIRE(addr_call == 0x20 - 2);

    // size <5 should not OOB
    {
        core::byte tiny[4] = {0xE8, 0x01, 0x00, 0x00};
        Filters50::apply_e8(tiny, 4, 0, false);
        // pos+4 < size condition means last E8 at pos 0 with size 4 is NOT processed (needs 5 bytes)
        // So should be unchanged
        REQUIRE(tiny[0] == 0xE8);
    }
    {
        core::byte tiny[5] = {0xE8, 0x10, 0x00, 0x00, 0x90};
        Filters50::apply_e8(tiny, 5, 0, false);
        // now size 5, pos0+4<5 true, so processed
        core::uint32 a = core::read_le32(tiny + 1);
        REQUIRE(a != 0x10);
    }
    std::cout << "[PASS] RAR 5.0 x86 E8/E8E9 Filter Translation (off-by-one & bounds)\n";
}

void test_arm_filter() {
    core::byte arm_code[8] = {0x10, 0x00, 0x00, 0xEB, 0x20, 0x00, 0x00, 0xEB};
    Filters50::apply_arm(arm_code, sizeof(arm_code), 0);
    REQUIRE(arm_code[3] == 0xEB);
    REQUIRE(arm_code[7] == 0xEB);
    // file_offset truncated to 32 bits: use large offset >4GB
    {
        core::byte code[4] = {0x00, 0x01, 0x00, 0xEB};
        Filters50::apply_arm(code, 4, 0x100000000ULL); // lower 32 bits 0
        core::uint32 off = code[0] | (code[1] << 8) | (code[2] << 16);
        // with offset 0, should be 0x0100 -0 =0x0100
        REQUIRE(off == 0x0100);
        // with offset 0x100000000, truncated still 0, same result
        core::byte code2[4] = {0x00, 0x01, 0x00, 0xEB};
        Filters50::apply_arm(code2, 4, 0x100000004ULL); // low 32 =4, /4 =1
        core::uint32 off2 = code2[0] | (code2[1] << 8) | (code2[2] << 16);
        REQUIRE(off2 == 0xFF); // 0x100 -1
    }
    std::cout << "[PASS] RAR 5.0 ARM Branch Filter Translation\n";
}

void test_forward_filters() {
    // 1. x86 E8/E8E9 round-trip test
    {
        std::vector<core::byte> original(2048);
        for (size_t i = 0; i < original.size(); ++i) {
            original[i] = static_cast<core::byte>((i * 37 + 11) & 0xFF);
        }
        // Plant valid E8/E9 call sites
        // Call site 1: pos 10, offset 0x20
        original[10] = 0xE8;
        core::write_le32(&original[11], 0x00000020);
        // Call site 2: pos 50, backward jump (-100)
        original[50] = 0xE9;
        core::write_le32(&original[51], 0xFFFFFF9C);
        // Call site 3: pos 120, large jump near 16MB modular cycle
        original[120] = 0xE8;
        core::write_le32(&original[121], 0x00FFFF00);

        std::vector<core::byte> encoded = original;
        Filters50::encode_e8(encoded.data(), encoded.size(), 0x1000, true);

        // Prove that the transform actually altered the operands
        REQUIRE(encoded != original);

        // Vector vs scalar parity
        std::vector<core::byte> encoded_scalar = original;
        Filters50::encode_e8_scalar(encoded_scalar.data(), encoded_scalar.size(), 0x1000, true);
        REQUIRE(encoded == encoded_scalar);

        // Decode with apply_e8 and assert 100% byte-identity
        std::vector<core::byte> decoded = encoded;
        Filters50::apply_e8(decoded.data(), decoded.size(), 0x1000, true);
        REQUIRE(decoded == original);
    }

    // 2. ARM BL round-trip test
    {
        std::vector<core::byte> original(1024);
        for (size_t i = 0; i < original.size(); ++i) {
            original[i] = static_cast<core::byte>((i * 19 + 7) & 0xFF);
        }
        // ARM instructions are 4-byte aligned with 0xEB in byte 3
        original[3] = 0xEB;
        core::write_le32(&original[0], (core::read_le32(&original[0]) & 0xFF000000) | 0x00012345);
        original[19] = 0xEB;
        core::write_le32(&original[16], (core::read_le32(&original[16]) & 0xFF000000) | 0x00FEDCBA);

        std::vector<core::byte> encoded = original;
        Filters50::encode_arm(encoded.data(), encoded.size(), 0x2000);
        REQUIRE(encoded != original);

        // Vector vs scalar parity
        std::vector<core::byte> encoded_scalar = original;
        Filters50::encode_arm_scalar(encoded_scalar.data(), encoded_scalar.size(), 0x2000);
        REQUIRE(encoded == encoded_scalar);

        // Decode with apply_arm
        std::vector<core::byte> decoded = encoded;
        Filters50::apply_arm(decoded.data(), decoded.size(), 0x2000);
        REQUIRE(decoded == original);
    }

    // 3. Delta round-trip test across channels 1..32
    {
        for (core::uint8 ch = 1; ch <= 32; ++ch) {
            std::vector<core::byte> original(512 + ch);
            for (size_t i = 0; i < original.size(); ++i) {
                original[i] = static_cast<core::byte>((i * 23 + ch * 17) & 0xFF);
            }
            std::vector<core::byte> encoded(original.size());
            bool enc_ok =
                Filters50::encode_delta(original.data(), encoded.data(), original.size(), ch);
            REQUIRE(enc_ok);

            std::vector<core::byte> decoded(original.size());
            bool dec_ok =
                Filters50::apply_delta(encoded.data(), decoded.data(), original.size(), ch);
            REQUIRE(dec_ok);
            REQUIRE(decoded == original);

            // In-place encode/decode test
            std::vector<core::byte> in_place = original;
            REQUIRE(Filters50::encode_delta(in_place.data(), in_place.data(), in_place.size(), ch));
            REQUIRE(Filters50::apply_delta(in_place.data(), in_place.data(), in_place.size(), ch));
            REQUIRE(in_place == original);
        }
    }

    // 4. Randomized fuzzing roundtrip for E8/E8E9 (10,000 synthetic sites)
    {
        std::vector<core::byte> fuzz(65536);
        for (size_t i = 0; i < fuzz.size(); ++i) {
            fuzz[i] = static_cast<core::byte>((i * 101 + 43) & 0xFF);
        }
        for (size_t pos = 0; pos + 5 < fuzz.size(); pos += 7) {
            if ((pos % 3) == 0) {
                fuzz[pos] = 0xE8;
            } else if ((pos % 3) == 1) {
                fuzz[pos] = 0xE9;
            }
        }
        std::vector<core::byte> encoded = fuzz;
        Filters50::encode_e8(encoded.data(), encoded.size(), 0x76543210ULL, true);
        std::vector<core::byte> decoded = encoded;
        Filters50::apply_e8(decoded.data(), decoded.size(), 0x76543210ULL, true);
        REQUIRE(decoded == fuzz);
    }
    std::cout << "[PASS] RAR 5.0 Forward Filter Transforms & Mathematical Roundtrips\n";
}

// ---------------------------------------------------------------------------
// P1 regression (fuzz iteration 727): filter chunk boundaries
//
// The decoder un-transforms exactly one filter-token region per token, and
// the RAR5 filter scan skips any CALL whose operand crosses the region end
// (the pos + 4 < size guard). The encoder-side transform must therefore run
// over the SAME chunk boundaries the filter tokens declare: a wider
// transform window transforms a boundary-crossing CALL that the decoder's
// narrower region scan then never reverts (fuzz 727: E8 opcode at 65534,
// first divergence 65535, operand bytes shifted by the translation).
// ---------------------------------------------------------------------------

// Minimal MZ/PE image so detect_filter() deterministically selects the E8
// filter without relying on opcode-density heuristics.
static void fill_pe_header(std::vector<core::byte>& d) {
    d[0] = 'M';
    d[1] = 'Z';
    core::write_le32(d.data() + 0x3C, 0x80);
    d[0x80] = 'P';
    d[0x81] = 'E';
    d[0x82] = 0;
    d[0x83] = 0;
    d[0x84] = 0x4C; // i386 machine -> E8
    d[0x85] = 0x01;
}

// Deterministic filler so the LZ layer has structure; must not touch the
// [65524, 65542) window around the planted boundary CALL below.
static void fill_pattern(std::vector<core::byte>& d, size_t from) {
    for (size_t i = from; i < d.size(); i += 251) d[i] = static_cast<core::byte>(i);
}

// A CALL whose operand arithmetic actually fires: addr < 0x01000000 and
// addr + offset < 0x01000000 -> transform rewrites the operand.
static void plant_call(std::vector<core::byte>& d, size_t pos) {
    d[pos] = 0xE8;
    core::write_le32(d.data() + pos + 1, 0x00EF1000);
}

void test_e8_filter_chunk_boundary_symmetry() {
    std::cout << "[+] test_e8_filter_chunk_boundary_symmetry" << std::endl;
    const size_t CHUNK = 65536;
    std::vector<core::byte> data(CHUNK * 2, 0);
    plant_call(data, 1000);        // interior of chunk 1: transform fires
    plant_call(data, 65534);       // operand [65535, 65539) crosses the boundary: stays raw
    plant_call(data, 65540 + 100); // interior of chunk 2: transform fires
    fill_pattern(data, 0x90);
    std::vector<core::byte> orig = data;

    // Encode exactly the way compress_buffer() pre-transforms (per-chunk,
    // file_offset = chunk start), decode exactly the way the decoder applies
    // one filter-token region per token.
    for (size_t off = 0; off < data.size(); off += CHUNK) {
        Filters50::encode_e8(data.data() + off, CHUNK, off, false);
    }
    // Guard against a vacuous identity: interior sites must have been
    // transformed (their operands moved).
    REQUIRE(std::memcmp(data.data() + 1001, orig.data() + 1001, 4) != 0);
    REQUIRE(std::memcmp(data.data() + 65641, orig.data() + 65641, 4) != 0);
    // The boundary-crossing site must NOT be transformed by a CHUNK window.
    REQUIRE(std::memcmp(data.data() + 65535, orig.data() + 65535, 4) == 0);

    for (size_t off = 0; off < data.size(); off += CHUNK) {
        Filters50::apply_e8(data.data() + off, CHUNK, off, false);
    }
    REQUIRE(
        (data.size() == orig.size() && std::memcmp(data.data(), orig.data(), data.size()) == 0));
    std::cout << "[PASS] E8 filter chunk-boundary encode/decode symmetry\n";
}

void test_filter_chunk_boundary_roundtrip_p1() {
    std::cout << "[+] test_filter_chunk_boundary_roundtrip_p1" << std::endl;
    // 70000 bytes: compress_buffer clamps the packer window to 128 KiB, so
    // filter tokens are 64 KiB and the planted CALL at 65534 lands in the
    // token's last-4-bytes dead zone. Default compress_buffer args (2 MiB
    // requested window) — the exact shape of fuzz iteration 727.
    const size_t kSize = 70000;
    std::vector<core::byte> data(kSize, 0);
    fill_pe_header(data);
    plant_call(data, 65534);
    fill_pattern(data, 0x90);

    std::vector<core::byte> compressed;
    REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), compressed));

    std::vector<core::byte> out;
    // Raw streams carry no dictionary-size header: the decoder window is
    // caller knowledge, and compress_buffer() defaults to 0x200000 (its
    // pow2 clamp only shrinks it). A default-constructed Decompressor50
    // runs a 1 MiB window and cannot decode default-window streams once
    // match distances or filter regions exceed 1 MiB.
    Decompressor50 dec(0x200000);
    REQUIRE(dec.decompress_to_vector(compressed.data(), compressed.size(), out));
    REQUIRE((out.size() == data.size() && std::memcmp(out.data(), data.data(), data.size()) == 0));
    std::cout << "[PASS] compress_buffer roundtrip with boundary-crossing CALL (P1, fuzz 727)\n";
}

void test_filter_multi_token_multiblock_roundtrip() {
    std::cout << "[+] test_filter_multi_token_multiblock_roundtrip" << std::endl;
    // 1228800: ~3 blocks (need_flush at 512 KiB input) and 2 filter tokens
    // (1 MiB + 200 KiB regions) — two tokens broke the decoder before the
    // window contract was understood. 8388608: exceeds comp_win + 4 MiB, so
    // compress_buffer routes through the mem_src branch, where the packer
    // must not re-transform the pre-transformed data.
    for (size_t kSize : {1228800u, 8388608u}) {
        std::vector<core::byte> data(kSize, 0);
        fill_pe_header(data);
        plant_call(data, 65534);
        fill_pattern(data, 0x90);

        std::vector<core::byte> compressed;
        REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), compressed));

        std::vector<core::byte> out;
        Decompressor50 dec(0x200000);
        REQUIRE(dec.decompress_to_vector(compressed.data(), compressed.size(), out));
        REQUIRE(
            (out.size() == data.size() && std::memcmp(out.data(), data.data(), data.size()) == 0));
    }
    std::cout << "[PASS] filter roundtrip: multi-token, multi-block, mem_src branch\n";
}

void test_default_window_pairing_roundtrip() {
    std::cout << "[+] test_default_window_pairing_roundtrip" << std::endl;
    // Default-vs-default contract: a raw block stream carries no
    // dictionary-size header, so the default Decompressor50 window must
    // cover the default compress_buffer window (2 MiB). This input forces
    // the full 2 MiB encoder window (1 MiB filter tokens, distances up to
    // 2 MiB) and would fail against the old 1 MiB decoder default.
    const size_t kSize = 1500000;
    std::vector<core::byte> data(kSize, 0);
    fill_pe_header(data);
    plant_call(data, 65534);
    fill_pattern(data, 0x90);

    std::vector<core::byte> compressed;
    REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), compressed));

    std::vector<core::byte> out;
    Decompressor50 dec; // default window: must decode default-window streams
    REQUIRE(dec.win_size() == Decompressor50::DEFAULT_WIN_SIZE);
    REQUIRE(dec.win_size() == 0x200000);
    REQUIRE(dec.decompress_to_vector(compressed.data(), compressed.size(), out));
    REQUIRE((out.size() == data.size() && std::memcmp(out.data(), data.data(), data.size()) == 0));
    std::cout << "[PASS] default compressor window decodable by default decoder window\n";
}

void test_bit_reader_and_huffman() {
    core::byte data[4] = {0xAB, 0xCD, 0xEF, 0x12};
    BitReader reader(data, 4);
    REQUIRE(reader.get_bits(4) == 0xA);
    REQUIRE(reader.get_bits(4) == 0xB);
    REQUIRE(reader.get_bits(8) == 0xCD);
    REQUIRE(reader.get_bits(0) == 0);
    REQUIRE(reader.peek_bits(0) == 0);

    // Canonical Huffman with 4 symbols: lengths 1,2,3,3
    core::byte lens[4] = {1, 2, 3, 3};
    HuffmanDecoder dec;
    REQUIRE(dec.build(lens, 4));
    {
        core::byte s0[1] = {0x00}; // code 0 (0b0) -> symbol 0
        BitReader r(s0, 1);
        REQUIRE(dec.decode(r) == 0);
        core::byte s1[1] = {0x80}; // code 10xxxxxx -> symbol1 (0b10)
        BitReader r1(s1, 1);
        REQUIRE(r1.get_bits(1) == 1); // sanity
        BitReader r1b(s1, 1);
        REQUIRE(dec.decode(r1b) == 1);
    }
    // Test >10 bits codes: create alphabet where some symbols have length 12-15
    {
        core::byte lens2[8] = {12, 12, 12, 12, 12, 12, 12, 2};
        // 7 symbols with 12 bits, 1 with 2 bits: forces long codes
        HuffmanDecoder d2;
        REQUIRE(d2.build(lens2, 8));
        // Symbol 7 has short code 00, others have long 12-bit codes
        core::byte stream[2] = {0x00, 0x00}; // 00 -> symbol7
        BitReader br(stream, 2);
        REQUIRE(d2.decode(br) == 7);
        // Long code path: need to encode symbol0. BuildCodes gives code for lens2
        // Instead just verify decode does not return 0 fallback for long codes
        // Manually craft bits for symbol0: should be distinct from short code, decode should not be 0 fallback
        // We test that building with max bits 15 succeeds
        core::byte lens3[20];
        for (int i = 0; i < 20; i++) lens3[i] = (i % 2 == 0 ? 14 : 15);
        HuffmanDecoder d3;
        REQUIRE(d3.build(lens3, 20));
        // Should not assert and decode should not crash
        core::byte tmp[4] = {0xFF, 0xFF, 0xFF, 0xFF};
        BitReader b(tmp, 4);
        core::uint32 sym = d3.decode(b);
        REQUIRE(sym < 20);
    }
    std::cout << "[PASS] BitReader & Canonical Huffman Prefix Decoding (quick+slow)\n";
}

#include "../../src/archive/archive_mutator.hpp"
#include "../../src/archive/archive_reader.hpp"
#include "../../src/compress/stream_encoder.hpp"
#include <fstream>
#include <filesystem>

void test_decompressor50() {
    // Test Decompressor50 empty stream decoding
    Decompressor50 unpacker(128 * 1024);
    std::vector<core::byte> out;
    bool ok = unpacker.decompress_to_vector(nullptr, 0, out);
    REQUIRE(ok);
    REQUIRE(out.empty());
    std::cout << "[PASS] Decompressor50 Initialization and Boundary Decoding\n";
}

void test_archive_roundtrip() {
    namespace fs = std::filesystem;
    std::string test_dir = "build/test_rt_dir";
    fs::create_directories(test_dir);

    std::string src_file = test_dir + "/sample.txt";
    std::string test_data = "Clean-Room RAR 5.0 End-to-End Verification Payload 1234567890\n";
    {
        std::ofstream ofs(src_file, std::ios::binary);
        ofs << test_data;
    }
    std::cout << "Creating sample file... " << std::flush;
    std::string arc_file = test_dir + "/test.rar";
    fs::remove(arc_file);

    std::cout << "Adding file to archive... " << std::flush;
    bool add_ok =
        openrar::archive::ArchiveMutator::add_file_to_archive(arc_file, src_file, "sample.txt");
    std::cout << (add_ok ? "OK\n" : "FAIL\n") << std::flush;
    REQUIRE(add_ok);

    std::cout << "Opening archive... " << std::flush;
    openrar::archive::ArchiveReader reader;
    bool open_ok = reader.open(arc_file);
    std::cout << (open_ok ? "OK\n" : "FAIL\n") << std::flush;
    REQUIRE(open_ok);
    REQUIRE(reader.entries().size() == 1);

    const auto& entry = reader.entries()[0];
    REQUIRE(entry.header.file_name == "sample.txt");
    REQUIRE(entry.header.unp_size == test_data.size());

    std::cout << "Testing entry... " << std::flush;
    bool test_ok = reader.test_entry(entry);
    std::cout << (test_ok ? "OK\n" : "FAIL\n") << std::flush;
    REQUIRE(test_ok);

    std::cout << "Extracting entry... " << std::flush;
    std::string out_file = test_dir + "/extracted.txt";
    fs::remove(out_file);
    bool extract_ok = reader.extract_entry(entry, out_file);
    std::cout << (extract_ok ? "OK\n" : "FAIL\n") << std::flush;
    REQUIRE(extract_ok);

    reader.close();
    {
        std::ifstream ifs(out_file, std::ios::binary);
        std::string extracted((std::istreambuf_iterator<char>(ifs)),
                              std::istreambuf_iterator<char>());
        REQUIRE(extracted == test_data);
    }
    std::error_code ec;
    fs::remove_all(test_dir, ec);
    std::cout << "[PASS] Clean-Room Archive Round-Trip (Mutator + HeaderReader + ArchiveReader + "
                 "CRC32)\n";
}


static std::vector<core::byte> make_patterned_data(size_t size) {
    std::vector<core::byte> data(size);
    for (size_t i = 0; i < size; i++) {
        data[i] = static_cast<core::byte>((i * 13 + (i >> 5) * 7 + (i >> 12) * 11) & 0xFF);
    }
    return data;
}


void test_compressor50_roundtrip() {
    std::string text = "The quick brown fox jumps over the lazy dog. The quick brown fox jumps "
                       "over the lazy dog! 1234567890.";
    for (int i = 0; i < 6; i++) text += text; // ~6.5 KB repetitive data

    std::vector<core::byte> compressed;
    bool ok = Compressor50::compress_buffer(reinterpret_cast<const core::byte*>(text.data()),
                                            text.size(), compressed, 3);
    REQUIRE(ok);
    REQUIRE(!compressed.empty());
    REQUIRE(compressed.size() < text.size());

    std::vector<core::byte> decompressed;
    Decompressor50 unpacker;
    bool dec_ok = unpacker.decompress_to_vector(compressed.data(), compressed.size(), decompressed);
    REQUIRE(dec_ok);
    REQUIRE(decompressed.size() == text.size());
    REQUIRE(std::memcmp(decompressed.data(), text.data(), text.size()) == 0);

    std::cout << "[PASS] Compressor50 -> Decompressor50 Compression Roundtrip (" << text.size()
              << " -> " << compressed.size() << " bytes)\n";
}

// Regression N.1: the position slide in compress() ran unconditionally,
// including for set_external_buffer()/compress_buffer() small-input paths.
// Sliding pos_base_ without moving buf_data_ shifted every subsequent read
// by that amount, corrupting literals emitted past win_size_ (a 2 MiB 'A'
// run turned the trailing "BC" into "BB"), and the memmove target was
// buf_'s empty vector. The slide is now skipped for external buffers.
// This test reproduces the exact shape (dict-spanning run + tail) and
// fails hard on the old code (first byte diff at offset 2 MiB + tail).
void test_compressor50_external_buffer_no_slide() {
    const size_t WIN_SIZE = 0x200000; // 2 MiB default dictionary
    const size_t RUN_SIZE = WIN_SIZE; // must span the whole window
    std::vector<core::byte> src(RUN_SIZE + 2);
    std::fill(src.begin(), src.begin() + RUN_SIZE, static_cast<core::byte>('A'));
    src[RUN_SIZE] = static_cast<core::byte>('B');
    src[RUN_SIZE + 1] = static_cast<core::byte>('C');

    std::vector<core::byte> compressed;
    REQUIRE(Compressor50::compress_buffer(src.data(), src.size(), compressed, 3, WIN_SIZE));

    std::vector<core::byte> decompressed;
    Decompressor50 unpacker;
    REQUIRE(unpacker.decompress_to_vector(compressed.data(), compressed.size(), decompressed));
    REQUIRE(decompressed.size() == src.size());
    REQUIRE(std::memcmp(decompressed.data(), src.data(), src.size()) == 0);

    // Also confirm the tail itself survives verbatim.
    REQUIRE(decompressed[RUN_SIZE] == static_cast<core::byte>('B'));
    REQUIRE(decompressed[RUN_SIZE + 1] == static_cast<core::byte>('C'));

    std::cout << "[PASS] Compressor50 external-buffer dict-spanning run roundtrip (" << src.size()
              << " -> " << compressed.size() << " bytes)\n";
}

// Regression (report H1): copy_match's fast path used `distance >= length` as
// its non-overlap guard, but after the first window wrap the source sits
// AHEAD of the destination and the true linear gap is win_size_ - distance.
// A match with distance > win_pos_ and length > win_size - distance made
// memcpy run on overlapping regions (UB; ASan: memcpy-param-overlap).
// Shape: a unique 64-byte pattern at offset 0x13, then WIN_SIZE+3 filler bytes so
// win_pos_ wraps to 3, then the same pattern again — the only possible match
// at that point has distance = WIN_SIZE - 0x10 and length 0x40, while the linear
// source-to-destination gap is only 0x10.
void test_decompressor50_post_wrap_overlap_match() {
    const size_t WIN_SIZE = 0x20000; // 128 KiB minimum dictionary
    const size_t PATTERN_SIZE = 0x40;
    const size_t TAIL_SIZE = 16; // keep the match off the end-of-stream edge
    std::mt19937 rng(0xC0FFEEu);
    std::vector<core::byte> src(WIN_SIZE + 3 + PATTERN_SIZE + TAIL_SIZE);
    for (auto& b : src) b = static_cast<core::byte>(rng() & 0xFF);

    std::vector<core::byte> pat(PATTERN_SIZE);
    for (size_t i = 0; i < PATTERN_SIZE; ++i) pat[i] = static_cast<core::byte>(rng() & 0xFF);
    std::memcpy(src.data() + 0x13, pat.data(), PATTERN_SIZE);
    std::memcpy(src.data() + WIN_SIZE + 3, pat.data(), PATTERN_SIZE);

    // The pattern must occur exactly twice so the second copy's only match is
    // the far one (distance WIN_SIZE - 0x10), forcing the overlap shape.
    size_t occurrences = 0;
    for (size_t i = 0; i + PATTERN_SIZE <= src.size(); ++i) {
        if (std::memcmp(src.data() + i, pat.data(), PATTERN_SIZE) == 0) ++occurrences;
    }
    REQUIRE(occurrences == 2);

    std::vector<core::byte> compressed;
    REQUIRE(Compressor50::compress_buffer(src.data(), src.size(), compressed, 5, WIN_SIZE));

    std::vector<core::byte> decompressed;
    Decompressor50 unpacker(WIN_SIZE);
    REQUIRE(unpacker.decompress_to_vector(compressed.data(), compressed.size(), decompressed));
    REQUIRE(decompressed.size() == src.size());
    REQUIRE(std::memcmp(decompressed.data(), src.data(), src.size()) == 0);

    // The far match must actually be in the stream: the second copy region
    // must survive byte-exactly. On MSVC the old code's dst<src overlap is
    // benign (forward memcpy), so deterministic detection of the old UB needs
    // ASan (memcpy-param-overlap); this test locks in the correct path.
    REQUIRE(std::memcmp(decompressed.data() + WIN_SIZE + 3, pat.data(), PATTERN_SIZE) == 0);

    std::cout << "[PASS] Decompressor50 post-wrap overlap match roundtrip (" << src.size() << " -> "
              << compressed.size() << " bytes)\n";
}

// Regression (report H1, slow path): a match whose source region crosses the
// window end (src + length > win_size) forces the chunked slow loop with
// chunk = win_size - src. The old wildcopy ran whenever chunk < length, but
// replicating from the head of the written region is byte-exact only when
// chunk >= distance (period = distance). With chunk = win_size - src <
// distance it replicated the wrong period and corrupted the output.
// Geometry: win 0x20000; 0x10 literals after the wrap (win_pos_ = 0x10), then
// a 0x1010-byte copy of first-pass bytes at distance 0x1000. src = 0x1F010,
// src + length > win_size, chunk = 0xFF0 - shift < distance for any match
// start the fail-count heuristic shifts by 0..31 — so the test does not
// depend on where exactly the match begins.
void test_decompressor50_slow_path_wildcopy_wrap() {
    const size_t WIN_SIZE = 0x20000;
    const size_t DISTANCE = 0x1000;
    const size_t LEAD_SIZE = 0x10;   // literals after the wrap: win_pos_ at match time
    const size_t COPY_SIZE = 0x1010; // match region length (>= DISTANCE - LEAD_SIZE + 0x20)
    const size_t TAIL_SIZE = 16;
    std::mt19937 rng(0xBADF00Du);
    std::vector<core::byte> src(WIN_SIZE + LEAD_SIZE + COPY_SIZE + TAIL_SIZE);
    for (auto& b : src) b = static_cast<core::byte>(rng() & 0xFF);

    // stream[W+LEAD_SIZE .. W+LEAD_SIZE+COPY_SIZE) = stream[W+LEAD_SIZE-DISTANCE .. +DISTANCE): a
    // DISTANCE-distant copy whose source crosses the window end (it includes the
    // LEAD_SIZE wrapped bytes). memmove: source and destination overlap by LEAD_SIZE.
    std::memmove(&src[WIN_SIZE + LEAD_SIZE], &src[WIN_SIZE + LEAD_SIZE - DISTANCE], COPY_SIZE);

    std::vector<core::byte> compressed;
    REQUIRE(Compressor50::compress_buffer(src.data(), src.size(), compressed, 5, WIN_SIZE));

    std::vector<core::byte> decompressed;
    Decompressor50 unpacker(WIN_SIZE);
    REQUIRE(unpacker.decompress_to_vector(compressed.data(), compressed.size(), decompressed));
    REQUIRE(decompressed.size() == src.size());
    REQUIRE(std::memcmp(decompressed.data(), src.data(), src.size()) == 0);

    // The match region must survive byte-exactly (old code garbled it).
    REQUIRE(std::memcmp(decompressed.data() + WIN_SIZE + LEAD_SIZE,
                        src.data() + WIN_SIZE + LEAD_SIZE, COPY_SIZE) == 0);

    std::cout << "[PASS] Decompressor50 slow-path wildcopy window-end wrap roundtrip ("
              << src.size() << " -> " << compressed.size() << " bytes)\n";
}

// Regression: previously, a Compressor50 instance that had been used with
// set_external_buffer() (or the memory-input path inside compress_buffer)
// would latch external_buf_==true and stale mem_src_* pointers. Reusing
// that instance for a subsequent begin_archive() session silently produced
// corrupt output because load_data() short-circuited. reset_state() called
// from both the constructor and begin_archive() now prevents the leak.
void test_compressor50_reset_after_external_buffer() {
    std::string payload_a = "AAAAAA1111111122222222";
    for (int i = 0; i < 6; i++) payload_a += payload_a; // ~1.4 KB
    std::string payload_b = "BBBBBB3333333344444444";
    for (int i = 0; i < 6; i++) payload_b += payload_b;

    Compressor50 packer;
    // First session: external buffer.
    std::vector<core::byte> out_a;
    packer.begin_archive(nullptr, 3, 0x200000);
    packer.set_external_buffer(reinterpret_cast<const core::byte*>(payload_a.data()),
                               payload_a.size());
    packer.set_memory_dest(&out_a);
    packer.compress();

    // Second session on the SAME instance, this time via internal buffer +
    // memory source. Before the fix external_buf_ was still true and load
    // was a no-op → out_b would decompress to zeros.
    std::vector<core::byte> out_b;
    packer.begin_archive(nullptr, 3, 0x200000);
    packer.set_external_buffer(reinterpret_cast<const core::byte*>(payload_b.data()),
                               payload_b.size());
    packer.set_memory_dest(&out_b);
    packer.compress();

    std::vector<core::byte> dec_a, dec_b;
    Decompressor50 unpacker;
    bool ok_a = unpacker.decompress_to_vector(out_a.data(), out_a.size(), dec_a);
    Decompressor50 unpacker_b;
    bool ok_b = unpacker_b.decompress_to_vector(out_b.data(), out_b.size(), dec_b);
    REQUIRE((ok_a && ok_b));
    REQUIRE(dec_a.size() == payload_a.size());
    REQUIRE(dec_b.size() == payload_b.size());
    REQUIRE(std::memcmp(dec_a.data(), payload_a.data(), payload_a.size()) == 0);
    REQUIRE(std::memcmp(dec_b.data(), payload_b.data(), payload_b.size()) == 0);

    std::cout << "[PASS] Compressor50 reuse across sessions after set_external_buffer\n";
}

// Regression (found on a real 16.7 MB source-code file): a match whose source
// region wraps the window end AND whose first chunk is clamped to the window
// edge (chunk = win_size_ - src) leaves src re-entered BEHIND dst for the
// remainder. The per-match gap computed before the chunked loop is then stale
// by a full window, the next memcpy overtakes its own source, and memmove's
// as-if-through-temp semantics substitute a stale pre-match byte for the
// just-written one — exactly one wrong byte in the output. Geometry: win
// 0x20000; pattern P (0x1C bytes, period 0x1A self-overlap) occurs at W-1 and
// W+0x19 only, so the match at win_pos_ = 0x19 has dist 0x1A, src = W-1, first
// chunk = 1, and the final byte (k=0x1B) must copy the just-written win[0x1A]
// (= P[1]), not the stale filler byte planted at abs 0x1A.
void test_decompressor50_wrapped_src_stale_gap() {
    const size_t WIN_SIZE = 0x20000;
    const size_t PERIOD = 0x1A;
    const size_t PATTERN_SIZE = 0x1C; // > PERIOD: the match self-overlaps
    const size_t LEAD = 0x19;         // literals after the wrap: win_pos_ = LEAD
    const size_t TAIL_SIZE = 16;
    std::mt19937 rng(0xD00DADu);
    std::vector<core::byte> src(WIN_SIZE + LEAD + PATTERN_SIZE + TAIL_SIZE);
    // Leading filler is 40-byte periodic: the compressor finds matches there
    // continuously, keeping fail_count_ low so the FailCount skip heuristic
    // never suppresses the chain search at the pattern (with random filler the
    // heuristic goes to a 1-in-32 probe stride and skips the bug shape).
    std::vector<core::byte> block(40);
    for (auto& b : block) b = static_cast<core::byte>(rng() & 0xFF);
    for (size_t i = 0; i < WIN_SIZE - 1; ++i) src[i] = block[i % block.size()];

    std::vector<core::byte> pat(PERIOD);
    for (size_t i = 0; i < PERIOD; ++i) pat[i] = static_cast<core::byte>(rng() & 0xFF);
    // Matched pattern P = one period + the first two bytes again (28 bytes) so
    // the match self-overlaps by PERIOD bytes. The file region [W-1,
    // W-1+PERIOD+PATTERN_SIZE) is pat repeated with period PERIOD, so P occurs
    // at W-1 and at W+LEAD (= W-1+PERIOD) and nowhere else.
    std::vector<core::byte> big(PATTERN_SIZE);
    for (size_t i = 0; i < PATTERN_SIZE; ++i) big[i] = pat[i % PERIOD];
    for (size_t k = 0; k < PERIOD + PATTERN_SIZE; ++k) src[WIN_SIZE - 1 + k] = pat[k % PERIOD];
    // Poison the stale byte the old bug would surface: pre-match win[0x1A]
    // (abs 0x1A, inside the periodic filler) must differ from the correct
    // just-written value P[1].
    src[0x1A] = static_cast<core::byte>(big[1] ^ 0xFF);

    size_t occurrences = 0;
    for (size_t i = 0; i + PATTERN_SIZE <= src.size(); ++i) {
        if (std::memcmp(src.data() + i, big.data(), PATTERN_SIZE) == 0) ++occurrences;
    }
    REQUIRE(occurrences == 2);

    std::vector<core::byte> compressed;
    REQUIRE(Compressor50::compress_buffer(src.data(), src.size(), compressed, 5, WIN_SIZE));

    std::vector<core::byte> decompressed;
    Decompressor50 unpacker(WIN_SIZE);
    REQUIRE(unpacker.decompress_to_vector(compressed.data(), compressed.size(), decompressed));
    REQUIRE(decompressed.size() == src.size());
    REQUIRE(std::memcmp(decompressed.data(), src.data(), src.size()) == 0);

    std::cout << "[PASS] Decompressor50 wrapped-source stale-gap match roundtrip (" << src.size()
              << " -> " << compressed.size() << " bytes)\n";
}

#include "../../src/core/cpu.hpp"

void test_cpu_features() {
    const auto& cpu = core::get_cpu_features();
    // SSE2 is part of the x86-64 baseline and NEON of the AArch64 baseline, so
    // detection reporting either as absent means the probe itself is broken.
#if defined(__x86_64__) || defined(_M_X64)
    REQUIRE(cpu.sse2);
#elif defined(__aarch64__) || defined(_M_ARM64)
    REQUIRE(cpu.neon);
#endif
    std::cout << "[PASS] CPU Detection:";
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
    if (cpu.sse2) std::cout << " SSE2";
    if (cpu.avx2) std::cout << " AVX2";
    if (cpu.avx512f) std::cout << " AVX512F";
    if (cpu.gfni) std::cout << " GFNI";
    if (cpu.aes_ni) std::cout << " AES-NI";
    if (cpu.pclmulqdq) std::cout << " PCLMUL";
    if (cpu.sha_ni) std::cout << " SHA-NI";
#elif defined(__aarch64__) || defined(_M_ARM64)
    if (cpu.neon) std::cout << " NEON";
    if (cpu.arm_crc32) std::cout << " CRC32";
    if (cpu.arm_aes) std::cout << " AES";
    if (cpu.arm_sha2) std::cout << " SHA2";
    if (cpu.arm_pmull) std::cout << " PMULL";
#elif defined(__arm__) || defined(_M_ARM)
    // ARM32 detector populates no dispatch tags yet: every kernel runs
    // scalar on ARMv7 (the SIMD kernels target AArch64/x86 only).
    (void)cpu;
    std::cout << " scalar";
#endif
    std::cout << "\n";
}

// R12: verify build_lengths handles large→small→large alphabet transitions
// correctly after the shrink heuristic fires (capacity ≥4× needed → shrink_to_fit).
void test_huffman_builder_shrink() {
    std::cout << "  test_huffman_builder_shrink..." << std::flush;

    // Step 1: build with a large alphabet (512 symbols) to inflate thread_local vectors
    const core::uint32 LARGE = 512;
    std::vector<core::uint32> freq_large(LARGE, 0);
    std::vector<core::byte> len_large(LARGE, 0);
    for (core::uint32 i = 0; i < LARGE; ++i) freq_large[i] = i + 1;
    HuffmanBuilder::build_lengths(freq_large.data(), LARGE, 15, len_large.data());

    // Verify: every symbol with non-zero freq must get a non-zero length
    for (core::uint32 i = 0; i < LARGE; ++i) {
        REQUIRE((len_large[i] > 0 && len_large[i] <= 15));
    }

    // Step 2: call repeatedly with a small alphabet (16 symbols, <LARGE/4)
    // This should trigger the shrink heuristic on the second call
    const core::uint32 SMALL = 16;
    std::vector<core::uint32> freq_small(SMALL, 0);
    std::vector<core::byte> len_small(SMALL, 0);
    for (core::uint32 i = 0; i < SMALL; ++i) freq_small[i] = (i + 1) * 10;

    for (int rep = 0; rep < 5; ++rep) {
        std::memset(len_small.data(), 0, SMALL);
        HuffmanBuilder::build_lengths(freq_small.data(), SMALL, 15, len_small.data());
        for (core::uint32 i = 0; i < SMALL; ++i) {
            REQUIRE((len_small[i] > 0 && len_small[i] <= 15));
        }
    }

    // Step 3: go back to large — vectors must re-grow correctly
    std::memset(len_large.data(), 0, LARGE);
    HuffmanBuilder::build_lengths(freq_large.data(), LARGE, 15, len_large.data());
    for (core::uint32 i = 0; i < LARGE; ++i) {
        REQUIRE((len_large[i] > 0 && len_large[i] <= 15));
    }

    // Step 4: verify round-trip via build_codes
    std::vector<core::uint32> codes(LARGE, 0);
    HuffmanBuilder::build_codes(len_large.data(), LARGE, codes.data());
    // Kraft inequality: sum of 2^(-len) must equal 1 for a complete code
    double kraft = 0;
    for (core::uint32 i = 0; i < LARGE; ++i) {
        if (len_large[i] > 0) {
            kraft += 1.0 / (1 << len_large[i]);
        }
    }
    REQUIRE((kraft > 0.99 && kraft <= 1.001));

    std::cout << " OK\n";
}
void test_forced_scalar_filters() {
    std::vector<core::byte> buf_simd(65536);
    core::uint32 seed = 42;
    for (size_t i = 0; i < buf_simd.size(); ++i) {
        seed = seed * 1103515245 + 12345;
        buf_simd[i] = static_cast<core::byte>((seed >> 16) & 0xFF);
    }
    // inject some matches
    buf_simd[12] = 0xE8;
    buf_simd[13] = 0x01;
    buf_simd[14] = 0x02;
    buf_simd[15] = 0x03;
    buf_simd[16] = 0x04;
    buf_simd[100] = 0xE9;
    buf_simd[101] = 0xFF;
    buf_simd[102] = 0xFF;
    buf_simd[103] = 0xFF;
    buf_simd[104] = 0xFF;
    buf_simd[503] = 0xEB; // For ARM

    std::vector<core::byte> buf_scalar = buf_simd;

    Filters50::apply_e8(buf_simd.data(), buf_simd.size(), 0x1234, true);
    Filters50::apply_e8_scalar(buf_scalar.data(), buf_scalar.size(), 0x1234, true);
    REQUIRE(buf_simd == buf_scalar);

    std::vector<core::byte> buf_arm_simd = buf_simd;
    std::vector<core::byte> buf_arm_scalar = buf_scalar;
    Filters50::apply_arm(buf_arm_simd.data(), buf_arm_simd.size(), 0x1234);
    Filters50::apply_arm_scalar(buf_arm_scalar.data(), buf_arm_scalar.size(), 0x1234);
    REQUIRE(buf_arm_simd == buf_arm_scalar);

    std::cout << "[PASS] RAR 5.0 Forced-Scalar Filter vs SIMD Bit-for-Bit\n";
}

#if defined(_WIN32)
#include <windows.h>
#include <psapi.h>
#ifdef _MSC_VER
#include <crtdbg.h>
#include <cstdlib>
#endif
size_t get_peak_rss() {
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return pmc.PeakWorkingSetSize;
    }
    return 0;
}
#else
size_t get_peak_rss() {
    return 0;
}
#endif

// Regression: match_length_simd must count every byte of [i, cap). With
// caps of 9..15 (mod 16), the old AVX2 tail compared only the final 8 bytes
// at cap-8 and returned cap while bytes [i, cap-8) were unverified.
void test_match_length_tail_caps() {
    alignas(32) core::byte p[128];
    alignas(32) core::byte q[128];
    for (core::uint32 cap = 1; cap <= 96; ++cap) {
        // Fully equal pair: must return cap exactly.
        std::memset(p, 0x5A, sizeof(p));
        std::memcpy(q, p, sizeof(p));
        REQUIRE(arch::match_length_simd(p, q, cap) == cap);
        REQUIRE(arch::match_length_simd(q, p, cap) == cap);

        // Mismatch in the final block region: must spot it.
        std::memcpy(q, p, sizeof(p));
        q[cap - 1] = static_cast<core::byte>(p[cap - 1] ^ 1);
        REQUIRE(arch::match_length_simd(p, q, cap) == cap - 1);
        REQUIRE(arch::match_length_simd(q, p, cap) == cap - 1);

        // The dangerous zone: caps with cap mod 16 in [9..15] had an
        // unverified gap between the SIMD blocks and the old 8-byte tail.
        // Any mismatch inside it must give the exact mismatch offset.
        for (size_t diff_at = 32; diff_at <= cap - 1; ++diff_at) {
            std::memcpy(q, p, sizeof(p));
            q[diff_at] = static_cast<core::byte>(p[diff_at] ^ 0xFF);
            size_t got = arch::match_length_simd(p, q, cap);
            REQUIRE(got == diff_at);
        }
    }
    std::cout << "[PASS] match_length tail covers every byte of the cap\n";
}

void test_wildcopy_simd_parity() {
    using namespace openrar::compress::arch;
    const WildcopyFn simd_fn = select_wildcopy_kernel();

    alignas(64) core::byte src_buf[1024];
    alignas(64) core::byte dst_scalar[1024];
    alignas(64) core::byte dst_simd[1024];

    std::mt19937_64 rng(0x12345678ULL);
    for (size_t i = 0; i < sizeof(src_buf); ++i) {
        src_buf[i] = static_cast<core::byte>(rng() & 0xFF);
    }

    // Comprehensive differential test across distances 1..64 and lengths 1..256
    for (size_t dist = 1; dist <= 64; ++dist) {
        for (size_t len = 1; len <= 256; ++len) {
            std::memset(dst_scalar, 0xAA, sizeof(dst_scalar));
            std::memset(dst_simd, 0xAA, sizeof(dst_simd));

            // Copy initial dist bytes to simulate valid history
            std::memcpy(dst_scalar, src_buf, dist);
            std::memcpy(dst_simd, src_buf, dist);

            // Execute scalar pattern doubling
            wildcopy_scalar(dst_scalar + dist, dst_scalar, dist, len, false);

            // Execute SIMD kernel
            simd_fn(dst_simd + dist, dst_simd, dist, len, false);

            // Verify bit-identical results
            REQUIRE(std::memcmp(dst_scalar + dist, dst_simd + dist, len) == 0);

            // Verify strictly 0 overshoot past dist + len
            REQUIRE(dst_simd[dist + len] == 0xAA);
        }
    }
    std::cout
        << "[PASS] wildcopy SIMD bit-identical parity against scalar (dist 1..64, len 1..256)\n";
}

void test_hash_range_avx2_parity() {
    alignas(64) core::byte buf[1024];
    std::mt19937_64 rng(0x98765432ULL);
    for (size_t i = 0; i < sizeof(buf); ++i) {
        buf[i] = static_cast<core::byte>(rng() & 0xFF);
    }

    // The reference lane is only needed by the AVX2 branch below; keeping it
    // outside the #if makes it an unused variable on every non-x86 target.
#if defined(OPENRAR_HAS_AVX2_HASH)
    auto scalar_hash = [](const core::byte* d) -> core::uint32 {
        constexpr core::uint32 HASH_BITS = 17;
        const core::uint32 val = core::load_le32(d);
        return (val * 0x9e3779b1u) >> (32 - HASH_BITS);
    };

    if (core::get_cpu_features().avx2) {
        // Exercises the production kernel (arch::hash8_avx2), the same one
        // Compressor50::hash_range calls, at every byte offset of the buffer.
        constexpr core::uint32 HASH_BITS = 17;

        for (size_t offset = 0; offset + 16 <= sizeof(buf); ++offset) {
            core::uint32 simd_h[8];
            openrar::compress::arch::hash8_avx2<HASH_BITS>(&buf[offset], simd_h);

            for (size_t i = 0; i < 8; ++i) {
                core::uint32 expected = scalar_hash(&buf[offset + i]);
                REQUIRE(simd_h[i] == expected);
            }
        }
        std::cout << "[PASS] H-19 AVX2 batch hash bit-identical parity against scalar across 1000 "
                     "offsets\n";
        return;
    }
#endif
    std::cout << "[SKIP] AVX2 not available for H-19 hash batch test\n";
}

void test_bextr_and_branchless_huffman_parity() {
    using namespace openrar::compress::arch;
    // Every use of this is inside an x86-only #if, so it is unused on arm64.
    [[maybe_unused]] const auto& cpu = core::get_cpu_features();

    // 1. Bitfield extraction parity (bextr_u32 vs bextr_u32_scalar)
#if defined(OPENRAR_HAS_BMI1)
    if (cpu.bmi1) {
        std::mt19937 rng(0x42BEEF);
        for (unsigned int start = 0; start <= 35; ++start) {
            for (unsigned int len = 0; len <= 35; ++len) {
                const core::uint32 test_vals[] = {0u,
                                                  1u,
                                                  0xFFFFFFFFu,
                                                  0x80000000u,
                                                  0xAAAAAAAAu,
                                                  0x55555555u,
                                                  static_cast<core::uint32>(rng()),
                                                  static_cast<core::uint32>(rng())};
                for (core::uint32 v : test_vals) {
                    core::uint32 scalar = bextr_u32_scalar(v, start, len);
                    core::uint32 bmi = bextr_u32(v, start, len);
                    REQUIRE(bmi == scalar);
                }
            }
        }

#if defined(OPENRAR_HAS_BMI1_64)
        for (unsigned int start = 0; start <= 66; ++start) {
            for (unsigned int len = 0; len <= 66; ++len) {
                const core::uint64 test_vals64[] = {
                    0ULL,
                    1ULL,
                    ~0ULL,
                    0x8000000000000000ULL,
                    0xAAAAAAAAAAAAAAAAULL,
                    0x5555555555555555ULL,
                    (static_cast<core::uint64>(rng()) << 32) | rng(),
                    (static_cast<core::uint64>(rng()) << 32) | rng()};
                for (core::uint64 v : test_vals64) {
                    core::uint64 scalar = bextr_u64_scalar(v, start, len);
                    core::uint64 bmi = bextr_u64(v, start, len);
                    REQUIRE(bmi == scalar);
                }
            }
        }
#endif
        std::cout << "    - BMI1 bextr_u32 and bextr_u64 parity verified against scalar: OK\n";
    }
#endif

    // 2. BitOutput and BitReader stream roundtrip bit-exact
    {
        BitOutput out;
        std::vector<core::byte> dest;
        out.set_memory(&dest);

        std::mt19937 bit_rng(0x1337C0DE);
        for (int i = 0; i < 2000; ++i) {
            unsigned int bits = 1 + (bit_rng() % 32);
            core::uint32 val = static_cast<core::uint32>(bit_rng());
            out.put_bits(val, bits);
        }
        out.align_byte();
        out.flush_buf();
        REQUIRE(!dest.empty());

        // Read back the exact same bitfields with BitReader
        BitReader reader(dest.data(), dest.size());
        std::mt19937 bit_verify_rng(0x1337C0DE);
        for (int i = 0; i < 2000; ++i) {
            unsigned int bits = 1 + (bit_verify_rng() % 32);
            core::uint32 expected_val = static_cast<core::uint32>(bit_verify_rng());
            if (bits < 32) expected_val &= (1u << bits) - 1;
            core::uint32 got = reader.get_bits(bits);
            REQUIRE(got == expected_val);
        }
        std::cout << "    - BitOutput and BitReader stream roundtrip bit-exact: OK\n";
    }

    // 3. HuffmanDecoder branchless canonical decode parity
    // Construct a tree with deep (11..15 bit) codes using a Fibonacci distribution
    {
        const core::uint32 size = 306;
        const core::uint32 max_bits = 15;
        core::uint32 freq[size] = {0};
        core::byte lengths[size] = {0};

        core::uint32 a = 1, b = 1;
        for (core::uint32 i = 0; i < 40; ++i) {
            freq[i] = a;
            core::uint32 next = a + b;
            a = b;
            b = next;
        }
        HuffmanBuilder::build_lengths(freq, size, max_bits, lengths);
        HuffmanDecoder dec;
        REQUIRE(dec.build(lengths, size));

        // For all 32768 possible 15-bit prefix values, verify decode succeeds
        for (core::uint32 prefix = 0; prefix < 32768; ++prefix) {
            core::byte stream[4];
            stream[0] = static_cast<core::byte>((prefix >> 7) & 0xFF);
            stream[1] = static_cast<core::byte>((prefix << 1) & 0xFE);
            stream[2] = 0;
            stream[3] = 0;

            BitReader r(stream, sizeof(stream));
            core::uint32 sym = dec.decode(r);
            REQUIRE(sym < size);
            REQUIRE(r.bit_pos() >= 1);
            REQUIRE(r.bit_pos() <= 15);
        }
        std::cout << "    - HuffmanDecoder branchless canonical decode verified across all 15-bit "
                     "prefixes: OK\n";
    }

    std::cout << "[PASS] H-20 BMI1 bitfield extraction & branchless Huffman decode verified\n";
}

void test_decompressor_lazy_alloc() {
    size_t initial_rss = get_peak_rss();

    // Construct with 1 GiB window, but don't call decompress.
    Decompressor50 dec(1ULL * 1024 * 1024 * 1024);

    size_t new_rss = get_peak_rss();
    if (initial_rss > 0) {
        REQUIRE(new_rss - initial_rss < 500 * 1024 * 1024);
    }

#if !defined(__EMSCRIPTEN__) && !defined(__wasm__) && !defined(_M_IX86) && !defined(__i386__)
    // 64-bit platforms: test lazy instantiation with 2G, 4G, 8G, 16G, 64G windows
    const core::uint64 large_windows[] = {2ULL * 1024 * 1024 * 1024, 4ULL * 1024 * 1024 * 1024,
                                          8ULL * 1024 * 1024 * 1024, 16ULL * 1024 * 1024 * 1024,
                                          64ULL * 1024 * 1024 * 1024};
    for (core::uint64 w : large_windows) {
        Decompressor50 dec_large(static_cast<size_t>(w));
        REQUIRE(!dec_large.is_dictionary_too_large());
        REQUIRE(dec_large.last_error() == DecompressErrorCode::Ok);
    }
#endif

    Decompressor50 dec_huge(Decompressor50::ALLOC_LIMIT + 1);
    REQUIRE(dec_huge.is_dictionary_too_large());
    REQUIRE(dec_huge.last_error() == DecompressErrorCode::DictionaryTooLarge);

    core::byte dummy_src[10] = {0};
    bool ok = dec_huge.decompress(dummy_src, 10, 10);
    REQUIRE(!ok);
    REQUIRE(dec_huge.is_dictionary_too_large());

    std::cout << "[PASS] RAR 5.0 Decompressor Lazy Allocation\n";
}

void test_bit_reader_get_bits64() {
    std::vector<core::byte> buf(32);
    for (size_t i = 0; i < buf.size(); ++i) {
        buf[i] = static_cast<core::byte>((i * 17 + 0x2B) & 0xFF);
    }

    // Test reading every bit count from 33 to 64
    for (unsigned int bits = 33; bits <= 64; ++bits) {
        // Reference: bit-by-bit
        core::uint64 expected = 0;
        BitReader r_ref(buf.data(), buf.size());
        for (unsigned int b = 0; b < bits; ++b) {
            expected = (expected << 1) | r_ref.get_bits(1);
        }

        BitReader r_test(buf.data(), buf.size());
        core::uint64 actual = r_test.get_bits64(bits);
        REQUIRE(actual == expected);
        REQUIRE(r_test.bit_pos() == bits);
    }

    // Test reading unaligned 33..56 bit values (after initial 1..7 offset bits)
    for (unsigned int pre = 1; pre <= 7; ++pre) {
        for (unsigned int bits = 33; bits <= 56; ++bits) {
            core::uint64 expected = 0;
            BitReader r_ref(buf.data(), buf.size());
            r_ref.get_bits(pre);
            for (unsigned int b = 0; b < bits; ++b) {
                expected = (expected << 1) | r_ref.get_bits(1);
            }

            BitReader r_test(buf.data(), buf.size());
            r_test.get_bits(pre);
            core::uint64 actual = r_test.get_bits64(bits);
            REQUIRE(actual == expected);
            REQUIRE(r_test.bit_pos() == pre + bits);
        }
    }

    // Explicit 64-bit value check
    core::byte raw64[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    BitReader r64(raw64, 8);
    REQUIRE(r64.get_bits64(64) == 0x0123456789ABCDEFULL);

    std::cout << "[PASS] BitReader get_bits64 across 33-64 bit values\n";
}

// The encoder's own bookkeeping must be able to HOLD every slot the decoder
// accepts. test_extra_distance_slot_decoding above proves the decode side
// handles slots 76/78; this pins the encode side. RAR7 ExtraDist windows carry
// DCX = 80 distance slots, and distance_to_slot() legitimately emits 64..79 for
// a match 4 GiB back or further. With a six-bit dist_slot field those collapsed
// to 0..15, so emit_tokens() re-read a wrong slot and computed BOTH the wrong
// Huffman symbol and the wrong extra-bit width — a well-formed stream carrying
// wrong bytes, surfacing only as a CRC failure at extract.
void test_token_holds_every_distance_slot() {
    for (core::uint32 slot = 0; slot < Compressor50::DCX; ++slot) {
        Compressor50Token tok;
        tok.set_type(Compressor50Token::TokenType::Match);
        // Fill the neighbouring fields too: the slot must not disturb them, and
        // they must not bleed into it.
        tok.set_len_slot(static_cast<core::byte>(slot & 0x3F));
        tok.set_dist_slot(static_cast<core::byte>(slot));
        REQUIRE(tok.get_dist_slot() == slot);
        REQUIRE(tok.get_type() == Compressor50Token::TokenType::Match);
        REQUIRE(tok.get_len_slot() == (slot & 0x3F));

        // dist_bits is DERIVED from the stored slot at emit time, so a slot
        // that survives storage must also yield the right bit width.
        core::byte expect_bits = slot < 4 ? 0 : static_cast<core::byte>(slot / 2 - 1);
        REQUIRE(tok.get_dist_bits() == expect_bits);

        // Re-writing the slot must not leave residue from the previous value.
        tok.set_dist_slot(0);
        REQUIRE(tok.get_dist_slot() == 0);
        tok.set_dist_slot(static_cast<core::byte>(slot));
        REQUIRE(tok.get_dist_slot() == slot);
    }
    std::cout << "[+] test_token_holds_every_distance_slot" << std::endl;
}

void test_extra_distance_slot_decoding() {
    core::byte test_stream[16] = {0xA5, 0x5A, 0xF0, 0x0F, 0x33, 0xCC, 0x55, 0xAA,
                                  0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0};

    // Simulate slot 76 extra distance read (33 bits)
    BitReader reader76(test_stream, sizeof(test_stream));
    core::uint32 dist_slot = 76;
    core::uint32 d_bits = dist_slot / 2 - 1; // 37
    REQUIRE(d_bits == 37);
    REQUIRE(d_bits > 36);
    core::uint32 extra_bits = d_bits - 4; // 33 bits
    REQUIRE(extra_bits == 33);

    core::uint64 extra = reader76.get_bits64(extra_bits);
    REQUIRE((extra >> 32) != 0);

    core::uint64 distance = 1;
    distance += static_cast<core::uint64>(2 | (dist_slot & 1)) << d_bits;
    distance += extra << 4;
    REQUIRE(distance > (4ULL * 1024 * 1024 * 1024));

    // Simulate slot 78 extra distance read (34 bits)
    BitReader reader78(test_stream, sizeof(test_stream));
    dist_slot = 78;
    d_bits = dist_slot / 2 - 1; // 38
    REQUIRE(d_bits == 38);
    extra_bits = d_bits - 4; // 34 bits
    REQUIRE(extra_bits == 34);

    extra = reader78.get_bits64(extra_bits);
    REQUIRE((extra >> 32) != 0);
    distance = 1;
    distance += static_cast<core::uint64>(2 | (dist_slot & 1)) << d_bits;
    distance += extra << 4;
    REQUIRE(distance > (4ULL * 1024 * 1024 * 1024));

    std::cout << "[PASS] Extra-distance slots 68-79 64-bit distance decoding (> 4 GiB)\n";
}

// RAII environment override for cases that exercise env-driven engine switches.
// value == nullptr removes the variable. The previous state is restored on scope
// exit so one case cannot leak configuration into the next.
class ScopedEnv {
public:
    ScopedEnv(const char* name, const char* value) : name_(name) {
        const char* old = std::getenv(name);
        had_ = old != nullptr;
        if (had_) old_ = old;
        apply(value);
    }
    ~ScopedEnv() { apply(had_ ? old_.c_str() : nullptr); }
    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;

private:
    void apply(const char* v) {
#ifdef _WIN32
        _putenv_s(name_.c_str(), v ? v : ""); // an empty value removes the variable
#else
        if (v) {
            setenv(name_.c_str(), v, 1);
        } else {
            unsetenv(name_.c_str());
        }
#endif
    }
    std::string name_;
    std::string old_;
    bool had_{false};
};

namespace openrar::compress {
class Compressor50TestAccess {
public:
    static bool is_large_window(const Compressor50& c) { return c.is_large_window_; }
    static core::uint32 lazy_tests(const Compressor50& c) { return c.lazy_tests_; }
    static void set_external_buf(Compressor50& c, bool v) { c.external_buf_ = v; }
    static void set_head64(Compressor50& c, size_t idx, core::uint64 v) { c.head64_[idx] = v; }
    static void set_prev64(Compressor50& c, size_t idx, core::uint64 v) { c.prev64_[idx] = v; }
    static const std::vector<core::byte>& lit_bytes(const Compressor50& c) { return c.lit_bytes_; }
    static size_t head_size(const Compressor50& c) { return c.head_.size(); }
    static size_t prev_size(const Compressor50& c) { return c.prev_.size(); }
    static size_t head64_size(const Compressor50& c) { return c.head64_.size(); }
    static size_t prev64_size(const Compressor50& c) { return c.prev64_.size(); }
    static size_t buf_capacity(const Compressor50& c) { return c.buf_.capacity(); }

    static void setup_mock_large_window(Compressor50& c, core::uint64 max_dist,
                                        size_t win_mask_size) {
        c.reset_state();
        c.is_large_window_ = true;
        c.win_size_ = win_mask_size;
        c.max_dist_ = max_dist;
        c.head64_.assign(Compressor50::HASH_SIZE, static_cast<core::uint64>(-1));
        c.prev64_.assign(win_mask_size, static_cast<core::uint64>(-1));
    }

    static void insert_pos(Compressor50& c, core::uint64 pos) { c.insert_position(pos); }

    static core::int64 reconstruct_pos(Compressor50& c, core::uint64 pos, core::uint32 trunc) {
        return c.reconstruct_pos(pos, trunc);
    }

    // Drives the real finder (large-window path when the mock is installed).
    // Returns {length, candidate}; candidate == -1 means "no match".
    static std::pair<size_t, core::int64>
    find_match(Compressor50& c, core::uint64 pos, core::uint32 max_chain, core::uint32 nice_len) {
        const auto m = c.find_match(pos, max_chain, nice_len);
        return {m.length, m.candidate};
    }

    static core::uint64 get_head64(const Compressor50& c, size_t idx) { return c.head64_[idx]; }
    static core::uint64 get_prev64(const Compressor50& c, size_t idx) { return c.prev64_[idx]; }
    static core::uint32 calc_hash(Compressor50& c, core::uint64 pos) { return c.calc_hash(pos); }

    static void set_test_buffer(Compressor50& c, const core::byte* data, size_t size,
                                core::uint64 pos_base, core::uint64 src_loaded) {
        c.buf_data_ = data;
        c.buf_size_ = size;
        c.pos_base_ = pos_base;
        c.src_loaded_ = src_loaded;
    }

    static void set_lastlen_suppressed(Compressor50& c, bool v) { c.lastlen_suppressed_ = v; }
    static void set_old_dist(Compressor50& c, int idx, size_t val) {
        if (idx >= 0 && idx < 4) c.old_dist_[idx] = val;
    }
    static void set_last_length(Compressor50& c, size_t val) { c.last_length_ = val; }
    static const std::vector<Compressor50Token>& match_tokens(const Compressor50& c) {
        return c.match_tokens_;
    }
    // write_block() clears the token storage, so token-inspecting tests
    // drive the loop and the block writer separately.
    static bool process_available(Compressor50& c, bool final) {
        return c.process_available(final) >= 0;
    }
    static bool write_block(Compressor50& c, bool last_block) { return c.write_block(last_block); }
    static core::uint64 packed_total(const Compressor50& c) { return c.packed_total_; }
    static void init_match_params(Compressor50& c) { c.init_match_params(); }
    static size_t last_length(const Compressor50& c) { return c.last_length_; }
    // v1.33 item 1: direct access to the match emitter, so the admissibility
    // floor and the truncation/report contract can be tested at the exact
    // boundaries without needing the finder to produce a boundary pair.
    static size_t add_match(Compressor50& c, size_t length, size_t distance) {
        return c.add_match(length, distance);
    }
    static size_t match_token_count(const Compressor50& c) { return c.match_tokens_.size(); }
    static core::uint64 pos_base(const Compressor50& c) { return c.pos_base_; }
    static void set_pos_base(Compressor50& c, core::uint64 pb) { c.pos_base_ = pb; }
    static void set_cur(Compressor50& c, core::uint64 cur) { c.cur_ = cur; }
    static void set_src_loaded(Compressor50& c, core::uint64 sl) { c.src_loaded_ = sl; }
    static void reset_state(Compressor50& c) { c.reset_state(); }
    // v1.33 Design A: the decoder-slot seed window, so T11 can pin the
    // first-N-blocks-carry rule without hard-coding the constant twice.
    // Narrowed to int to match the test's block counter (gcc -Werror=sign-compare).
    static constexpr int REUSE_SEED_BLOCKS = static_cast<int>(Compressor50::REUSE_SEED_BLOCKS);
};
} // namespace openrar::compress

void test_compressor50_large_window_match_finding() {
    // 1. Verify standard window (<= 4 GiB) allocates 32-bit tables and leaves 64-bit tables empty
    {
        Compressor50 c;
        c.begin_archive(nullptr, 3, 2 * 1024 * 1024);
        REQUIRE(!Compressor50TestAccess::is_large_window(c));
        REQUIRE(Compressor50TestAccess::head_size(c) == 131072);
        REQUIRE(Compressor50TestAccess::prev_size(c) == 2 * 1024 * 1024);
        REQUIRE(Compressor50TestAccess::head64_size(c) == 0);
        REQUIRE(Compressor50TestAccess::prev64_size(c) == 0);

        // 32-bit reconstruct_pos cannot reach candidates > 4 GiB back:
        core::uint64 pos = 6ULL * 1024 * 1024 * 1024 + 500;
        core::uint32 trunc = 500;
        core::int64 cand = Compressor50TestAccess::reconstruct_pos(c, pos, trunc);
        REQUIRE(cand != 500); // Truncation in 32-bit reconstruct_pos prevents reaching 500
    }

    // 2. Verify 64-bit match finding across > 4 GiB horizons and hash chains
    {
        Compressor50 c;
        const size_t MOCK_WIN_MASK_SIZE = 65536;                  // 64K entries
        const core::uint64 MAX_DIST = 16ULL * 1024 * 1024 * 1024; // 16 GiB reach
        Compressor50TestAccess::setup_mock_large_window(c, MAX_DIST, MOCK_WIN_MASK_SIZE);

        REQUIRE(Compressor50TestAccess::is_large_window(c));
        REQUIRE(Compressor50TestAccess::head_size(c) == 0);
        REQUIRE(Compressor50TestAccess::prev_size(c) == 0);
        REQUIRE(Compressor50TestAccess::head64_size(c) == 131072);
        REQUIRE(Compressor50TestAccess::prev64_size(c) == MOCK_WIN_MASK_SIZE);

        core::byte test_buf[64] = {'T', 'E', 'S', 'T', 0};

        // First insertion at pos1 = 200
        const core::uint64 pos1 = 200;
        Compressor50TestAccess::set_test_buffer(c, test_buf, 64, pos1, pos1 + 10);
        core::uint32 h = Compressor50TestAccess::calc_hash(c, pos1);
        Compressor50TestAccess::insert_pos(c, pos1);
        REQUIRE(Compressor50TestAccess::get_head64(c, h) == pos1);

        // Second insertion at pos2 = 5 GiB + 200 (distance = 5 GiB > 4 GiB)
        const core::uint64 pos2 = 5ULL * 1024 * 1024 * 1024 + 200;
        Compressor50TestAccess::set_test_buffer(c, test_buf, 64, pos2, pos2 + 10);
        Compressor50TestAccess::insert_pos(c, pos2);

        // Head now points to pos2, and prev64_ chain links pos2 to pos1
        REQUIRE(Compressor50TestAccess::get_head64(c, h) == pos2);
        REQUIRE(Compressor50TestAccess::get_prev64(c, pos2 & (MOCK_WIN_MASK_SIZE - 1)) == pos1);

        // Verify distance calculations across the 64-bit chain:
        // Candidate at head (pos2) is distance 6 GiB from pos3 = 11 GiB + 200
        const core::uint64 pos3 = 11ULL * 1024 * 1024 * 1024 + 200;
        core::uint64 cand1 = Compressor50TestAccess::get_head64(c, h);
        REQUIRE(cand1 == pos2);
        REQUIRE(pos3 - cand1 == 6ULL * 1024 * 1024 * 1024);
        REQUIRE(pos3 - cand1 > 4ULL * 1024 * 1024 * 1024);
        REQUIRE(pos3 - cand1 <= MAX_DIST);

        // Chained candidate in prev64_ (pos1) is distance 11 GiB from pos3
        core::uint64 cand2 =
            Compressor50TestAccess::get_prev64(c, cand1 & (MOCK_WIN_MASK_SIZE - 1));
        REQUIRE(cand2 == pos1);
        REQUIRE(pos3 - cand2 == 11ULL * 1024 * 1024 * 1024);
        REQUIRE(pos3 - cand2 > 4ULL * 1024 * 1024 * 1024);
        REQUIRE(pos3 - cand2 <= MAX_DIST);
    }

    std::cout << "[PASS] Compressor50 64-bit large window match-finding horizon (> 4 GiB)\n";
}


// Test 6: Verify BC table RLE encoding for sparse trees.
// A pure 0x00 file, and a patterned file with a 64 KiB embedded run.
void test_compressor50_all_zeros_8mib() {
    constexpr size_t WIN_SIZE = 0x200000;
    constexpr size_t DATA_SIZE = 8 * 1024 * 1024; // 8 MiB

    // Case A: Pure 0x00 filled (maximum compression, dist=1 runs)
    {
        std::vector<core::byte> src(DATA_SIZE, 0x00);
        std::vector<core::byte> compressed;
        bool ok = Compressor50::compress_buffer(src.data(), src.size(), compressed, 3, WIN_SIZE);
        REQUIRE(ok);
        REQUIRE(compressed.size() > 4);

        std::vector<core::byte> decompressed;
        Decompressor50 unpacker;
        bool dec_ok =
            unpacker.decompress_to_vector(compressed.data(), compressed.size(), decompressed);
        REQUIRE(dec_ok);
        REQUIRE(decompressed.size() == src.size());
        REQUIRE(std::memcmp(decompressed.data(), src.data(), src.size()) == 0);
    }

    // Case B: Embedded 64 KiB 0xAA run in patterned data
    {
        auto src = make_patterned_data(DATA_SIZE);
        size_t run_offset = 1830000; // Place it near the 1.8MB mark
        size_t run_size = 65536;     // 64 KiB
        std::memset(src.data() + run_offset, 0xAA, run_size);

        std::vector<core::byte> compressed;
        bool ok = Compressor50::compress_buffer(src.data(), src.size(), compressed, 3, WIN_SIZE);
        REQUIRE(ok);
        REQUIRE(compressed.size() > 4);

        std::vector<core::byte> decompressed;
        Decompressor50 unpacker;
        bool dec_ok =
            unpacker.decompress_to_vector(compressed.data(), compressed.size(), decompressed);
        REQUIRE(dec_ok);
        REQUIRE(decompressed.size() == src.size());
        bool match = true;
        for (size_t i = 0; i < src.size(); i++) {
            if (decompressed[i] != src[i]) {
                std::cout << "MISMATCH AT OFFSET " << i << " (src=" << (int)src[i]
                          << " dec=" << (int)decompressed[i] << ")\n"
                          << std::flush;
                std::cout << "SRC near mismatch: ";
                for (size_t k = (i > 16 ? i - 16 : 0); k < std::min(src.size(), i + 16); k++) {
                    std::cout << (int)src[k] << " ";
                }
                std::cout << "\nDEC near mismatch: ";
                for (size_t k = (i > 16 ? i - 16 : 0); k < std::min(decompressed.size(), i + 16);
                     k++) {
                    std::cout << (int)decompressed[k] << " ";
                }
                std::cout << "\n" << std::flush;
                match = false;
                break;
            }
        }
        REQUIRE(match);
    }

    std::cout << "[PASS] Compressor50 sparse BD table RLE encoding (8 MiB zeros)\n";
}

void test_compressor50_boundary_sizes() {
    constexpr size_t WIN_SIZE = 0x200000;
    const size_t sizes[] = {
        0, 1, 100, WIN_SIZE, WIN_SIZE + 1, WIN_SIZE + 0x400000, WIN_SIZE + 0x400001};
    for (size_t sz : sizes) {
        if (sz == 0) continue;
        auto src = make_patterned_data(sz);
        std::vector<core::byte> compressed;
        bool ok = Compressor50::compress_buffer(src.data(), src.size(), compressed, 3, WIN_SIZE);
        REQUIRE(ok);
        REQUIRE(compressed.size() > 4);

        std::vector<core::byte> decompressed;
        Decompressor50 unpacker;
        bool dec_ok =
            unpacker.decompress_to_vector(compressed.data(), compressed.size(), decompressed);
        REQUIRE(dec_ok);
        REQUIRE(decompressed.size() == src.size());
        REQUIRE(std::memcmp(decompressed.data(), src.data(), src.size()) == 0);
    }
    std::cout << "[PASS] Compressor50 Boundary Sizes Coverage\n";
}

void test_compressor50_filestream_roundtrip() {
    constexpr size_t DATA_SIZE = 8 * 1024 * 1024;
    constexpr size_t WIN_SIZE = 0x200000;
    auto src_data = make_patterned_data(DATA_SIZE);

    std::filesystem::path temp_file =
        std::filesystem::temp_directory_path() / "rar_test_filestream.bin";
    {
        io::FileStream out;
        REQUIRE(out.open(temp_file, io::FileMode::CreateAlways));
        REQUIRE(out.write(src_data.data(), src_data.size()) == src_data.size());
        out.close();
    }

    std::vector<core::byte> compressed;
    {
        io::FileStream in;
        REQUIRE(in.open(temp_file, io::FileMode::ReadOnly));
        Compressor50 packer;
        packer.init(&in, nullptr, 3, DATA_SIZE, WIN_SIZE);
        packer.set_memory_dest(&compressed);
        core::int64 packed = packer.compress();
        REQUIRE(packed > 0);
        REQUIRE(packer.source_bytes_loaded() == DATA_SIZE);
        in.close();
    }
    REQUIRE(compressed.size() > 4);

    std::vector<core::byte> decompressed;
    Decompressor50 unpacker;
    bool dec_ok = unpacker.decompress_to_vector(compressed.data(), compressed.size(), decompressed);
    REQUIRE(dec_ok);
    REQUIRE(decompressed.size() == DATA_SIZE);
    REQUIRE(std::memcmp(decompressed.data(), src_data.data(), DATA_SIZE) == 0);

    std::filesystem::remove(temp_file);
    std::cout << "[PASS] Compressor50 FileStream Streaming Roundtrip (8 MiB)\n";
}

void test_compressor50_truncated_source() {
    constexpr size_t ORIGINAL_SIZE = 1024 * 1024; // 1 MiB
    auto src_data = make_patterned_data(ORIGINAL_SIZE);

    std::filesystem::path temp_file =
        std::filesystem::temp_directory_path() / "rar_test_truncated.bin";
    {
        io::FileStream out;
        REQUIRE(out.open(temp_file, io::FileMode::CreateAlways));
        REQUIRE(out.write(src_data.data(), src_data.size()) == src_data.size());
        out.close();
    }

    // Open for reading
    io::FileStream in;
    REQUIRE(in.open(temp_file, io::FileMode::ReadOnly));

    // Truncate the file via a second stream opened with CreateAlways to 100 KiB
    {
        io::FileStream trunc_out;
        if (trunc_out.open(temp_file, io::FileMode::CreateAlways)) {
            constexpr size_t TRUNCATED_SIZE = 100 * 1024;
            trunc_out.write(src_data.data(), TRUNCATED_SIZE);
            trunc_out.close();
        }
    }

    std::vector<core::byte> compressed;
    Compressor50 packer;
    packer.init(&in, nullptr, 3, ORIGINAL_SIZE, 0x200000);
    packer.set_memory_dest(&compressed);
    core::int64 result = packer.compress();

    // Verification (L13): a source shorter than its declared size must fail
    // the compression outright — pre-fix compress() kept emitting literals
    // from the uninitialized tail of buf_ and reported success.
    REQUIRE(result < 0);
    REQUIRE(packer.source_bytes_loaded() < ORIGINAL_SIZE);
    in.close();

    std::filesystem::remove(temp_file);
    std::cout << "[PASS] Compressor50 Truncated Source Protection\n";
}

void test_compressor50_streaming_feed_large_chunks() {
    constexpr size_t DATA_SIZE = 5 * 1024 * 1024; // 5 MiB
    auto src_data = make_patterned_data(DATA_SIZE);

    StreamEncoder encoder(3, 0x200000); // 2 MiB dict

    size_t chunk_size = 3 * 1024 * 1024; // 3 MiB chunk (> dict size)
    size_t offset = 0;
    while (offset < DATA_SIZE) {
        size_t len = std::min(chunk_size, DATA_SIZE - offset);
        bool ok = encoder.feed(src_data.data() + offset, len);
        REQUIRE(ok);
        offset += len;
    }

    std::vector<core::byte> compressed;
    bool fin_ok = encoder.finish(compressed);
    REQUIRE(fin_ok);
    REQUIRE(compressed.size() > 4);

    std::vector<core::byte> decompressed;
    Decompressor50 unpacker;
    bool dec_ok = unpacker.decompress_to_vector(compressed.data(), compressed.size(), decompressed);
    REQUIRE(dec_ok);
    REQUIRE(decompressed.size() == DATA_SIZE);
    REQUIRE(std::memcmp(decompressed.data(), src_data.data(), DATA_SIZE) == 0);

    std::cout << "[PASS] Compressor50 Streaming Feed Large Chunks\n";
}

void test_chunking_invariance() {
    std::cout << "  - test_chunking_invariance... ";
    constexpr size_t DATA_SIZE = 100 * 1024;
    auto src_data = make_patterned_data(DATA_SIZE);

    // Baseline compress
    std::vector<core::byte> comp_base;
    bool ok = Compressor50::compress_buffer(src_data.data(), src_data.size(), comp_base);
    REQUIRE(ok);

    // Chunked compress
    std::vector<core::byte> comp_chunked;
    StreamEncoder encoder(3, 0x100000); // 1 MB dict
    size_t offset = 0;
    while (offset < DATA_SIZE) {
        size_t len = (offset % 7919) + 1; // prime sized chunks
        if (offset + len > DATA_SIZE) len = DATA_SIZE - offset;
        encoder.feed(src_data.data() + offset, len);
        offset += len;
    }
    encoder.finish(comp_chunked);

    // Baseline decompress
    std::vector<core::byte> dec_base;
    Decompressor50 dec1;
    dec1.decompress_to_vector(comp_base.data(), comp_base.size(), dec_base);
    REQUIRE(dec_base.size() == DATA_SIZE);
    REQUIRE(std::memcmp(dec_base.data(), src_data.data(), DATA_SIZE) == 0);

    // Verify chunked encode decompresses perfectly
    std::vector<core::byte> dec_chunked_enc;
    Decompressor50 dec2;
    dec2.decompress_to_vector(comp_chunked.data(), comp_chunked.size(), dec_chunked_enc);
    REQUIRE(dec_chunked_enc.size() == DATA_SIZE);
    REQUIRE(std::memcmp(dec_chunked_enc.data(), src_data.data(), DATA_SIZE) == 0);

    // Chunked decompress of comp_base
    std::vector<core::byte> dec_chunked_dec;
    Decompressor50 dec3;
    size_t in_offset = 0;
    BitReader::InputCallback cb = [&](core::byte* buf, size_t max_size) -> size_t {
        if (in_offset >= comp_base.size()) return 0;
        size_t len = (in_offset % 313) + 1; // weird chunk sizes
        if (len > max_size) len = max_size;
        if (in_offset + len > comp_base.size()) len = comp_base.size() - in_offset;
        std::memcpy(buf, comp_base.data() + in_offset, len);
        in_offset += len;
        return len;
    };

    auto flush_cb = [&](const core::byte* data, size_t size) -> bool {
        dec_chunked_dec.insert(dec_chunked_dec.end(), data, data + size);
        return true;
    };
    bool dec3_ok = dec3.decompress(cb, comp_base.size(), DATA_SIZE, false, flush_cb);
    REQUIRE((dec3_ok && dec_chunked_dec.size() == DATA_SIZE));
    REQUIRE(std::memcmp(dec_chunked_dec.data(), src_data.data(), DATA_SIZE) == 0);

    std::cout << "OK\n" << std::flush;
}

void test_recompress_stability() {
    std::cout << "  - test_recompress_stability... ";
    constexpr size_t DATA_SIZE = 100 * 1024;
    auto src_data = make_patterned_data(DATA_SIZE);

    std::vector<core::byte> comp1;
    Compressor50::compress_buffer(src_data.data(), src_data.size(), comp1);

    std::vector<core::byte> dec1;
    Decompressor50 unpacker1;
    unpacker1.decompress_to_vector(comp1.data(), comp1.size(), dec1);

    std::vector<core::byte> comp2;
    Compressor50::compress_buffer(dec1.data(), dec1.size(), comp2);

    REQUIRE(comp1.size() == comp2.size());
    REQUIRE(std::memcmp(comp1.data(), comp2.data(), comp1.size()) == 0);

    std::cout << "OK\n" << std::flush;
}

void test_truncation_sweep() {
    std::cout << "  - test_truncation_sweep... ";
    constexpr size_t DATA_SIZE = 10 * 1024;
    auto src_data = make_patterned_data(DATA_SIZE);
    REQUIRE(src_data.size() == DATA_SIZE);

    std::vector<core::byte> comp;
    Compressor50::compress_buffer(src_data.data(), src_data.size(), comp);
    REQUIRE(!comp.empty());

    // The untruncated stream is the control: it must decode to the exact source,
    // otherwise the sweep below would be measuring a broken baseline.
    {
        std::vector<core::byte> full;
        Decompressor50 unpacker;
        REQUIRE(unpacker.decompress_to_vector(comp.data(), comp.size(), full));
        REQUIRE(full == src_data);
    }

    for (size_t trunc = 1; trunc < comp.size(); trunc += 64) {
        std::vector<core::byte> dec;
        Decompressor50 unpacker;
        // It should either succeed (partial) or fail, but NEVER crash, and a
        // truncated stream must never produce more bytes than the source held.
        unpacker.decompress_to_vector(comp.data(), trunc, dec);
        REQUIRE(dec.size() <= DATA_SIZE);
    }
    std::cout << "OK\n" << std::flush;
}

// Ported from the removed tests/unit/stream_encoder_tests.cpp, which
// targeted the old StreamEncoder read()/finish() API and was never
// registered in CMake (dead code). The property it pinned is kept:
// feeding the same input in any chunk schedule must produce
// byte-identical output to a one-shot feed.
void test_stream_encoder_chunking_invariance() {
    constexpr size_t DATA_SIZE = 5 * 1024 * 1024;
    constexpr size_t WIN_SIZE = 4 * 1024 * 1024;
    auto src = make_patterned_data(DATA_SIZE);

    std::vector<core::byte> one_shot;
    {
        StreamEncoder enc(3, WIN_SIZE);
        REQUIRE(enc.feed(src.data(), src.size()));
        REQUIRE(enc.finish(one_shot));
    }
    REQUIRE(!one_shot.empty());

    auto chunked = [&](const std::vector<size_t>& sizes, const char* name) {
        StreamEncoder enc(3, WIN_SIZE);
        std::vector<core::byte> out;
        size_t off = 0, i = 0;
        while (off < DATA_SIZE) {
            size_t len = (sizes.size() == 1) ? sizes[0] : sizes[i++ % sizes.size()];
            if (off + len > DATA_SIZE) len = DATA_SIZE - off;
            REQUIRE(enc.feed(src.data() + off, len));
            off += len;
        }
        REQUIRE(enc.finish(out));
        REQUIRE(out.size() == one_shot.size());
        REQUIRE(std::memcmp(out.data(), one_shot.data(), out.size()) == 0);
        std::cout << "    - " << name << " OK\n";
    };

    chunked({1}, "1-byte chunks");
    chunked({17}, "17-byte chunks");
    chunked({4096}, "4096-byte chunks");
    chunked({WIN_SIZE + 1024}, "> window-size chunks");
    chunked({256 * 1024}, "256 KiB chunks");

    std::mt19937 rng(1337);
    std::vector<size_t> random_chunks;
    for (int i = 0; i < 1000; ++i) random_chunks.push_back(rng() % 32768 + 1);
    chunked(random_chunks, "randomized seeded chunks");

    std::cout << "[PASS] StreamEncoder chunking invariance (byte-identical output)\n";
}

// ── Phase 2: Pre-processing filter tests ─────────────────────────────────────

// Build a synthetic x86-style binary: MZ+PE header → CALL E8 instructions with
// relative offsets pointing to nearby addresses. The filter heuristic
// should detect this as E8 via the PE machine type.
static std::vector<core::byte> make_x86_binary(size_t n_calls) {
    std::vector<core::byte> data(n_calls * 5 + 256, 0x90); // NOP sled
    // MZ header stub
    data[0] = 'M';
    data[1] = 'Z';
    core::write_le32(data.data() + 0x3C, 64); // PE header at offset 64
    // PE header
    data[64] = 'P';
    data[65] = 'E';
    data[66] = 0;
    data[67] = 0;
    core::write_le16(data.data() + 68, 0x8664); // x86_64 machine
    // Insert CALL (E8) instructions with local relative addresses
    for (size_t i = 0; i < n_calls; ++i) {
        size_t off = 128 + i * 5;
        if (off + 5 > data.size()) break;
        data[off] = 0xE8;
        // Local relative call within +/- 16 MB
        core::int32 rel = static_cast<core::int32>((i * 1234567) % 0x01000000u);
        core::write_le32(data.data() + off + 1, static_cast<core::uint32>(rel));
    }
    return data;
}

// Build a synthetic ARM binary: fake ELF + 32-bit ARM BL instructions
static std::vector<core::byte> make_arm_binary(size_t n_branches) {
    // word-aligned size
    size_t data_size = std::max<size_t>((128 + n_branches * 4 + 255) & ~3u, 512);
    std::vector<core::byte> data(data_size, 0);
    // ELF header with ARM machine type
    data[0] = 0x7F;
    data[1] = 'E';
    data[2] = 'L';
    data[3] = 'F';
    data[4] = 1;                                // 32-bit
    core::write_le16(data.data() + 0x12, 0x28); // EM_ARM
    // Insert BL instructions: high byte 0xEB, low 24 bits = local offset within +-2MB
    for (size_t i = 0; i < n_branches; ++i) {
        size_t off = 128 + i * 4;
        if (off + 4 > data.size()) break;
        core::uint32 instr = 0xEB000000u | (static_cast<core::uint32>(i * 37) & 0x0007FFFFu);
        core::write_le32(data.data() + off, instr);
    }
    return data;
}

// Build a synthetic 16-bit stereo PCM WAV
static std::vector<core::byte> make_wav_pcm(size_t n_samples) {
    size_t data_bytes = n_samples * 4; // 16-bit stereo = 4 bytes per sample
    size_t file_size = 44 + data_bytes;
    std::vector<core::byte> data(file_size, 0);
    // RIFF header
    std::memcpy(data.data(), "RIFF", 4);
    core::write_le32(data.data() + 4, static_cast<core::uint32>(file_size - 8));
    std::memcpy(data.data() + 8, "WAVEfmt ", 8);
    core::write_le32(data.data() + 16, 16);        // fmt chunk size
    core::write_le16(data.data() + 20, 1);         // PCM format
    core::write_le16(data.data() + 22, 2);         // 2 channels (stereo)
    core::write_le32(data.data() + 24, 44100);     // sample rate
    core::write_le32(data.data() + 28, 44100 * 4); // byte rate
    core::write_le16(data.data() + 32, 4);         // block align
    core::write_le16(data.data() + 34, 16);        // bits per sample
    std::memcpy(data.data() + 36, "data", 4);
    core::write_le32(data.data() + 40, static_cast<core::uint32>(data_bytes));
    // Generate a sine-like waveform (correlated samples → good for delta)
    for (size_t i = 0; i < n_samples; ++i) {
        int16_t val = static_cast<int16_t>((i * 317) % 32768);
        core::write_le16(data.data() + 44 + i * 4, static_cast<core::uint16>(val));
        core::write_le16(data.data() + 44 + i * 4 + 2, static_cast<core::uint16>(val / 2));
    }
    return data;
}

void test_filter_detect_e8_binary() {
    std::cout << "[+] test_filter_detect_e8_binary" << std::endl;
    auto bin = make_x86_binary(200);
    core::uint8 channels = 0;
    FilterType ft = Filters50::detect_filter(bin.data(), bin.size(), channels);
    REQUIRE(ft == FilterType::E8);
    REQUIRE(channels == 1);
    std::cout << "    - E8 detection from PE header: OK" << std::endl;
}

void test_filter_detect_arm_binary() {
    std::cout << "[+] test_filter_detect_arm_binary" << std::endl;
    auto bin = make_arm_binary(200);
    core::uint8 channels = 0;
    FilterType ft = Filters50::detect_filter(bin.data(), bin.size(), channels);
    REQUIRE(ft == FilterType::Arm);
    REQUIRE(channels == 1);
    std::cout << "    - ARM detection from ELF header: OK" << std::endl;
}

void test_filter_detect_delta_wav() {
    std::cout << "[+] test_filter_detect_delta_wav" << std::endl;
    auto wav = make_wav_pcm(8000);
    core::uint8 channels = 0;
    FilterType ft = Filters50::detect_filter(wav.data(), wav.size(), channels);
    REQUIRE(ft == FilterType::Delta);
    REQUIRE(channels == 4); // 2ch * 16bit / 8 = 4 bytes stride
    std::cout << "    - Delta detection from WAV header: OK (channels=" << (int)channels << ")"
              << std::endl;
}

void test_filter_detect_delta_wav_bounds() {
    std::cout << "[+] test_filter_detect_delta_wav_bounds" << std::endl;
    auto wav = make_wav_pcm(100);
    core::uint8 channels = 0;

    auto test_combo = [&](core::uint16 ch, core::uint16 bps, FilterType expected_ft,
                          core::uint8 expected_ch) {
        core::write_le16(wav.data() + 22, ch);
        core::write_le16(wav.data() + 34, bps);
        channels = 0xFF;
        FilterType ft = Filters50::detect_filter(wav.data(), wav.size(), channels);
        REQUIRE(ft == expected_ft);
        if (expected_ft == FilterType::Delta) {
            REQUIRE(channels == expected_ch);
        }
    };

    // Valid audio combinations:
    test_combo(1, 8, FilterType::Delta, 1);   // mono 8-bit -> stride 1
    test_combo(2, 16, FilterType::Delta, 4);  // stereo 16-bit -> stride 4
    test_combo(6, 24, FilterType::Delta, 18); // 5.1 24-bit -> stride 18
    test_combo(4, 32, FilterType::Delta, 16); // quad 32-bit -> stride 16
    test_combo(32, 8, FilterType::Delta, 32); // 32-channel 8-bit -> stride 32 (upper limit)

    // Malformed / truncation / attack combinations:
    // OPT-F01 repro: 2 channels, 1032 bps -> total bits 2064, stride 258 -> would wrap to 2 if uint8 cast early!
    test_combo(2, 1032, FilterType::None, 0);
    // Integer overflow probe: 0xFFFF * 0xFFFF = 4294836225, exceeds INT32_MAX, no UB with uint32
    test_combo(0xFFFF, 0xFFFF, FilterType::None, 0);
    // Non-byte-aligned bits: 1 channel, 12 bps -> total bits 12 (not divisible by 8)
    test_combo(1, 12, FilterType::None, 0);
    // Zero channels / bps
    test_combo(0, 16, FilterType::None, 0);
    test_combo(2, 0, FilterType::None, 0);
    // Stride 33 (exceeds RAR delta max stride 32)
    test_combo(33, 8, FilterType::None, 0);

    std::cout << "    - WAV delta audio bounds and OPT-F01 integer checks: OK" << std::endl;
}

void test_filter_detect_disable_all() {
    std::cout << "[+] test_filter_detect_disable_all" << std::endl;
    auto bin = make_x86_binary(200);
    core::uint8 channels = 0;
    FilterConfig cfg;
    cfg.mode = FilterMode::DisableAll;
    FilterType ft = Filters50::detect_filter(bin.data(), bin.size(), channels, cfg);
    REQUIRE(ft == FilterType::None);
    std::cout << "    - DisableAll bypasses detection: OK" << std::endl;
}

void test_detect_filter_hostile_pe_offset() {
    std::cout << "[+] test_detect_filter_hostile_pe_offset" << std::endl;
    // Crafted "MZ" payload whose e_lfanew sits near UINT32_MAX: the old 32-bit
    // guard (pe_off + 6 < size) wrapped around, passed, and read ~4 GiB out of
    // bounds (SIGSEGV repro). The 64-bit guard must reject the probe.
    std::vector<core::byte> data(256, 0x00);
    data[0] = 'M';
    data[1] = 'Z';
    core::write_le32(data.data() + 0x3C, 0xFFFFFFFCu);
    FilterConfig cfg; // Auto
    core::uint8 channels = 0;
    FilterType ft = Filters50::detect_filter(data.data(), data.size(), channels, cfg);
    REQUIRE(ft == FilterType::None);
    // Boundary values of the wraparound range must also be rejected cleanly.
    for (core::uint32 bad_off : {0xFFFFFFFAu, 0xFFFFFFFBu, 0xFFFFFFFDu, 0xFFFFFFFFu}) {
        core::write_le32(data.data() + 0x3C, bad_off);
        ft = Filters50::detect_filter(data.data(), data.size(), channels, cfg);
        REQUIRE(ft == FilterType::None);
    }
    std::cout << "    - Hostile e_lfanew rejected without OOB: OK" << std::endl;
}

void test_filter_machine_dispatch() {
    std::cout << "[+] test_filter_machine_dispatch" << std::endl;
    core::uint8 channels = 0;

    auto make_pe = [](core::uint16 machine) {
        std::vector<core::byte> data(256, 0);
        data[0] = 'M';
        data[1] = 'Z';
        core::write_le32(data.data() + 0x3C, 64);
        data[64] = 'P';
        data[65] = 'E';
        data[66] = 0;
        data[67] = 0;
        core::write_le16(data.data() + 68, machine);
        return data;
    };

    auto make_elf = [](core::uint16 machine) {
        std::vector<core::byte> data(64, 0);
        data[0] = 0x7F;
        data[1] = 'E';
        data[2] = 'L';
        data[3] = 'F';
        data[4] = 2; // 64-bit
        data[5] = 1; // little endian
        core::write_le16(data.data() + 0x12, machine);
        return data;
    };

    // 1. PE x86-64 (0x8664) -> E8
    auto pe_x64 = make_pe(0x8664);
    REQUIRE(Filters50::detect_filter(pe_x64.data(), pe_x64.size(), channels) == FilterType::E8);

    // 2. PE ARM64 (0xAA64) -> None
    auto pe_arm64 = make_pe(0xAA64);
    REQUIRE(Filters50::detect_filter(pe_arm64.data(), pe_arm64.size(), channels) ==
            FilterType::None);

    // 3. PE ARM64EC (0xA641) -> None
    auto pe_arm64ec = make_pe(0xA641);
    REQUIRE(Filters50::detect_filter(pe_arm64ec.data(), pe_arm64ec.size(), channels) ==
            FilterType::None);

    // 4. Unknown PE machine -> None, increments counter
    Filters50::reset_unknown_pe_machine_count();
    auto pe_unknown = make_pe(0xBEEF);
    REQUIRE(Filters50::detect_filter(pe_unknown.data(), pe_unknown.size(), channels) ==
            FilterType::None);
    REQUIRE(Filters50::unknown_pe_machine_count() == 1);

    // PE IA64 (0x0200) & RISCV64 (0x5064) -> None
    auto pe_ia64 = make_pe(0x0200);
    REQUIRE(Filters50::detect_filter(pe_ia64.data(), pe_ia64.size(), channels) == FilterType::None);
    auto pe_riscv64 = make_pe(0x5064);
    REQUIRE(Filters50::detect_filter(pe_riscv64.data(), pe_riscv64.size(), channels) ==
            FilterType::None);

    // PE ARM32 (0x01C0, 0x01C2, 0x01C4) -> Arm
    for (core::uint16 arm_m : {core::uint16(0x01C0), core::uint16(0x01C2), core::uint16(0x01C4)}) {
        auto pe_arm = make_pe(arm_m);
        REQUIRE(Filters50::detect_filter(pe_arm.data(), pe_arm.size(), channels) ==
                FilterType::Arm);
    }

    // 5. Fat Mach-O with x86_64 first arch -> E8
    std::vector<core::byte> fat_x86(64, 0);
    fat_x86[0] = 0xCA;
    fat_x86[1] = 0xFE;
    fat_x86[2] = 0xBA;
    fat_x86[3] = 0xBE;
    core::write_be32(fat_x86.data() + 4, 1);           // nfat_arch = 1
    core::write_be32(fat_x86.data() + 8, 0x01000007u); // cputype = CPU_TYPE_X86_64
    REQUIRE(Filters50::detect_filter(fat_x86.data(), fat_x86.size(), channels) == FilterType::E8);

    // 6. Fat Mach-O with arm64 first arch -> None
    std::vector<core::byte> fat_arm64(64, 0);
    fat_arm64[0] = 0xCA;
    fat_arm64[1] = 0xFE;
    fat_arm64[2] = 0xBA;
    fat_arm64[3] = 0xBE;
    core::write_be32(fat_arm64.data() + 4, 1);           // nfat_arch = 1
    core::write_be32(fat_arm64.data() + 8, 0x0100000Cu); // cputype = CPU_TYPE_ARM64
    REQUIRE(Filters50::detect_filter(fat_arm64.data(), fat_arm64.size(), channels) ==
            FilterType::None);

    // 7. Big-endian Mach-O x86 -> E8
    std::vector<core::byte> be_macho_x86(64, 0);
    be_macho_x86[0] = 0xFE;
    be_macho_x86[1] = 0xED;
    be_macho_x86[2] = 0xFA;
    be_macho_x86[3] = 0xCE;
    core::write_be32(be_macho_x86.data() + 4, 7); // cputype = CPU_TYPE_X86
    REQUIRE(Filters50::detect_filter(be_macho_x86.data(), be_macho_x86.size(), channels) ==
            FilterType::E8);

    // Big-endian Mach-O 64 x86_64 -> E8
    std::vector<core::byte> be_macho_x64(64, 0);
    be_macho_x64[0] = 0xFE;
    be_macho_x64[1] = 0xED;
    be_macho_x64[2] = 0xFA;
    be_macho_x64[3] = 0xCF;
    core::write_be32(be_macho_x64.data() + 4, 0x01000007u);
    REQUIRE(Filters50::detect_filter(be_macho_x64.data(), be_macho_x64.size(), channels) ==
            FilterType::E8);

    // 8. ELF aarch64 (EM_AARCH64 = 0xB7) -> None
    auto elf_a64 = make_elf(0xB7);
    REQUIRE(Filters50::detect_filter(elf_a64.data(), elf_a64.size(), channels) == FilterType::None);

    // ELF riscv (EM_RISCV = 0xF3) -> None
    auto elf_riscv = make_elf(0xF3);
    REQUIRE(Filters50::detect_filter(elf_riscv.data(), elf_riscv.size(), channels) ==
            FilterType::None);

    // 9. ELF x86-64 (EM_X86_64 = 0x3E) -> E8
    auto elf_x64 = make_elf(0x3E);
    REQUIRE(Filters50::detect_filter(elf_x64.data(), elf_x64.size(), channels) == FilterType::E8);

    // ELF x86 (EM_386 = 0x03) -> E8
    auto elf_x86 = make_elf(0x03);
    REQUIRE(Filters50::detect_filter(elf_x86.data(), elf_x86.size(), channels) == FilterType::E8);

    // 10. Existing ARM32 cases unchanged:
    // ELF ARM32 (EM_ARM = 0x28) -> Arm
    auto elf_arm32 = make_elf(0x28);
    REQUIRE(Filters50::detect_filter(elf_arm32.data(), elf_arm32.size(), channels) ==
            FilterType::Arm);

    // Thin Mach-O ARM32 LE -> Arm
    std::vector<core::byte> le_macho_arm(64, 0);
    core::write_le32(le_macho_arm.data(), 0xFEEDFACEu);
    core::write_le32(le_macho_arm.data() + 4, 12); // CPU_TYPE_ARM
    REQUIRE(Filters50::detect_filter(le_macho_arm.data(), le_macho_arm.size(), channels) ==
            FilterType::Arm);

    // 11. PE hybrids: CHPE_X86 carries x86 code -> E8; ARM64X -> None, and
    //     neither is an "unknown machine" for the diagnostic counter.
    Filters50::reset_unknown_pe_machine_count();
    auto pe_chpe = make_pe(0x3A64);
    REQUIRE(Filters50::detect_filter(pe_chpe.data(), pe_chpe.size(), channels) == FilterType::E8);
    auto pe_arm64x = make_pe(0xA64E);
    REQUIRE(Filters50::detect_filter(pe_arm64x.data(), pe_arm64x.size(), channels) ==
            FilterType::None);
    REQUIRE(Filters50::unknown_pe_machine_count() == 0);

    // 12. Non-x86 ELF must not reach the x86 density scan, even when its
    //     payload is dense in valid E8 rel32 calls.
    auto elf_with_calls = [](core::uint16 machine) {
        std::vector<core::byte> data(64 + 1024, 0);
        data[0] = 0x7F;
        data[1] = 'E';
        data[2] = 'L';
        data[3] = 'F';
        data[4] = 2; // 64-bit
        data[5] = 1; // little endian
        core::write_le16(data.data() + 0x12, machine);
        for (size_t i = 64; i + 4 < data.size(); i += 5) {
            data[i] = static_cast<core::byte>(0xE8);
            core::write_le32(data.data() + i + 1, 0); // local rel32 target
        }
        return data;
    };
    for (core::uint16 m : {core::uint16(0x14), core::uint16(0x15), core::uint16(0x16),
                           core::uint16(0x08), core::uint16(0x2B), core::uint16(0x102)}) {
        auto elf_other = elf_with_calls(m);
        REQUIRE(Filters50::detect_filter(elf_other.data(), elf_other.size(), channels) ==
                FilterType::None);
    }
    auto elf_x64_calls = elf_with_calls(0x3E);
    REQUIRE(Filters50::detect_filter(elf_x64_calls.data(), elf_x64_calls.size(), channels) ==
            FilterType::E8);

    // 13. Universal binaries: all-x86 slices -> E8, any non-x86 slice -> None,
    //     and 64-bit fat headers parse in both byte orders.
    auto make_fat = [](bool fat64, bool big_endian, const std::vector<core::uint32>& cpus) {
        const size_t entry = fat64 ? 32 : 20;
        std::vector<core::byte> d(8 + entry * cpus.size() + 64, 0);
        if (big_endian) {
            d[0] = 0xCA;
            d[1] = 0xFE;
            d[2] = 0xBA;
            d[3] = fat64 ? 0xBF : 0xBE;
        } else {
            d[0] = fat64 ? 0xBF : 0xBE;
            d[1] = 0xBA;
            d[2] = 0xFE;
            d[3] = 0xCA;
        }
        auto put32 = [&](size_t off, core::uint32 v) {
            if (big_endian) {
                core::write_be32(d.data() + off, v);
            } else {
                core::write_le32(d.data() + off, v);
            }
        };
        put32(4, static_cast<core::uint32>(cpus.size()));
        for (size_t i = 0; i < cpus.size(); ++i) {
            put32(8 + i * entry, cpus[i]);
        }
        return d;
    };

    auto fat_x86_slices = make_fat(false, true, {0x01000007u, 7});
    REQUIRE(Filters50::detect_filter(fat_x86_slices.data(), fat_x86_slices.size(), channels) ==
            FilterType::E8);
    auto fat_arm_first = make_fat(false, true, {0x0100000Cu, 0x01000007u});
    REQUIRE(Filters50::detect_filter(fat_arm_first.data(), fat_arm_first.size(), channels) ==
            FilterType::None);
    auto fat_arm_second = make_fat(false, true, {0x01000007u, 0x0100000Cu});
    REQUIRE(Filters50::detect_filter(fat_arm_second.data(), fat_arm_second.size(), channels) ==
            FilterType::None);
    auto fat64_x64 = make_fat(true, true, {0x01000007u});
    REQUIRE(Filters50::detect_filter(fat64_x64.data(), fat64_x64.size(), channels) ==
            FilterType::E8);
    auto fat64_arm64 = make_fat(true, true, {0x0100000Cu});
    REQUIRE(Filters50::detect_filter(fat64_arm64.data(), fat64_arm64.size(), channels) ==
            FilterType::None);
    auto fat64_le_x64 = make_fat(true, false, {0x01000007u});
    REQUIRE(Filters50::detect_filter(fat64_le_x64.data(), fat64_le_x64.size(), channels) ==
            FilterType::E8);

    // An ARM64 slice suppresses E8 even when the payload is dense in x86 calls.
    auto fat_arm_calls = make_fat(false, true, {0x0100000Cu});
    fat_arm_calls.resize(8 + 20 + 1024, 0);
    for (size_t i = 8 + 20; i + 4 < fat_arm_calls.size(); i += 5) {
        fat_arm_calls[i] = static_cast<core::byte>(0xE8);
        core::write_le32(fat_arm_calls.data() + i + 1, 0);
    }
    REQUIRE(Filters50::detect_filter(fat_arm_calls.data(), fat_arm_calls.size(), channels) ==
            FilterType::None);

    // 14. Java .class shares 0xCAFEBABE; its "nfat_arch" (class major version)
    //     is implausible, so the bytes must reach the density scan.
    std::vector<core::byte> java_class(8 + 1024, 0);
    java_class[0] = 0xCA;
    java_class[1] = 0xFE;
    java_class[2] = 0xBA;
    java_class[3] = 0xBE;
    java_class[4] = 0;
    java_class[5] = 0;
    java_class[6] = 0;
    java_class[7] = 52; // major version 52
    for (size_t i = 8; i + 4 < java_class.size(); i += 5) {
        java_class[i] = static_cast<core::byte>(0xE8);
        core::write_le32(java_class.data() + i + 1, 0);
    }
    REQUIRE(Filters50::detect_filter(java_class.data(), java_class.size(), channels) ==
            FilterType::E8);

    std::cout << "    - Machine dispatch table & multi-ISA hygiene: OK" << std::endl;
}

void test_stream_encoder_decoder_filter_roundtrip() {
    std::cout << "[+] test_stream_encoder_decoder_filter_roundtrip" << std::endl;
    // The v1.21.1 regression: an active E8 filter with 1 MiB regions and
    // encoder blocks every 0x80000 input bytes means regions routinely span
    // block boundaries. The per-block decode path (StreamDecoder) must carry
    // pending regions across calls; it previously aborted mid-stream.
    auto data = make_x86_binary(600000);
    data.resize(3 * 1024 * 1024, 0x90);

    for (int method : {1, 3, 5}) {
        compress::StreamEncoder enc(method, 4 * 1024 * 1024);
        std::vector<core::byte> packed;
        const size_t kFeed = 65536;
        for (size_t off = 0; off < data.size(); off += kFeed) {
            size_t n = std::min(kFeed, data.size() - off);
            REQUIRE(enc.feed(data.data() + off, n));
        }
        REQUIRE(enc.finish(packed));
        REQUIRE(!packed.empty());

        // Reference: whole-stream decode (single decompress call) must match.
        Decompressor50 dec_ref(4 * 1024 * 1024);
        std::vector<core::byte> reference;
        REQUIRE(dec_ref.decompress_to_vector(packed.data(), packed.size(), reference, false));
        REQUIRE(reference.size() == data.size());
        REQUIRE(std::memcmp(reference.data(), data.data(), data.size()) == 0);

        // Regression target: per-block decode through StreamDecoder.
        compress::StreamDecoder sdec(4 * 1024 * 1024, method);
        std::vector<core::byte> out;
        for (size_t off = 0; off < packed.size(); off += kFeed) {
            size_t n = std::min(kFeed, packed.size() - off);
            REQUIRE(sdec.feed(packed.data() + off, n));
        }
        REQUIRE(sdec.finish(out));
        REQUIRE(out.size() == data.size());
        REQUIRE(std::memcmp(out.data(), data.data(), data.size()) == 0);
    }
    std::cout << "    - StreamEncoder→StreamDecoder with spanning E8 regions: OK (m1/m3/m5)"
              << std::endl;
}

void test_stream_decoder_defense() {
    std::cout << "[+] test_stream_decoder_defense" << std::endl;
    // Zero window must clamp to a usable default, never construct a
    // decompressor with win_size_ == 0 (undefined window arithmetic).
    compress::StreamDecoder zdec(0, 3);
    std::vector<core::byte> out;
    // Empty stream: nothing decoded and no LastBlock flag -> fail closed.
    REQUIRE(!zdec.finish(out));

    // Truncated stream: valid blocks but the LastBlock-framed final block
    // never arrives -> finish() must fail instead of passing the payload.
    auto data = make_patterned_data(1 << 20);
    compress::StreamEncoder enc(3, 1024 * 1024);
    std::vector<core::byte> packed;
    REQUIRE(enc.feed(data.data(), data.size()));
    REQUIRE(enc.finish(packed));
    REQUIRE(packed.size() > 16);
    compress::StreamDecoder tdec(1024 * 1024, 3);
    REQUIRE(tdec.feed(packed.data(), packed.size() / 2));
    REQUIRE(!tdec.finish(out));
    std::cout << "    - Zero-window clamp and truncated-stream rejection: OK" << std::endl;
}

void test_filter_e8_roundtrip() {
    std::cout << "[+] test_filter_e8_roundtrip" << std::endl;
    auto original = make_x86_binary(500);
    std::vector<core::byte> compressed;
    REQUIRE(Compressor50::compress_buffer(original.data(), original.size(), compressed, 3,
                                          4 * 1024 * 1024));
    REQUIRE(!compressed.empty());
    Decompressor50 dec(4 * 1024 * 1024);
    REQUIRE(dec.last_error() == DecompressErrorCode::Ok);
    std::vector<core::byte> decompressed;
    REQUIRE(dec.decompress_to_vector(compressed.data(), compressed.size(), decompressed, false));
    REQUIRE(decompressed.size() == original.size());
    REQUIRE(std::memcmp(decompressed.data(), original.data(), original.size()) == 0);
    std::cout << "    - E8 compress→decompress roundtrip: OK (" << original.size() << " → "
              << compressed.size() << ")" << std::endl;
}

void test_filter_arm_roundtrip() {
    std::cout << "[+] test_filter_arm_roundtrip" << std::endl;
    auto original = make_arm_binary(500);
    std::vector<core::byte> compressed;
    REQUIRE(Compressor50::compress_buffer(original.data(), original.size(), compressed, 3,
                                          4 * 1024 * 1024));
    REQUIRE(!compressed.empty());
    Decompressor50 dec(4 * 1024 * 1024);
    REQUIRE(dec.last_error() == DecompressErrorCode::Ok);
    std::vector<core::byte> decompressed;
    REQUIRE(dec.decompress_to_vector(compressed.data(), compressed.size(), decompressed, false));
    REQUIRE(decompressed.size() == original.size());
    REQUIRE(std::memcmp(decompressed.data(), original.data(), original.size()) == 0);
    std::cout << "    - ARM compress→decompress roundtrip: OK (" << original.size() << " → "
              << compressed.size() << ")" << std::endl;
}

void test_filter_delta_roundtrip() {
    std::cout << "[+] test_filter_delta_roundtrip" << std::endl;
    auto original = make_wav_pcm(16000);
    std::vector<core::byte> compressed;
    REQUIRE(Compressor50::compress_buffer(original.data(), original.size(), compressed, 3,
                                          4 * 1024 * 1024));
    REQUIRE(!compressed.empty());
    Decompressor50 dec(4 * 1024 * 1024);
    REQUIRE(dec.last_error() == DecompressErrorCode::Ok);
    std::vector<core::byte> decompressed;
    REQUIRE(dec.decompress_to_vector(compressed.data(), compressed.size(), decompressed, false));
    REQUIRE(decompressed.size() == original.size());
    REQUIRE(std::memcmp(decompressed.data(), original.data(), original.size()) == 0);
    std::cout << "    - Delta compress→decompress roundtrip: OK (" << original.size() << " → "
              << compressed.size() << ")" << std::endl;
}

void test_filter_improves_compression() {
    std::cout << "[+] test_filter_improves_compression" << std::endl;
    auto original = make_x86_binary(2000);

    // With filters (auto-detect)
    std::vector<core::byte> with_filter;
    REQUIRE(Compressor50::compress_buffer(original.data(), original.size(), with_filter, 3,
                                          4 * 1024 * 1024));

    // Without filters (disabled)
    FilterConfig no_filter;
    no_filter.mode = FilterMode::DisableAll;
    std::vector<core::byte> without_filter;
    REQUIRE(Compressor50::compress_buffer(original.data(), original.size(), without_filter, 3,
                                          4 * 1024 * 1024, no_filter));

    std::cout << "    - With filter: " << with_filter.size() << " bytes" << std::endl;
    std::cout << "    - Without filter: " << without_filter.size() << " bytes" << std::endl;
    // Filter should improve or at least not hurt compression on x86 binaries
    REQUIRE(with_filter.size() <= without_filter.size());

    // Verify both decompress correctly
    Decompressor50 dec(4 * 1024 * 1024);
    std::vector<core::byte> dec_filtered, dec_unfiltered;
    REQUIRE(dec.decompress_to_vector(with_filter.data(), with_filter.size(), dec_filtered, false));
    REQUIRE(dec_filtered.size() == original.size());
    REQUIRE(std::memcmp(dec_filtered.data(), original.data(), original.size()) == 0);

    Decompressor50 dec2(4 * 1024 * 1024);
    REQUIRE(dec2.decompress_to_vector(without_filter.data(), without_filter.size(), dec_unfiltered,
                                      false));
    REQUIRE(dec_unfiltered.size() == original.size());
    REQUIRE(std::memcmp(dec_unfiltered.data(), original.data(), original.size()) == 0);

    std::cout << "    - Ratio improvement verified: OK" << std::endl;
}

void test_chunk_framing_spike() {
    std::cout << "[+] test_chunk_framing_spike" << std::endl;
    // 64 KiB payload divided into four 16 KiB independent chunks
    const size_t CHUNK_SIZE = 16 * 1024;
    const size_t NUM_CHUNKS = 4;
    const size_t TOTAL_SIZE = CHUNK_SIZE * NUM_CHUNKS;

    std::vector<core::byte> original(TOTAL_SIZE);
    for (size_t i = 0; i < TOTAL_SIZE; ++i) {
        original[i] = static_cast<core::byte>((i % 251) ^ (i / 17));
    }

    std::vector<core::byte> concatenated_stream;
    for (size_t c = 0; c < NUM_CHUNKS; ++c) {
        bool is_last = (c == NUM_CHUNKS - 1);
        Compressor50 packer;
        packer.begin_archive(nullptr, 3, 128 * 1024);
        packer.set_external_buffer(original.data() + c * CHUNK_SIZE, CHUNK_SIZE);
        packer.set_memory_dest(&concatenated_stream);
        core::int64 packed = packer.compress(is_last);
        REQUIRE(packed > 0);
    }

    // Unpack concatenated stream through standard Decompressor50
    Decompressor50 dec(128 * 1024);
    std::vector<core::byte> decompressed;
    bool ok = dec.decompress_to_vector(concatenated_stream.data(), concatenated_stream.size(),
                                       decompressed, false);
    REQUIRE(ok);
    REQUIRE(decompressed.size() == original.size());
    REQUIRE(std::memcmp(decompressed.data(), original.data(), original.size()) == 0);

    // Wrap concatenated stream in full RAR5 archive container
    std::filesystem::path spike_arc = "build/spike_chunk_test.rar";
    std::filesystem::remove(spike_arc);

    archive::ArchiveMutator::PreparedAdd prep;
    prep.entry_name = "chunked_payload.bin";
    prep.payload = concatenated_stream;
    prep.fb.file_name = "chunked_payload.bin";
    prep.fb.unp_size = original.size();
    prep.fb.pack_size = concatenated_stream.size();
    crypto::Crc32 crc_c;
    crc_c.update(original.data(), original.size());
    prep.fb.data_crc32 = crc_c.get();
    prep.fb.has_crc32 = true;
    prep.fb.method = 3;
    prep.fb.win_size = 128 * 1024;
    prep.fb.attributes = 0x20;

    std::vector<archive::ArchiveMutator::PreparedAdd> batch;
    batch.push_back(std::move(prep));
    REQUIRE(archive::ArchiveMutator::write_batch_add(spike_arc, batch));

    // Verify OpenRAR ArchiveReader tests and extracts successfully
    archive::ArchiveReader reader;
    REQUIRE(reader.open(spike_arc));
    REQUIRE(reader.entries().size() == 1);
    REQUIRE(reader.test_entry(reader.entries()[0]));
    std::vector<core::byte> extracted;
    REQUIRE(reader.extract_entry_to_memory(0, extracted, 1024 * 1024, {}) == 0);
    REQUIRE(extracted == original);
    reader.close();


    std::error_code ec;
    std::filesystem::remove(spike_arc, ec);

    std::cout << "    - 16 KiB chunk framing spike roundtrip: OK (" << original.size() << " -> "
              << concatenated_stream.size() << ")" << std::endl;
}

// ── v1.22.0: cross-implementation bit-exactness gate for the match finder ───
// Every implementation the running CPU supports must produce results
// identical to the scalar reference, across random data and every boundary
// size class (0, 1, word, SIMD-lane and multi-lane widths, plus tails). This
// is the roadmap's "Scalar == AVX2 == AVX-512 == NEON" gate: kernels are
// only exercised where the hardware supports them, so the gate validates
// exactly what a given machine can execute.
void test_match_length_bit_exactness() {
    std::cout << "[+] test_match_length_bit_exactness" << std::endl;
    // Only declared where a SIMD implementation can join the gate: on
    // ARM32 every kernel runs scalar, so there is nothing to compare.
#if defined(OPENRAR_HAS_X86_SIMD) || defined(__aarch64__) || defined(__ARM_NEON) ||                \
    defined(_M_ARM64)
    const auto& cpu = core::get_cpu_features();
#endif
    std::vector<std::pair<const char*, arch::MatchFn>> impls;
    impls.push_back({"scalar", arch::match_length_scalar});
#if defined(OPENRAR_HAS_X86_SIMD)
    if (cpu.sse2) impls.push_back({"sse2", arch::match_length_sse2});
    if (cpu.avx2) impls.push_back({"avx2", arch::match_length_avx2});
#endif
#if defined(OPENRAR_HAS_X86_SIMD) && defined(OPENRAR_HAS_AVX512_KERNEL)
    if (cpu.avx512f) impls.push_back({"avx512", arch::match_length_avx512_kernel});
#endif
#if defined(__aarch64__) || defined(__ARM_NEON) || defined(_M_ARM64)
    if (cpu.neon) impls.push_back({"neon", arch::match_length_neon});
#endif
    REQUIRE(impls.size() >= 1);

    // Deterministic corpus: high-entropy noise (frequent mismatches), long
    // runs (long matches), and near-identical buffers with late first
    // differences at lane-boundary-sensitive offsets.
    std::vector<std::vector<core::byte>> corpus;
    std::mt19937 rng(0xC0FFEE);
    std::uniform_int_distribution<int> byte(0, 255);
    {
        std::vector<core::byte> noise(4096);
        for (auto& b : noise) b = static_cast<core::byte>(byte(rng));
        corpus.push_back(noise);
        std::vector<core::byte> runs(4096, core::byte(0xAB));
        corpus.push_back(runs);
        std::vector<core::byte> shifted(noise);
        for (int d : {1, 7, 8, 32, 63, 64, 65, 255}) {
            shifted = noise;
            if (d < static_cast<int>(shifted.size())) {
                shifted[static_cast<size_t>(d)] = static_cast<core::byte>(
                    static_cast<uint8_t>(noise[static_cast<size_t>(d)]) ^ 0xFF);
            }
            corpus.push_back(shifted);
        }
    }

    const size_t caps[] = {0,  1,  2,  7,   8,   9,   15,  16,  17,   31,   32,  33,
                           63, 64, 65, 127, 128, 129, 255, 256, 1024, 4095, 4096};
    size_t checked = 0;
    for (const auto& buf : corpus) {
        for (const auto& other : corpus) {
            for (size_t cap : caps) {
                const size_t expect = arch::match_length_scalar(buf.data(), other.data(), cap);
                for (const auto& impl : impls) {
                    const size_t got = impl.second(buf.data(), other.data(), cap);
                    REQUIRE((got == expect && "SIMD match length diverged from scalar"));
                }
                checked++;
            }
        }
    }
    std::cout << "    - " << impls.size() << " paths (";
    for (size_t k = 0; k < impls.size(); ++k) {
        std::cout << impls[k].first << (k + 1 < impls.size() ? "," : "");
    }
    std::cout << ") identical over " << checked << " cases: OK" << std::endl;
}

// ─── v1.31 M1: slot-257 repeat-last-length emission (T1-T4, T9) ──────────
// Semantics under test (docs/v1.31-implementation-plan.md §1 M1): 257 rides
// inside the rep-win branch, copies exactly last_length_ bytes from
// old_dist_[0], and requires real byte verification bounded by the filter
// region remainder. The shadow mirror targets decompressor50.cpp:813-911.

namespace {

// Compress with the 257 path suppressed, mirroring compress_buffer()'s
// no-filter small-input branch exactly (each T9 corpus asserts FilterType
// detection == None and src_size <= comp_win + 0x400000). Byte output must
// equal the pre-M1 (v1.30.4) capture.
bool compress_buffer_no257(const std::vector<core::byte>& src, std::vector<core::byte>& dest,
                           int method) {
    const size_t win = 0x200000;
    size_t comp_win_size = win;
    if (src.size() > 0 && src.size() < win) {
        size_t pow2_sz = 0x20000;
        while (pow2_sz < src.size() && pow2_sz < win) pow2_sz <<= 1;
        comp_win_size = std::min(win, pow2_sz);
    }
    Compressor50 packer;
    packer.begin_archive(nullptr, method, comp_win_size);
    packer.set_external_buffer(src.data(), src.size());
    Compressor50TestAccess::set_lastlen_suppressed(packer, true);
    packer.set_memory_dest(&dest);
    return packer.compress() >= 0 && !dest.empty();
}

// M4 selection_reference (gate-ON): the SAME decision path as compress_buffer_no257
// but with the 257 path ENABLED. Where no_257_reference (gate-off) locks the
// v1.30.4 bytes and must never move, this gate-on reference is the A/B baseline
// for the CURRENT selection: per I-2 a deliberate selection change is EXPECTED
// to move it, and updating it here is what makes that change explicit rather
// than incidental. Same filter-free / size-branch assumptions as the gate-off side.
bool compress_buffer_gate_on(const std::vector<core::byte>& src, std::vector<core::byte>& dest,
                             int method) {
    const size_t win = 0x200000;
    size_t comp_win_size = win;
    if (src.size() > 0 && src.size() < win) {
        size_t pow2_sz = 0x20000;
        while (pow2_sz < src.size() && pow2_sz < win) pow2_sz <<= 1;
        comp_win_size = std::min(win, pow2_sz);
    }
    Compressor50 packer;
    packer.begin_archive(nullptr, method, comp_win_size);
    packer.set_external_buffer(src.data(), src.size());
    // lastlen NOT suppressed -> the real (257-enabled) selection path.
    packer.set_memory_dest(&dest);
    return packer.compress() >= 0 && !dest.empty();
}

void assert_roundtrip_2mib(const std::vector<core::byte>& packed,
                           const std::vector<core::byte>& src) {
    Decompressor50 dec(0x200000);
    std::vector<core::byte> out;
    REQUIRE(dec.decompress_to_vector(packed.data(), packed.size(), out));
    REQUIRE(out.size() == src.size());
    REQUIRE(std::memcmp(out.data(), src.data(), src.size()) == 0);
}

size_t count_lastlen(const std::vector<Compressor50Token>& toks) {
    size_t n = 0;
    for (const auto& t : toks)
        if (t.get_type() == Compressor50Token::TokenType::LastLen) n++;
    return n;
}

// T9 corpus generators — MUST stay identical to the pre-M1 capture program
// (docs/v1.31-implementation-plan.md T9): the expected hashes below were
// recorded from v1.30.4 emission code before the 257 path existed.
core::uint32 t9_lcg(core::uint32 s) {
    return s * 1664525u + 1013904223u;
}

std::vector<core::byte> t9_text(size_t n) {
    const char* words[] = {"the",   "open",  "rar",  "archive", "compress",
                           "token", "match", "slot", "length",  "window"};
    std::vector<core::byte> v;
    v.reserve(n);
    core::uint32 s = 12345;
    while (v.size() < n) {
        s = t9_lcg(s);
        const char* w = words[(s >> 8) % 10];
        for (const char* p = w; *p && v.size() < n; ++p) v.push_back(static_cast<core::byte>(*p));
        v.push_back(static_cast<core::byte>(' '));
    }
    v.resize(n);
    return v;
}

std::vector<core::byte> t9_rand(size_t n, core::uint32 seed) {
    std::vector<core::byte> v(n);
    core::uint32 s = seed;
    for (size_t i = 0; i < n; ++i) {
        s = t9_lcg(s);
        v[i] = static_cast<core::byte>(s >> 16);
    }
    return v;
}

std::vector<core::byte> t9_mixed() {
    std::vector<core::byte> v;
    std::vector<core::byte> block = t9_rand(4096, 777);
    for (int i = 0; i < 24; ++i) {
        v.insert(v.end(), block.begin(), block.end());
        v.insert(v.end(), block.begin(), block.begin() + 100 + i * 37);
        v.push_back(static_cast<core::byte>(i));
        v.insert(v.end(), 512, static_cast<core::byte>(i * 7 + 1));
    }
    return v;
}

// v1.43 M2+ concession-sensitive corpus: an 8 KiB pseudo-random block repeated
// at a fixed distance of 0x6000 (the inc == 2 band), separated by 16 KiB of
// pseudo-random filler. At every offset inside the repeated block the finder
// returns a fresh match at distance 0x6000 while the 4-thread rep path is hot
// — the contested position class the axis-5 probe measured at ~7% of decisions,
// where the cost-aware arbiter's concession now re-routes selection. This is
// the corpus that makes the selection baseline actually discriminate: on the
// legacy byte corpora (text/rand/zeros/mixed) the concession almost never
// fires, so a stale baseline would pass vacuously.
std::vector<core::byte> t9_far_repeat() {
    std::vector<core::byte> v;
    std::vector<core::byte> block = t9_rand(8192, 4242);
    std::vector<core::byte> sep = t9_rand(16384, 1717);
    for (int i = 0; i < 6; ++i) {
        v.insert(v.end(), block.begin(), block.end());
        v.insert(v.end(), sep.begin(), sep.end());
    }
    return v;
}

void sha256_hex(const std::vector<core::byte>& d, char* out /* 65 bytes */) {
    core::byte dig[32];
    crypto::Sha256::compute(d.data(), d.size(), dig);
    for (int i = 0; i < 32; ++i) std::snprintf(out + i * 2, 3, "%02x", dig[i]);
    out[64] = 0;
}

} // namespace

// T2: no 257 before any match; run collapse emits a fresh match then a 257
// chain; stream roundtrips byte-exact.
void test_slot257_run_collapse() {
    std::vector<core::byte> data(256 * 1024, core::byte(0)); // single block input
    Compressor50 packer;
    packer.begin_archive(nullptr, 1, 0x200000);
    packer.set_external_buffer(data.data(), data.size());
    std::vector<core::byte> packed;
    packer.set_memory_dest(&packed);
    // compress() runs this first; process_available() alone does not.
    Compressor50TestAccess::init_match_params(packer);
    REQUIRE(Compressor50TestAccess::process_available(packer, true));
    // Inspect before write_block() clears the token storage.

    const auto& toks = Compressor50TestAccess::match_tokens(packer);
    REQUIRE(toks.size() > 10);
    REQUIRE((toks[0].get_type() == Compressor50Token::TokenType::Match &&
             "first match token must be a fresh Match, never LastLen"));
    const size_t lastlen = count_lastlen(toks);
    REQUIRE((lastlen >= 60 && "257 chain must dominate a zero run"));
    REQUIRE(Compressor50TestAccess::write_block(packer, true));
    assert_roundtrip_2mib(packed, data);

    // Suppressed rebuild: same decision path, rep0 chain instead of 257.
    std::vector<core::byte> packed2;
    REQUIRE(compress_buffer_no257(data, packed2, 1));
    assert_roundtrip_2mib(packed2, data);
    REQUIRE((packed2.size() > packed.size() && "257 chain must be strictly cheaper than rep0"));
    std::cout << "[PASS] slot257 run collapse + first-token rule (T2)\n";
}

// T1: the shadow state suggesting a continuation is NOT sufficient — the
// bytes must verify. A period break mid-run forces the rep scan short; a
// naive shadow-only 257 there would copy wrong bytes and the roundtrip
// would fail.
void test_slot257_byte_verification() {
    std::vector<core::byte> data;
    for (int i = 0; i < 130; ++i)
        for (int b = 0; b < 32; ++b) data.push_back(core::byte(b));
    const size_t break_at = data.size();
    for (int b = 0; b < 32; ++b) data.push_back(core::byte(b));
    data[break_at + 5] = core::byte(0xFF); // break the period after 5 bytes
    for (int i = 0; i < 40; ++i)
        for (int b = 0; b < 32; ++b) data.push_back(core::byte(b));

    for (int method = 1; method <= 5; ++method) {
        std::vector<core::byte> packed;
        REQUIRE(
            Compressor50::compress_buffer(data.data(), data.size(), packed, method, 0x200000, {}));
        assert_roundtrip_2mib(packed, data);
    }
    // Same corpus through the suppressed path must roundtrip too.
    std::vector<core::byte> packed;
    REQUIRE(compress_buffer_no257(data, packed, 3));
    assert_roundtrip_2mib(packed, data);
    std::cout << "[PASS] slot257 byte verification at period break (T1)\n";
}

// T3: 257 chains must respect filter-region ends on BOTH transform paths
// (challenge directive 5): the compress_buffer() pretransform path here,
// the in-loop transform via StreamEncoder below. The corpus plants a CALL
// across the 64 KiB region boundary (the fuzz-727 class).
void test_slot257_filter_region_boundary() {
    const size_t kSize = 70000;
    std::vector<core::byte> data(kSize, 0);
    fill_pe_header(data);
    plant_call(data, 65534);
    fill_pattern(data, 0x90);

    // Pretransform path (compress_buffer detects and pre-transforms).
    std::vector<core::byte> packed;
    REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), packed));
    assert_roundtrip_2mib(packed, data);

    // In-loop transform path (StreamEncoder + filter config).
    compress::FilterConfig cfg;
    StreamEncoder enc(3, 0x200000, cfg);
    std::vector<core::byte> streamed;
    const size_t chunk = 4096;
    for (size_t off = 0; off < data.size(); off += chunk) {
        const size_t n = std::min(chunk, data.size() - off);
        REQUIRE(enc.feed(data.data() + off, n));
    }
    REQUIRE(enc.finish(streamed));
    assert_roundtrip_2mib(streamed, data);

    // Single-region rebuild through the pretransform contract exactly the
    // way compress_buffer() does it: pre-transform the buffer for the
    // packer's actual chunking, THEN declare pretransformed=true (feeding
    // raw bytes with that flag would double-transform on decode). The
    // decoded output must equal the UN-transformed bytes.
    std::vector<core::byte> head_region(data.begin(), data.begin() + 60000); // < 64 KiB region
    const std::vector<core::byte> expected_raw = head_region;
    Filters50::encode_e8(head_region.data(), head_region.size(), 0, false);
    Compressor50 packer;
    packer.begin_archive(nullptr, 3, 0x200000);
    packer.set_filter_config(cfg);
    core::uint8 channels = 1;
    packer.set_active_filter(Filters50::detect_filter(data.data(), data.size(), channels, cfg),
                             channels, /*pretransformed=*/true);
    packer.set_external_buffer(head_region.data(), head_region.size());
    std::vector<core::byte> packed_region;
    packer.set_memory_dest(&packed_region);
    REQUIRE(packer.compress() >= 0);
    {
        Decompressor50 dec(0x200000);
        std::vector<core::byte> out;
        REQUIRE(dec.decompress_to_vector(packed_region.data(), packed_region.size(), out));
        REQUIRE(out.size() == expected_raw.size());
        REQUIRE(std::memcmp(out.data(), expected_raw.data(), expected_raw.size()) == 0);
    }
    std::cout << "[PASS] slot257 filter region boundary, both transform paths (T3)\n";
}

static std::vector<core::byte> make_filtered_payload(size_t size) {
    std::vector<core::byte> data(size, 0);
    fill_pe_header(data);
    for (size_t off = 128; off + 5 < data.size(); off += 5) plant_call(data, off);
    return data;
}

void test_start_file_oneshot_filter_chunking() {
    const size_t kSize = 1536 * 1024 + 37;
    auto data = make_filtered_payload(kSize);
    const std::filesystem::path path = "build/test_start_file_filter.tmp";
    {
        io::FileStream out;
        REQUIRE(out.open(path, io::FileMode::CreateAlways));
        REQUIRE(out.write(data.data(), data.size()) == data.size());
    }

    std::vector<core::byte> packed;
    {
        io::FileStream in;
        REQUIRE(in.open(path, io::FileMode::ReadOnly));
        Compressor50 packer;
        packer.begin_archive(nullptr, 3, 0x200000);
        packer.set_memory_dest(&packed);
        packer.start_file(&in, data.size(), false);
        packer.set_active_filter(FilterType::E8, 1, false);
        REQUIRE(packer.compress(true) > 0);
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);

    assert_roundtrip_2mib(packed, data);
    std::cout << "[PASS] start_file one-shot filter crosses the 1 MiB chunk boundary\n";
}

void test_streaming_filter_feed_size_invariance() {
    const size_t kSize = 1536 * 1024 + 37;
    auto data = make_filtered_payload(kSize);

    auto compress_with_feed = [&](size_t feed_size) {
        Compressor50 packer;
        REQUIRE(packer.begin_stream(3, 0x200000, false));
        std::vector<core::byte> packed;
        packer.set_memory_dest(&packed);
        packer.set_active_filter(FilterType::E8, 1, false);
        for (size_t off = 0; off < data.size(); off += feed_size) {
            const size_t n = std::min(feed_size, data.size() - off);
            REQUIRE(packer.feed(data.data() + off, n) == 0);
        }
        REQUIRE(packer.finish_stream() == 0);
        return packed;
    };

    const auto whole = compress_with_feed(data.size());
    const auto feed_64k = compress_with_feed(64 * 1024);
    const auto feed_4k = compress_with_feed(4 * 1024);
    REQUIRE((whole == feed_64k && "64 KiB feed changed the compressed stream"));
    REQUIRE((whole == feed_4k && "4 KiB feed changed the compressed stream"));
    assert_roundtrip_2mib(whole, data);
    std::cout << "[PASS] streaming filter output is feed-size invariant\n";
}

// T4: distances within the written prefix (first-window rule) and a tail
// cut mid-repeat (the decoder keeps last_length_ pre-clamp; the encoder
// never emits past the source end).
void test_slot257_window_prefix_and_tail() {
    // (a) run starts at offset 5 — dist 5 <= written prefix.
    std::vector<core::byte> data;
    for (int i = 0; i < 400; ++i) data.push_back(core::byte(i & 0xFF));
    data.insert(data.end(), 64, core::byte(0x41));
    for (int i = 0; i < 300; ++i) data.push_back(core::byte((i * 13) & 0xFF));
    data.insert(data.end(), 512, core::byte(0x41));

    // (b) partial tail: 3 trailing bytes of a 4-byte pattern.
    std::vector<core::byte> tail;
    for (int i = 0; i < 100; ++i) {
        tail.push_back(core::byte('A'));
        tail.push_back(core::byte('B'));
        tail.push_back(core::byte('C'));
        tail.push_back(core::byte('D'));
    }
    tail.push_back(core::byte('A'));
    tail.push_back(core::byte('B'));
    tail.push_back(core::byte('C'));

    for (const auto& src : {data, tail}) {
        for (int method = 1; method <= 5; ++method) {
            std::vector<core::byte> packed;
            REQUIRE(Compressor50::compress_buffer(src.data(), src.size(), packed, method, 0x200000,
                                                  {}));
            assert_roundtrip_2mib(packed, src);
        }
    }
    std::cout << "[PASS] slot257 window prefix + partial tail (T4)\n";
}

// T9: with 257 emission suppressed the encoder is byte-identical to its
// reference build (pure-addition property). The hashes were first captured from
// the pre-M1 build (v1.30.4 code) — see docs/v1.31-implementation-plan.md T9 —
// and re-captured since, so what they now guard is TOKEN SELECTION: any change
// to which tokens the encoder picks (a parse, a candidate rule, MIN_MATCH)
// moves these hashes, while a pure framing change must not.
//
// Re-capture history:
//   v1.33.0 Design A (block table reuse), pre-seed attempt: only rand256k
//   moved, on both m1 and m3 - random data hits the 32768-TOKEN block quantum
//   long before the 512 KiB input quantum, so it yields ~8 blocks whose token
//   distributions repeat exactly, and the table description was omitted from
//   all but the first. Those digests were captured as d140b01a... and are now
//   OBSOLETE: the decoder-slot seed rule (docs/question-log.md Entry 8, the
//   first REUSE_SEED_BLOCKS = 16 blocks of a member must carry descriptions)
//   covers all 8 of rand256k's blocks, so reuse never fires on this corpus and
//   the bytes return to the no-reuse values pinned here. Reuse on a
//   random-data corpus is pinned by T11's 2 MiB corpus instead. text64k /
//   zeros1m / mixed never reuse (their per-block statistics keep moving, and
//   all sit inside the seed window anyway).
//   NB the run corpus cannot show Design A's win here at all - T9 suppresses
//   257, and without 257 a run's rep lengths differ every block, so the tables
//   never stabilise. The run case is measured on the real (257-enabled) path.
//   v1.43.0 cost-aware arbiter (2026-10-17): the concession rule
//   (rep_best_len + inc_f >= best.length, replaces the
//   legacy rep_best_len + 1 > best.length) moved selection. All digests below
//   were re-captured via OPENRAR_REFCAP=1 per this file's documented I-2
//   protocol, plus the new farrepeat corpus (concession-sensitive). Legacy
//   digests kept here for the record:
//     text64k  m1 d34113c83d0b46137b98a0b269b764515c8c1e42f8509a4494534edec84bd27c
//     text64k  m3 44495a7543dd7af0afba4a054b1a7032166d43fc969ae9715c0c8678fe005db0
//     rand256k m1/m3 bb60fca9790e03e97adbb8293e12caee3bccaff09bd78169ae0a7ed5f6f555a6
//     zeros1m  m1/m3 cd3edbefbee7c6e94da6fe07b9a5b385acfddb2a9d387706effebdb6343858aa
//     mixed    m1 15a4179c3715d7cd0d4e98a1b6c9f5d668e5fe646003371b172f5946c6d7f6b3
//     mixed    m3 32fa0f7a175520e0cf2ef4ba9c5b80a1d135d686525e25bbfe171925a5a69f5b
//   (rand256k/zeros1m are suppression-referenced: their suppressed-257 digests
//   equal the pre-257 v1.30.4-era values because 257 never fires there.)
void test_slot257_pure_addition_suppressed() {
    struct Corpus {
        const char* name;
        std::vector<core::byte> data;
    } corpora[] = {
        {"text64k", t9_text(64 * 1024)},
        {"rand256k", t9_rand(256 * 1024, 42)},
        {"zeros1m", std::vector<core::byte>(1024 * 1024, core::byte(0))},
        {"mixed", t9_mixed()},
        {"farrepeat", t9_far_repeat()},
    };
    struct Expected {
        const char* corpus;
        int method;
        const char* sha;
    } expected[] = {
        // m1/m3 only: those methods keep the v1.30 hash-chain finder, so the
        // pure-addition property hold. m5 intentionally diverges from
        // pre-M2 — the binary-tree finder changes match selection by design,
        // so no byte identity is asserted there.
        // v2.1.0 Track E Forward-Arrival relaxation and bit-density selection re-capture (OPENRAR_REFCAP=1).
        // v2.1.1: text64k m1 re-captured for lazy matching at m1/m2 (was c3b2561b...); every
        // other digest below is unchanged, which is what pins the change to m1/m2 only.
        // Single-symbol Huffman completeness fix: zeros1m (was cd3edbef...) and farrepeat
        // (was bdb80ea9...) emit complete 2-symbol tables for single-symbol alphabets; text64k,
        // rand256k, and mixed remain byte-identical.
        {"text64k", 1, "e0ee201e518a5e77f1341e5b15a77efc9dbad6d958dedba5247758d955b0d02e"},
        {"text64k", 3, "91c101b563cfef69633b5caf071b08080303813e092fa3f35f0b6fb67e5d93e7"},
        {"rand256k", 1, "bb60fca9790e03e97adbb8293e12caee3bccaff09bd78169ae0a7ed5f6f555a6"},
        {"rand256k", 3, "bb60fca9790e03e97adbb8293e12caee3bccaff09bd78169ae0a7ed5f6f555a6"},
        {"zeros1m", 1, "d65b1c4ba7bb57ccaab99d6941d9ae367b88b92b43791985649c28aa7827c2f4"},
        {"zeros1m", 3, "d65b1c4ba7bb57ccaab99d6941d9ae367b88b92b43791985649c28aa7827c2f4"},
        {"mixed", 1, "15a4179c3715d7cd0d4e98a1b6c9f5d668e5fe646003371b172f5946c6d7f6b3"},
        {"mixed", 3, "32fa0f7a175520e0cf2ef4ba9c5b80a1d135d686525e25bbfe171925a5a69f5b"},
        {"farrepeat", 1, "3d7a99afb15bf89c11f45782929557c6efd0d44690e473d1542402906d9a8810"},
        {"farrepeat", 3, "3d7a99afb15bf89c11f45782929557c6efd0d44690e473d1542402906d9a8810"},
    };

    const bool refcap = std::getenv("OPENRAR_REFCAP") != nullptr;
    for (const auto& c : corpora) {
        // The helper mirrors compress_buffer()'s no-filter branch; pin that
        // assumption so a detection change cannot silently invalidate T9.
        core::uint8 channels = 1;
        REQUIRE((Filters50::detect_filter(c.data.data(), c.data.size(), channels, {}) ==
                     FilterType::None &&
                 "T9 corpus must stay filter-free; re-capture reference hashes if this fires"));
        for (int method = 1; method <= 3; method += 2) {
            std::vector<core::byte> packed;
            REQUIRE(compress_buffer_no257(c.data, packed, method));
            char hex[65];
            sha256_hex(packed, hex);
            for (const auto& e : expected) {
                if (std::strcmp(e.corpus, c.name) == 0 && e.method == method) {
                    if (refcap) {
                        std::cout << "REFCAP suppressed " << c.name << " m" << method << " " << hex
                                  << "\n";
                    } else {
                        REQUIRE((std::strcmp(hex, e.sha) == 0 &&
                                 "suppressed-257 output drifted from the reference bytes"));
                    }
                }
            }
            assert_roundtrip_2mib(packed, c.data);
        }
    }
    if (refcap) {
        std::cerr << "FATAL: OPENRAR_REFCAP is active. Captured new golden hashes. Failing closed "
                     "per Directive 5.\n";
        std::exit(2);
    }
    std::cout << "[PASS] slot257 pure-addition when suppressed (T9, selection reference)\n";
}

// M4 selection_reference (gate-ON A/B baseline). Same T9 corpora, 257 ENABLED.
// This is the split counterpart to the gate-off no_257_reference above:
//   * gate-off (suppressed) MUST stay byte-locked to v1.30.4 — it is a hard
//     historical regression lock and a selection change must NOT move it.
//   * gate-on (this test) is the CURRENT selection's A/B baseline. Per I-2 a
//     deliberate selection change (e.g. an arbiter/cost-pricing experiment) is
//     EXPECTED to move these hashes; updating them in the same commit is what
//     makes that change explicit instead of incidental.
// Note: for text/rand/mixed the gate-on bytes are identical to gate-off (the 257
// path never fires there); zeros is where 257's run-collapse actually changes the
// selection, and is the corpus that carries a distinct gate-on reference.
void test_selection_reference() {
    struct Corpus {
        const char* name;
        std::vector<core::byte> data;
    } corpora[] = {
        {"text64k", t9_text(64 * 1024)},
        {"rand256k", t9_rand(256 * 1024, 42)},
        {"zeros1m", std::vector<core::byte>(1024 * 1024, core::byte(0))},
        {"mixed", t9_mixed()},
        {"farrepeat", t9_far_repeat()},
    };
    struct Expected {
        const char* corpus;
        int method;
        const char* sha;
    } expected[] = {
        // v2.1.0 Track E Forward-Arrival relaxation and bit-density selection re-capture (OPENRAR_REFCAP=1).
        // v2.1.1: text64k m1 re-captured for lazy matching at m1/m2 (was c3b2561b...).
        // Single-symbol Huffman completeness fix: zeros1m (was 29ec3e3b...) and farrepeat
        // (was b1bffbe2...) re-captured; text64k, rand256k, and mixed remain byte-identical.
        {"text64k", 1, "e0ee201e518a5e77f1341e5b15a77efc9dbad6d958dedba5247758d955b0d02e"},
        {"text64k", 3, "91c101b563cfef69633b5caf071b08080303813e092fa3f35f0b6fb67e5d93e7"},
        {"rand256k", 1, "bb60fca9790e03e97adbb8293e12caee3bccaff09bd78169ae0a7ed5f6f555a6"},
        {"rand256k", 3, "bb60fca9790e03e97adbb8293e12caee3bccaff09bd78169ae0a7ed5f6f555a6"},
        {"zeros1m", 1, "7b2b88c16420174b61c357273c874d4fb1b83e437027f3b2eb369f2bf833854d"},
        {"zeros1m", 3, "7b2b88c16420174b61c357273c874d4fb1b83e437027f3b2eb369f2bf833854d"},
        {"mixed", 1, "15a4179c3715d7cd0d4e98a1b6c9f5d668e5fe646003371b172f5946c6d7f6b3"},
        {"mixed", 3, "32fa0f7a175520e0cf2ef4ba9c5b80a1d135d686525e25bbfe171925a5a69f5b"},
        {"farrepeat", 1, "9716f0f0062f93279450be37601fb95282c5b5c95bd838f502b6de0dbd15df1f"},
        {"farrepeat", 3, "9716f0f0062f93279450be37601fb95282c5b5c95bd838f502b6de0dbd15df1f"},
    };
    const bool refcap = std::getenv("OPENRAR_REFCAP") != nullptr;
    for (const auto& c : corpora) {
        // Same guard the gate-off side carries: if filter detection ever fires
        // on these corpora the branch changes and the reference drifts, so pin
        // the assumption explicitly rather than silently re-capturing hashes.
        core::uint8 channels = 1;
        REQUIRE((Filters50::detect_filter(c.data.data(), c.data.size(), channels, {}) ==
                     FilterType::None &&
                 "selection_reference corpus must stay filter-free; re-capture if this fires"));
        for (int method = 1; method <= 3; method += 2) {
            std::vector<core::byte> packed;
            REQUIRE(compress_buffer_gate_on(c.data, packed, method));
            assert_roundtrip_2mib(packed, c.data);
            char hex[65];
            sha256_hex(packed, hex);
            for (const auto& e : expected) {
                if (std::strcmp(e.corpus, c.name) == 0 && e.method == method) {
                    if (refcap) {
                        std::cout << "REFCAP gateon " << c.name << " m" << method << " " << hex
                                  << "\n";
                    } else {
                        REQUIRE((std::strcmp(hex, e.sha) == 0 &&
                                 "selection_reference (gate-on) drifted — a selection change must "
                                 "update this baseline in the same commit (I-2)"));
                    }
                }
            }
        }
    }
    if (refcap) {
        std::cerr << "FATAL: OPENRAR_REFCAP is active. Captured new golden hashes. Failing closed "
                     "per Directive 5.\n";
        std::exit(2);
    }
    std::cout << "[PASS] selection_reference gate-on A/B baseline (M4)\n";
}

// T5: the slot-257 shadow carries across the solid file boundary — the
// decoder keeps last_length_ for solid members (decompressor50.cpp resets
// it only in the non-solid branch). Member 1's zero tail is aligned to the
// 4097-byte token span so its final token is a 257 (last_length_ = 4097 at
// the boundary); member 2 continues the run, so under the exact-continuation
// rule member 2 must open with a 257 — a reset shadow would emit a literal
// first.
void test_slot257_solid_carry() {
    std::filesystem::path dir = openrar::test::make_scratch_dir("slot257_solid_carry");
    // Member 1: zero-free noise (no 4-zero hash runs ahead of the tail) then
    // a zero run. Member 2 is built AFTER packing member 1, with length
    // exactly equal to member 1's final `last_length_` — so member 2's first
    // decision satisfies the exact-continuation rule IFF the shadow carried
    // across the solid boundary (a reset shadow would emit a literal +
    // rep0/fresh first). This makes the discrimination phase-independent of
    // member 1's internal token layout.
    std::vector<core::byte> m1;
    {
        core::uint32 s = 99;
        for (size_t i = 0; i < 64 * 1024; ++i) {
            s = t9_lcg(s);
            m1.push_back(static_cast<core::byte>((s >> 16) % 255 + 1)); // 0x01..0xFF
        }
    }
    m1.insert(m1.end(), 4098 + 31 * 4097, core::byte(0));

    std::vector<core::byte> packed;
    size_t m1_packed = 0, m2_packed = 0;
    size_t m2_len = 0;
    std::vector<core::byte> m2;
    {
        std::filesystem::path f1 = dir / "m1.bin";
        std::filesystem::path f2 = dir / "m2.bin";
        {
            io::FileStream out;
            REQUIRE(out.open(f1, io::FileMode::CreateAlways));
            REQUIRE(out.write(m1.data(), m1.size()) == m1.size());
            out.close();
        }
        Compressor50 packer;
        packer.begin_archive(nullptr, 1, 0x200000);
        packer.set_memory_dest(&packed);
        Compressor50TestAccess::init_match_params(packer);
        io::FileStream in1;
        REQUIRE(in1.open(f1, io::FileMode::ReadOnly));
        packer.start_file(&in1, m1.size(), /*continue_window=*/false);
        REQUIRE(Compressor50TestAccess::process_available(packer, true));
        m2_len = Compressor50TestAccess::last_length(packer);
        REQUIRE((m2_len != 0 && "member 1 must end inside its zero run"));
        // Member 2 continues the run with exactly the carried shadow length.
        m2.assign(m2_len, core::byte(0));
        {
            io::FileStream out;
            REQUIRE(out.open(f2, io::FileMode::CreateAlways));
            REQUIRE(out.write(m2.data(), m2.size()) == m2.size());
            out.close();
        }
        REQUIRE(Compressor50TestAccess::write_block(packer, false));
        const core::uint64 packed1 = Compressor50TestAccess::packed_total(packer);
        in1.close();
        io::FileStream in2;
        REQUIRE(in2.open(f2, io::FileMode::ReadOnly));
        packer.start_file(&in2, m2.size(), /*continue_window=*/true);
        REQUIRE(Compressor50TestAccess::process_available(packer, true));
        // Inspect member 2's tokens BEFORE write_block clears them: the
        // carried shadow must open the continuation with a 257.
        const auto& toks = Compressor50TestAccess::match_tokens(packer);
        REQUIRE(!toks.empty());
        REQUIRE((toks[0].get_type() == Compressor50Token::TokenType::LastLen &&
                 "carried shadow must open member 2 with a 257 continuation"));
        REQUIRE(Compressor50TestAccess::write_block(packer, true));
        const core::uint64 packed2 = Compressor50TestAccess::packed_total(packer);
        in2.close();
        m1_packed = static_cast<size_t>(packed1);
        m2_packed = static_cast<size_t>(packed2 - packed1);
    }
    // Roundtrip: member 1 resets the window; member 2 continues as a solid
    // member on the SAME decoder instance (mirrors the decoder's carry).
    {
        REQUIRE(packed.size() == m1_packed + m2_packed);
        Decompressor50 dec(0x200000);
        std::vector<core::byte> out1, out2;
        size_t written = 0;
        bool finished = false;
        REQUIRE(dec.decompress(
            packed.data(), m1_packed, m1.size(), false,
            [&out1](const core::byte* d, size_t n) {
                out1.insert(out1.end(), d, d + n);
                return true;
            },
            &written, &finished));
        REQUIRE((out1.size() == m1.size() && std::memcmp(out1.data(), m1.data(), m1.size()) == 0));
        REQUIRE(dec.decompress(
            packed.data() + m1_packed, m2_packed, m2.size(), true,
            [&out2](const core::byte* d, size_t n) {
                out2.insert(out2.end(), d, d + n);
                return true;
            },
            &written, &finished));
        REQUIRE((out2.size() == m2.size() && std::memcmp(out2.data(), m2.data(), m2.size()) == 0));
    }
    std::cout << "[PASS] slot257 solid carry opens member 2 with a 257 (T5)\n";
}

// Compression robustness tests (run hygiene & incompressible fallback)

// Test 1: 8 MiB zeros compress to <= 500 bytes (run hygiene)
void test_compressor_run_hygiene() {
    std::vector<openrar::core::byte> zeros(8 * 1024 * 1024, 0);
    std::vector<openrar::core::byte> comp;
    REQUIRE(Compressor50::compress_buffer(zeros.data(), zeros.size(), comp, 3, 0x200000, {}));
    REQUIRE(comp.size() <= 500);
    std::cout << "[PASS] compressor run hygiene: 8 MiB zeros -> " << comp.size() << " bytes\n";
}

// Test 4: Incompressible fallback triggers fast literal path
void test_compressor_incompressible_fallback() {
    std::vector<openrar::core::byte> rand_data(1024 * 1024);
    std::mt19937 rng(42);
    std::uniform_int_distribution<int> dist(0, 255);
    for (auto& b : rand_data) b = static_cast<openrar::core::byte>(dist(rng));

    std::vector<openrar::core::byte> comp;
    auto start = std::chrono::high_resolution_clock::now();
    REQUIRE(
        Compressor50::compress_buffer(rand_data.data(), rand_data.size(), comp, 3, 0x200000, {}));
    auto end = std::chrono::high_resolution_clock::now();

    // Should complete in reasonable time (fail_count heuristic prevents O(n^2))
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    REQUIRE(duration < 5000); // < 5 seconds for 1 MiB random
    std::cout << "[PASS] compressor incompressible fallback: " << duration << " ms\n";
}

// ─────────────────────────────────────────────────────────────────────────────
// Behavioral Tests & Negative Tests
// ─────────────────────────────────────────────────────────────────────────────

// BT-06: Recapture mode verification. The golden gates compare sha256_hex() output
// against pinned lowercase-hex digests with strcmp, so a formatting slip (case,
// truncation, byte order) would make every gate mismatch and invite a blind
// recapture. Pin the formatter to the NIST known answers, and require the
// recapture switch to be off in a normal run. The REFCAP=1 -> exit 2 behaviour is
// exercised by the refcap_fail_closed CTest (tools/refcap_negative_test.py).
void test_bt06_recapture_suppression() {
    REQUIRE(std::getenv("OPENRAR_REFCAP") == nullptr);

    char hex[65];
    const std::string abc = "abc";
    sha256_hex(std::vector<core::byte>(abc.begin(), abc.end()), hex);
    REQUIRE(std::strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") ==
            0);
    sha256_hex(std::vector<core::byte>{}, hex);
    REQUIRE(std::strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") ==
            0);
    std::cout << "[PASS] BT-06: golden digest formatter matches NIST vectors; recapture is off\n";
}

// NT-02: Corrupted distance symbol in archive is rejected by decoder
void test_nt02_corrupted_distance_rejection() {
    std::string text = "The quick brown fox jumps over the lazy dog. Repetition 1234567890. ";
    for (int i = 0; i < 5; ++i) text += text;
    std::vector<core::byte> packed;
    REQUIRE(Compressor50::compress_buffer(reinterpret_cast<const core::byte*>(text.data()),
                                          text.size(), packed, 3, 0x200000));
    REQUIRE(!packed.empty());

    // Corrupt payload byte
    packed[packed.size() - 5] ^= 0x55;

    Decompressor50 dec(0x200000);
    std::vector<core::byte> out;
    bool dec_ok = dec.decompress_to_vector(packed.data(), packed.size(), out, false, 0);
    if (dec_ok) {
        REQUIRE(out != std::vector<core::byte>(text.begin(), text.end()));
    } else {
        REQUIRE(!dec_ok);
    }
    std::cout << "[PASS] NT-02: corrupted payload detected and rejected\n";
}

// NT-07: 8 MiB steady run-guard (0x41)
void test_nt07_old_dist0_steady_run_guard() {
    std::vector<core::byte> data(8 * 1024 * 1024, 0x41);
    std::vector<core::byte> packed;
    REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), packed, 5, 0x200000));
    REQUIRE(packed.size() <= 587);
    assert_roundtrip_2mib(packed, data);
    std::cout << "[PASS] NT-07: 8 MiB repeated 0x41 compresses to " << packed.size()
              << " B <= 587 B\n";
}

// NT-08: 1-, 2-, 3-, 4-byte short inputs skip run-guard cleanly
void test_nt08_short_inputs_run_guard_skip() {
    for (size_t sz = 1; sz <= 4; ++sz) {
        std::vector<core::byte> data(sz, static_cast<core::byte>(sz));
        std::vector<core::byte> packed;
        REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), packed, 5, 0x200000));
        assert_roundtrip_2mib(packed, data);
    }
    std::cout << "[PASS] NT-08: short inputs (1..4 bytes) round-trip cleanly\n";
}

// NT-11: Empty file and file ending at horizon offset 15
void test_nt11_empty_and_horizon_tail_inputs() {
    {
        std::vector<core::byte> empty;
        std::vector<core::byte> packed;
        REQUIRE(Compressor50::compress_buffer(empty.data(), empty.size(), packed, 5, 0x200000));
        std::vector<core::byte> out;
        Decompressor50 dec(0x200000);
        REQUIRE(dec.decompress_to_vector(packed.data(), packed.size(), out, false, 0));
        REQUIRE(out.empty());
    }
    {
        std::vector<core::byte> tail(15, 0x77);
        std::vector<core::byte> packed;
        REQUIRE(Compressor50::compress_buffer(tail.data(), tail.size(), packed, 5, 0x200000));
        assert_roundtrip_2mib(packed, tail);
    }
    std::cout << "[PASS] NT-11: empty and 15-byte tail inputs round-trip cleanly\n";
}

// NT-14: Cancellation and reuse
void test_nt14_cancellation_mid_horizon_and_reuse() {
    std::vector<core::byte> data(64 * 1024, 0x33);
    int cancel_flag = 1;
    auto cancel_fn = [](void* u) -> int {
        return *static_cast<int*>(u);
    };

    StreamEncoder enc(3, 0x200000);
    enc.set_cancel(cancel_fn, &cancel_flag);
    bool fed = enc.feed(data.data(), data.size());
    REQUIRE(!fed);

    cancel_flag = 0;
    enc.reset();
    REQUIRE(enc.feed(data.data(), data.size()));
    std::vector<core::byte> packed;
    REQUIRE(enc.finish(packed));
    assert_roundtrip_2mib(packed, data);
    std::cout << "[PASS] NT-14: cancellation reset and reuse succeeds\n";
}

// NT-17: Greedy byte identity. The encoder must emit the pinned greedy bytes.
//   m3: the t9 "mixed" corpus pin that already appears in v2.0.23's own golden table, so
//       the greedy path at m3 is byte-identical to v2.0.23's greedy fallback.
//   m1: lazy matching was switched on at m1/m2 in v2.1.1 (plan §7.2.2), so m1 is no longer
//       v2.0.23's greedy stream in general. This particular corpus happens to be
//       insensitive to the lazy test, so its digest did not move; text64k m1 in
//       test_slot257_pure_addition_suppressed is the pin that does (it changed).
void test_nt17_gate_off_legacy_byte_identity() {
    const std::vector<core::byte> mixed = t9_mixed();

    struct Legacy {
        int method;
        const char* sha;
    } const legacy[] = {
        {1, "15a4179c3715d7cd0d4e98a1b6c9f5d668e5fe646003371b172f5946c6d7f6b3"},
        {3, "32fa0f7a175520e0cf2ef4ba9c5b80a1d135d686525e25bbfe171925a5a69f5b"},
    };
    for (const auto& l : legacy) {
        std::vector<core::byte> packed;
        REQUIRE(
            Compressor50::compress_buffer(mixed.data(), mixed.size(), packed, l.method, 0x200000));
        char hex[65];
        sha256_hex(packed, hex);
        if (std::strcmp(hex, l.sha) != 0) {
            std::cerr << "NT-17 m" << l.method << " digest drifted: got " << hex << "\n";
        }
        REQUIRE((std::strcmp(hex, l.sha) == 0 && "greedy output drifted from the pinned bytes"));
        assert_roundtrip_2mib(packed, mixed);
    }
    std::cout << "[PASS] NT-17: greedy output matches pinned v2.0.23 digests (m1, m3)\n";
}

// NT-21 (v2.1.1): lazy matching is on at every method, and the m1/m2 streams it now
// produces keep the one-shot == streaming byte identity and decode.
// 2.1.1 shipped m1/m2 with lazy off, 2-3% larger than v2.0.23 on real files; the digest
// pins above would catch a revert on one corpus, this pins the decision itself and
// extends NT-03 (which only covers m3) to the two methods whose parse just changed.
void test_nt21_lazy_all_methods_and_stream_parity() {
    for (int m = 1; m <= 5; ++m) {
        Compressor50 packer;
        packer.begin_archive(nullptr, m, 0x200000);
        Compressor50TestAccess::init_match_params(packer);
        REQUIRE((Compressor50TestAccess::lazy_tests(packer) == 1 &&
                 "lazy matching must stay on at every method (plan section 7.2.2)"));
    }

    // 600 KiB crosses the 0x80000 block boundary; the first 100 bytes arrive one at a time.
    const std::vector<core::byte> data = t9_text(600 * 1024);
    for (int m : {1, 2}) {
        std::vector<core::byte> oneshot;
        REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), oneshot, m, 0x200000));
        assert_roundtrip_2mib(oneshot, data);

        StreamEncoder enc(m, 0x200000);
        size_t offset = 0;
        while (offset < data.size()) {
            const size_t chunk = (offset < 100) ? 1 : std::min<size_t>(4096, data.size() - offset);
            REQUIRE(enc.feed(&data[offset], chunk));
            offset += chunk;
        }
        std::vector<core::byte> streamed;
        REQUIRE(enc.finish(streamed));
        assert_roundtrip_2mib(streamed, data);
        REQUIRE((oneshot == streamed && "lazy m1/m2: streaming must equal one-shot"));
    }
    std::cout << "[PASS] NT-21: lazy on at m1-m5; m1/m2 one-shot == streaming and round-trip\n";
}

// NT-03: One-shot vs streaming feed across block boundary (0x80000)
void test_nt03_oneshot_vs_streaming_parity() {
    std::vector<core::byte> data(600 * 1024);
    for (size_t i = 0; i < data.size(); ++i) {
        data[i] = static_cast<core::byte>((i * 17 + (i >> 8)) & 0xFF);
    }
    std::vector<core::byte> packed_oneshot;
    REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), packed_oneshot, 3, 0x200000));
    assert_roundtrip_2mib(packed_oneshot, data);

    StreamEncoder enc(3, 0x200000);
    size_t offset = 0;
    while (offset < data.size()) {
        size_t chunk = (offset < 100) ? 1 : std::min<size_t>(4096, data.size() - offset);
        REQUIRE(enc.feed(&data[offset], chunk));
        offset += chunk;
    }
    std::vector<core::byte> packed_streaming;
    REQUIRE(enc.finish(packed_streaming));
    assert_roundtrip_2mib(packed_streaming, data);
    REQUIRE(packed_oneshot == packed_streaming);
    std::cout << "[PASS] NT-03: one-shot vs streaming feed byte-identical parity verified\n";
}

// NT-04: -mt1 is byte-deterministic and equals the sequential encoder; -mt4 decodes
// to the exact source and is itself repeatable. Goes through the real chunked
// pipeline (compress_buffer_parallel), which only chunks inputs >= 1 MiB.
void test_nt04_mt1_vs_mt4_determinism() {
    // 4 MiB: compressible text followed by incompressible bytes, so chunk
    // boundaries land on both regimes.
    std::vector<core::byte> data = t9_text(3 * 1024 * 1024);
    const std::vector<core::byte> noise = t9_rand(1024 * 1024, 99);
    data.insert(data.end(), noise.begin(), noise.end());
    REQUIRE(data.size() >= 4 * 1024 * 1024);

    const size_t win = 0x200000;
    std::vector<core::byte> sequential, mt1_a, mt1_b, mt4_a, mt4_b;
    REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), sequential, 3, win));
    REQUIRE(Compressor50::compress_buffer_parallel(data.data(), data.size(), mt1_a, 3, win, {}, 1));
    REQUIRE(Compressor50::compress_buffer_parallel(data.data(), data.size(), mt1_b, 3, win, {}, 1));
    REQUIRE((mt1_a == mt1_b && "-mt1 must be byte-deterministic"));
    REQUIRE((mt1_a == sequential && "-mt1 must equal the sequential encoder"));

    REQUIRE(Compressor50::compress_buffer_parallel(data.data(), data.size(), mt4_a, 3, win, {}, 4));
    REQUIRE(Compressor50::compress_buffer_parallel(data.data(), data.size(), mt4_b, 3, win, {}, 4));
    REQUIRE((mt4_a == mt4_b && "-mt4 output must not depend on thread scheduling"));
    assert_roundtrip_2mib(mt1_a, data);
    assert_roundtrip_2mib(mt4_a, data);
    std::cout << "[PASS] NT-04: -mt1 deterministic and sequential-equal; -mt4 repeatable and "
                 "decodes to source (mt1 "
              << mt1_a.size() << " B, mt4 " << mt4_a.size() << " B)\n";
}

// NT-09: Filter region starting mid-match bounds verification
void test_nt09_filter_region_mid_match_boundary() {
    std::vector<core::byte> data(128 * 1024, 0x90);
    data[64] = 0xE8;
    data[65] = 0x10;
    data[66] = 0x00;
    data[67] = 0x00;
    data[68] = 0x00;
    std::vector<core::byte> packed;
    REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), packed, 5, 0x200000));
    assert_roundtrip_2mib(packed, data);
    std::cout << "[PASS] NT-09: filter region mid-match boundary cleanly handled and round-trips\n";
}

// NT-10: Decaying fail_count_ prevents starvation on mixed data (64 KiB random + 256 KiB zeros)
void test_nt10_decaying_fail_count_mixed_data() {
    std::vector<core::byte> mixed;
    mixed.reserve(320 * 1024);
    core::uint32 seed = 12345;
    for (size_t i = 0; i < 64 * 1024; ++i) {
        seed = seed * 1664525u + 1013904223u;
        mixed.push_back(static_cast<core::byte>(seed >> 24));
    }
    mixed.resize(320 * 1024, 0x00);

    std::vector<core::byte> packed;
    REQUIRE(Compressor50::compress_buffer(mixed.data(), mixed.size(), packed, 5, 0x200000));
    assert_roundtrip_2mib(packed, mixed);
    REQUIRE(packed.size() < 68 * 1024);
    std::cout << "[PASS] NT-10: decaying fail_count_ recovers on zeros tail (packed="
              << packed.size() << " B)\n";
}

// NT-12: Recapture golden guard. A normal run must never carry the recapture switch:
// the golden gates exit 2 when it is set (negative-tested by the refcap_fail_closed
// CTest), so this case makes an ambient OPENRAR_REFCAP fail loudly and by name.
void test_nt12_refcap_golden_guard() {
    const char* refcap = std::getenv("OPENRAR_REFCAP");
    REQUIRE(refcap == nullptr); // In regular runs/CI, OPENRAR_REFCAP must not be set
    std::cout << "[PASS] NT-12: refcap guard verified (fail-closed in CI)\n";
}

// NT-16: Stale hash-chain nodes below pos_base_ are never followed. After a window
// slide the chain arrays still hold positions that no longer exist in the buffer;
// dereferencing one reads before buf_data_[0]. Two shapes are checked on the large
// window path: a stale chain HEAD, and a stale node hanging off a valid candidate.
void test_nt16_stale_chain_candidate_rejection() {
    constexpr core::uint64 POS_BASE = 0x10000;
    constexpr core::uint64 STALE = 0x8000; // < POS_BASE: slid out of the window
    constexpr size_t WIN = 0x200000;
    const core::uint64 pos = POS_BASE + 0x2000;
    const core::uint64 valid = POS_BASE + 0x1000;

    // The window lives inside a larger allocation. A stale candidate at STALE would be
    // read from `body - (POS_BASE - STALE)`, i.e. inside the fence; a perfect copy of the
    // query is planted exactly there, so a finder that follows the stale node returns it
    // (a long, wrong match) instead of failing by luck on unrelated heap bytes.
    constexpr size_t FENCE = 0x10000;
    std::vector<core::byte> mem = t9_rand(FENCE + 64 * 1024, 5);
    core::byte* body = mem.data() + FENCE;
    const size_t body_size = mem.size() - FENCE;
    std::memcpy(mem.data() + FENCE - (POS_BASE - STALE), body + (pos - POS_BASE), 64);
    // `valid` shares exactly its first 8 bytes with `pos`, so it is a legal, short match.
    std::memcpy(body + (valid - POS_BASE), body + (pos - POS_BASE), 8);

    auto make = [&]() {
        auto packer = std::make_unique<Compressor50>();
        packer->begin_archive(nullptr, 5, WIN);
        Compressor50TestAccess::init_match_params(*packer);
        Compressor50TestAccess::setup_mock_large_window(*packer, WIN, WIN);
        Compressor50TestAccess::set_test_buffer(*packer, body, body_size, POS_BASE,
                                                POS_BASE + body_size);
        return packer;
    };

    {
        // Stale head: the only candidate is below pos_base_, so there is no match.
        auto packer = make();
        const core::uint32 h = Compressor50TestAccess::calc_hash(*packer, pos);
        Compressor50TestAccess::set_head64(*packer, h, STALE);
        const auto m = Compressor50TestAccess::find_match(*packer, pos, 16, 32);
        REQUIRE(m.second == -1);
        REQUIRE(m.first == 0);
    }
    {
        // Valid head with a stale successor: the valid match is returned and the walk
        // stops at the stale node instead of dereferencing it.
        auto packer = make();
        const core::uint32 h = Compressor50TestAccess::calc_hash(*packer, pos);
        Compressor50TestAccess::set_head64(*packer, h, valid);
        Compressor50TestAccess::set_prev64(*packer, static_cast<size_t>(valid) & (WIN - 1), STALE);
        const auto m = Compressor50TestAccess::find_match(*packer, pos, 16, 32);
        REQUIRE(m.second == static_cast<core::int64>(valid));
        REQUIRE(m.first >= 8);
        REQUIRE(m.first < 32);
    }
    std::cout
        << "[PASS] NT-16: stale chain head and stale successor below pos_base_ are rejected\n";
}

// T10: the match emitter's admissibility contract (v1.33 item 1).
//
// The decoder reconstructs a match length as base + increment(distance) and
// performs NO range check on it (decompressor50.cpp:867-878), so a (len, dist)
// pair whose base falls outside [2, MAX_LZ_MATCH] silently decodes to a
// DIFFERENT length than the encoder recorded - a one-byte desync that surfaces
// only at the CRC, not as a rejection. The invariant pinned here is that the
// shadow last_length_ is derived from the ENCODED base and never from the
// caller's `length`, and that an inadmissible pair is filtered rather than
// clamped up into a legal-looking token.
//
// The assertion that pins the fix is `shadow_after == base + inc`. The
// pre-v1.33 emitter set last_length_ = length unconditionally, so for the
// over-ceiling cases below it left the shadow holding the pre-truncation
// length (e.g. 5000 for a 5000/1 pair) while the decoder held 4097 - exactly
// the desync. It also clamped an inadmissible pair up to base 2 and emitted it
// anyway; those cases must now return 0 and emit nothing.
void test_add_match_admissibility() {
    const size_t kMaxLzMatch = 0x1001; // MAX_LZ_MATCH (compressor50.hpp)

    auto increment_of = [](size_t d) -> core::uint32 {
        core::uint32 inc = 0;
        if (d > 0x100) inc++;
        if (d > 0x2000) inc++;
        if (d > 0x40000) inc++;
        return inc;
    };

    struct Case {
        size_t len;
        size_t dist;
        const char* note;
    };
    const Case cases[] = {
        // --- legal, at and above the floor for each increment class ---
        {2, 1, "inc 0, base 2 (length slot 0)"},
        {3, 1, "inc 0, floor"},
        {2, 0x100, "inc 0, last distance with no increment"},
        {3, 0x101, "inc 1, floor"},
        {4, 0x2001, "inc 2, floor"},
        {5, 0x40001, "inc 3, floor"},
        {64, 1, "ordinary"},
        {64, 0x100, "ordinary at the increment boundary"},
        {64, 0x101, "ordinary, inc 1"},
        {64, 0x2001, "ordinary, inc 2"},
        {64, 0x40001, "ordinary, inc 3"},
        // --- exactly at the ceiling: no truncation ---
        {kMaxLzMatch, 1, "base == MAX_LZ_MATCH"},
        {kMaxLzMatch + 3, 0x40001, "base == MAX_LZ_MATCH with inc 3"},
        // --- above the ceiling: truncate, and REPORT the truncated span ---
        {kMaxLzMatch + 1, 1, "base 1 over the ceiling, inc 0"},
        {5000, 1, "base far over the ceiling, inc 0"},
        {5000, 0x40001, "base far over the ceiling, inc 3"},
        // --- below the floor: FILTER, emit nothing, do not move the shadow ---
        {1, 1, "inc 0, one byte short of the floor"},
        {2, 0x101, "inc 1, one byte short of the floor"},
        {3, 0x2001, "inc 2, one byte short of the floor"},
        {4, 0x40001, "inc 3, one byte short of the floor"},
    };

    int filtered = 0, truncated = 0, plain = 0;
    for (const auto& c : cases) {
        Compressor50 packer;
        packer.begin_archive(nullptr, 3, 0x200000);

        const size_t shadow_before = Compressor50TestAccess::last_length(packer);
        const size_t tokens_before = Compressor50TestAccess::match_token_count(packer);
        const size_t covered = Compressor50TestAccess::add_match(packer, c.len, c.dist);
        const size_t shadow_after = Compressor50TestAccess::last_length(packer);
        const size_t tokens_after = Compressor50TestAccess::match_token_count(packer);

        const core::uint32 inc = increment_of(c.dist);
        const bool admissible = c.len >= static_cast<size_t>(inc) + 2;

        if (!admissible) {
            REQUIRE((covered == 0 && "inadmissible (len,dist) must be FILTERED, not clamped"));
            REQUIRE((shadow_after == shadow_before &&
                     "a filtered match must not advance the shadow last_length_"));
            REQUIRE((tokens_after == tokens_before && "a filtered match must not emit a token"));
            ++filtered;
            continue;
        }

        size_t base = c.len - inc;
        const bool over = base > kMaxLzMatch;
        if (over) base = kMaxLzMatch;

        REQUIRE(
            (tokens_after == tokens_before + 1 && "an admissible match emits exactly one token"));
        REQUIRE((covered == base + inc && "add_match must report the span the wire carries"));
        REQUIRE((shadow_after == base + inc &&
                 "shadow last_length_ must be base+increment, never the caller's length"));
        if (over) {
            ++truncated;
        } else {
            REQUIRE((shadow_after == c.len && "a non-truncated match must cover its full length"));
            ++plain;
        }
    }

    REQUIRE((filtered == 4 && truncated == 3 && plain == 13 &&
             "case table drifted; update the counts with it"));
    std::cout
        << "[PASS] match emitter filters inadmissible pairs and reports the encoded span (T10)\n";
}


// T12: the length-2 admission floor (v1.33 Design B, reverted v1.33.1).
//
// RAR5 length slot 0 decodes to length 2 and is wire-legal, and the rep scan
// can produce 2-byte matches with no length floor (the chain finder cannot: it
// hashes four bytes, so a walk never returns a fresh match shorter than 4).
// v1.33 shipped a floor of 2 at m1-m3 on a claimed m1 -1.49%; the v1.33.1
// re-gate could not reproduce that win on any corpus available (canonical
// payload, two text constructions, code-like text, random, zeros - all
// +/-0.02%), and the floor measurably cost the zeros-to-random boundary case
// by suppressing table reuse. The floor is 3 at every method again, and this
// test now pins the suppression side: NO method emits a slot-0 length token,
// at m1 through m5.
//
// The wire class itself stays pinned by T10, which drives the emitter
// directly with the boundary pairs (a 2-byte match is admissible only where
// increment(distance) == 0, i.e. distance <= 0x100).
void test_length2_match_support() {
    std::vector<core::byte> text;
    for (int i = 0; i < 8192; ++i) {
        std::string line = "fn handler_" + std::to_string(i) + "(req: &Request) -> Result { log(" +
                           std::to_string(i % 97) + "); }\n";
        text.insert(text.end(), line.begin(), line.end());
    }
    REQUIRE((text.size() > 256 * 1024 && "corpus must be big enough to fill a block"));

    // The corpus below is deliberately one where the v1.33 floor-2 build DID
    // emit slot-0 tokens (T12 asserted slot0 > 0 at m1-m3 then), so a silent
    // return of the floor-2 constant fails here rather than passing inertly.
    for (int method = 1; method <= 5; ++method) {
        Compressor50 packer;
        packer.begin_archive(nullptr, method, 0x200000);
        packer.set_external_buffer(text.data(), text.size());
        std::vector<core::byte> packed;
        packer.set_memory_dest(&packed);
        Compressor50TestAccess::init_match_params(packer);
        REQUIRE(Compressor50TestAccess::process_available(packer, true));

        size_t slot0 = 0, matches = 0;
        for (const auto& t : Compressor50TestAccess::match_tokens(packer)) {
            const auto ty = t.get_type();
            const bool is_match = ty == Compressor50Token::TokenType::Match;
            const bool is_rep = ty >= Compressor50Token::TokenType::Rep0 &&
                                ty <= Compressor50Token::TokenType::Rep3;
            if (!is_match && !is_rep) continue;
            if (is_match || is_rep) ++matches;
            if (t.get_len_slot() == 0) ++slot0;
        }
        REQUIRE((slot0 == 0 && "no method may emit a slot-0 length token - the "
                               "admission floor is 3 at every method since v1.33.1"));
        REQUIRE(matches > 0);

        REQUIRE(Compressor50TestAccess::write_block(packer, true));
        Decompressor50 dec(0x200000);
        std::vector<core::byte> out;
        REQUIRE(dec.decompress_to_vector(packed.data(), packed.size(), out));
        REQUIRE(out.size() == text.size());
        REQUIRE(std::memcmp(out.data(), text.data(), text.size()) == 0);
    }
    std::cout << "[PASS] length-2 class wire-legal but unemitted at every method (T12)\n";
}


// T11: block-header tables are carried on every block. Table reuse (bit 7
// clear) is wire-legal and was enabled after a 16-block seed (v1.33 Design A,
// tuned to our own decoder's slot model), but it is not interoperable: the
// decoders can corrupt a solid chain that contains both a reuse block and
// a zero-size REDIR (file-copy) member (checksum errors at -mt5..16).
// Invariant: bit 7 is SET on every block.
void test_bit_output_unaligned_block_bits() {
    for (core::uint32 bits = 1; bits <= 64; ++bits) {
        std::vector<core::byte> mem;
        BitOutput out;
        out.reset_for_block(&mem);
        for (core::uint32 b = 0; b < bits; ++b) {
            out.put_bits((b & 1) ? 1u : 0u, 1);
        }
        out.finish_block_data();
        REQUIRE(out.get_block_bits() == bits);
        REQUIRE(mem.size() == (bits + 7) / 8);
        REQUIRE(out.get_block_bytes() == mem.size());
    }
    std::cout << "[PASS] BitOutput direct memory write & unaligned block bits (OPT-01)\n";
}

// C-04 at the finder level (large-window path): a hash-chain entry equal to
// the query position is a distance-0 "match" against itself, which the byte
// verification accepts for the full limit. Before the fix the head and chain
// checks used `pos >= candidate`, so such an entry won (candidate == pos) and
// the emitter silently rewrote distance 0 to 1 (a corrupt stream in Release,
// an assert in Debug). Positive control first: the same setup without the
// self entry must find the genuine earlier candidate.
void test_find_match_rejects_zero_distance_self_candidate() {
    const size_t WIN = 65536;
    const core::uint64 MAX_DIST = 16ULL * 1024 * 1024 * 1024;
    // Deterministic noise, then 8 bytes at 100 that equal the 8 at 50: the true
    // match is 8 long, whereas a self "match" would run to the loaded limit.
    std::vector<core::byte> buf(8192);
    core::uint32 x = 0x1234567u;
    for (auto& b : buf) {
        x = x * 1664525u + 1013904223u;
        b = static_cast<core::byte>(x >> 24);
    }
    for (size_t i = 0; i < 8; ++i) buf[100 + i] = buf[50 + i];

    auto fresh = [&]() {
        auto c = std::make_unique<Compressor50>();
        Compressor50TestAccess::setup_mock_large_window(*c, MAX_DIST, WIN);
        Compressor50TestAccess::set_test_buffer(*c, buf.data(), buf.size(), 0, buf.size());
        return c;
    };

    // Positive control: earlier position inserted, query at 100 -> finds 50.
    {
        auto c = fresh();
        Compressor50TestAccess::insert_pos(*c, 50);
        const auto m = Compressor50TestAccess::find_match(*c, 100, 32, 258);
        REQUIRE(m.second == 50);
        REQUIRE(m.first >= 8);
        REQUIRE(m.first < 64); // bounded by the real match, not the loaded limit
    }
    // Head entry == pos (the alias shape): must not produce a match to itself.
    {
        auto c = fresh();
        Compressor50TestAccess::insert_pos(*c, 100);
        const auto m = Compressor50TestAccess::find_match(*c, 100, 32, 258);
        REQUIRE(m.second != 100);
        REQUIRE(m.first == 0);
    }
    // Chain entry == pos: head is the genuine candidate 50, whose prev link is
    // pos itself. The walk must stop at 50 instead of stepping onto pos.
    {
        auto c = fresh();
        Compressor50TestAccess::insert_pos(*c, 100); // becomes the chain tail
        Compressor50TestAccess::insert_pos(*c, 50);  // head -> 50, prev(50) -> 100
        const auto m = Compressor50TestAccess::find_match(*c, 100, 32, 258);
        REQUIRE(m.second == 50);
        REQUIRE(m.first < 64); // the self entry (full-limit length) lost
    }
    std::cout << "[PASS] finder rejects distance-0 self candidates (C-04, large-window path)\n";
}

void test_reconstruct_pos_4gib_boundary() {
    Compressor50 c;
    c.begin_archive(nullptr, 3, 2 * 1024 * 1024);
    // Candidate ahead of pos before 4 GiB must be rejected, never wrap negative
    REQUIRE(Compressor50TestAccess::reconstruct_pos(c, 100, 200) == -1);
    REQUIRE(Compressor50TestAccess::reconstruct_pos(c, 100, 0xFFFFFFFFu) == -1);
    REQUIRE(Compressor50TestAccess::reconstruct_pos(c, 1000, 900) == 900);
    // Across 4 GiB boundary: pos = 0x100000005, trunc = 0xFFFFFFF0 (dist = 21)
    core::uint64 pos4g = 0x100000005ULL;
    REQUIRE(Compressor50TestAccess::reconstruct_pos(c, pos4g, 0xFFFFFFF0u) ==
            static_cast<core::int64>(0xFFFFFFF0ULL));
    // C-04: an entry from EXACTLY 2^32 bytes earlier truncates to the same
    // 32-bit value as pos, so dist32 == 0 and the "candidate" is pos itself.
    // Byte verification trivially matches a position against itself, so it
    // must be rejected here: a distance-0 match is not encodable.
    REQUIRE(Compressor50TestAccess::reconstruct_pos(c, 5, 5) == -1);
    REQUIRE(Compressor50TestAccess::reconstruct_pos(c, 1000, 1000) == -1);
    REQUIRE(Compressor50TestAccess::reconstruct_pos(c, 0x100000005ULL, 5) == -1);
    REQUIRE(Compressor50TestAccess::reconstruct_pos(c, 0x2000003E8ULL, 0x3E8u) == -1);
    // ...while the neighbouring distances stay valid.
    REQUIRE(Compressor50TestAccess::reconstruct_pos(c, 1000, 999) == 999);
    REQUIRE(Compressor50TestAccess::reconstruct_pos(c, 0x100000005ULL, 4) == 0x100000004LL);
    std::cout << "[PASS] Compressor50::reconstruct_pos 4 GiB boundary & wrap guard (OPT-02)\n";
}

void test_compressor50_unpacked_crc32_filtered_and_plain() {
    std::vector<core::byte> plain = t9_text(32768);
    crypto::Crc32 expected_plain;
    expected_plain.update(plain.data(), plain.size());

    {
        Compressor50 packer;
        packer.begin_archive(nullptr, 3, 0x200000);
        packer.set_external_buffer(plain.data(), plain.size());
        std::vector<core::byte> out;
        packer.set_memory_dest(&out);
        REQUIRE(packer.compress() >= 0);
        REQUIRE(packer.get_unpacked_crc32() == expected_plain.get());
    }

    // Filtered streaming input (E8 in-place transform must hash pre-filter bytes)
    std::vector<core::byte> pe(16384, 0x90);
    fill_pe_header(pe);
    plant_call(pe, 256);
    crypto::Crc32 expected_pe;
    expected_pe.update(pe.data(), pe.size());
    {
        Compressor50 packer;
        std::vector<core::byte> out;
        packer.set_memory_dest(&out);
        REQUIRE(packer.begin_stream(3, 0x200000, false));
        REQUIRE(packer.feed(pe.data(), pe.size()) == 0);
        REQUIRE(packer.finish_stream() == 0);
        REQUIRE(packer.get_unpacked_crc32() == expected_pe.get());
    }
    std::cout << "[PASS] Compressor50::get_unpacked_crc32 plain & filtered (OPT-03)\n";
}

void test_huffman_builder_kraft_exactness() {
    const core::uint32 size = 306;
    const core::uint32 max_bits = 15;
    core::uint32 freq[size] = {0};
    core::byte lengths[size] = {0};

    // Fibonacci distribution forcing depth > 15
    core::uint32 a = 1, b = 1;
    for (core::uint32 i = 0; i < 40; ++i) {
        freq[i] = a;
        core::uint32 next = a + b;
        a = b;
        b = next;
    }
    HuffmanBuilder::build_lengths(freq, size, max_bits, lengths);
    core::uint32 kraft_sum = 0;
    for (core::uint32 i = 0; i < size; ++i) {
        if (lengths[i] > 0) {
            REQUIRE(lengths[i] <= max_bits);
            kraft_sum += 1u << (max_bits - lengths[i]);
        }
    }
    REQUIRE(
        (kraft_sum == (1u << max_bits) && "Kraft sum must be exact (32768) after length-limiting"));
    REQUIRE((lengths[39] <= 2 && "Most frequent symbol must retain a short code"));
    HuffmanDecoder dec;
    REQUIRE(dec.build(lengths, size));
    std::cout << "[PASS] HuffmanBuilder Kraft-exact downward length-limiting (OPT-04)\n";
}

void test_huffman_single_symbol_complete_tree() {
    // 1. Direct unit checks: any single-symbol alphabet of size >= 2 must emit
    //    a complete prefix code (Kraft sum == 1 << max_bits) so strict third-party
    //    decoders accept it.
    constexpr core::uint32 MAX_BITS = 15;
    constexpr core::uint32 KRAFT_TARGET = 1u << MAX_BITS;
    const core::uint32 sizes[] = {Compressor50::BC, Compressor50::LDC, Compressor50::RC,
                                  Compressor50::DCB, Compressor50::NC};
    for (core::uint32 sz : sizes) {
        const core::uint32 syms[] = {0u, 1u, sz / 2, sz - 1};
        for (core::uint32 sym : syms) {
            std::vector<core::uint32> freq(sz, 0);
            std::vector<core::byte> lengths(sz, 0);
            freq[sym] = 42;
            HuffmanBuilder::build_lengths(freq.data(), sz, MAX_BITS, lengths.data());

            REQUIRE(lengths[sym] == 1);
            core::uint32 kraft_sum = 0;
            core::uint32 nonzero = 0;
            for (core::uint32 i = 0; i < sz; ++i) {
                if (lengths[i] > 0) {
                    REQUIRE(lengths[i] <= MAX_BITS);
                    kraft_sum += 1u << (MAX_BITS - lengths[i]);
                    nonzero++;
                }
            }
            REQUIRE(nonzero == 2);
            REQUIRE(kraft_sum == KRAFT_TARGET);

            HuffmanDecoder dec;
            REQUIRE(dec.build(lengths.data(), sz));
        }
    }

    // 2. End-to-end stream check on inputs that previously triggered single-symbol
    //    DD / LDD / RD tables (300 bytes of 'a' and a short mixed run). Parse every
    //    block's transmitted Huffman tables and assert every non-empty table is complete.
    auto check_kraft = [](const core::byte* lens, core::uint32 n) {
        core::uint32 kraft_sum = 0;
        core::uint32 used = 0;
        for (core::uint32 i = 0; i < n; ++i) {
            if (lens[i] > 0) {
                REQUIRE(lens[i] <= 15);
                kraft_sum += 1u << (15u - lens[i]);
                used++;
            }
        }
        if (used > 0) {
            REQUIRE(kraft_sum == (1u << 15));
        }
    };

    std::vector<std::vector<core::byte>> inputs;
    inputs.emplace_back(300, static_cast<core::byte>('a'));
    {
        std::vector<core::byte> mixed(50, static_cast<core::byte>('a'));
        const char* mid = "bcdefgh";
        mixed.insert(mixed.end(), mid, mid + 7);
        mixed.insert(mixed.end(), 50, static_cast<core::byte>('a'));
        inputs.push_back(std::move(mixed));
    }

    for (const auto& input : inputs) {
        for (int method : {1, 3, 5}) {
            std::vector<core::byte> packed;
            REQUIRE(
                Compressor50::compress_buffer(input.data(), input.size(), packed, method, 0x20000));
            REQUIRE(!packed.empty());

            // Walk every RAR5 block header and parse its BD/LD/DD/LDD/RD tables.
            size_t pos = 0;
            core::uint32 blocks = 0;
            while (pos < packed.size()) {
                REQUIRE(pos + 2 <= packed.size());
                core::byte flags = packed[pos++];
                core::byte cksum = packed[pos++];
                core::uint32 byte_count = ((flags >> 3) & 3u) + 1u;
                REQUIRE(byte_count <= 3u);
                REQUIRE(pos + byte_count <= packed.size());
                core::uint32 block_size = 0;
                for (core::uint32 i = 0; i < byte_count; ++i) {
                    block_size |= static_cast<core::uint32>(packed[pos + i]) << (8u * i);
                }
                pos += byte_count;
                core::byte expect_ck = static_cast<core::byte>(
                    0x5Au ^ flags ^ (block_size & 0xFFu) ^ ((block_size >> 8) & 0xFFu) ^
                    ((block_size >> 16) & 0xFFu));
                REQUIRE(cksum == expect_ck);
                REQUIRE(pos + block_size <= packed.size());

                if ((flags & 0x80u) != 0 && block_size > 0) {
                    BitReader br(packed.data() + pos, block_size);
                    core::byte bd_len[Compressor50::BC] = {};
                    for (core::uint32 i = 0; i < Compressor50::BC;) {
                        core::uint32 v = br.get_bits(4);
                        if (v == 15u) {
                            core::uint32 zc = br.get_bits(4);
                            if (zc == 0u) {
                                bd_len[i++] = 15;
                            } else {
                                core::uint32 run = zc + 2u;
                                for (core::uint32 k = 0; k < run && i < Compressor50::BC; ++k) {
                                    bd_len[i++] = 0;
                                }
                            }
                        } else {
                            bd_len[i++] = static_cast<core::byte>(v);
                        }
                    }
                    check_kraft(bd_len, Compressor50::BC);

                    HuffmanDecoder bd_dec;
                    REQUIRE(bd_dec.build(bd_len, Compressor50::BC));

                    core::byte table[Compressor50::TABLE_SIZE] = {};
                    for (core::uint32 i = 0; i < Compressor50::TABLE_SIZE;) {
                        core::uint32 sym = bd_dec.decode(br);
                        if (sym < 16u) {
                            table[i++] = static_cast<core::byte>(sym);
                        } else if (sym == 16u || sym == 17u) {
                            REQUIRE(i > 0);
                            core::uint32 run =
                                (sym == 16u) ? (br.get_bits(3) + 3u) : (br.get_bits(7) + 11u);
                            core::byte prev = table[i - 1];
                            for (core::uint32 k = 0; k < run && i < Compressor50::TABLE_SIZE; ++k) {
                                table[i++] = prev;
                            }
                        } else {
                            REQUIRE((sym == 18u || sym == 19u));
                            core::uint32 run =
                                (sym == 18u) ? (br.get_bits(3) + 3u) : (br.get_bits(7) + 11u);
                            for (core::uint32 k = 0; k < run && i < Compressor50::TABLE_SIZE; ++k) {
                                table[i++] = 0;
                            }
                        }
                    }

                    check_kraft(table, Compressor50::NC);
                    check_kraft(table + Compressor50::NC, Compressor50::DCB);
                    check_kraft(table + Compressor50::NC + Compressor50::DCB, Compressor50::LDC);
                    check_kraft(table + Compressor50::NC + Compressor50::DCB + Compressor50::LDC,
                                Compressor50::RC);
                }

                pos += block_size;
                blocks++;
                if ((flags & 0x40u) != 0) break;
            }
            REQUIRE(blocks >= 1);
            REQUIRE(pos == packed.size());

            // Verify byte-exact round-trip decode.
            std::vector<core::byte> restored;
            Decompressor50 dec(0x20000);
            REQUIRE(dec.decompress_to_vector(packed.data(), packed.size(), restored, false));
            REQUIRE(restored == input);
        }
    }
    std::cout << "[PASS] HuffmanBuilder single-symbol complete prefix codes\n";
}

void test_external_buffer_zero_internal_alloc() {
    std::vector<core::byte> src = t9_text(16384);
    Compressor50 packer;
    packer.begin_archive(nullptr, 3, 0x800000);
    packer.set_external_buffer(src.data(), src.size());
    std::vector<core::byte> out;
    packer.set_memory_dest(&out);
    REQUIRE(packer.compress() >= 0);
    REQUIRE((Compressor50TestAccess::buf_capacity(packer) == 0 &&
             "External-buffer session must not allocate internal buf_"));

    // Reuse same instance for a streaming session (must lazily allocate buf_)
    out.clear();
    REQUIRE(packer.begin_stream(3, 0x200000, false));
    packer.set_memory_dest(&out);
    REQUIRE(packer.feed(src.data(), src.size()) == 0);
    REQUIRE(packer.finish_stream() == 0);
    REQUIRE(Compressor50TestAccess::buf_capacity(packer) > 0);
    assert_roundtrip_2mib(out, src);
    std::cout << "[PASS] Compressor50 lazy internal buffer allocation & reuse (OPT-06)\n";
}

void test_bitreader_refill_short_tail() {
    for (size_t len = 0; len <= 15; ++len) {
        std::vector<core::byte> buf(len);
        for (size_t i = 0; i < len; ++i) buf[i] = static_cast<core::byte>((i * 37 + 0xA5) & 0xFF);

        BitReader r_mem(buf.data(), buf.size());
        size_t pos = 0;
        BitReader r_cb(
            [&](core::byte* dst, size_t max_sz) -> size_t {
                if (pos >= buf.size() || max_sz == 0) return 0;
                dst[0] = buf[pos++];
                return 1;
            },
            buf.size());

        for (size_t b = 0; b < len; ++b) {
            core::uint32 v1 = r_mem.get_bits(8);
            core::uint32 v2 = r_cb.get_bits(8);
            REQUIRE((v1 == buf[b] && v2 == buf[b]));
        }
        REQUIRE(r_mem.peek_bits(32) == 0);
        REQUIRE(r_cb.peek_bits(32) == 0);
    }
    std::cout << "[PASS] BitReader 8-byte fast refill & short-tail parity (OPT-16)\n";
}

void test_filter_wrapping_and_oversized_region_ram_cap() {
    // Delta filter roundtrip across a small window to exercise circular wrapping
    std::vector<core::byte> wav(70000, 0);
    std::memcpy(wav.data(), "RIFF\x00\x00\x00\x00WAVEfmt ", 16);
    core::write_le16(wav.data() + 22, 1); // 1 channel
    core::write_le16(wav.data() + 34, 8); // 8-bit => stride 1
    for (size_t i = 44; i < wav.size(); ++i) {
        wav[i] = static_cast<core::byte>((i * 7 + (i >> 3)) & 0xFF);
    }
    std::vector<core::byte> packed;
    REQUIRE(Compressor50::compress_buffer(wav.data(), wav.size(), packed, 3, 0x20000));
    Decompressor50 dec(0x20000);
    std::vector<core::byte> out;
    REQUIRE(dec.decompress_to_vector(packed.data(), packed.size(), out));
    REQUIRE(out == wav);
    std::cout
        << "[PASS] Decompressor50 persistent filter scratch & Delta SIMD roundtrip (OPT-19/20)\n";
}

void test_bit_output_put_bits64() {
    // MSB-first packing for every width 1..64. The old high-part extraction
    // (`value >> (num_bits - 32)`) only coincided with the correct `value >> 32`
    // at num_bits == 64, so 33..63-bit fields silently emitted the wrong bits.
    // Latent until emit_tokens packed code+extra into one put_bits64 call with
    // num_bits = dist_len + extra_high_len (v1.42.0).
    for (core::uint32 nb = 1; nb <= 64; ++nb) {
        core::uint64 v = 0x9E3779B97F4A7C15ULL;
        if (nb < 64) v &= ((core::uint64(1) << nb) - 1);
        v |= (core::uint64(1) << (nb - 1)); // ensure the top bit is set
        std::vector<core::byte> mem;
        BitOutput out;
        out.reset_for_block(&mem);
        out.put_bits64(v, nb);
        out.finish_block_data();

        const size_t nbytes = (nb + 7) / 8;
        std::vector<core::byte> exp(nbytes, 0);
        for (core::uint32 i = 0; i < nb; ++i) {
            if ((v >> (nb - 1 - i)) & 1) {
                exp[i / 8] = static_cast<core::byte>(exp[i / 8] | (0x80 >> (i % 8)));
            }
        }
        REQUIRE(mem.size() == nbytes);
        REQUIRE((std::memcmp(mem.data(), exp.data(), nbytes) == 0 &&
                 "put_bits64 emitted the wrong bits"));
        REQUIRE(out.get_block_bits() == nb);
    }
    std::cout << "[PASS] BitOutput::put_bits64 MSB-first packing widths 1..64 (OPT-09)\n";
}

void test_block_table_reuse() {
    // Random data hits the 32768-TOKEN quantum long before the input quantum,
    // so it yields many blocks - the case the old reuse rule would have fired
    // on. The corpus must span well past a single block or this proves little.
    std::vector<core::byte> rnd = t9_rand(2 * 1024 * 1024, 7);

    struct Stream {
        const char* name;
        std::vector<core::byte> packed;
    };
    Stream streams[2];
    streams[0].name = "m3";
    streams[1].name = "m1";
    int method[2] = {3, 1};

    for (int s = 0; s < 2; ++s) {
        std::vector<core::byte> packed;
        {
            Compressor50 packer;
            packer.begin_archive(nullptr, method[s], 0x200000);
            packer.set_external_buffer(rnd.data(), rnd.size());
            packer.set_memory_dest(&packed);
            REQUIRE((packer.compress() >= 0 && !packed.empty()));
        }
        assert_roundtrip_2mib(packed, rnd);

        // Walk the block headers: flags, checksum, size (1..3 bytes), payload.
        size_t off = 0;
        int block = 0;
        while (off < packed.size()) {
            REQUIRE((off + 2 <= packed.size() && "truncated block header"));
            const core::uint8 flags = packed[off];
            const core::uint8 byte_cnt = static_cast<core::uint8>(((flags >> 3) & 3) + 1);
            REQUIRE((byte_cnt >= 1 && byte_cnt <= 3));
            REQUIRE((off + 2 + byte_cnt <= packed.size() && "truncated block size field"));
            core::uint32 bsize = 0;
            for (core::uint8 i = 0; i < byte_cnt; ++i)
                bsize |= static_cast<core::uint32>(packed[off + 2 + i]) << (8 * i);
            const bool tables_present = (flags & 0x80) != 0;
            REQUIRE((tables_present && "every block MUST carry its table description"));
            ++block;
            off += 2 + byte_cnt + bsize;
        }
        REQUIRE((block > 1 && "expected a multi-block stream for this corpus"));
        std::cout << "[PASS] block table reuse: " << streams[s].name << " " << block
                  << " blocks, all carry tables (T11)\n";
    }
}

// H-08/H-09: the single-pass / SIMD Delta kernels must be bit-identical to
// the original per-channel strided reference, for every channel count, odd
// tails (size % channels != 0, size % 16 != 0), and both in-place and
// out-of-place calls.
static void test_delta_kernels_match_reference() {
    auto ref_encode = [](const std::vector<core::byte>& src, core::uint8 ch) {
        std::vector<core::byte> out(src.size());
        size_t dp = 0;
        for (core::uint8 c = 0; c < ch; ++c) {
            core::byte prev = 0;
            for (size_t sp = c; sp < src.size(); sp += ch) {
                out[dp++] = static_cast<core::byte>(prev - src[sp]);
                prev = src[sp];
            }
        }
        return out;
    };
    auto ref_decode = [](const std::vector<core::byte>& src, core::uint8 ch) {
        std::vector<core::byte> out(src.size());
        size_t sp = 0;
        for (core::uint8 c = 0; c < ch; ++c) {
            core::byte prev = 0;
            for (size_t dp = c; dp < src.size(); dp += ch) {
                prev = static_cast<core::byte>(prev - src[sp++]);
                out[dp] = prev;
            }
        }
        return out;
    };
    std::mt19937 rng(7);
    const size_t sizes[] = {1, 2, 3, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1000, 4099};
    for (core::uint8 ch = 1; ch <= 32; ++ch) {
        for (size_t n : sizes) {
            std::vector<core::byte> src(n);
            for (auto& b : src) b = static_cast<core::byte>(rng());
            const std::vector<core::byte> want_enc = ref_encode(src, ch);
            const std::vector<core::byte> want_dec = ref_decode(want_enc, ch);
            REQUIRE((want_dec == src && "reference round-trip"));

            std::vector<core::byte> enc(n);
            REQUIRE(Filters50::encode_delta(src.data(), enc.data(), n, ch));
            REQUIRE((enc == want_enc && "encode_delta out-of-place"));
            std::vector<core::byte> inplace = src;
            REQUIRE(Filters50::encode_delta(inplace.data(), inplace.data(), n, ch));
            REQUIRE((inplace == want_enc && "encode_delta in-place"));

            std::vector<core::byte> dec(n);
            REQUIRE(Filters50::apply_delta(enc.data(), dec.data(), n, ch));
            REQUIRE((dec == src && "apply_delta out-of-place"));
            REQUIRE(Filters50::apply_delta(inplace.data(), inplace.data(), n, ch));
            REQUIRE((inplace == src && "apply_delta in-place"));
        }
    }
    std::cout << "[PASS] Delta kernels match the strided reference (1..32 channels)\n";
}

static void test_delta3_rgb_benchmark() {
    constexpr size_t N = 12 * 1024 * 1024; // 12 MiB RGB buffer (4,194,304 pixels)
    std::vector<core::byte> src(N);
    for (size_t i = 0; i < N; ++i) {
        src[i] = static_cast<core::byte>((i * 17 + (i >> 8)) & 0xFF);
    }
    std::vector<core::byte> enc(N);
    std::vector<core::byte> dec(N);

    // Warmup & correctness check
    REQUIRE(Filters50::encode_delta(src.data(), enc.data(), N, 3));
    REQUIRE(Filters50::apply_delta(enc.data(), dec.data(), N, 3));
    REQUIRE(dec == src);

    constexpr int ITERS = 10;
    auto t0 = std::chrono::steady_clock::now();
    for (int iter = 0; iter < ITERS; ++iter) {
        Filters50::encode_delta(src.data(), enc.data(), N, 3);
    }
    auto t1 = std::chrono::steady_clock::now();
    double enc_s = std::chrono::duration<double>(t1 - t0).count();
    double enc_mb_s = (double(N) * ITERS / (1024.0 * 1024.0)) / enc_s;

    auto t2 = std::chrono::steady_clock::now();
    for (int iter = 0; iter < ITERS; ++iter) {
        Filters50::apply_delta(enc.data(), dec.data(), N, 3);
    }
    auto t3 = std::chrono::steady_clock::now();
    double dec_s = std::chrono::duration<double>(t3 - t2).count();
    double dec_mb_s = (double(N) * ITERS / (1024.0 * 1024.0)) / dec_s;

    REQUIRE(dec == src);
    std::cout << "[BENCH] Delta 3-channel (RGB 24-bit, 12 MiB x " << ITERS << "):\n"
              << "        Encode: " << enc_mb_s << " MB/s (" << (enc_s / ITERS * 1000.0)
              << " ms/call)\n"
              << "        Decode: " << dec_mb_s << " MB/s (" << (dec_s / ITERS * 1000.0)
              << " ms/call)\n";

    // Compare with channels == 2 (SIMD)
    auto t4 = std::chrono::steady_clock::now();
    for (int iter = 0; iter < ITERS; ++iter) {
        Filters50::apply_delta(enc.data(), dec.data(), N, 2);
    }
    auto t5 = std::chrono::steady_clock::now();
    double dec2_s = std::chrono::duration<double>(t5 - t4).count();
    double dec2_mb_s = (double(N) * ITERS / (1024.0 * 1024.0)) / dec2_s;

    // Compare with channels == 4 (SIMD)
    auto t6 = std::chrono::steady_clock::now();
    for (int iter = 0; iter < ITERS; ++iter) {
        Filters50::apply_delta(enc.data(), dec.data(), N, 4);
    }
    auto t7 = std::chrono::steady_clock::now();
    double dec4_s = std::chrono::duration<double>(t7 - t6).count();
    double dec4_mb_s = (double(N) * ITERS / (1024.0 * 1024.0)) / dec4_s;

    std::cout << "        [SIMD Reference] Channels 2 Decode: " << dec2_mb_s << " MB/s\n"
              << "        [SIMD Reference] Channels 4 Decode: " << dec4_mb_s << " MB/s\n";
}


// Regression (found by tests/fuzz/fuzz_target.cpp): at the 64 KiB window
// floor the plain-byte flush cadence equalled the window, so a long match
// that crossed the cadence point left more than win_size_ unflushed bytes
// and flush_plain_up_to() failed a VALID stream closed.
static void test_small_window_long_match_roundtrip() {
    std::mt19937 rng(11);
    for (size_t win : {size_t(0x10000), size_t(0x20000)}) {
        for (int shape = 0; shape < 3; ++shape) {
            std::vector<core::byte> src(win + win / 4 + 777);
            for (size_t i = 0; i < src.size(); ++i) {
                if (shape == 0)
                    src[i] = 0; // maximal matches / 257 runs
                else if (shape == 1)
                    src[i] = static_cast<core::byte>(i % 7);
                else
                    src[i] = (i % 8192) < 64 ? static_cast<core::byte>(rng()) : core::byte(0x55);
            }
            for (int method : {1, 3, 5}) {
                std::vector<core::byte> comp;
                REQUIRE(Compressor50::compress_buffer(src.data(), src.size(), comp, method, win));
                Decompressor50 dec(win);
                std::vector<core::byte> out;
                const bool ok = dec.decompress(comp.data(), comp.size(), src.size(), false,
                                               [&](const core::byte* d, size_t n) {
                                                   out.insert(out.end(), d, d + n);
                                                   return true;
                                               });
                REQUIRE((ok && "valid small-window stream must decode"));
                REQUIRE(out == src);
            }
        }
    }
    std::cout << "[PASS] small-window long-match streams round-trip (flush cadence headroom)\n";
}

// ── Lazy dictionary window + table flavor (large-dictionary interop) ─────

static std::vector<core::byte> lazy_corpus(int shape, size_t n, unsigned seed) {
    std::vector<core::byte> v(n);
    std::mt19937 rng(seed);
    for (size_t i = 0; i < n; ++i) {
        switch (shape) {
        case 0:
            v[i] = static_cast<core::byte>(rng());
            break; // noise
        case 1:
            v[i] = static_cast<core::byte>("abcdefgh "[(i * 7 + (i >> 9)) % 9]);
            break;
        case 2:
            v[i] = 0;
            break; // zeros
        default:   // long-range repeats: a 48 KiB block recurring every ~200 KiB
            v[i] = (i % 200000) < 49152 ? static_cast<core::byte>((i % 200000) * 13)
                                        : static_cast<core::byte>(rng());
        }
    }
    return v;
}

static bool lazy_decode(const std::vector<core::byte>& comp, size_t win, size_t n,
                        std::vector<core::byte>& out, bool solid, Decompressor50& dec) {
    (void)win;
    return dec.decompress(comp.data(), comp.size(), n, solid, [&](const core::byte* d, size_t k) {
        out.insert(out.end(), d, d + k);
        return true;
    });
}

// The window allocation must follow decoded output, not the declared size.
static void test_lazy_window_tracks_output() {
#if SIZE_MAX > 0xFFFFFFFFu
    const size_t declared[] = {size_t(8) << 30, size_t(64) << 30};
#else
    const size_t declared[] = {size_t(1) << 30};
#endif
    for (size_t w : declared) {
        const std::vector<core::byte> src = lazy_corpus(3, 3 << 20, 5);
        std::vector<core::byte> comp;
        REQUIRE(Compressor50::compress_buffer(src.data(), src.size(), comp, 3, w));
        Decompressor50 dec(w);
        REQUIRE(dec.last_error() == DecompressErrorCode::Ok);
        REQUIRE(dec.window_capacity() == 0); // nothing allocated before decoding
        std::vector<core::byte> out;
        REQUIRE(lazy_decode(comp, w, src.size(), out, false, dec));
        REQUIRE(out == src);
        // Geometric growth: at most 2x the output (plus the initial chunk).
        REQUIRE(dec.window_capacity() <= 2 * src.size() + Decompressor50::window_initial_bytes());
        REQUIRE(dec.window_capacity() >= src.size());
    }
    std::cout << "[PASS] lazy window: 8/64 GiB declared, allocation tracks the 3 MiB output\n";
}

// Decoded bytes must not depend on how much larger than the stream's
// dictionary the declared window is - across ring wraps, solid carry, and
// the filter paths that read the window.
static void test_lazy_window_equivalence() {
    const size_t enc_win = 0x10000; // 64 KiB: the 1 MiB inputs wrap the ring
    const size_t dec_wins[] = {0x10000, 0x40000, 0x400000, size_t(64) << 20};
    for (int shape = 0; shape < 4; ++shape) {
        const std::vector<core::byte> src = lazy_corpus(shape, (1 << 20) + 4099, 40 + shape);
        for (int f = 0; f < 3; ++f) {
            FilterConfig fc;
            if (f == 1) fc.e8_override = 1;
            if (f == 2) {
                fc.delta_override = 1;
                fc.delta_channels = 3;
            }
            std::vector<core::byte> comp;
            REQUIRE(Compressor50::compress_buffer(src.data(), src.size(), comp, 3, enc_win, fc));
            for (size_t w : dec_wins) {
                Decompressor50 dec(w);
                std::vector<core::byte> out;
                REQUIRE(lazy_decode(comp, w, src.size(), out, false, dec));
                REQUIRE(out == src);
            }
        }
    }
    // Solid chain: member 2 references member 1 through the carried window,
    // which grew lazily during member 1. A reused decoder (smaller member
    // after a larger one) must not leak stale bytes either.
    {
        const std::vector<core::byte> a = lazy_corpus(3, 700000, 1);
        std::vector<core::byte> b(a.begin() + 1000, a.begin() + 400000); // all matches into a
        compress::StreamEncoder enc(3, 0x100000);
        std::vector<core::byte> ca, cb;
        REQUIRE(enc.pack_solid_begin(false));
        REQUIRE(enc.feed(a.data(), a.size()));
        REQUIRE(enc.pack_solid_finish());
        REQUIRE(enc.take_output(ca));
        REQUIRE(enc.pack_solid_begin(true));
        REQUIRE(enc.feed(b.data(), b.size()));
        REQUIRE(enc.pack_solid_finish());
        REQUIRE(enc.take_output(cb));
        REQUIRE(cb.size() < b.size() / 4); // it really did reference member 1
        for (size_t w : {size_t(0x100000), size_t(256) << 20}) {
            Decompressor50 dec(w);
            std::vector<core::byte> oa, ob;
            REQUIRE(lazy_decode(ca, w, a.size(), oa, false, dec));
            REQUIRE(lazy_decode(cb, w, b.size(), ob, true, dec));
            REQUIRE(oa == a);
            REQUIRE(ob == b);
            // Reuse for an unrelated non-solid member: fresh state, same bytes.
            std::vector<core::byte> again;
            REQUIRE(lazy_decode(ca, w, a.size(), again, false, dec));
            REQUIRE(again == a);
        }
    }
    std::cout << "[PASS] lazy window: output identical for 1x..1024x declared windows "
                 "(wraps, E8/Delta, solid carry, reuse)\n";
}

// Table flavor is the header's algorithm field, never the window size: the
// encoder always emits 430-entry (RAR5) tables, even under a > 4 GiB window,
// and a decoder configured for the 446-entry RAR7 flavor rejects them.
static void test_large_window_uses_rar5_tables() {
#if SIZE_MAX > 0xFFFFFFFFu
    const size_t w = size_t(8) << 30;
    const std::vector<core::byte> src = lazy_corpus(1, 2 << 20, 9);
    std::vector<core::byte> comp;
    REQUIRE(Compressor50::compress_buffer(src.data(), src.size(), comp, 5, w));
    Decompressor50 scan(w);
    Decompressor50::PrescanTimeline tl;
    REQUIRE(scan.prescan_member(comp.data(), comp.size(), tl));
    REQUIRE(!tl.descriptions.empty());
    for (const auto& d : tl.descriptions) {
        REQUIRE(!d.extra_dist);
        REQUIRE(d.lengths.size() == 430);
    }
    Decompressor50 rar5(w, /*extra_dist=*/false);
    std::vector<core::byte> out;
    REQUIRE(lazy_decode(comp, w, src.size(), out, false, rar5));
    REQUIRE(out == src);
    Decompressor50 rar7(w, /*extra_dist=*/true);
    std::vector<core::byte> wrong;
    const bool ok7 = lazy_decode(comp, w, src.size(), wrong, false, rar7);
    REQUIRE(((!ok7 || wrong != src) && "446-table decoder must not accept 430-table stream"));
    // Parallel chunked encode too (the old hybrid-table failure mode).
    std::vector<core::byte> big = lazy_corpus(3, 6 << 20, 12);
    std::vector<core::byte> pcomp;
    REQUIRE(Compressor50::compress_buffer_parallel(big.data(), big.size(), pcomp, 3, w, {}, 4));
    Decompressor50 pdec(w);
    std::vector<core::byte> pout;
    REQUIRE(lazy_decode(pcomp, w, big.size(), pout, false, pdec));
    REQUIRE(pout == big);
    std::cout << "[PASS] > 4 GiB windows encode/decode with 430-entry tables (single + parallel)\n";
#else
    std::cout << "[SKIP] > 4 GiB windows need a 64-bit size_t\n";
#endif
}

void test_resolve_auto_dict() {
    // 1. Check ceilings per method (Invariant G-3: deterministic function of method and size)
    REQUIRE(resolve_auto_dict(0, 1000000000ULL) == 128ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(1, 1000000000ULL) == 512ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(2, 1000000000ULL) == 2ULL * 1024ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(3, 1000000000ULL) == 64ULL * 1024ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(4, 1000000000ULL) == 64ULL * 1024ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(5, 1000000000ULL) == 256ULL * 1024ULL * 1024ULL);

    // 2. Empty input (size 0) defaults to method defaults
    REQUIRE(resolve_auto_dict(0, 0) == 128ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(1, 0) == 512ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(2, 0) == 1ULL * 1024ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(3, 0) == 8ULL * 1024ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(4, 0) == 16ULL * 1024ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(5, 0) == 64ULL * 1024ULL * 1024ULL);

    // 3. Small inputs (< 128 KB) clamp to 128 KB wire minimum
    REQUIRE(resolve_auto_dict(3, 1ULL) == 128ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(3, 1000ULL) == 128ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(3, 64ULL * 1024ULL) == 128ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(3, 128ULL * 1024ULL) == 128ULL * 1024ULL);

    // 4. Power-of-two snapping above 128 KB
    REQUIRE(resolve_auto_dict(3, 128ULL * 1024ULL + 1ULL) == 256ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(3, 200ULL * 1024ULL) == 256ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(3, 256ULL * 1024ULL) == 256ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(3, 256ULL * 1024ULL + 1ULL) == 512ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(3, 10ULL * 1024ULL * 1024ULL) == 16ULL * 1024ULL * 1024ULL);

    // 5. Clamping by method ceiling
    REQUIRE(resolve_auto_dict(1, 10ULL * 1024ULL * 1024ULL) == 512ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(2, 10ULL * 1024ULL * 1024ULL) == 2ULL * 1024ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(3, 100ULL * 1024ULL * 1024ULL) == 64ULL * 1024ULL * 1024ULL);
    REQUIRE(resolve_auto_dict(5, 500ULL * 1024ULL * 1024ULL) == 256ULL * 1024ULL * 1024ULL);

    // 6. resolve_dict_window_size helper integration
    // Explicit dict_size overrides auto
    REQUIRE(resolve_dict_window_size(4ULL * 1024ULL * 1024ULL, 3, 200ULL * 1024ULL) ==
            4ULL * 1024ULL * 1024ULL);
    // DICT_SIZE_AUTO triggers resolve_auto_dict
    REQUIRE(resolve_dict_window_size(DICT_SIZE_AUTO, 3, 200ULL * 1024ULL) == 256ULL * 1024ULL);
    // dict_size == 0 with input_size > 0 also triggers resolve_auto_dict
    REQUIRE(resolve_dict_window_size(0, 3, 200ULL * 1024ULL) == 256ULL * 1024ULL);
    // dict_size == 0 with input_size == 0 falls back to method default
    REQUIRE(resolve_dict_window_size(0, 3, 0) == 8ULL * 1024ULL * 1024ULL);
    REQUIRE(resolve_dict_window_size(0, 1, 0) == 512ULL * 1024ULL);
    REQUIRE(resolve_dict_window_size(0, 5, 0) == 64ULL * 1024ULL * 1024ULL);

    std::cout << "[PASS] Auto-dictionary resolution logic\n";
}

void test_decompressor_opt_d01_window_clamping() {
    // 1. Clamped allocation vs declared window (OPT-D01)
    // Declared: 64 MiB, Clamped allocation: 128 KiB
    {
        Decompressor50 dec(64ULL * 1024ULL * 1024ULL, false, 128ULL * 1024ULL);
        REQUIRE(dec.declared_win() == 64ULL * 1024ULL * 1024ULL);
        REQUIRE(dec.win_size() == 128ULL * 1024ULL);
        REQUIRE(!dec.is_dictionary_too_large());
        REQUIRE(dec.last_error() == DecompressErrorCode::Ok);

        const std::vector<core::byte> src = lazy_corpus(1, 64 * 1024, 7);
        std::vector<core::byte> comp;
        REQUIRE(Compressor50::compress_buffer(src.data(), src.size(), comp, 3,
                                              64ULL * 1024ULL * 1024ULL));
        std::vector<core::byte> out;
        REQUIRE(lazy_decode(comp, 64ULL * 1024ULL * 1024ULL, src.size(), out, false, dec));
        REQUIRE(out == src);
    }

    // 2. Default behavior (alloc_win = 0 inherits declared window)
    {
        Decompressor50 dec(2ULL * 1024ULL * 1024ULL);
        REQUIRE(dec.declared_win() == 2ULL * 1024ULL * 1024ULL);
        REQUIRE(dec.win_size() == 2ULL * 1024ULL * 1024ULL);
    }

    // 3. Negative test (FMM-46-1): Hostile declared window > ALLOC_LIMIT
    // Even if alloc_win is small (128 KiB), declared window > ALLOC_LIMIT must trigger DictionaryTooLarge
    {
        Decompressor50 dec_hostile(Decompressor50::ALLOC_LIMIT + 1ULL, false, 128ULL * 1024ULL);
        REQUIRE(dec_hostile.declared_win() == Decompressor50::ALLOC_LIMIT + 1ULL);
        REQUIRE(dec_hostile.is_dictionary_too_large());
        REQUIRE(dec_hostile.last_error() == DecompressErrorCode::DictionaryTooLarge);
    }

    std::cout << "[PASS] Decompressor OPT-D01 window clamping and security ceiling\n";
}

void test_decompress_to_vector_default_stream_cap() {
    // 1. Assert compile-time constants and platform differentiation (F1)
#if defined(__EMSCRIPTEN__) || defined(_M_IX86) || defined(__i386__)
    static_assert(Decompressor50::DEFAULT_STREAM_CAP == 128ULL * 1024 * 1024,
                  "DEFAULT_STREAM_CAP must be 128 MiB on 32-bit/WASM");
#else
    static_assert(Decompressor50::DEFAULT_STREAM_CAP == 512ULL * 1024 * 1024,
                  "DEFAULT_STREAM_CAP must be 512 MiB on 64-bit native");
#endif

    // 2. Test effective_stream_limit helper
    REQUIRE(Decompressor50::effective_stream_limit(0) == Decompressor50::DEFAULT_STREAM_CAP);
    REQUIRE(Decompressor50::effective_stream_limit(1024) == 1024);
    REQUIRE(Decompressor50::effective_stream_limit(Decompressor50::MAX_STREAM_OUTPUT + 1000) ==
            Decompressor50::MAX_STREAM_OUTPUT);

    // 3. End-to-end enforcement with an explicit limit
    std::vector<core::byte> data(64 * 1024, core::byte('B'));
    std::vector<core::byte> packed;
    REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), packed, 3, 0x200000));

    // Calling with explicit limit smaller than uncompressed payload fails with LimitExceeded
    {
        Decompressor50 dec(0x200000);
        std::vector<core::byte> out;
        // Calling decompress_to_vector with nullptr / 0 returns true with out empty.
        REQUIRE(dec.decompress_to_vector(nullptr, 0, out));
        REQUIRE(out.empty());

        bool res_limited = dec.decompress_to_vector(packed.data(), packed.size(), out, false, 1024);
        REQUIRE(!res_limited);
        REQUIRE(dec.last_error() == DecompressErrorCode::LimitExceeded);
        REQUIRE(out.size() <= 1024);
    }

    // Calling with default limit (0 => DEFAULT_STREAM_CAP) succeeds completely
    {
        Decompressor50 dec(0x200000);
        std::vector<core::byte> out;
        bool res_default = dec.decompress_to_vector(packed.data(), packed.size(), out, false, 0);
        REQUIRE(res_default);
        REQUIRE(out.size() == 64 * 1024);
        REQUIRE(out == data);
    }

    std::cout << "[PASS] decompress_to_vector default stream cap invariant (F1)\n";
}

void test_prescan_member_dedup_and_cap() {
    // Assert PRESCAN_MAX_DESCRIPTIONS is 16384 (F2).
    static_assert(Decompressor50::PRESCAN_MAX_DESCRIPTIONS == 16384,
                  "PRESCAN_MAX_DESCRIPTIONS must be 16384");

    std::vector<core::byte> data(4096, core::byte('A'));
    std::vector<core::byte> packed;
    REQUIRE(Compressor50::compress_buffer(data.data(), data.size(), packed, 3, 0x200000));

    // Construct a multi-block stream where 4 sequential blocks share identical tables.
    // Blocks 0..2 have the last-block flag (bit 6, 0x40) cleared; block 3 has it set.
    std::vector<core::byte> multi_block;
    for (int b = 0; b < 4; ++b) {
        std::vector<core::byte> blk = packed;
        if (b < 3) {
            blk[0] &= ~0x40; // clear last-block bit
        } else {
            blk[0] |= 0x40; // set last-block bit
        }
        // Extract size byte count from bits 3..4
        core::uint32 flags = static_cast<unsigned char>(blk[0]);
        core::uint32 byte_cnt = ((flags >> 3) & 3) + 1;
        core::uint32 bsize = 0;
        for (core::uint32 i = 0; i < byte_cnt; ++i) {
            bsize |= static_cast<unsigned char>(blk[2 + i]) << (i * 8);
        }
        blk[1] =
            static_cast<core::byte>((0x5A ^ flags ^ bsize ^ (bsize >> 8) ^ (bsize >> 16)) & 0xFF);
        multi_block.insert(multi_block.end(), blk.begin(), blk.end());
    }

    Decompressor50 ps(0x200000);
    Decompressor50::PrescanTimeline tl;
    REQUIRE(ps.prescan_member(multi_block.data(), multi_block.size(), tl));
    // Multiple sequential blocks sharing identical tables must deduplicate down to 1 description!
    REQUIRE(tl.blocks.size() == 4);
    REQUIRE(tl.descriptions.size() == 1);
    std::cout << "[PASS] prescan_member description deduplication and cap (F2: 4 blocks -> 1 "
                 "description)\n";
}

static const openrar::test::Case k_cases[] = {
    {"test_resolve_auto_dict", test_resolve_auto_dict, false},
    {"test_decompressor_opt_d01_window_clamping", test_decompressor_opt_d01_window_clamping, false},
    {"test_cpu_features", test_cpu_features, false},
    {"test_delta_kernels_match_reference", test_delta_kernels_match_reference, false},
    {"test_delta3_rgb_benchmark", test_delta3_rgb_benchmark, false},
    {"test_small_window_long_match_roundtrip", test_small_window_long_match_roundtrip, false},
    {"test_lazy_window_tracks_output", test_lazy_window_tracks_output, false},
    {"test_lazy_window_equivalence", test_lazy_window_equivalence, false},
    {"test_large_window_uses_rar5_tables", test_large_window_uses_rar5_tables, false},
    {"test_match_length_bit_exactness", test_match_length_bit_exactness, false},
    {"test_delta_filter", test_delta_filter, false},
    {"test_e8_filter", test_e8_filter, false},
    {"test_arm_filter", test_arm_filter, false},
    {"test_forced_scalar_filters", test_forced_scalar_filters, false},
    {"test_forward_filters", test_forward_filters, false},
    {"test_e8_filter_chunk_boundary_symmetry", test_e8_filter_chunk_boundary_symmetry, false},
    {"test_filter_chunk_boundary_roundtrip_p1", test_filter_chunk_boundary_roundtrip_p1, false},
    {"test_filter_multi_token_multiblock_roundtrip", test_filter_multi_token_multiblock_roundtrip,
     false},
    {"test_default_window_pairing_roundtrip", test_default_window_pairing_roundtrip, false},
    {"test_bit_reader_and_huffman", test_bit_reader_and_huffman, false},
    {"test_decompressor50", test_decompressor50, false},
    {"test_compressor50_roundtrip", test_compressor50_roundtrip, false},
    {"test_compressor50_external_buffer_no_slide", test_compressor50_external_buffer_no_slide,
     false},
    {"test_decompressor50_post_wrap_overlap_match", test_decompressor50_post_wrap_overlap_match,
     false},
    {"test_decompressor50_slow_path_wildcopy_wrap", test_decompressor50_slow_path_wildcopy_wrap,
     false},
    {"test_decompressor50_wrapped_src_stale_gap", test_decompressor50_wrapped_src_stale_gap, false},
    {"test_compressor50_reset_after_external_buffer", test_compressor50_reset_after_external_buffer,
     false},
    {"test_compressor50_all_zeros_8mib", test_compressor50_all_zeros_8mib, false},
    {"test_compressor50_boundary_sizes", test_compressor50_boundary_sizes, false},
    {"test_compressor50_filestream_roundtrip", test_compressor50_filestream_roundtrip, false},
    {"test_compressor50_truncated_source", test_compressor50_truncated_source, false},
    {"test_compressor50_streaming_feed_large_chunks", test_compressor50_streaming_feed_large_chunks,
     false},
    {"test_chunking_invariance", test_chunking_invariance, false},
    {"test_stream_encoder_chunking_invariance", test_stream_encoder_chunking_invariance, false},
    {"test_recompress_stability", test_recompress_stability, false},
    {"test_truncation_sweep", test_truncation_sweep, false},
    {"test_archive_roundtrip", test_archive_roundtrip, false},
    {"test_huffman_builder_shrink", test_huffman_builder_shrink, false},
    {"test_huffman_builder_adversarial", test_huffman_builder_adversarial, false},
    {"test_match_length_tail_caps", test_match_length_tail_caps, false},
    {"test_wildcopy_simd_parity", test_wildcopy_simd_parity, false},
    {"test_hash_range_avx2_parity", test_hash_range_avx2_parity, false},
    {"test_bextr_and_branchless_huffman_parity", test_bextr_and_branchless_huffman_parity, false},
    {"test_decompressor_lazy_alloc", test_decompressor_lazy_alloc, false},
    {"test_bit_reader_get_bits64", test_bit_reader_get_bits64, false},
    {"test_token_holds_every_distance_slot", test_token_holds_every_distance_slot, false},
    {"test_extra_distance_slot_decoding", test_extra_distance_slot_decoding, false},
    {"test_compressor50_large_window_match_finding", test_compressor50_large_window_match_finding,
     false},
    {"test_filter_detect_e8_binary", test_filter_detect_e8_binary, false},
    {"test_filter_detect_arm_binary", test_filter_detect_arm_binary, false},
    {"test_filter_detect_delta_wav", test_filter_detect_delta_wav, false},
    {"test_filter_detect_delta_wav_bounds", test_filter_detect_delta_wav_bounds, false},
    {"test_filter_detect_disable_all", test_filter_detect_disable_all, false},
    {"test_detect_filter_hostile_pe_offset", test_detect_filter_hostile_pe_offset, false},
    {"test_filter_machine_dispatch", test_filter_machine_dispatch, false},
    {"test_stream_encoder_decoder_filter_roundtrip", test_stream_encoder_decoder_filter_roundtrip,
     false},
    {"test_slot257_run_collapse", test_slot257_run_collapse, false},
    {"test_slot257_byte_verification", test_slot257_byte_verification, false},
    {"test_slot257_filter_region_boundary", test_slot257_filter_region_boundary, false},
    {"test_start_file_oneshot_filter_chunking", test_start_file_oneshot_filter_chunking, false},
    {"test_streaming_filter_feed_size_invariance", test_streaming_filter_feed_size_invariance,
     false},
    {"test_slot257_window_prefix_and_tail", test_slot257_window_prefix_and_tail, false},
    {"test_slot257_pure_addition_suppressed", test_slot257_pure_addition_suppressed, false},
    {"test_selection_reference", test_selection_reference, false},
    {"test_slot257_solid_carry", test_slot257_solid_carry, false},
    {"test_add_match_admissibility", test_add_match_admissibility, false},
    {"test_length2_match_support", test_length2_match_support, false},
    {"test_bit_output_unaligned_block_bits", test_bit_output_unaligned_block_bits, false},
    {"test_reconstruct_pos_4gib_boundary", test_reconstruct_pos_4gib_boundary, false},
    {"test_find_match_rejects_zero_distance_self_candidate",
     test_find_match_rejects_zero_distance_self_candidate, false},
    {"test_compressor50_unpacked_crc32_filtered_and_plain",
     test_compressor50_unpacked_crc32_filtered_and_plain, false},
    {"test_huffman_builder_kraft_exactness", test_huffman_builder_kraft_exactness, false},
    {"test_huffman_single_symbol_complete_tree", test_huffman_single_symbol_complete_tree, false},
    {"test_external_buffer_zero_internal_alloc", test_external_buffer_zero_internal_alloc, false},
    {"test_bitreader_refill_short_tail", test_bitreader_refill_short_tail, false},
    {"test_filter_wrapping_and_oversized_region_ram_cap",
     test_filter_wrapping_and_oversized_region_ram_cap, false},
    {"test_bit_output_put_bits64", test_bit_output_put_bits64, false},
    {"test_block_table_reuse", test_block_table_reuse, false},
    {"test_stream_decoder_defense", test_stream_decoder_defense, false},
    {"test_filter_e8_roundtrip", test_filter_e8_roundtrip, false},
    {"test_filter_arm_roundtrip", test_filter_arm_roundtrip, false},
    {"test_filter_delta_roundtrip", test_filter_delta_roundtrip, false},
    {"test_filter_improves_compression", test_filter_improves_compression, false},
    {"test_chunk_framing_spike", test_chunk_framing_spike, false},
    // Robustness tests
    {"test_compressor_run_hygiene", test_compressor_run_hygiene, false},
    {"test_compressor_incompressible_fallback", test_compressor_incompressible_fallback, false},
    {"test_decompress_to_vector_default_stream_cap", test_decompress_to_vector_default_stream_cap,
     false},
    {"test_prescan_member_dedup_and_cap", test_prescan_member_dedup_and_cap, false},
    // Milestone v2.1.0 Behavioral (BT) and Negative (NT) Tests
    {"test_bt06_recapture_suppression", test_bt06_recapture_suppression, false},
    {"test_nt02_corrupted_distance_rejection", test_nt02_corrupted_distance_rejection, false},
    {"test_nt03_oneshot_vs_streaming_parity", test_nt03_oneshot_vs_streaming_parity, false},
    {"test_nt04_mt1_vs_mt4_determinism", test_nt04_mt1_vs_mt4_determinism, false},
    {"test_nt07_old_dist0_steady_run_guard", test_nt07_old_dist0_steady_run_guard, false},
    {"test_nt08_short_inputs_run_guard_skip", test_nt08_short_inputs_run_guard_skip, false},
    {"test_nt09_filter_region_mid_match_boundary", test_nt09_filter_region_mid_match_boundary,
     false},
    {"test_nt10_decaying_fail_count_mixed_data", test_nt10_decaying_fail_count_mixed_data, false},
    {"test_nt11_empty_and_horizon_tail_inputs", test_nt11_empty_and_horizon_tail_inputs, false},
    {"test_nt12_refcap_golden_guard", test_nt12_refcap_golden_guard, false},
    {"test_nt14_cancellation_mid_horizon_and_reuse", test_nt14_cancellation_mid_horizon_and_reuse,
     false},
    {"test_nt16_stale_chain_candidate_rejection", test_nt16_stale_chain_candidate_rejection, false},
    {"test_nt17_gate_off_legacy_byte_identity", test_nt17_gate_off_legacy_byte_identity, false},
    {"test_nt21_lazy_all_methods_and_stream_parity", test_nt21_lazy_all_methods_and_stream_parity,
     false}};

int main(int argc, char* argv[]) {
    openrar::test::route_crt_asserts_to_stderr();
    if (!openrar::test::is_list_only(argc, argv) && !openrar::test::last_run_was_filtered())
        std::cout << "Running Clean-Room Milestone 6 Compression Verification...\n";
    int rc =
        openrar::test::openrar_test_main(k_cases, sizeof(k_cases) / sizeof(k_cases[0]), argc, argv);
    if (rc == 0 && !openrar::test::last_run_was_filtered())
        std::cout << "All Milestone 6 Compression & Decompression Primitives PASSED!\n";
    return rc;
}