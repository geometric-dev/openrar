#include "../../src/archive/archive_reader.hpp"
#include "../../src/archive/archive_mutator.hpp"
#include "../../src/archive/rar_errors.hpp"
#include "../../src/archive/volume.hpp"
#include "../../src/compress/compress_plan.hpp"
#include "../../src/compress/compressor50.hpp"
#include "../../src/core/types.hpp"
#include "../../src/crypto/aes256.hpp"
#include "../../src/crypto/crc32.hpp"
#include "../../src/crypto/pbkdf2.hpp"
#include "../../src/format/header_writer.hpp"
#include "../../src/io/file_stream.hpp"

#include <cassert>
#include <cstring>
#include <cctype>
#include <cstdio>
#include <algorithm>
#include <filesystem>
#include <iostream>
#include <string>
#include <doctest.h>
#include "../support/test_runner.hpp"
#ifdef _MSC_VER
#include <crtdbg.h>
#include <cstdlib>
#endif

using namespace openrar;
using openrar::archive::volume::first_volume_name;
using openrar::archive::volume::next_volume_name;

// Every produced filename must stay within the legacy volume alphabet:
// lowercase letters, digits, and '.'. Anything else means the carry logic
// produced a byte a real filesystem path shouldn't have (e.g. incrementing
// past 'z').
static bool all_bytes_valid(const std::string& name) {
    for (unsigned char c : name) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.';
        if (!ok) return false;
    }
    return true;
}

void test_old_style_numbering_sequence() {
    std::filesystem::path cur = "archive.rar";

    // .rar -> .r00
    cur = next_volume_name(cur, /*old_numbering=*/true);
    REQUIRE(cur.filename().string() == "archive.r00");
    REQUIRE(all_bytes_valid(cur.filename().string()));

    // .r00 -> .r01 -> ... -> .r99
    for (int i = 1; i <= 99; ++i) {
        cur = next_volume_name(cur, true);
        char buf[16];
        std::snprintf(buf, sizeof(buf), "archive.r%02d", i);
        REQUIRE(cur.filename().string() == buf);
        REQUIRE(all_bytes_valid(cur.filename().string()));
    }

    // cur is now archive.r99 -> next should be archive.s00
    cur = next_volume_name(cur, true);
    REQUIRE(cur.filename().string() == "archive.s00");
    REQUIRE(all_bytes_valid(cur.filename().string()));
    std::cout << "[PASS] old-style numbering .rar -> .r00 .. .r99 -> .s00\n";
}

void test_old_style_numbering_full_alphabet_and_refusal() {
    // Walk the entire letter range s..z, each through 00..99, and confirm
    // every produced name is well-formed. Then confirm .z99 refuses to
    // advance further instead of producing a non-alphabetic byte.
    std::filesystem::path cur = "archive.s00";
    for (char letter = 's'; letter <= 'z'; ++letter) {
        for (int i = 0; i <= 99; ++i) {
            char expect[16];
            std::snprintf(expect, sizeof(expect), "archive.%c%02d", letter, i);
            REQUIRE(cur.filename().string() == expect);
            REQUIRE(all_bytes_valid(cur.filename().string()));
            if (letter == 'z' && i == 99) break; // last valid name; stop here
            cur = next_volume_name(cur, true);
        }
        if (letter == 'z') break;
    }
    REQUIRE(cur.filename().string() == "archive.z99");

    // Advancing past .z99 must refuse (return the same path unchanged),
    // never emit a byte outside [a-z0-9.].
    std::filesystem::path refused = next_volume_name(cur, true);
    REQUIRE(refused == cur);
    REQUIRE(all_bytes_valid(refused.filename().string()));
    std::cout << "[PASS] old-style numbering .s00 .. .z99, refuses past .z99\n";
}

// Regression 5.1: first_volume_name used to zero EVERY digit in the stem,
// turning e.g. backup2024.part03.rar into backup0000.part01.rar. It must
// rewrite only the last digit run.
void test_first_volume_name() {
    REQUIRE(first_volume_name("backup2024.part03.rar", false).filename().string() ==
            "backup2024.part01.rar");
    REQUIRE(first_volume_name("data.part07.rar", false).filename().string() == "data.part01.rar");
    REQUIRE(first_volume_name("report99.part5.rar", false).filename().string() ==
            "report99.part1.rar");
    REQUIRE(first_volume_name("dir/backup2024.part12.rar", false).filename().string() ==
            "backup2024.part01.rar");
    std::cout << "[PASS] first_volume_name preserves stems with digits\n";
}

// New-style (.partNN.rar) next-volume naming. Pins the digit-run increment:
// same width preserved (part09 -> part10), width grows on carry
// (part99 -> part100), only the LAST digit run is touched (stem digits in
// backup2024 survive), and a name without digits becomes the first part.
void test_new_style_numbering() {
    auto next = [](const char* name) {
        return next_volume_name(name, /*old_numbering=*/false).filename().string();
    };
    REQUIRE(next("archive.part01.rar") == "archive.part02.rar");
    REQUIRE(next("archive.part09.rar") == "archive.part10.rar");  // width kept
    REQUIRE(next("archive.part99.rar") == "archive.part100.rar"); // width grows
    REQUIRE(next("archive.part00.rar") == "archive.part01.rar");
    REQUIRE(next("report99.part5.rar") == "report99.part6.rar");       // 1-digit run
    REQUIRE(next("backup2024.part12.rar") == "backup2024.part13.rar"); // stem untouched
    REQUIRE(next("dir/archive.part07.rar") == "archive.part08.rar");   // filename part
    REQUIRE(next("archive.rar") == "archive.part01.rar");              // no digits -> first part
    REQUIRE(next("archive") == "archive.part01.rar");
    std::cout << "[PASS] new-style numbering .partNN increments the last digit run\n";
}

// Regression (report L7): scan_archive never checked whether the derived
// legacy next-volume name equals the current volume name. At the .z99 wrap
// ceiling next_volume_name returns the same name (see Q14 in the review
// report), so a .z99 archive carrying a SPLITAFTER entry used to re-enter
// its own name in the chain and be re-scanned up to MAX_VOLUME_CHAIN times,
// appending one duplicate entry per pass. The reader must stop the chain
// instead: open() succeeds and yields exactly the one real entry.
void test_scan_terminates_at_z99_ceiling() {
    namespace fs = std::filesystem;
    fs::path dir = "build/test_vol_z99";
    fs::path arc = dir / "legacy.z99";
    std::error_code fs_ec;
    fs::create_directories(dir, fs_ec);
    fs::remove(arc, fs_ec);
    {
        io::FileStream out;
        REQUIRE(out.open(arc, io::FileMode::CreateAlways));
        REQUIRE(openrar::format::HeaderWriter::write_signature(out));

        openrar::format::MainBlock mb;
        REQUIRE(openrar::format::HeaderWriter::write_main_block(out, mb));

        openrar::format::FileBlock fb;
        fb.file_name = "split.bin";
        fb.unp_size = 4;
        fb.pack_size = 4;
        fb.attributes = 0x20;
        fb.method = 0; // store
        fb.win_size = 0;
        // SPLITAFTER makes scan_archive look for a next volume even though
        // none exists: this volume sits at the .z99 ceiling.
        REQUIRE(openrar::format::HeaderWriter::write_file_block(out, fb,
                                                                openrar::format::HFL_SPLITAFTER));
        const core::byte payload[4] = {'a', 'b', 'c', 'd'};
        REQUIRE(out.write(payload, 4) == 4);

        openrar::format::EndArcBlock eb;
        eb.end_flags = 0x0001; // EARCF_NEXTVOL: do not end the scan here
        REQUIRE(openrar::format::HeaderWriter::write_end_block(out, eb));
    }

    openrar::archive::ArchiveReader reader;
    REQUIRE(reader.open(arc));
    REQUIRE(reader.entries().size() == 1);
    REQUIRE(reader.entries()[0].header.file_name == "split.bin");

    std::error_code rm_ec;
    fs::remove_all(dir, rm_ec);
    std::cout << "[PASS] scan stops at the .z99 ceiling (no self-referential chain)\n";
}

void test_streaming_multivolume_creation() {
    namespace fs = std::filesystem;
    fs::path dir = fs::temp_directory_path() / "test_vol_stream";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    // Create a 250 KiB test file that will span multiple small volumes (e.g. 32 KiB each)
    std::vector<uint8_t> payload(250 * 1024);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>((i * 7 + 13) ^ (i >> 8));
    }
    fs::path src = dir / "stream_src.bin";
    {
        io::FileStream s;
        REQUIRE(s.open(src, io::FileMode::CreateAlways));
        REQUIRE(s.write(payload.data(), payload.size()) == payload.size());
    }

    // 1. Test compressed multi-volume creation (method 3, 32 KiB volume size, 128 KiB dictionary)
    fs::path arc_base = dir / "multi.rar";
    bool ok = archive::ArchiveMutator::add_file_to_archive_vol(arc_base, src, "stream_src.bin", 3,
                                                               32 * 1024, "", false, 128 * 1024);
    REQUIRE(ok);

    fs::path part1 = dir / "multi.part01.rar";
    REQUIRE(fs::exists(part1));

    // Open via ArchiveReader and verify extraction across volumes
    {
        archive::ArchiveReader reader;
        REQUIRE(reader.open(part1));
        REQUIRE(reader.is_volume());
        REQUIRE(reader.entries().size() == 1);
        REQUIRE(reader.test_entry(reader.entries()[0]));

        fs::path dest = dir / "extracted_comp.bin";
        REQUIRE(reader.extract_entry(reader.entries()[0], dest));
        REQUIRE(fs::file_size(dest) == payload.size());

        std::vector<uint8_t> readback(payload.size());
        io::FileStream in;
        REQUIRE(in.open(dest, io::FileMode::ReadOnly));
        REQUIRE(in.read(readback.data(), readback.size()) == readback.size());
        REQUIRE(readback == payload);
    }

    // 2. Test store mode (method 0) multi-volume creation with zero RAM buffering
    fs::path arc_store = dir / "store_multi.rar";
    ok = archive::ArchiveMutator::add_file_to_archive_vol(arc_store, src, "store_src.bin", 0,
                                                          32 * 1024, "");
    REQUIRE(ok);

    fs::path store_part1 = dir / "store_multi.part01.rar";
    REQUIRE(fs::exists(store_part1));

    {
        archive::ArchiveReader reader;
        REQUIRE(reader.open(store_part1));
        REQUIRE(reader.is_volume());
        REQUIRE(reader.entries().size() == 1);
        REQUIRE(reader.test_entry(reader.entries()[0]));

        fs::path dest = dir / "extracted_store.bin";
        REQUIRE(reader.extract_entry(reader.entries()[0], dest));
        REQUIRE(fs::file_size(dest) == payload.size());

        std::vector<uint8_t> readback(payload.size());
        io::FileStream in;
        REQUIRE(in.open(dest, io::FileMode::ReadOnly));
        REQUIRE(in.read(readback.data(), readback.size()) == readback.size());
        REQUIRE(readback == payload);
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] streaming multivolume creation (compressed and store) roundtrip\n";
}

// ── v1.37 window-default agreement (question-log Entry 24) ──────────────────
// The multivolume add path used to default the compressor window to a flat
// 2 MiB regardless of method, and treated -md 1..15 as exact bytes. These
// rows pin that both prepare paths resolve the SAME window per method, that
// the shared table is the method-tuned one, and that a redundancy period
// larger than 2 MiB packs through the volume path at parity with the
// non-volume path.

namespace {

std::filesystem::path make_dir(const char* name) {
    std::filesystem::path dir = std::filesystem::temp_directory_path() / name;
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    return dir;
}

// Deterministic incompressible-ish byte stream (64-bit LCG, high bits): no
// short-distance structure for the match finder to exploit, so any size
// difference between two packs of it comes from cross-block matches.
void write_lcg_file(const std::filesystem::path& path, size_t size, core::uint64 seed) {
    io::FileStream s;
    REQUIRE(s.open(path, io::FileMode::CreateAlways));
    core::uint64 x = seed * 0x9E3779B97F4A7C15ULL + 0xD1B54A32D192ED03ULL;
    std::vector<core::byte> buf(1 << 16);
    size_t left = size;
    while (left > 0) {
        size_t take = std::min(left, buf.size());
        for (size_t i = 0; i < take; ++i) {
            x = x * 6364136223846793005ULL + 1442695040888963407ULL;
            buf[i] = static_cast<core::byte>(x >> 33);
        }
        REQUIRE(s.write(buf.data(), take) == take);
        left -= take;
    }
}

// Compressible text-like stream: LCG high bits over a 64-symbol alphabet.
// Compression must engage (no store fallback) so the header records the
// resolved window instead of 0.
void write_textlike_file(const std::filesystem::path& path, size_t size, core::uint64 seed) {
    io::FileStream s;
    REQUIRE(s.open(path, io::FileMode::CreateAlways));
    core::uint64 x = seed * 0x9E3779B97F4A7C15ULL + 0xD1B54A32D192ED03ULL;
    std::vector<core::byte> buf(1 << 16);
    size_t left = size;
    while (left > 0) {
        size_t take = std::min(left, buf.size());
        for (size_t i = 0; i < take; ++i) {
            x = x * 6364136223846793005ULL + 1442695040888963407ULL;
            buf[i] = static_cast<core::byte>(0x20 + ((x >> 33) & 0x3F));
        }
        REQUIRE(s.write(buf.data(), take) == take);
        left -= take;
    }
}

core::uint64 volume_set_bytes(const std::filesystem::path& dir, const std::string& stem) {
    core::uint64 total = 0;
    for (const auto& e : std::filesystem::directory_iterator(dir)) {
        std::string n = e.path().filename().string();
        if (n.rfind(stem + ".part", 0) == 0)
            total += static_cast<core::uint64>(std::filesystem::file_size(e.path()));
    }
    return total;
}

struct MemberHeader {
    core::uint64 win_size;
    core::uint32 unp_ver;
    core::uint32 method;
    bool is_solid;
    core::int64 pack_size;
    core::uint64 unp_size;
};

MemberHeader member_header(const std::filesystem::path& arc, size_t index) {
    archive::ArchiveReader r;
    REQUIRE(r.open(arc));
    REQUIRE(r.entries().size() > index);
    const auto& h = r.entries()[index].header;
    MemberHeader m{h.win_size, h.unp_ver, h.method, h.is_solid, h.pack_size, h.unp_size};
    r.close();
    return m;
}

void extract_and_compare(const std::filesystem::path& arc, size_t index,
                         const std::filesystem::path& src) {
    archive::ArchiveReader r;
    REQUIRE(r.open(arc));
    REQUIRE(r.entries().size() > index);
    std::filesystem::path out = src.string() + ".extracted";
    REQUIRE(r.extract_entry(r.entries()[index], out));
    r.close();
    REQUIRE(std::filesystem::file_size(out) == std::filesystem::file_size(src));
    io::FileStream a, b;
    REQUIRE((a.open(out, io::FileMode::ReadOnly) && b.open(src, io::FileMode::ReadOnly)));
    std::vector<core::byte> ba(1 << 16), bb(1 << 16);
    for (;;) {
        size_t ga = a.read(ba.data(), ba.size()), gb = b.read(bb.data(), bb.size());
        REQUIRE(ga == gb);
        if (ga == 0) break;
        REQUIRE(std::memcmp(ba.data(), bb.data(), ga) == 0);
    }
    std::error_code ec;
    std::filesystem::remove(out, ec);
}

// Non-volume reference pack: stage 1 prepare (is_solid skips the per-file
// pow2 clamp so the raw table value is observable in the header) + stage 2
// batch write.
std::filesystem::path pack_nonvolume(const std::filesystem::path& dir,
                                     const std::filesystem::path& src, const char* stem, int method,
                                     core::uint64 dict_size, bool is_solid) {
    archive::ArchiveMutator::PreparedAdd prepared;
    prepared.entry_name = stem;
    prepared.src_path = src;
    REQUIRE(archive::ArchiveMutator::prepare_add_file(src, stem, method, "", prepared,
                                                      archive::time_flags::MTIME, dict_size, false,
                                                      false, is_solid, /*direct_stream=*/true));
    std::vector<archive::ArchiveMutator::PreparedAdd> batch;
    batch.push_back(std::move(prepared));
    std::filesystem::path arc = dir / (std::string(stem) + ".nv.rar");
    REQUIRE(archive::ArchiveMutator::write_batch_add(arc, batch, {}, "", false, {}, false, {},
                                                     false, false, compress::FilterConfig{}));
    return arc;
}

std::filesystem::path pack_volume(const std::filesystem::path& dir,
                                  const std::filesystem::path& src, const char* stem, int method,
                                  core::uint64 vol_size, core::uint64 dict_size, bool solid) {
    std::filesystem::path arc = dir / (std::string(stem) + ".rar");
    REQUIRE(archive::ArchiveMutator::add_file_to_archive_vol(arc, src, stem, method, vol_size, "",
                                                             solid, dict_size));
    // New-style naming: volume 1 of the chain is stem.part01.rar; the plain
    // stem.rar never exists on disk.
    return dir / (std::string(stem) + ".part01.rar");
}

// ── v1.41.1: the volume spool path honours the caller's FilterConfig ────────
//
// Files over SPOOL_MEMORY_THRESHOLD are compressed by a streaming encoder
// instead of the in-memory compressor. That encoder was built WITHOUT
// filter_cfg, so -mc / -m were silently dropped for exactly those files: the
// same input packed smaller in a single-volume archive than in a multivolume
// one, and identically to a run with filters explicitly disabled. Parallel /
// streaming path divergence — the knob was honoured on one engine and
// dropped on its twin.
void test_volume_spool_honours_filter_cfg() {
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / "openrar_vol_filters";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);

    // 17 MiB of x86-shaped data: over the 16 MiB spool threshold, and laid
    // out as repeated function bodies that CALL one shared absolute target —
    // the E8 filter's case, where each copy differs only in its relative
    // operand and the filter folds them back together.
    constexpr size_t kSize = 17u << 20;
    const std::filesystem::path src = dir / "code.bin";
    {
        std::vector<core::byte> data(kSize, 0x90);
        // PE stub, so FilterMode::Auto actually detects an x86-64 image.
        data[0] = 'M';
        data[1] = 'Z';
        core::write_le32(data.data() + 0x3C, 64);
        data[64] = 'P';
        data[65] = 'E';
        core::write_le16(data.data() + 68, 0x8664);

        constexpr size_t kTarget = 4096; // one shared absolute callee
        constexpr size_t kBody = 64;
        for (size_t off = 8192; off + kBody <= kSize; off += kBody) {
            const size_t next = off + 8 + 5; // the E8 instruction is at off+8
            const core::int32 rel = static_cast<core::int32>(static_cast<core::int64>(kTarget) -
                                                             static_cast<core::int64>(next));
            data[off + 8] = 0xE8;
            core::write_le32(data.data() + off + 9, static_cast<core::uint32>(rel));
        }
        io::FileStream s;
        REQUIRE(s.open(src, io::FileMode::CreateAlways));
        REQUIRE(s.write(data.data(), data.size()) == data.size());
        s.close();
    }
    REQUIRE(std::filesystem::file_size(src) == kSize);

    // Big enough that the whole set stays one volume.
    const core::uint64 vol_size = 64ull << 20;

    compress::FilterConfig off;
    off.mode = compress::FilterMode::DisableAll;
    compress::FilterConfig on; // Auto — detection picks the x86 branch filter

    // New-style volume naming: the set is written as stem.part01.rar and the
    // plain stem.rar never exists on disk.
    const std::filesystem::path arc_off = dir / "off.part01.rar";
    REQUIRE(archive::ArchiveMutator::add_file_to_archive_vol(dir / "off.rar", src, "code.bin", 3,
                                                             vol_size, "", false, 0, off));
    const std::filesystem::path arc_on = dir / "on.part01.rar";
    REQUIRE(archive::ArchiveMutator::add_file_to_archive_vol(dir / "on.rar", src, "code.bin", 3,
                                                             vol_size, "", false, 0, on));

    const MemberHeader m_off = member_header(arc_off, 0);
    const MemberHeader m_on = member_header(arc_on, 0);
    // Both must actually have compressed (method 0 would make the comparison
    // vacuous), and the window must agree — only the filters differ.
    REQUIRE((m_off.method == 3 && m_on.method == 3));
    REQUIRE(m_off.win_size == m_on.win_size);
    REQUIRE((m_off.unp_size == kSize && m_on.unp_size == kSize));

    // The defect in one assertion: with filter_cfg dropped on this branch the
    // two runs packed byte-identical streams, so the filter config had no
    // effect at all. Filters are a decode-time transform the header must
    // describe, so the bytes MUST differ when the config differs.
    std::vector<core::byte> b_off, b_on;
    {
        io::FileStream f;
        REQUIRE(f.open(arc_off, io::FileMode::ReadOnly));
        b_off.resize(static_cast<size_t>(f.size()));
        REQUIRE(f.read(b_off.data(), b_off.size()) == b_off.size());
    }
    {
        io::FileStream f;
        REQUIRE(f.open(arc_on, io::FileMode::ReadOnly));
        b_on.resize(static_cast<size_t>(f.size()));
        REQUIRE(f.read(b_on.data(), b_on.size()) == b_on.size());
    }
    REQUIRE(b_off != b_on);

    // ...and both still round-trip to the original bytes.
    extract_and_compare(arc_off, 0, src);
    extract_and_compare(arc_on, 0, src);

    std::filesystem::remove_all(dir, ec);
    std::cout << "[PASS] volume spool honours FilterConfig (no engine divergence)\n";
}

} // namespace

// The shared table itself: six method-tuned defaults, the legacy 1..15 scale,
// exact bytes above 15.
void test_window_default_table() {
    using compress::default_dict_size_for_method;
    using compress::resolve_dict_window_size;
    REQUIRE(default_dict_size_for_method(0) == 0x20000ULL);   // 128 KiB
    REQUIRE(default_dict_size_for_method(1) == 0x80000ULL);   // 512 KiB
    REQUIRE(default_dict_size_for_method(2) == 0x100000ULL);  // 1 MiB
    REQUIRE(default_dict_size_for_method(3) == 0x800000ULL);  // 8 MiB
    REQUIRE(default_dict_size_for_method(4) == 0x1000000ULL); // 16 MiB
    REQUIRE(default_dict_size_for_method(5) == 0x4000000ULL); // 64 MiB
    REQUIRE(resolve_dict_window_size(0, 3) == 0x800000ULL);
    REQUIRE(resolve_dict_window_size(3, 3) == 0x80000ULL); // legacy scale, not 3 bytes
    REQUIRE(resolve_dict_window_size(15, 3) == 0x20000ULL << 14);
    REQUIRE(resolve_dict_window_size(16, 3) == 16); // exact bytes above 15
    std::cout << "[PASS] window default table (method-tuned, legacy scale, exact bytes)\n";
}

// Per-method: the volume path's header win_size must equal the non-volume
// path's, and both must expose the raw method-tuned table (solid-requested
// packs skip the per-file pow2 clamp on both sides). dict_size=0 everywhere.
void test_volume_nonvolume_window_agreement() {
    std::filesystem::path dir = make_dir("test_vol_windef");
    std::filesystem::path src = dir / "src.bin";
    write_textlike_file(src, 300 * 1024, 1);
    const core::uint64 table[6] = {0x20000ULL,  0x80000ULL,   0x100000ULL,
                                   0x800000ULL, 0x1000000ULL, 0x4000000ULL};
    for (int m = 0; m <= 5; ++m) {
        // Digit-free stems: the volume-name derivation rewrites the last
        // digit run in a stem, so "m3.rar" would not stay "m3.rar".
        std::string stem = "meth" + std::string(1, static_cast<char>('a' + m));
        std::filesystem::path nv = pack_nonvolume(dir, src, stem.c_str(), m, 0, /*is_solid=*/true);
        std::filesystem::path v1 = pack_volume(dir, src, stem.c_str(), m, 64 * 1024, 0, true);
        MemberHeader hnv = member_header(nv, 0);
        MemberHeader hv = member_header(v1, 0);
        // Stored members (m0) record win 0; compressed members record the
        // raw table value (solid-requested packs skip the pow2 clamp).
        core::uint64 expect = (m == 0) ? 0 : table[m];
        REQUIRE(hnv.win_size == expect);
        REQUIRE(hv.win_size == hnv.win_size);
        if (m == 0) {
            REQUIRE((hv.method == 0 && hv.win_size == 0 && hv.unp_ver == 0));
        }
        extract_and_compare(v1, 0, src);
        extract_and_compare(nv, 0, src);
    }
    std::cout << "[PASS] volume/non-volume header win_size agree per method (m0..m5)\n";

    // Empty member: win 0, unp_ver 0 on both paths regardless of method.
    std::filesystem::path empty = dir / "empty.bin";
    {
        io::FileStream s;
        REQUIRE(s.open(empty, io::FileMode::CreateAlways));
    }
    std::filesystem::path nv = pack_nonvolume(dir, empty, "efile", 3, 0, false);
    std::filesystem::path v1 = pack_volume(dir, empty, "efile", 3, 4096, 0, false);
    MemberHeader hnv = member_header(nv, 0);
    MemberHeader hv = member_header(v1, 0);
    REQUIRE((hnv.win_size == 0 && hnv.unp_ver == 0 && hnv.method == 0));
    REQUIRE((hv.win_size == 0 && hv.unp_ver == 0 && hv.method == 0));
    std::cout << "[PASS] empty member carries win 0 / unp_ver 0 on both paths\n";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// The per-file pow2 file-size clamp engages identically on both paths for
// non-solid fresh members (dict_size=0): a 3 MiB file at m3 clamps the 8 MiB
// default down to 4 MiB.
void test_volume_pow2_clamp_agreement() {
    std::filesystem::path dir = make_dir("test_vol_pow2clamp");
    std::filesystem::path src = dir / "src.bin";
    write_textlike_file(src, 3 * 1024 * 1024, 2);
    std::filesystem::path nv = pack_nonvolume(dir, src, "clmp", 3, 0, /*is_solid=*/false);
    std::filesystem::path v1 = pack_volume(dir, src, "clmp", 3, 1024 * 1024, 0, false);
    MemberHeader hnv = member_header(nv, 0);
    MemberHeader hv = member_header(v1, 0);
    REQUIRE(hnv.win_size == 4ULL * 1024 * 1024);
    REQUIRE(hv.win_size == hnv.win_size);
    std::cout << "[PASS] pow2 file-size clamp agrees (3 MiB file at m3 -> 4 MiB)\n";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// -md semantics on the volume path: the legacy 1..15 scale, exact bytes, and
// the unp_ver=1 requirement for non-pow2 windows (v0 headers cannot encode
// the fraction — the writer would floor the base power and shrink the window
// under the encoder's match horizon).
void test_volume_dict_scale_and_unpver() {
    std::filesystem::path dir = make_dir("test_vol_dictscale");
    std::filesystem::path src = dir / "src.bin";
    write_textlike_file(src, 300 * 1024, 3);

    // Legacy scale: dict_size=3 means 128 KiB<<2 = 512 KiB, never 3 bytes.
    {
        std::filesystem::path nv = pack_nonvolume(dir, src, "dlegacy", 3, 3, false);
        std::filesystem::path v1 = pack_volume(dir, src, "dlegacy", 3, 64 * 1024, 3, false);
        MemberHeader hnv = member_header(nv, 0);
        MemberHeader hv = member_header(v1, 0);
        REQUIRE((hnv.win_size == 0x80000ULL && hv.win_size == 0x80000ULL));
        extract_and_compare(v1, 0, src);
    }
    // Exact bytes (non-pow2 grid-exact): dict_size=5 MiB passes through
    // unclamped (5 MiB is not a power of two -> unp_ver must be 1).
    {
        std::filesystem::path nv = pack_nonvolume(dir, src, "dfive", 3, 5ULL * 1024 * 1024, false);
        std::filesystem::path v1 =
            pack_volume(dir, src, "dfive", 3, 64 * 1024, 5ULL * 1024 * 1024, false);
        MemberHeader hnv = member_header(nv, 0);
        MemberHeader hv = member_header(v1, 0);
        REQUIRE((hnv.win_size == 5ULL * 1024 * 1024 && hv.win_size == 5ULL * 1024 * 1024));
        REQUIRE((hnv.unp_ver == 1 && hv.unp_ver == 1));
        extract_and_compare(v1, 0, src);
    }
    // Exact bytes (non-pow2): 3 MiB snaps on the FCI grid and BOTH paths must
    // declare unp_ver=1 — a v0 header cannot carry the fraction.
    {
        std::filesystem::path nv = pack_nonvolume(dir, src, "dnp", 3, 3ULL * 1024 * 1024, false);
        std::filesystem::path v1 =
            pack_volume(dir, src, "dnp", 3, 64 * 1024, 3ULL * 1024 * 1024, false);
        MemberHeader hnv = member_header(nv, 0);
        MemberHeader hv = member_header(v1, 0);
        REQUIRE((hnv.win_size == 3ULL * 1024 * 1024 && hv.win_size == 3ULL * 1024 * 1024));
        REQUIRE((hnv.unp_ver == 1 && hv.unp_ver == 1));
        extract_and_compare(v1, 0, src);
        extract_and_compare(nv, 0, src);
    }
    std::cout << "[PASS] -md legacy scale, exact bytes, and unp_ver=1 for non-pow2 windows\n";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// Regression for Entry 24: an 18 MiB corpus whose redundancy period is 3 MiB
// (three distinct 1 MiB blocks, repeated six times). With the old flat 2 MiB
// window the volume path could not reach the cross-period matches and packed
// near the stored size; with the method-tuned 8 MiB default it must land
// within a small factor of the non-volume pack.
void test_volume_period_corpus_regression() {
    std::filesystem::path dir = make_dir("test_vol_period");
    std::filesystem::path src = dir / "period.bin";
    {
        io::FileStream s;
        REQUIRE(s.open(src, io::FileMode::CreateAlways));
        const size_t block = 1024 * 1024;
        for (size_t i = 0; i < 18; ++i) {
            std::filesystem::path blk = dir / ("blk" + std::to_string(i % 3) + ".bin");
            if (!std::filesystem::exists(blk)) write_lcg_file(blk, block, 100 + (i % 3));
            std::vector<core::byte> buf(block);
            {
                io::FileStream r;
                REQUIRE(r.open(blk, io::FileMode::ReadOnly));
                REQUIRE(r.read(buf.data(), block) == block);
            }
            REQUIRE(s.write(buf.data(), block) == block);
        }
    }
    const core::uint64 src_sz = static_cast<core::uint64>(std::filesystem::file_size(src));

    std::filesystem::path nv = pack_nonvolume(dir, src, "reg", 3, 0, /*is_solid=*/false);
    std::filesystem::path v1 = pack_volume(dir, src, "reg", 3, 4 * 1024 * 1024, 0, false);
    MemberHeader hnv = member_header(nv, 0);
    MemberHeader hv = member_header(v1, 0);
    REQUIRE(hnv.win_size == 8ULL * 1024 * 1024); // m3 default, clamp floor 32 MiB > 8 MiB
    REQUIRE(hv.win_size == hnv.win_size);

    core::uint64 nv_pack = static_cast<core::uint64>(hnv.pack_size);
    core::uint64 vol_total = volume_set_bytes(dir, "reg");
    REQUIRE((nv_pack > 0 && nv_pack < src_sz)); // the corpus actually compresses
    REQUIRE(vol_total * 5 <= nv_pack * 6);      // within 1.2x of the non-volume pack
    REQUIRE(vol_total < src_sz);                // pre-fix this row packed ~src_sz (stored)
    extract_and_compare(v1, 0, src);
    extract_and_compare(nv, 0, src);
    std::cout << "[PASS] 3 MiB-period corpus: volume set within 1.2x of non-volume ("
              << (vol_total / (1024 * 1024)) << " MB vs " << (nv_pack / (1024 * 1024)) << " MB)\n";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// Solid-run discipline on the volume path: a member that continues a solid
// chain must not GROW the window above what the chain already carries
// (shrink-or-equal is safe under every decoder model). The head of a fresh
// run keeps its own resolution.
void test_volume_solid_window_clamp() {
    std::filesystem::path dir = make_dir("test_vol_solidwin");
    std::filesystem::path a = dir / "a.bin";
    std::filesystem::path b = dir / "b.bin";
    write_textlike_file(a, 300 * 1024, 7);
    write_textlike_file(b, 300 * 1024, 8);

    // Grow case: head m3 (non-solid, 300 KiB -> pow2 clamp 512 KiB), then a
    // solid m5 continuation whose table default is 64 MiB. The continuation
    // must pack with the chain's 512 KiB window.
    {
        std::filesystem::path arc = dir / "grow.rar";
        REQUIRE(archive::ArchiveMutator::add_file_to_archive_vol(arc, a, "a.bin", 3, 64 * 1024));
        REQUIRE(archive::ArchiveMutator::add_file_to_archive_vol(arc, b, "b.bin", 5, 64 * 1024, "",
                                                                 true));
        std::filesystem::path v1 = dir / "grow.part01.rar";
        MemberHeader ha = member_header(v1, 0);
        MemberHeader hb = member_header(v1, 1);
        REQUIRE((ha.win_size == 0x80000ULL && !ha.is_solid));
        REQUIRE((hb.win_size == 0x80000ULL && hb.is_solid && hb.method == 5));
        extract_and_compare(v1, 0, a);
        extract_and_compare(v1, 1, b);
    }
    // Shrink case: head carries an explicit 16 MiB window, solid m3
    // continuation resolves 8 MiB — no clamp needed, chain decodes.
    {
        std::filesystem::path arc = dir / "shrink.rar";
        REQUIRE(archive::ArchiveMutator::add_file_to_archive_vol(arc, a, "a.bin", 3, 64 * 1024, "",
                                                                 false, 16ULL * 1024 * 1024));
        REQUIRE(archive::ArchiveMutator::add_file_to_archive_vol(arc, b, "b.bin", 3, 64 * 1024, "",
                                                                 true));
        std::filesystem::path v1 = dir / "shrink.part01.rar";
        MemberHeader ha = member_header(v1, 0);
        MemberHeader hb = member_header(v1, 1);
        REQUIRE((ha.win_size == 16ULL * 1024 * 1024 && !ha.is_solid));
        REQUIRE((hb.win_size == 8ULL * 1024 * 1024 && hb.is_solid));
        extract_and_compare(v1, 0, a);
        extract_and_compare(v1, 1, b);
    }
    std::cout << "[PASS] solid continuation clamps window to the chain's (grow blocked)\n";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// Regression: split multi-volume archive with data-only encryption (-p) where
// individual volume extents do NOT end on a 16-byte AES block boundary AND the
// final split header sets HASHMAC (crypt_flags 0x0002) while earlier split
// headers store a plain Pack-CRC32 without 0x0002. Covers both compressed (-m3)
// and stored (-m0) streaming extraction/test.
void test_split_encrypted_unaligned_extents_and_hashmac() {
    std::filesystem::path dir = make_dir("test_vol_split_aes_unaligned");
    const std::string pw = "secret";
    const core::byte salt[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const core::byte iv[16] = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
    constexpr core::uint8 LG2 = 10; // fast KDF for unit test
    crypto::Rar5Keys keys{};
    crypto::Pbkdf2Rar5::derive_keys(pw, salt, sizeof(salt), 1u << LG2, keys);

    auto write_split_encrypted_set =
        [&](const char* stem, int method, const std::vector<core::byte>& plain,
            const std::vector<size_t>& split_sizes, bool final_hashmac) -> std::filesystem::path {
        std::vector<core::byte> payload;
        if (method > 0) {
            REQUIRE(compress::Compressor50::compress_buffer(plain.data(), plain.size(), payload,
                                                            method, 0x20000));
        } else {
            payload = plain;
        }
        const size_t pad = (16 - (payload.size() % 16)) % 16;
        payload.insert(payload.end(), pad, core::byte(0));
        core::byte enc_iv[16];
        std::memcpy(enc_iv, iv, 16);
        crypto::Aes256 aes(keys.aes_key);
        REQUIRE(aes.encrypt_cbc(payload.data(), payload.size(), enc_iv));

        crypto::Crc32 plain_crc;
        plain_crc.update(plain.data(), plain.size());
        const core::uint32 raw_crc = plain_crc.get();

        // Partition encrypted payload across volumes using split_sizes; last part gets remainder.
        std::vector<size_t> part_lens = split_sizes;
        size_t sum = 0;
        for (size_t s : part_lens) sum += s;
        REQUIRE(sum < payload.size());
        part_lens.push_back(payload.size() - sum);

        size_t offset = 0;
        std::filesystem::path first_vol;
        for (size_t v = 0; v < part_lens.size(); ++v) {
            const bool is_first = (v == 0);
            const bool is_last = (v + 1 == part_lens.size());
            std::filesystem::path vp =
                dir / (std::string(stem) + ".part" + std::to_string(v + 1) + ".rar");
            if (is_first) first_vol = vp;

            io::FileStream out;
            REQUIRE(out.open(vp, io::FileMode::CreateAlways));
            REQUIRE(format::HeaderWriter::write_signature(out));

            format::MainBlock mb;
            mb.arc_flags = format::MHFL_VOLUME | (is_first ? 0u : format::MHFL_VOLNUMBER);
            mb.vol_number = v;
            REQUIRE(format::HeaderWriter::write_main_block(out, mb));

            format::FileBlock fb;
            fb.file_name = "game/d.pak";
            fb.unp_size = plain.size();
            fb.pack_size = static_cast<core::int64>(part_lens[v]);
            fb.method = static_cast<core::uint32>(method);
            fb.win_size = (method > 0) ? 0x20000ULL : 0ULL;
            fb.attributes = 0x20;
            fb.has_crc32 = true;
            // Non-final split volumes carry Pack-CRC32 without HASHMAC; final volume
            // carries either plain CRC32 or a key-tweaked HASHMAC CRC32 (0x0002).
            if (is_last && final_hashmac) {
                fb.data_crc32 = raw_crc ^ 0xA5A55A5Au; // tweaked (differs from plaintext CRC)
                fb.crypt_flags = 0x01 | 0x02;
            } else if (is_last) {
                fb.data_crc32 = raw_crc;
                fb.crypt_flags = 0x01;
            } else {
                crypto::Crc32 part_crc;
                part_crc.update(payload.data() + offset, part_lens[v]);
                fb.data_crc32 = part_crc.get();
                fb.crypt_flags = 0x01; // Pack-CRC32: no 0x0002 flag
            }
            fb.is_encrypted = true;
            fb.crypt_version = 0;
            fb.lg2_count = LG2;
            std::memcpy(fb.salt.data(), salt, 16);
            std::memcpy(fb.init_v.data(), iv, 16);
            fb.has_psw_check = true;
            std::memcpy(fb.psw_check.data(), keys.psw_check, sizeof(keys.psw_check));
            std::memcpy(fb.psw_check_csum.data(), keys.psw_check_csum, sizeof(keys.psw_check_csum));

            core::uint64 extra_flags = 0;
            if (!is_first) extra_flags |= format::HFL_SPLITBEFORE;
            if (!is_last) extra_flags |= format::HFL_SPLITAFTER;
            REQUIRE(format::HeaderWriter::write_file_block(out, fb, extra_flags));
            REQUIRE(out.write(payload.data() + offset, part_lens[v]) == part_lens[v]);
            offset += part_lens[v];

            format::EndArcBlock eb;
            eb.end_flags = is_last ? 0u : 0x0001u; // EARCF_NEXTVOL
            REQUIRE(format::HeaderWriter::write_end_block(out, eb));
        }
        return first_vol;
    };

    // 1. Compressed (-m3) split across 3 volumes at non-16-byte boundaries (7, 14, rem) + HASHMAC
    std::vector<core::byte> comp_plain(6000);
    for (size_t i = 0; i < comp_plain.size(); ++i) {
        comp_plain[i] = static_cast<core::byte>((i * 73u + (i >> 3) * 19u) & 0xFFu);
    }
    std::filesystem::path comp_v1 =
        write_split_encrypted_set("splitcomp", 3, comp_plain, {215, 318}, /*final_hashmac=*/true);
    {
        archive::ArchiveReader r;
        REQUIRE(r.open(comp_v1, pw));
        REQUIRE(r.entries().size() == 1);
        REQUIRE(r.entries()[0].extents.size() == 3);
        REQUIRE(r.entries()[0].extents[0].size % 16 != 0);
        REQUIRE(r.entries()[0].extents[1].size % 16 != 0);
        REQUIRE((r.entries()[0].header.crypt_flags & 0x0002u) != 0);

        REQUIRE(r.test_entry_stream(0, archive::ReaderHooks{}) == archive::RAR_OK);
        std::filesystem::path out_p = dir / "out_comp.bin";
        {
            io::FileStream out_f;
            REQUIRE(out_f.open(out_p, io::FileMode::CreateAlways));
            REQUIRE(r.extract_entry_stream(0, out_f, archive::ReaderHooks{}) == archive::RAR_OK);
        }
        io::FileStream chk;
        REQUIRE(chk.open(out_p, io::FileMode::ReadOnly));
        std::vector<core::byte> got(static_cast<size_t>(chk.size()));
        REQUIRE(chk.read(got.data(), got.size()) == got.size());
        REQUIRE(got == comp_plain);
    }

    // 2. Stored (-m0) split across 3 volumes including a tiny <16-byte middle extent (5 bytes)
    std::vector<core::byte> store_plain(155);
    for (size_t i = 0; i < store_plain.size(); ++i) {
        store_plain[i] = static_cast<core::byte>((i * 29u + 7u) & 0xFFu);
    }
    std::filesystem::path store_v1 =
        write_split_encrypted_set("splitstore", 0, store_plain, {71, 5}, /*final_hashmac=*/false);
    {
        archive::ArchiveReader r;
        REQUIRE(r.open(store_v1, pw));
        REQUIRE(r.entries().size() == 1);
        REQUIRE(r.entries()[0].extents.size() == 3);
        REQUIRE(r.test_entry_stream(0, archive::ReaderHooks{}) == archive::RAR_OK);

        std::filesystem::path out_p = dir / "out_store.bin";
        {
            io::FileStream out_f;
            REQUIRE(out_f.open(out_p, io::FileMode::CreateAlways));
            REQUIRE(r.extract_entry_stream(0, out_f, archive::ReaderHooks{}) == archive::RAR_OK);
        }
        io::FileStream chk;
        REQUIRE(chk.open(out_p, io::FileMode::ReadOnly));
        std::vector<core::byte> got(static_cast<size_t>(chk.size()));
        REQUIRE(chk.read(got.data(), got.size()) == got.size());
        REQUIRE(got == store_plain);
    }

    std::cout << "[PASS] split encrypted unaligned extents + final-volume HASHMAC propagation\n";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

static const openrar::test::Case k_cases[] = {
    {"test_old_style_numbering_sequence", test_old_style_numbering_sequence, false},
    {"test_old_style_numbering_full_alphabet_and_refusal",
     test_old_style_numbering_full_alphabet_and_refusal, false},
    {"test_first_volume_name", test_first_volume_name, false},
    {"test_new_style_numbering", test_new_style_numbering, false},
    {"test_scan_terminates_at_z99_ceiling", test_scan_terminates_at_z99_ceiling, false},
    {"test_window_default_table", test_window_default_table, false},
    {"test_streaming_multivolume_creation", test_streaming_multivolume_creation, false},
    {"test_volume_nonvolume_window_agreement", test_volume_nonvolume_window_agreement, false},
    {"test_volume_pow2_clamp_agreement", test_volume_pow2_clamp_agreement, false},
    {"test_volume_dict_scale_and_unpver", test_volume_dict_scale_and_unpver, false},
    {"test_volume_period_corpus_regression", test_volume_period_corpus_regression, false},
    {"test_volume_solid_window_clamp", test_volume_solid_window_clamp, false},
    {"test_volume_spool_honours_filter_cfg", test_volume_spool_honours_filter_cfg, false},
    {"test_split_encrypted_unaligned_extents_and_hashmac",
     test_split_encrypted_unaligned_extents_and_hashmac, false}};

int main(int argc, char* argv[]) {
    openrar::test::route_crt_asserts_to_stderr();
    int rc =
        openrar::test::openrar_test_main(k_cases, sizeof(k_cases) / sizeof(k_cases[0]), argc, argv);
    if (rc == 0 && !openrar::test::last_run_was_filtered())
        std::cout << "All volume naming tests PASSED!\n";
    return rc;
}
