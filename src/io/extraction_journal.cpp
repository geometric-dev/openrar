#include "extraction_journal.hpp"

#include "../crypto/crc32.hpp"
#include "../crypto/rng.hpp"
#include "path_util.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace openrar::io {

std::uint32_t default_extract_mode() {
#if defined(_WIN32)
    return 0; // DACL inherited at creation; no POSIX mode to apply
#else
    // Cached like ArchiveReader's umask read: the process umask is a run-level
    // constant for extraction (same assumption the archived-mode path makes).
    static const std::uint32_t mode = [] {
        const mode_t prior = ::umask(0);
        ::umask(prior);
        return static_cast<std::uint32_t>(0644u & ~static_cast<std::uint32_t>(prior));
    }();
    return mode;
#endif
}

namespace {

// ── Journal format ───────────────────────────────────────────────────────────
//
//   OPENRAR-JOURNAL 1\n
//   T <len> <crc32-8hex>\n<len bytes of UTF-8 absolute temp path>
//   ... (append-only)
//
// Every record is checksummed; a torn or garbage tail is ignored (stop at the
// first inconsistent record — only our writers append, and they append
// atomically under the exclusive lock, so corruption is bounded to a torn
// final record from a hard kill). The checksum plus the directory/shape
// validation in sweep_directory is what keeps a forged journal from naming
// arbitrary victims.

constexpr const char* JOURNAL_HEADER = "OPENRAR-JOURNAL 1\n";
constexpr size_t JOURNAL_HEADER_LEN = 18;
constexpr size_t MAX_RECORD_PATH_LEN = 32768;

std::string hex8(uint32_t v) {
    static const char* d = "0123456789abcdef";
    std::string s(8, '0');
    for (int i = 7; i >= 0; --i) {
        s[static_cast<size_t>(i)] = d[v & 0xF];
        v >>= 4;
    }
    return s;
}

uint32_t path_checksum(const std::string& path_bytes) {
    crypto::Crc32 crc;
    crc.update(reinterpret_cast<const core::byte*>(path_bytes.data()), path_bytes.size());
    return crc.get();
}

std::string temp_suffix_hex() {
    core::byte rnd[16];
    if (!crypto::secure_random_bytes(rnd, sizeof(rnd))) return "";
    static const char* d = "0123456789abcdef";
    std::string s(32, '0');
    for (size_t i = 0; i < sizeof(rnd); ++i) {
        s[i * 2] = d[(rnd[i] >> 4) & 0xF];
        s[i * 2 + 1] = d[rnd[i] & 0xF];
    }
    return s;
}

#ifdef _WIN32

// Exclusive-locked journal file (share mode 0 is the Windows advisory lock).
class LockedFile {
public:
    LockedFile() = default;
    ~LockedFile() { close(); }

    LockedFile(const LockedFile&) = delete;
    LockedFile& operator=(const LockedFile&) = delete;

    // Take ownership of an externally created exclusive handle (the anchored
    // NtCreateFile journal create — its share mode already excludes other
    // openers, which is the lock the sweep probes).
    bool adopt(void* h) {
        close();
        if (h == nullptr) return false;
        h_ = static_cast<HANDLE>(h);
        return true;
    }

    // Create-or-open exclusively. False when another process holds the file.
    bool open_create(const std::filesystem::path& p) { return open(p, OPEN_ALWAYS); }
    // Open an existing file exclusively (sweep probe). False when locked,
    // missing, or unreadable.
    bool open_existing(const std::filesystem::path& p) { return open(p, OPEN_EXISTING); }

    bool lock_acquired() const { return h_ != INVALID_HANDLE_VALUE; }

    bool read_all(std::string& out) {
        if (h_ == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER li;
        if (!GetFileSizeEx(h_, &li) || li.QuadPart < 0) return false;
        if (li.QuadPart == 0) {
            out.clear();
            return true;
        }
        out.resize(static_cast<size_t>(li.QuadPart));
        if (!SetFilePointerEx(h_, LARGE_INTEGER{}, nullptr, FILE_BEGIN)) return false;
        size_t got = 0;
        while (got < out.size()) {
            DWORD chunk = 0;
            const DWORD want = static_cast<DWORD>(std::min<size_t>(out.size() - got, 0x40000000));
            if (!ReadFile(h_, out.data() + got, want, &chunk, nullptr) || chunk == 0) {
                return false;
            }
            got += chunk;
        }
        return true;
    }

    bool append(const std::string& data) {
        if (h_ == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER zero{};
        if (!SetFilePointerEx(h_, zero, nullptr, FILE_END)) return false;
        size_t put = 0;
        while (put < data.size()) {
            DWORD wrote = 0;
            const DWORD want = static_cast<DWORD>(std::min<size_t>(data.size() - put, 0x40000000));
            if (!WriteFile(h_, data.data() + put, want, &wrote, nullptr) || wrote == 0) {
                return false;
            }
            put += wrote;
        }
        return true;
    }

    bool sync() { return h_ != INVALID_HANDLE_VALUE && FlushFileBuffers(h_) != FALSE; }

    void close() {
        if (h_ != INVALID_HANDLE_VALUE) {
            CloseHandle(h_);
            h_ = INVALID_HANDLE_VALUE;
        }
    }

private:
    bool open(const std::filesystem::path& p, DWORD disposition) {
        close();
        h_ = CreateFileW(p.wstring().c_str(), GENERIC_READ | GENERIC_WRITE,
                         0 /* exclusive: the journal lock */, nullptr, disposition,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
        return h_ != INVALID_HANDLE_VALUE;
    }

    HANDLE h_ = INVALID_HANDLE_VALUE;
};

unsigned long this_pid() {
    return GetCurrentProcessId();
}

#else // POSIX

std::atomic<int> g_flock_test_errno{0};

bool is_flock_unsupported_errno(int err) {
    if (err == ENOSYS || err == ENOLCK || err == EINVAL) return true;
#ifdef EOPNOTSUPP
    if (err == EOPNOTSUPP) return true;
#endif
#if defined(ENOTSUP) && (!defined(EOPNOTSUPP) || ENOTSUP != EOPNOTSUPP)
    if (err == ENOTSUP) return true;
#endif
    return false;
}

int try_flock_ex_nb(int fd) {
    const int fake = g_flock_test_errno.load(std::memory_order_relaxed);
    if (fake != 0) {
        errno = fake;
        return -1;
    }
    int r = 0;
    do {
        r = ::flock(fd, LOCK_EX | LOCK_NB);
    } while (r != 0 && errno == EINTR);
    return r;
}

// flock-held journal file (flock(LOCK_EX|LOCK_NB) is the advisory lock).
// NOTE: flock conflicts across open file descriptions even within one
// process, so an in-process sweep correctly sees this session's journals as
// locked. On filesystems that do not implement flock() (e.g. Android FUSE
// shared storage returning ENOSYS, or lockless network mounts), opens succeed
// with lock_acquired() == false so extraction still works and sweep_directory
// falls back to PID liveness checks before touching an unlocked journal.
class LockedFile {
public:
    LockedFile() = default;
    ~LockedFile() { close(); }

    LockedFile(const LockedFile&) = delete;
    LockedFile& operator=(const LockedFile&) = delete;

    // Take ownership of an externally created anchored fd and lock it — the
    // flock is the probe the sweep uses to recognize a live run.
    bool adopt(void* h) {
        close();
        if (h == nullptr) return false;
        fd_ = static_cast<int>(reinterpret_cast<intptr_t>(h));
        if (try_flock_ex_nb(fd_) == 0) {
            lock_acquired_ = true;
            return true;
        }
        if (is_flock_unsupported_errno(errno)) {
            lock_acquired_ = false;
            return true;
        }
        int saved = errno;
        ::close(fd_);
        fd_ = -1;
        lock_acquired_ = false;
        errno = saved;
        return false;
    }

    bool open_create(const std::filesystem::path& p) {
        return open(p, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, true);
    }
    bool open_existing(const std::filesystem::path& p) {
        return open(p, O_RDWR | O_CLOEXEC, false);
    }

    bool lock_acquired() const { return lock_acquired_; }

    bool read_all(std::string& out) {
        if (fd_ < 0) return false;
        struct stat st;
        if (::fstat(fd_, &st) != 0 || st.st_size < 0) return false;
        out.resize(static_cast<size_t>(st.st_size));
        size_t got = 0;
        if (::lseek(fd_, 0, SEEK_SET) < 0) return false;
        while (got < out.size()) {
            ssize_t r = ::read(fd_, out.data() + got, out.size() - got);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) return false;
            got += static_cast<size_t>(r);
        }
        return true;
    }

    bool append(const std::string& data) {
        if (fd_ < 0) return false;
        if (::lseek(fd_, 0, SEEK_END) < 0) return false;
        size_t put = 0;
        while (put < data.size()) {
            ssize_t w = ::write(fd_, data.data() + put, data.size() - put);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) return false;
            put += static_cast<size_t>(w);
        }
        return true;
    }

    bool sync() { return fd_ >= 0 && ::fsync(fd_) == 0; }

    void close() {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        lock_acquired_ = false;
    }

private:
    bool open(const std::filesystem::path& p, int flags, bool unlink_on_lock_fail) {
        close();
        fd_ = ::open(p.c_str(), flags, 0600);
        if (fd_ < 0) return false;
        if (try_flock_ex_nb(fd_) == 0) {
            lock_acquired_ = true;
            return true;
        }
        if (is_flock_unsupported_errno(errno)) {
            lock_acquired_ = false;
            return true;
        }
        int saved = errno;
        ::close(fd_);
        fd_ = -1;
        lock_acquired_ = false;
        if (unlink_on_lock_fail) {
            ::unlink(p.c_str());
        }
        errno = saved;
        return false;
    }

    int fd_ = -1;
    bool lock_acquired_ = false;
};

unsigned long this_pid() {
    return static_cast<unsigned long>(::getpid());
}

bool parse_journal_pid(const std::string& name, unsigned long& pid_out) {
    // Shape: ".openrar_journal_<pid>_<time>_<nonce>.tmp"
    constexpr const char* PREFIX = ".openrar_journal_";
    constexpr size_t PREFIX_LEN = 17;
    constexpr size_t SUFFIX_LEN = 4; // ".tmp"
    if (name.size() <= PREFIX_LEN + SUFFIX_LEN) return false;
    if (name.compare(0, PREFIX_LEN, PREFIX) != 0) return false;
    if (name.compare(name.size() - SUFFIX_LEN, SUFFIX_LEN, ".tmp") != 0) return false;

    const size_t end = name.size() - SUFFIX_LEN;
    size_t pos = PREFIX_LEN;
    unsigned long pid = 0;
    bool have_pid = false;
    while (pos < end && name[pos] >= '0' && name[pos] <= '9') {
        const unsigned long d = static_cast<unsigned long>(name[pos] - '0');
        if (pid > (std::numeric_limits<unsigned long>::max() - d) / 10) return false;
        pid = pid * 10 + d;
        have_pid = true;
        ++pos;
    }
    if (!have_pid || pid == 0 || pos >= end || name[pos] != '_') return false;
    ++pos;

    bool have_ts = false;
    while (pos < end && name[pos] >= '0' && name[pos] <= '9') {
        have_ts = true;
        ++pos;
    }
    if (!have_ts || pos >= end || name[pos] != '_') return false;
    ++pos;
    if (pos >= end) return false; // non-empty nonce required

    pid_out = pid;
    return true;
}

bool journal_creator_may_be_alive(const std::filesystem::path& jpath) {
    unsigned long pid = 0;
    if (!parse_journal_pid(u8_str(jpath.filename()), pid)) {
        // Unrecognized filename shape: fail safe and leave it untouched.
        return true;
    }
    if (pid == this_pid()) {
        // Same live process (protects concurrent in-process sessions/sweeps).
        return true;
    }
    if (pid > static_cast<unsigned long>(std::numeric_limits<pid_t>::max())) {
        return true;
    }
    if (::kill(static_cast<pid_t>(pid), 0) == 0) return true;
    // Only ESRCH proves the creator process is gone; EPERM means it exists
    // under another UID and any other unexpected error fails safe.
    return errno != ESRCH;
}

#endif // _WIN32

std::filesystem::path normalize_dir(const std::filesystem::path& dir) {
    std::error_code ec;
    std::filesystem::path abs = std::filesystem::absolute(dir, ec);
    if (ec) return dir;
    abs = abs.lexically_normal();
    // lexically_normal keeps a trailing separator for "."-terminated inputs
    // ("x/." → "x/") while parent_path() of files under it yields "x" —
    // strip the empty final component so directory keys match exactly in
    // register/release/sweep.
    if (!abs.empty() && abs.filename().empty() && abs.parent_path() != abs) {
        abs = abs.parent_path();
    }
    return abs;
}

// Appends one record. The record reaches the disk BEFORE the caller creates
// the temp — durable-first ordering, the core of the orphan-hygiene
// guarantee. `sync_now` (v1.39.0, D3): true = fsync immediately (entry mode,
// today's behavior); false = defer the sync to the next boundary (batch
// mode — the caller tracks pending count and syncs at the boundary).
bool append_record(LockedFile& f, const std::filesystem::path& temp_abs, bool sync_now = true) {
    std::string path_bytes = u8_str(temp_abs);
    if (path_bytes.size() > MAX_RECORD_PATH_LEN) return false;
    std::string rec = "T ";
    rec += std::to_string(path_bytes.size());
    rec += " ";
    rec += hex8(path_checksum(path_bytes));
    rec += "\n";
    rec += path_bytes;
    if (!f.append(rec)) return false;
    return sync_now ? f.sync() : true;
}

} // namespace

// ── ExtractionSession ────────────────────────────────────────────────────────

ExtractionSession::ExtractionSession() = default;

void ExtractionSession::set_flock_errno_for_test(int err) {
#ifdef _WIN32
    (void)err;
#else
    g_flock_test_errno.store(err, std::memory_order_relaxed);
#endif
}

bool ExtractionSession::matches_temp_shape(const std::string& name) {
    // <name>.<32 lowercase hex>.tmp  (name part non-empty)
    constexpr size_t HEX_LEN = 32;
    constexpr size_t SUFFIX_LEN = 4; // ".tmp"
    if (name.size() < 1 + 1 + HEX_LEN + SUFFIX_LEN) return false;
    if (name.compare(name.size() - SUFFIX_LEN, SUFFIX_LEN, ".tmp") != 0) return false;
    const size_t hex_pos = name.size() - SUFFIX_LEN - HEX_LEN;
    if (name[hex_pos - 1] != '.') return false;
    for (size_t i = 0; i < HEX_LEN; ++i) {
        const char c = name[hex_pos + i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

void ExtractionSession::journal_name(std::filesystem::path& out) {
    core::byte nonce[4];
    if (!crypto::secure_random_bytes(nonce, sizeof(nonce))) return; // out unchanged
    std::string name = ".openrar_journal_";
    name += std::to_string(this_pid());
    name += "_";
    name += std::to_string(static_cast<unsigned long>(time(nullptr)));
    name += "_";
    name += hex8((static_cast<uint32_t>(nonce[0]) << 24) | (static_cast<uint32_t>(nonce[1]) << 16) |
                 (static_cast<uint32_t>(nonce[2]) << 8) | static_cast<uint32_t>(nonce[3]));
    name += ".tmp";
    out = name;
}

// ── Batch-mode member helpers (v1.39.0, D1/D2/D3) ──────────────────────────

void ExtractionSession::touch_journal(const std::filesystem::path& key) {
    auto it = journals_.find(key);
    if (it == journals_.end()) return;
    if (!it->second.lru_tracked) {
        // First touch under batch mode (journal was created in entry mode):
        // register it in the LRU rather than splicing a singular iterator.
        lru_.push_back(key);
        it->second.lru_it = std::prev(lru_.end());
        it->second.lru_tracked = true;
        return;
    }
    // Splice to the back of the LRU list (most-recently-used).
    lru_.splice(lru_.end(), lru_, it->second.lru_it);
}

bool ExtractionSession::append_record_deferred(void* file, const std::filesystem::path& temp_abs) {
    return append_record(*static_cast<LockedFile*>(file), temp_abs, /*sync_now=*/false);
}

bool ExtractionSession::sync_journal(void* file) {
    if (should_fail_next_sync()) return false;
    return static_cast<LockedFile*>(file)->sync();
}

bool ExtractionSession::should_fail_next_sync() {
    if (fail_at_sync_ == 0) return false;
    return ++sync_count_ == fail_at_sync_;
}

void ExtractionSession::evict_journal(const std::filesystem::path& key) {
    auto it = journals_.find(key);
    if (it == journals_.end()) return;
    // Sync before eviction: the evicted journal's records must be durable
    // so the next run's sweep can recover its temps. If the sync fails, keep
    // the journal file — never unlink a journal whose records may not be
    // durable (the next sweep will retry).
    const bool synced = static_cast<LockedFile*>(it->second.file)->sync();
    static_cast<LockedFile*>(it->second.file)->close();
    delete static_cast<LockedFile*>(it->second.file);
    const auto jp = journal_paths_.find(key);
    if (synced && jp != journal_paths_.end()) {
        std::error_code ec;
        std::filesystem::remove(jp->second, ec);
    }
    if (jp != journal_paths_.end()) journal_paths_.erase(jp);
    if (it->second.lru_tracked) {
        lru_.erase(it->second.lru_it);
        it->second.lru_tracked = false;
    }
    journals_.erase(it);
}

// Batch mode: evict the least-recently-used journal that has no in-flight
// temps. Scans from the LRU front (bounded by BATCH_JOURNAL_LRU_CAP = 64).
// If every journal has an in-flight temp, skips eviction — exceeding the
// cap temporarily is safer than destroying the only recovery reference for
// a temp that is still being written.
void ExtractionSession::evict_lru_journal() {
    for (auto lit = lru_.begin(); lit != lru_.end(); ++lit) {
        auto jit = journals_.find(*lit);
        if (jit != journals_.end() && jit->second.in_flight == 0) {
            evict_journal(*lit);
            return;
        }
    }
}

bool ExtractionSession::register_temp(const std::filesystem::path& dir,
                                      const std::filesystem::path& temp_abs) {
    std::filesystem::path key = normalize_dir(dir);
    auto it = journals_.find(key);
    bool created_new = false;
    if (it == journals_.end()) {
        // Startup sweep for this directory — once, before this run's journal
        // exists here. Locked journals of live concurrent extractors are
        // skipped by the lock itself.
        sweep_directory(key);

        std::filesystem::path name;
        journal_name(name);
        if (name.empty()) return false; // no strong entropy: fail closed
        const std::filesystem::path jpath = key / name;

        auto lf = std::make_unique<LockedFile>();
        if (!lf->open_create(jpath)) {
            return false; // locked by someone else should not happen (fresh name)
        }
        if (!lf->append(JOURNAL_HEADER)) {
            lf->close();
            std::error_code rm_ec;
            std::filesystem::remove(jpath, rm_ec);
            return false;
        }
        // Test-only sync-failure hook (D6): the header sync is the first
        // sync a new journal sees — the fail-closed path must cover it.
        if (should_fail_next_sync()) {
            lf->close();
            std::error_code rm_ec;
            std::filesystem::remove(jpath, rm_ec);
            return false;
        }
        if (!lf->sync()) {
            lf->close();
            std::error_code rm_ec;
            std::filesystem::remove(jpath, rm_ec);
            return false;
        }
        it = journals_.emplace(key, DirJournal{lf.release(), 0, 0, lru_.end()}).first;
        journal_paths_[key] = jpath;
        created_new = true;
        if (granularity_ == DurabilityGranularity::Batch) {
            lru_.push_back(key);
            it->second.lru_it = std::prev(lru_.end());
            it->second.lru_tracked = true;
        }
    } else if (granularity_ == DurabilityGranularity::Batch) {
        touch_journal(key);
    }

    auto cleanup_new_journal = [&]() {
        if (!created_new || it->second.in_flight != 0) return;
        static_cast<LockedFile*>(it->second.file)->close();
        delete static_cast<LockedFile*>(it->second.file);
        const auto jp = journal_paths_.find(key);
        if (jp != journal_paths_.end()) {
            std::error_code rm_ec;
            std::filesystem::remove(jp->second, rm_ec);
            journal_paths_.erase(jp);
        }
        if (it->second.lru_tracked) {
            lru_.erase(it->second.lru_it);
            it->second.lru_tracked = false;
        }
        journals_.erase(it);
    };

    bool ok;
    if (granularity_ == DurabilityGranularity::Batch) {
        ok = append_record_deferred(it->second.file, temp_abs);
    } else {
        ok = append_record(*static_cast<LockedFile*>(it->second.file), temp_abs);
    }
    if (!ok) {
        cleanup_new_journal();
        return false;
    }
    ++register_count_;

    if (granularity_ == DurabilityGranularity::Batch && crash_after_ > 0 &&
        register_count_ >= crash_after_) {
        std::exit(99);
    }

    // Batch mode: sync at the boundary (every batch_sync_boundary_ appends).
    if (granularity_ == DurabilityGranularity::Batch &&
        ++it->second.pending >= batch_sync_boundary_) {
        if (!sync_journal(it->second.file)) {
            cleanup_new_journal();
            return false;
        }
        it->second.pending = 0;
    }
    ++it->second.in_flight;

    // Batch mode: evict LRU journals over the cap.
    if (granularity_ == DurabilityGranularity::Batch && journals_.size() > BATCH_JOURNAL_LRU_CAP) {
        evict_lru_journal();
    }

    return true;
}

bool ExtractionSession::register_temp_contained(ContainmentRoot::VerifiedDir& dir_anchor,
                                                const std::filesystem::path& journal_dir_key,
                                                const std::filesystem::path& temp_abs) {
    auto it = journals_.find(journal_dir_key);
    bool created_new = false;
    if (it == journals_.end()) {
        // Startup sweep for this directory (path-based; fail-safe direction:
        // an unanchored iteration can only MISS journals, never delete
        // outside the validated record namespace).
        sweep_directory(journal_dir_key);

        std::filesystem::path name;
        journal_name(name);
        if (name.empty()) return false; // no strong entropy: fail closed

        void* jh = nullptr;
        if (!containment_.anchored_create_journal(dir_anchor, u8_str(name), jh)) return false;
        auto lf = std::make_unique<LockedFile>();
        if (!lf->adopt(jh)) {
            std::error_code ec;
            std::filesystem::remove(journal_dir_key / name, ec);
            return false;
        }
        if (!lf->append(JOURNAL_HEADER)) {
            lf->close();
            std::error_code ec;
            std::filesystem::remove(journal_dir_key / name, ec);
            return false;
        }
        // Test-only sync-failure hook (D6): the header sync is the first
        // sync a new journal sees — the fail-closed path must cover it.
        if (should_fail_next_sync()) {
            lf->close();
            std::error_code ec;
            std::filesystem::remove(journal_dir_key / name, ec);
            return false;
        }
        if (!lf->sync()) {
            lf->close();
            std::error_code ec;
            std::filesystem::remove(journal_dir_key / name, ec);
            return false;
        }
        it = journals_.emplace(journal_dir_key, DirJournal{lf.release(), 0, 0, lru_.end()}).first;
        journal_paths_[journal_dir_key] = journal_dir_key / name;
        created_new = true;
        if (granularity_ == DurabilityGranularity::Batch) {
            lru_.push_back(journal_dir_key);
            it->second.lru_it = std::prev(lru_.end());
            it->second.lru_tracked = true;
        }
    } else if (granularity_ == DurabilityGranularity::Batch) {
        touch_journal(journal_dir_key);
    }

    auto cleanup_new_journal = [&]() {
        if (!created_new || it->second.in_flight != 0) return;
        static_cast<LockedFile*>(it->second.file)->close();
        delete static_cast<LockedFile*>(it->second.file);
        const auto jp = journal_paths_.find(journal_dir_key);
        if (jp != journal_paths_.end()) {
            std::error_code rm_ec;
            std::filesystem::remove(jp->second, rm_ec);
            journal_paths_.erase(jp);
        }
        if (it->second.lru_tracked) {
            lru_.erase(it->second.lru_it);
            it->second.lru_tracked = false;
        }
        journals_.erase(it);
    };

    bool ok;
    if (granularity_ == DurabilityGranularity::Batch) {
        ok = append_record_deferred(it->second.file, temp_abs);
    } else {
        ok = append_record(*static_cast<LockedFile*>(it->second.file), temp_abs);
    }
    if (!ok) {
        cleanup_new_journal();
        return false;
    }
    ++register_count_;

    if (granularity_ == DurabilityGranularity::Batch && crash_after_ > 0 &&
        register_count_ >= crash_after_) {
        std::exit(99);
    }

    // Batch mode: sync at the boundary (every batch_sync_boundary_ appends).
    if (granularity_ == DurabilityGranularity::Batch &&
        ++it->second.pending >= batch_sync_boundary_) {
        if (!sync_journal(it->second.file)) {
            cleanup_new_journal();
            return false;
        }
        it->second.pending = 0;
    }
    ++it->second.in_flight;

    // Batch mode: evict LRU journals over the cap.
    if (granularity_ == DurabilityGranularity::Batch && journals_.size() > BATCH_JOURNAL_LRU_CAP) {
        evict_lru_journal();
    }

    return true;
}

bool ExtractionSession::attach_root(const std::filesystem::path& root) {
    if (containment_.attached()) return true;
    return containment_.attach(root);
}

bool ExtractionSession::ensure_root_for(const std::filesystem::path& dest_full,
                                        const std::string& rel_dir) {
    if (containment_.attached()) return true;
    std::error_code ec;
    std::filesystem::path base = dest_full.parent_path();
    if (base.empty()) base = ".";
    base = std::filesystem::absolute(base, ec);
    if (ec) return false;
    base = base.lexically_normal();
    if (!base.empty() && base.filename().empty() && base.parent_path() != base) {
        base = base.parent_path();
    }
    // Pop the entry's own sanitized directory components off the end — the
    // caller joined them onto the extraction root. Comparison is exact (and
    // ASCII-case-insensitive on Windows, where only Win32 case rules can
    // differ between the two spellings of the same component).
    std::vector<std::string> comps;
    std::string cur;
    for (const char c : rel_dir) {
        if (c == '/') {
            comps.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) comps.push_back(cur);
    const auto eq = [](const std::string& a, const std::string& b) {
        if (a.size() != b.size()) return false;
#ifdef _WIN32
        for (size_t i = 0; i < a.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(a[i])) !=
                std::tolower(static_cast<unsigned char>(b[i]))) {
                return false;
            }
        }
        return true;
#else
        return a == b;
#endif
    };
    for (auto it = comps.rbegin(); it != comps.rend(); ++it) {
        if (!eq(u8_str(base.filename()), *it)) break;
        base = base.parent_path();
    }
    return containment_.attach(base);
}

void ExtractionSession::release_temp(const std::filesystem::path& temp_abs) {
    std::filesystem::path key = normalize_dir(temp_abs.parent_path());
    auto it = journals_.find(key);
    if (it == journals_.end() || it->second.in_flight == 0) return;
    --it->second.in_flight;
    // Batch mode (D1): the journal is held for the session (LRU cap); only
    // the in_flight counter decrements. The journal is synced, closed, and
    // unlinked at eviction or teardown, never here.
    if (granularity_ == DurabilityGranularity::Batch) return;
    if (it->second.in_flight == 0) {
        static_cast<LockedFile*>(it->second.file)->close();
        delete static_cast<LockedFile*>(it->second.file);
        const auto jp = journal_paths_.find(key);
        if (jp != journal_paths_.end()) {
            std::error_code ec;
            std::filesystem::remove(jp->second, ec);
            journal_paths_.erase(jp);
        }
        journals_.erase(it);
    }
}

std::string ExtractionSession::journal_content(const std::filesystem::path& dir) {
    auto it = journals_.find(normalize_dir(dir));
    if (it == journals_.end()) return "";
    std::string out;
    if (!static_cast<LockedFile*>(it->second.file)->read_all(out)) return "";
    return out;
}

bool ExtractionSession::sweep_directory(const std::filesystem::path& dir) {
    const std::filesystem::path base = normalize_dir(dir);

    // Collect journal candidates first; deleting files while iterating the
    // directory is avoided entirely.
    std::vector<std::filesystem::path> journals;
    std::error_code ec;
    std::filesystem::directory_iterator it(base, ec);
    if (ec) return false;
    for (; it != std::filesystem::directory_iterator(); it.increment(ec)) {
        if (ec) break;
        const std::string name = u8_str(it->path().filename());
        if (name.size() > 17 && name.compare(0, 17, ".openrar_journal_") == 0 &&
            name.compare(name.size() - 4, 4, ".tmp") == 0) {
            journals.push_back(it->path());
        }
    }

    for (const auto& jpath : journals) {
        LockedFile lf;
        if (!lf.open_existing(jpath)) continue; // locked: a live extractor owns it
#ifndef _WIN32
        if (!lf.lock_acquired() && journal_creator_may_be_alive(jpath)) {
            // Filesystem does not support flock(): skip any journal whose
            // creator PID may still be alive (including concurrent sessions in
            // this process).
            continue;
        }
#endif
        std::string content;
        if (!lf.read_all(content)) continue;
        if (content.size() < JOURNAL_HEADER_LEN ||
            content.compare(0, JOURNAL_HEADER_LEN, JOURNAL_HEADER) != 0) {
            continue; // garbage or unknown journal version: leave it alone
        }

        size_t pos = JOURNAL_HEADER_LEN;
        bool any = false;
        while (pos < content.size()) {
            // "T <len> <crc8hex>\n" + <len> path bytes
            if (content[pos] != 'T' || pos + 1 >= content.size() || content[pos + 1] != ' ') break;
            size_t p = pos + 2;
            size_t len = 0;
            bool have_len = false;
            while (p < content.size() && content[p] >= '0' && content[p] <= '9') {
                len = len * 10 + static_cast<size_t>(content[p] - '0');
                if (len > MAX_RECORD_PATH_LEN) break;
                ++p;
                have_len = true;
            }
            if (!have_len || p >= content.size() || content[p] != ' ') break;
            ++p;
            if (p + 8 >= content.size() || content[p + 8] != '\n') break;
            uint32_t crc = 0;
            bool hex_ok = true;
            for (size_t i = 0; i < 8; ++i) {
                const char c = content[p + i];
                uint32_t v;
                if (c >= '0' && c <= '9')
                    v = static_cast<uint32_t>(c - '0');
                else if (c >= 'a' && c <= 'f')
                    v = static_cast<uint32_t>(c - 'a' + 10);
                else {
                    hex_ok = false;
                    break;
                }
                crc = (crc << 4) | v;
            }
            if (!hex_ok) break;
            p += 9; // past crc + '\n'
            if (len == 0 || p + len > content.size()) break;
            const std::string path_bytes = content.substr(p, len);
            if (path_checksum(path_bytes) != crc) break; // checksummed: torn tail stops replay
            pos = p + len;

            const std::filesystem::path ref = std::filesystem::u8path(path_bytes);
            // A journal only vouches for temps in its OWN directory, with our
            // exact temp shape. This is what neutralizes forged journals: an
            // attacker who can write a journal into `base` can never name a
            // victim outside `base`, and never a name this code would not
            // have created itself.
            if (normalize_dir(ref.parent_path()) != base) continue;
            if (!matches_temp_shape(u8_str(ref.filename()))) continue;
            if (ref == jpath) continue;
            std::error_code rm_ec;
            std::filesystem::remove(ref, rm_ec); // no-follow: removes a link, never its target
            any = true;
        }

        lf.close();
        // Unlink only journals we could fully parse as ours (header verified
        // above); unparseable ones are left for a human, never pattern-swept.
        if (!content.empty()) {
            std::error_code rm_ec;
            std::filesystem::remove(jpath, rm_ec);
        }
        (void)any;
    }
    return true;
}

ExtractionSession::~ExtractionSession() {
    // Close + unlink every journal this run still holds (no temps in flight
    // anywhere — AtomicWriter destructors ran first by declaration order).
    // Batch mode: sync before close so the next run's sweep can recover
    // every record this session appended.
    for (auto& kv : journals_) {
        if (granularity_ == DurabilityGranularity::Batch) {
            static_cast<LockedFile*>(kv.second.file)->sync();
        }
        static_cast<LockedFile*>(kv.second.file)->close();
        delete static_cast<LockedFile*>(kv.second.file);
        if (kv.second.in_flight == 0) {
            const auto jp = journal_paths_.find(kv.first);
            if (jp != journal_paths_.end()) {
                std::error_code ec;
                std::filesystem::remove(jp->second, ec);
            }
        }
    }
}

// ── AtomicWriter ─────────────────────────────────────────────────────────────

AtomicWriter::AtomicWriter() = default;

AtomicWriter::~AtomicWriter() {
    try {
        if (!finished_) abandon();
    } catch (...) {
    }
}

bool AtomicWriter::open(ExtractionSession& session, const std::filesystem::path& dest) {
    std::filesystem::path dir = dest.parent_path();
    if (dir.empty()) dir = ".";
    std::error_code ec;
    std::filesystem::path dir_abs = std::filesystem::absolute(dir, ec);
    if (ec) return false;
    dir_abs = dir_abs.lexically_normal();

    // Commit target is pinned absolute so a CWD change mid-run cannot make
    // the temp and the commit land in different directories.
    dest_path_ = dir_abs / dest.filename();

    const std::filesystem::path stem = dir_abs / dest.filename();
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        const std::string hex = temp_suffix_hex();
        if (hex.empty()) return false; // no strong entropy: fail closed
        std::filesystem::path temp = stem;
        temp += "." + hex + ".tmp";

        if (!session.register_temp(dir_abs, temp)) return false;
        journaled_ = true;

        if (stream_.open(temp, FileMode::CreateNew)) {
            temp_path_ = std::move(temp);
            session_ = &session;
            return true;
        }
        if (!stream_.is_collision_error()) {
            // Real IO failure (permissions, ENOSPC): the record names a temp
            // that will never exist — harmless for sweeps, but release the
            // journal slot anyway.
            session.release_temp(temp);
            journaled_ = false;
            return false;
        }
        // Astronomically unlikely (128-bit random) — deterministic-failure
        // guard for broken CSPRNG mocks and per-directory name caps.
        session.release_temp(temp);
        journaled_ = false;
    }
    return false;
}

bool AtomicWriter::open_contained(ExtractionSession& session, const std::string& rel_dir,
                                  const std::string& dest_leaf) {
    if (!session.root_attached() || dest_leaf.empty()) return false;

    // Containment walk: every archive-controlled component is opened (or
    // created no-follow, with the mkdir reopen-verify race protocol) from
    // the pinned root; a planted symlink/junction anywhere along it rejects
    // the whole path (plan §1.1.1, §1.2.2).
    if (!session.containment().resolve_dir(rel_dir, /*create=*/true, dir_)) return false;
    rel_dir_ = rel_dir;
    leaf_ = dest_leaf;

    const std::filesystem::path& root = session.canonical_root();
    const std::filesystem::path stem =
        rel_dir.empty() ? (root / dest_leaf) : (root / rel_dir / dest_leaf);
    dest_path_ = stem;
    const std::filesystem::path journal_dir_key =
        normalize_dir(rel_dir.empty() ? root : (root / rel_dir));

    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        const std::string hex = temp_suffix_hex();
        if (hex.empty()) return false; // no strong entropy: fail closed
        std::filesystem::path temp = stem;
        temp += "." + hex + ".tmp";
        temp_leaf_ = u8_str(temp.filename());

        // Durable-first: the journal record is fsynced before the temp
        // exists; the journal itself was created ANCHORED in the verified
        // directory.
        if (!session.register_temp_contained(dir_, journal_dir_key, temp)) return false;
        journaled_ = true;

        void* h = nullptr;
        if (session.containment().anchored_create(dir_, temp_leaf_, h)) {
            if (stream_.attach_os_handle(h, temp)) {
                temp_path_ = std::move(temp);
                session_ = &session;
                return true; // write-through-handle: no path is re-resolved
            }
            std::error_code ec;
            std::filesystem::remove(temp, ec);
            session.release_temp(temp);
            journaled_ = false;
            return false;
        }
        // Collision or IO error: retry with a fresh name — collisions are
        // astronomically unlikely (128-bit random), so the bound only guards
        // against deterministic failures.
        session.release_temp(temp);
        journaled_ = false;
    }
    return false;
}

bool AtomicWriter::commit(CommitMode mode, bool flush_first) {
    if (!session_ || !stream_.is_open()) return false;
    // v1.39.0: the session's durability policy is the single decision point
    // for flush elision — batch mode skips the pre-rename temp flush (data
    // durability = OS writeback). An explicit flush_first=true from a caller
    // is honored only in entry mode; batch always elides.
    if (session_->durability_granularity() == DurabilityGranularity::Batch) {
        flush_first = false;
    }
    if (dir_.valid()) {
        // Containment commit (plan §1.1.3/§1.2.3). The final containment
        // assertion runs here regardless of whether the walk was a cache
        // hit: the kernel-resolved path of the handle we are about to
        // commit must sit inside the canonical root.
        if (!session_->containment().final_path_inside(stream_.os_handle(), rel_dir_, temp_leaf_)) {
            abandon();
            return false;
        }
        // NTFS quirk (gate-1 finding): the POSIX-semantics rename reports
        // SUCCESS without replacing when the target leaf is a reparse point
        // whose target exists — the source temp is consumed and nothing
        // changes. Replace the link object ourselves (no-follow) before the
        // rename; NoClobber treats an existing link as a clean collision.
        bool leaf_is_link = false;
        const bool known = session_->containment().leaf_is_reparse(dir_, leaf_, leaf_is_link);
        if (known && leaf_is_link) {
            if (mode == CommitMode::NoClobber) {
                abandon();
                return false; // clean collision: name exists
            }
            if (!session_->containment().anchored_unlink_leaf(dir_, leaf_)) {
                abandon();
                return false;
            }
        }
#if defined(_WIN32)
        const bool rename_ok = stream_.commit_rename_in(dir_.raw(), leaf_, mode, flush_first);
        if (rename_ok) {
            stream_.close();
            session_->release_temp(temp_path_);
            journaled_ = false;
            finished_ = true;
            return true;
        }
        const bool unsupported = commit_error_is_unsupported(stream_.last_error());
        stream_.close();
        if (!unsupported) {
            abandon();
            return false;
        }
        // Legacy filesystem without POSIX-semantics rename support
        // (FAT/exFAT/SMB/pre-1709): the documented path-based fallback
        // (plan §2.2) on the same normalized absolute paths. The temp still
        // exists (a failed rename never consumed it), so it must NOT be
        // abandoned before the fallback reopens it.
        io::FileStream reopen;
        if (!reopen.open(temp_path_, FileMode::OpenExisting)) {
            abandon();
            return false;
        }
        if (reopen.commit_rename(dest_path_, mode, flush_first)) {
            session_->release_temp(temp_path_);
            journaled_ = false;
            finished_ = true;
            return true;
        }
        abandon();
        return false;
#else
        if (flush_first && !stream_.flush()) {
            abandon();
            return false;
        }
        // Last step before the rename: widen the 0600 temp to the mode the
        // member is allowed to have (SEC-TEMP-MODE).
        apply_committed_mode();
        int err = 0;
        if (!session_->containment().anchored_rename(dir_, temp_leaf_, leaf_, mode, err)) {
            abandon();
            return false;
        }
        stream_.close();
        session_->release_temp(temp_path_);
        journaled_ = false;
        finished_ = true;
        return true;
#endif
    }
    apply_committed_mode();
    if (!stream_.commit_rename(dest_path_, mode, flush_first)) {
        // Failed commit is terminal: dispose of the temp (and the journal
        // slot) now so the caller cannot observe a half-open writer state.
        abandon();
        return false;
    }
    stream_.close();
    session_->release_temp(temp_path_);
    journaled_ = false;
    finished_ = true;
    return true;
}

void AtomicWriter::apply_committed_mode() {
#if defined(_WIN32)
    // The DACL is inherited at creation; there is no POSIX mode to apply.
    return;
#else
    if (!committed_mode_set_ || !stream_.is_open()) return;
    const int fd = static_cast<int>(reinterpret_cast<intptr_t>(stream_.os_handle()));
    if (fd < 0) return;
    // Best-effort: a failed fchmod leaves the temp at 0600, which is narrower
    // than the intended mode — never wider. Post-commit metadata application
    // (ArchiveReader::extract_entry) retries the same mode by path.
    ::fchmod(fd, static_cast<mode_t>(committed_mode_));
#endif
}

void AtomicWriter::abandon() {
    if (stream_.is_open()) stream_.close();
    if (journaled_ && session_) {
        std::error_code ec;
        std::filesystem::remove(temp_path_, ec);
        session_->release_temp(temp_path_);
        journaled_ = false;
    }
    finished_ = true;
}

} // namespace openrar::io
