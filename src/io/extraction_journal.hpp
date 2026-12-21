#ifndef OPENRAR_IO_EXTRACTION_JOURNAL_HPP
#define OPENRAR_IO_EXTRACTION_JOURNAL_HPP

#include "containment.hpp"
#include "durability.hpp"
#include "file_stream.hpp"

#include <cstdint>
#include <filesystem>
#include <list>
#include <map>

namespace openrar::io {

// ── Atomic extraction foundation (v1.24.0 plan §2) ──────────────────────────
//
// Every extracted file is written to `<name>.<128-bit-crypto-random>.tmp`
// created in the destination directory (same volume — required for the atomic
// rename) and committed by a no-follow rename cascade (file_stream.hpp
// atomic_rename_commit / FileStream::commit_rename). Abandoned temps are
// cleaned through a per-run journal manifest, never by pattern matching
// (SECURITY_ARCHITECTURE.md §3.3): a pattern sweep could be fed pre-planted
// victim names, a journal replay can only delete what a live run recorded
// before creating the temp, and only while it holds the journal lock.
//
// Journals are per directory (one `.openrar_journal_<pid>_<time>_<nonce>.tmp`
// in every destination directory the run touches), held under an exclusive
// advisory lock for the run's lifetime, and closed + unlinked as soon as no
// temp is in flight there — descriptor use is bounded by extraction
// parallelism, not tree size. Durability ordering: a temp's record is fsynced
// to the journal BEFORE the temp file is created, so a crash can never leave
// an unreferenced orphan. (Linux `O_TMPFILE` + `linkat(AT_EMPTY_PATH)` would
// remove crash orphans entirely and is a post-1.24 follow-up; the journal
// covers all platforms uniformly.)

class ExtractionSession {
public:
    ExtractionSession();
    ~ExtractionSession();

    ExtractionSession(const ExtractionSession&) = delete;
    ExtractionSession& operator=(const ExtractionSession&) = delete;

    // Best-effort startup sweep: scans `dir` for `.openrar_journal_*.tmp`
    // files, locks each, and — for journals no live process holds — deletes
    // the temps they reference and unlinks the journal. Locked journals (live
    // concurrent extractors) are skipped untouched. Validation per record:
    // the referenced path must lie IN `dir` and match this build's exact temp
    // shape (`<name>.<32 lowercase hex>.tmp`), so a forged journal can only
    // ever name candidates we would have created ourselves, and never
    // anything outside the directory the attacker wrote the journal into.
    // Garbage or torn records are ignored (checksummed records, conservative
    // stop). Returns true if the directory could be scanned.
    static bool sweep_directory(const std::filesystem::path& dir);

    // True when the filename matches this build's temp shape
    // (`<name>.<32hex>.tmp`, non-empty name part).
    static bool matches_temp_shape(const std::string& filename);

    // Called by AtomicWriter::open before the temp exists: sweeps stale
    // journals in `dir` (unless this session already holds one there),
    // creates + locks this run's journal for `dir` when absent, and appends
    // a record naming `temp_abs`. In entry mode the record is fsynced
    // immediately; in batch mode the sync is deferred to a boundary.
    // False only on IO failure — the caller must not create the temp then
    // (unreferenced-orphan rule).
    bool register_temp(const std::filesystem::path& dir, const std::filesystem::path& temp_abs);

    // Containment variant (v1.24 M2): the journal itself is created ANCHORED
    // inside the verified directory anchor — no path resolution of any
    // archive-controlled component. `journal_dir_key` is the normalized
    // absolute directory path (sweep/record namespace), `temp_abs` the
    // normalized absolute temp path recorded in the journal.
    bool register_temp_contained(ContainmentRoot::VerifiedDir& dir_anchor,
                                 const std::filesystem::path& journal_dir_key,
                                 const std::filesystem::path& temp_abs);

    // The temp's lifecycle ended (committed or deleted). Closes and unlinks
    // the directory's journal when nothing is in flight. No-op for unknown
    // temps.
    void release_temp(const std::filesystem::path& temp_abs);

    // Test/introspection: raw journal content for `dir` (empty when this
    // session holds none). Reads through the owning handle — the exclusive
    // lock deliberately makes the file unopenable by anything else.
    std::string journal_content(const std::filesystem::path& dir);

    // ── Containment root (v1.24 M2, plan §1) ────────────────────────────────
    // Attach the extraction root explicitly (CLI passes the destination;
    // canonicalized + pinned once for the whole session, plan §1.3).
    bool attach_root(const std::filesystem::path& root);
    bool root_attached() const { return containment_.attached(); }
    const std::filesystem::path& canonical_root() const { return containment_.canonical_root(); }
    ContainmentRoot& containment() { return containment_; }

    // Infer + attach the root when none was set explicitly: pops the entry's
    // own sanitized directory components (rel_dir) off the end of the
    // destination's parent chain — this reproduces the caller's extraction
    // root for both full-path and filename-only layouts. Windows comparison
    // is ASCII-case-insensitive. Returns false on attach failure (fail
    // closed).
    bool ensure_root_for(const std::filesystem::path& dest_full, const std::string& rel_dir);

    // Test hook: force the POSIX openat walk fallback even where openat2
    // exists (gate-1 suite runs the containment tests through both paths).
    void force_containment_fallback_for_test() { containment_.force_walk_fallback_for_test(); }

    // Test hook: override the batch-mode journal-sync boundary (default 32).
    // Lets the window-1 equivalence test prove that batch mode with
    // sync-after-every-record produces the same journal content as entry mode.
    void set_batch_sync_boundary_for_test(unsigned n) { batch_sync_boundary_ = n; }

    // Test hook (POSIX): force flock() calls on journal files to fail with
    // `err` (0 = real syscall). Lets tests exercise filesystems that do not
    // implement flock() (e.g. ENOSYS on Android FUSE shared storage). No-op on
    // Windows.
    static void set_flock_errno_for_test(int err);

    // ── Durability policy (v1.39.0) ─────────────────────────────────────────
    // `entry` (default) = the v1.24 contract, unchanged. `batch` = the
    // opt-in revision: deferred record sync, no temp flush, session-held
    // journals under an LRU cap. See DurabilityGranularity above.
    // Test-only fault-injection hooks. Always available (inert unless called);
    // production callers never invoke this, so the hooks stay dormant.
    void set_test_hooks(unsigned crash_after, unsigned fail_at_sync) {
        crash_after_ = crash_after;
        fail_at_sync_ = fail_at_sync;
    }

    void set_durability_granularity(DurabilityGranularity g) {
        if (g == granularity_) return;
        granularity_ = g;
        if (g == DurabilityGranularity::Batch) {
            // Journals created under entry mode were never tracked in the LRU;
            // register them (key order) so eviction and touch_journal are
            // safe after a late entry→batch transition.
            for (auto& kv : journals_) {
                if (!kv.second.lru_tracked) {
                    lru_.push_back(kv.first);
                    kv.second.lru_it = std::prev(lru_.end());
                    kv.second.lru_tracked = true;
                }
            }
        }
    }
    DurabilityGranularity durability_granularity() const { return granularity_; }

    // Test-only failure hooks (v1.39.0 M2; failure-adding only, no-ops in
    // entry mode). Driven by set_test_hooks() above, which is called directly
    // by the extraction_atomic_tests. There is no environment-variable path:
    // the previous `configure_test_failure_hooks()` declaration had no
    // definition and no caller (removed), and the OPENRAR_TEST_* env names its
    // comment advertised were never read by anything.

private:
    struct DirJournal {
        void* file = nullptr; // LockedFile (extraction_journal.cpp); opaque here
        unsigned in_flight = 0;
        unsigned pending = 0; // batch mode: records appended since last sync
        std::list<std::filesystem::path>::iterator lru_it; // valid when lru_tracked
        bool lru_tracked = false; // true when lru_it is a valid iterator into lru_
    };

    static void journal_name(std::filesystem::path& out);

    std::map<std::filesystem::path, DirJournal> journals_;
    std::map<std::filesystem::path, std::filesystem::path> journal_paths_;
    ContainmentRoot containment_;

    // ── Batch-mode journal lifetime (v1.39.0, D2) ───────────────────────────
    // Journals are held for the session under an LRU cap. The list is the
    // access-order queue (front = evict next); the map stores list iterators
    // for O(1) splice-on-access. An evicted journal is synced, closed, and
    // unlinked. Teardown syncs, closes, and unlinks all.
    static constexpr size_t BATCH_JOURNAL_LRU_CAP = 64;
    static constexpr unsigned BATCH_SYNC_BOUNDARY = 32;
    unsigned batch_sync_boundary_ = BATCH_SYNC_BOUNDARY; // overridable for tests
    std::list<std::filesystem::path> lru_;
    DurabilityGranularity granularity_ = DurabilityGranularity::Entry;

    // Test-only failure-hook state (M2).
    unsigned fail_at_sync_ = 0; // 0 = disabled; N = fail the Nth journal sync
    unsigned sync_count_ = 0;
    unsigned crash_after_ = 0;
    unsigned register_count_ = 0;

    // Batch-mode helpers (v1.39.0, D1/D2/D3).
    void touch_journal(const std::filesystem::path& key);
    bool append_record_deferred(void* file, const std::filesystem::path& temp_abs);
    bool sync_journal(void* file);
    bool should_fail_next_sync();
    void evict_journal(const std::filesystem::path& key);
    void evict_lru_journal();
};

// SEC-TEMP-MODE (v2.4.1): the mode a member ends with when the archive carries
// no usable POSIX mode — the mode the temp used to inherit from its historical
// 0644 creation, i.e. 0644 bounded by the process umask. Callers hand this to
// AtomicWriter::set_committed_mode so the 0600 temp does not narrow files that
// have no archived mode to restore. Returns 0 on Windows (no POSIX mode).
std::uint32_t default_extract_mode();

// RAII temp writer: creates a crypto-random temp next to the destination,
// journal-referenced (durable-first), and commits it with the atomic rename
// cascade. On destruction anything not committed is deleted.
class AtomicWriter {
public:
    AtomicWriter();
    ~AtomicWriter();

    AtomicWriter(const AtomicWriter&) = delete;
    AtomicWriter& operator=(const AtomicWriter&) = delete;

    // Creates the journal record then the temp file (CreateNew; retries with
    // a fresh random name on the astronomically-unlikely collision). The
    // destination's parent directory must already exist.
    bool open(ExtractionSession& session, const std::filesystem::path& dest);

    // Containment variant (v1.24 M2): `rel_dir` is the entry's sanitized
    // relative directory ("" = root), `dest_leaf` the final file name. The
    // directory anchor is produced by the containment walk (creating missing
    // components no-follow), the temp is created anchored inside it, and the
    // commit is an anchored rename — the handle the walk produced IS the
    // write handle (write-through-handle, plan §1.1.3).
    bool open_contained(ExtractionSession& session, const std::string& rel_dir,
                        const std::string& dest_leaf);

    FileStream& stream() { return stream_; }
    bool is_open() const { return stream_.is_open(); }

    // Flush + fsync, then atomic commit:
    //   ReplaceExisting — POSIX-semantics rename that replaces the leaf
    //     without following it (a planted symlink at the destination is
    //     replaced, not traversed). A read-only destination fails the commit
    //     (respected, never clobbered): on Windows via the missing
    //     IGNORE_READONLY flag, on POSIX via a W_OK pre-check.
    //   NoClobber — fails atomically when the destination exists.
    // Terminal either way: on false the temp has already been disposed of
    // and the destination is untouched.
    // `flush_first` (v1.39.0): default true = today's behavior (temp data
    // fsynced before the rename). The session's durability policy is the
    // single decision point: batch mode always elides the flush (data
    // durability is the OS writeback's — standard tool class), entry
    // mode flushes unless the caller explicitly passes flush_first=false.
    bool commit(CommitMode mode = CommitMode::ReplaceExisting, bool flush_first = true);

    // Closes and deletes the temp. The journal record becomes stale but is
    // harmless: the name no longer exists, and sweeps verify the shape.
    void abandon();

    // SEC-TEMP-MODE (v2.4.1): the POSIX mode the committed leaf must end with.
    // The data temp is created 0600, so every caller must decide the mode the
    // member is allowed to have — archived mode when the archive carries one,
    // default_extract_mode() otherwise. commit() applies it to the open temp
    // handle immediately before the rename, so the destination name is never
    // observable with a wider mode than the member declares. No-op on Windows
    // (the DACL is inherited at creation).
    void set_committed_mode(std::uint32_t mode) {
        committed_mode_ = mode;
        committed_mode_set_ = true;
    }

    const std::filesystem::path& dest_path() const { return dest_path_; }
    const std::filesystem::path& temp_path() const { return temp_path_; }

private:
    ExtractionSession* session_ = nullptr;
    FileStream stream_;
    std::filesystem::path dest_path_; // absolute (CWD-pinned at open)
    std::filesystem::path temp_path_; // absolute
    bool journaled_ = false;
    bool finished_ = false;
    void apply_committed_mode(); // SEC-TEMP-MODE: fchmod before the rename
    std::uint32_t committed_mode_ = 0;
    bool committed_mode_set_ = false;
    // Containment mode state:
    ContainmentRoot::VerifiedDir dir_;
    std::string rel_dir_;
    std::string leaf_;
    std::string temp_leaf_;
};

} // namespace openrar::io

#endif // OPENRAR_IO_EXTRACTION_JOURNAL_HPP
