# RAR5 Specification — Compressed Methods 1..5

Methods `1..5` share the same wire format and differ only in encoder heuristics (chain limit, nice length, lazy evaluation). Any decoder that implements one implements all — the method is a hint, not a format variant. Method `0` is store (see `02-compression-store.md`).

---

## Overview

A compressed file payload is a concatenation of **blocks**. Each block has a tiny header, an optional Huffman table, and a bitstream of tokens (literals, matches, repetitions, filters). The final block in the file sets `LastBlock`.

The decoder maintains a circular *window* (dictionary size bytes, see "Dictionary" below) and four *OldDist* registers (`OldDist[0..3]`). It also buffers decoded bytes to an output vector (or file) that is linear; filters are applied at the end.

```
File header (HFL_DATA, Data size)
  [Block 0: header, [tables], tokens] ... [Block N: header, [tables], tokens, LastBlock]
```

`Data size` is the exact byte length of the concatenated block headers + payloads.

---

## Dictionary

| Method | Default dictionary size | Range via Compression Information `N` / `F` |
|--------|-------------------|---------------------------------------------|
| `1` | 128 KiB | `128 KiB << N` × `(32+F)/32`, `N=0..15` (version 0) |
| `2` | 1 MiB | |
| `3` | 1 MiB | |
| `4` | 4 MiB | |
| `5` | 32 MiB | version `1` extends to `64 GiB` (`N=19`) / `1 TB` (`N=23`) |

The writer selects a power-of-two dictionary size between `128 KiB` and `64 MiB` (version 0) / `1 TB` (version 1) based on file size and method. The reader must allocate exactly that many bytes; if it cannot, it must fail (do not truncate). The window wraps: `write_pos = (write_pos + 1) % dictionary_size`. A `window_wrapped` flag tracks whether the window has wrapped at least once - matches that would read from an unwritten prefix emit zeros.

`MaxDist` is the maximum match distance encoded: `min(dictionary_size, 64 MiB)` for version 0 (older profiles) and up to the dictionary size for version 1. The encoder never emits a distance larger than `MaxDist`; the decoder should treat larger distances as 0 bytes.

Solid archives set `FCI_SOLID` on every file after the first. Decoder state init has two modes:

* **Full reset (non-solid member start):** `write_pos=0`, `OldDist=[-1,-1,-1,-1]` (i.e. `0xFFFFFFFF` / `size_t(-1)` - not `0`), `LastLength=0`, `Window=0`, tables wiped, tables-read flag cleared. Implementations that reset `OldDist` to `0` will spuriously honor rep-distance `0` at file start; decoders must init to `-1` and emit zeros via the `window_wrapped` flag when the distance exceeds the written prefix.
* **Solid continuation (member boundary inside a solid chain):** none of the above are touched - `Window`, `write_pos`, `window_wrapped`, `OldDist`, `LastLength`, and the tables in force carry across the boundary. The member's first block must carry a table description (see §Table lifecycle); that is the only way tables change at a member boundary.

The filter pending queue is the one exception: it is cleared at every file boundary even in solid chains (see `04-filters.md`).

---

## Block Header

Each block is byte-aligned before its header. The header is MSB-first at the bit level for the stream, but the header itself is byte-oriented:

| Field | Size | Description |
|-------|------|-------------|
| Flags | `1` | `0x80` = tables present, `0x40` = last block in file, `0x00..0x07` = `(block_bit_size - 1)` (1..8), bits `3..4` = `(ByteCount-1)` (1..3, `4` invalid). |
| Checksum | `1` | `0x5A ^ Flags ^ block_size ^ (block_size>>8) ^ (block_size>>16)` (low byte). |
| block_size | `1..3` | Byte count of following compressed payload (excluding header). `1` byte if `<0x100`, `2` if `<0x10000`, `3` otherwise (max `0xFFFFFF`). Little-endian per byte. `0` is valid only as a terminator block (`LastBlock` set, no tables, no payload) — decoders must accept it and treat it as end-of-file, not an error. |
| Payload | `block_size` bytes | Huffman tables (if `0x80` set) followed by token bitstream. Only `block_bit_size` bits of the last byte are valid; the remaining low bits are zero padding. |

`block_size==0` with `LastBlock` set and no tables is a legal empty terminator (decoder: `break`).

Byte alignment: after a block’s `block_bit_size` valid bits, the next block header starts at the next byte boundary (skip `8-block_bit_size` padding bits).

### Table lifecycle (normative)

The `0x80` flag gates whether a table description follows; it does not itself reset anything.

* **Flag set:** a description is read (§Huffman Tables) and replaces the tables in force; all four alphabets must be rebuilt from it before this block's tokens are decoded.
* **Flag clear:** the description reader consumes no bits beyond the flag and changes nothing — the previous block's tables remain in force, and this block's tokens are decoded with them. Tables change **only** when a description is read.
* **First block of a member:** must carry a description — there is nothing to keep. A decoder that decodes a token before any description was read must treat the stream as corrupt; never decode against empty tables.

**Encoder contract (normative): always describe; never emit flag-clear.** The encoder sets `0x80` on **every** block and writes a table description on every block. Flag-clear (table reuse) is **wire-legal but never emitted by this encoder.** Reuse is retained in this document and honored by the decoder for foreign-archive tolerance only — it is not a feature this project may re-enable. Any proposal to emit flag-clear blocks again is **rejected by default** and must clear every interop gate in §Reopening table reuse below, not merely re-measure ratio.

Rationale (behavioral, black-box; no reference implementation source informs it). Two independent interop failures bound reuse:

1. **Decoder-side slot seeding.** A multithreaded decoder does not keep one table state per member — it pre-scans block headers and hands each block to a work item that owns a *private* copy of the table state (initially empty), assigning blocks round-robin in batches of `2 × decoder_threads`. A description seeds the slot it lands in; a flag-clear block inherits whatever its slot has accumulated; a reuse block landing in a never-seeded slot decodes against empty tables and the member silently comes out short.
2. **MT + file-copy (REDIR) corruption.** A reference decoder's *multithreaded* unpacker corrupts a solid chain that contains both a flag-clear block **and** a zero-size REDIR (file-copy / `-oi`/`-cdc`) member: checksum errors on random members at `-mt5..16`, absent at `-mt1` and absent when either the reuse block or the REDIR member is removed. Deterministic per (archive, thread count). The seed rule above does **not** prevent this — it is a separate failure mode, so a "describe the first 16" mitigation is insufficient on its own.

Reference producers (WinRAR) emit a description on **every** block — a sweep of tens of thousands of block headers across reference-produced RAR5 archives found `0x80` clear only in archives this project had written. Matching that is the only configuration with no known failure mode; hence "always describe."

Evidence and measurements: `docs/question-log.md` (slot-seeding root cause and validation matrix, Entries 8–22), `docs/v1.33-pre-analysis.md` §10 and §12, and the MT + REDIR investigation recorded in `CHANGELOG.md` under this release.

### Reopening table reuse (normative gate)

Table reuse is closed. It may only be revisited if **all** of the following hold; failing any one keeps "always describe" in force:

* **Reference-producer parity.** A documented reference producer must be observed emitting flag-clear blocks in the same positions our encoder would (not merely "somewhere in an archive") — otherwise we diverge from the only known-good shape.
* **Every failure mode from the rationale is explained or reproduced-then-fixed**, including the MT + REDIR corruption (#2), not just the slot-seed rule (#1). A seed rule that satisfies #1 while #2 is open is not sufficient.
* **Red-team matrix passes at every decoder thread count** `1, 2, 4, 8, 16+` over: solid, non-solid, and solid-with-zero-size-REDIR chains — the exact combinations that failed.
* **The encoder invariant test stays green or is replaced.** `tests/unit/compress_tests.cpp` T11 asserts every block carries `0x80`; it must keep asserting the invariant that is actually shipped, not be relaxed to permit reuse.

Until all four hold, the shipped encoder emits descriptions unconditionally and the flag-clear path exists only to decode foreign archives.

---

## Huffman Tables

Four literal/match tables plus a fifth for table-length coding are transmitted per block when `tables present`:

| Table | Symbols | Meaning |
|-------|---------|---------|
| `LD` | `NC=306` | `0..255` literals, `256` filter, `257` last-length repeat, `258..261` rep-distance slot, `262..305` match length slot. |
| `DD` | `DCB=64` (RAR5) / `DCX=80` (RAR7, ExtraDist) | Distance slot. |
| low-distance table (`LDD`) | `LDC=16` | Low 4 bits of distance when `dist_bits>=4`. |
| `RD` | `RC=44` | Rep-match length slot (when `MainSlot 258..261`). |
| `BD` | `BC=20` | Bit-lengths of the four tables above (`LD+DD+LDD+RD`). |

### Table transmission

1. **BC bit-lengths (20 entries):** 20 nibbles (`4` bits each), MSB-first. Value `15` is an escape: it is followed by a 4-bit `zero-run count`; if `zero-run count==0` it means literal `15`, otherwise it means `zero-run count+2` zero bit-lengths (`0`). This run-length compresses runs of zeros in the BC alphabet. The 20 lengths define the `BD` Huffman tree (`max_bits 15`).

2. **Main bit-lengths (430 RAR5, 446 RAR7):** Concatenation `LD (306)` + `DD (64/80)` + `LDD (16)` + `RD (44)` = 430 / 446 entries, each `0..15` (`0` = unused). They are encoded with `BD`:

   * `num < 16`: absolute value `num` (not delta). The specification requires `Table[pos]=num`. An encoder that uses delta (`(Table[pos]+num)&15`) will self-roundtrip but fail cross-decode — encoders must emit absolute. Vintage archives may use the delta variant; compliant decoders should accept absolute per spec and may optionally handle delta for backward compatibility, but encoders must emit absolute. The delta variant's reference semantics are not characterized in this document — treat it strictly as decode-side backward compatibility.
   * `16`: repeat previous bit-length `3+a` times, `a` = 3-bit value (3..10).
   * `17`: repeat previous bit-length `11+a` times, `a` = 7-bit value (11..138).
   * `18`: run of zeros `3+a` times, `a` = 3-bit (3..10).
   * `19`: run of zeros `11+a` times, `a` = 7-bit (11..138).

    `pos==0` with `16/17` (repeat previous at start) is invalid — decoders must reject.

    After decoding, the 430/446 bit-lengths define four Huffman trees (`max_bits 15`). low-distance table (`LDD`) and `RD` are small alphabets; their unused symbols are zero. `TABLE_SIZE=430` (RAR5, `DC=64`) and `TABLE_SIZEX=446` (RAR7, `DC=80` when `Win>4 GiB` / `EnableExtraDist`) share the same wire; decoders should support both via table-size selection.

### Huffman code assignment

Canonical, MSB-first, increasing symbol order within equal length:

* Count `BlCount[n]` of symbols with length `n`.
* `Code=0; NextCode[n] = (Code+BlCount[n-1])<<1` for `n=1..15`.
* In symbol order (`0..Size-1`), if `Len!=0` assign `Codes[i]=NextCode[Len]++`.

Decoder builds `DecodeLen[1..15]` and the decode-position table from `BlCount` and uses quick table (`QUICK_BITS 10`, `QUICK_SIZE 1024`) plus slow path for codes longer than 10 bits. Kraft sum may be incomplete (sparse alphabets) — decoder must accept `upper != 1<<16`.

**Encoder contract (normative): every non-empty table must be complete.** For each of the five Huffman tables (`BD`, `LD`, `DD`, `LDD`, `RD`), the encoder must emit either an empty table (all bit-lengths `0`, when an auxiliary alphabet is unused in the block) or a complete prefix code whose Kraft sum equals `1` (`sum 2^(-Len[i]) == 1`). When an alphabet has only one used symbol (`used == 1`), the encoder pairs it with one unused sibling at bit-length `1` (`1/2 + 1/2 = 1`) rather than emitting a single length-`1` code (`1/2`), because strict third-party decoders reject non-empty incomplete Huffman tables as corrupt data. The decoder keeps accepting incomplete tables for foreign-archive tolerance.

A bit-length of `0` means the symbol is **absent**: it has no code and must not occur in the stream. A decoder that decodes an absent symbol must treat the stream as corrupt. An encoder must treat an absent symbol's cost as infinite — a zero-length code is absence, never a free (`0`-bit) code.

`BC` lengths use `max_bits 15` as well, but the *encoder* must ensure no `BC` length equals `15` without escaping: an low-distance table (`LDD`) length of `15` in the `BD` stream must be encoded as `15` (escape) + `0` (literal). Practically this means if any `LenBD[i]==15`, emit `15,0` (8 bits) not `15` alone.

---

## Token Stream

Tokens are Huffman-coded via `LD` (and `RD`/`DD`/low-distance table (`LDD`) as secondary):

| `LD` MainSlot | Token | Bits |
|---------------|-------|------|
| `<256` | Literal `byte` | `LD` Huffman only |
| `256` | Filter | See `04-filters.md` (block start/length/type/channels) |
| `257` | Repeat last length | Re-emit `LastLength` with `OldDist[0]` (no Huffman) |
| `258..261` | Rep-match | `distNum = slot-258`, `dist=OldDist[distNum]` (rotate `OldDist`), then length slot via `RD` |
| `262..305` | Match | Length slot → length, distance slot via `DD` (+ low-distance table (`LDD`) if needed) |

### Length encoding

`length slot` → base length `2` plus slot-dependent offset:

* `slot < 8`: `length = 2+slot`.
* Otherwise `len_bits = slot/4 -1`, `length = (4 | (slot&3)) << len_bits` plus `len_bits` extra bits (from stream), final length `+2`. The ladder is continuous: slot 7 ends at 9; slot 8 (`len_bits=1`, base 8) spans 10–11, slot 9 spans 12–13, and so on. Maximum `MAX_LZ_MATCH = 0x1001` (4097).

**Distance-dependent increment.** For fresh matches with `distance>0x100`, `distance>0x2000`, `distance>0x40000`, the decoder adds `1` per threshold to the decoded length.

**Admissibility (normative).** A fresh match of length `L` at distance `D` is encodable iff `L − inc(D) − 2 ∈ [0, 4095]`, i.e. `L ≥ 2 + inc(D)`. Equivalently, as distance caps: length `2` requires `D ≤ 0x100`; length `3` requires `D ≤ 0x2000`; length `4` requires `D ≤ 0x40000`; length `≥ 5` is admissible at any distance (`inc ≤ 3`). A pair failing this test is **unrepresentable** — no slot encodes a negative value — and the encoder must reject it (emit literals or a shorter match). **Never clamp the base**: clamping emits a token whose decoded length differs from the length the caller verified — a silent desync, not an error. If `L > 4097 + inc(D)`, truncate the token to the longest legal length and advance the encoder position by the token's *covered* length: the position advance must always equal the length the wire expresses.

**Single-token maximum (normative).** The LD alphabet has 44 length
slots (main slots `262..305`). Slot 43 encodes base `3586..4097`
(`len_bits=9`). The distance-dependent increment applies **only** on the
fresh-match path (`257` and `258..261` carry no increment and no
distance), so the largest length a single token can express is
`4097 + 3 = 4100` bytes. There is no wire mechanism for a longer single
match — arbitrarily long matches are expressed as one fresh token
followed by slot-`257` continuations (see the encoder contract below).

### Distance encoding

`distance slot` → distance:

* `<4`: `distance = 1+distance slot` (`1..4`).
* Otherwise `dist_bits = distance slot/2 -1`, `distance = 1 + (2 | (distance slot&1)) << dist_bits` plus `dist_bits` extra bits, split: if `dist_bits>=4`, low `4` bits are Huffman-coded via low-distance table (`LDD`) (symbol `0..15`), high bits (`dist_bits-4`) are raw bits; otherwise all `dist_bits` bits are raw. Then `OldDist` is rotated (`OldDist[3]=OldDist[2]`,…, `OldDist[0]=distance`) and `LastLength=length`. The raw `DistExtra = distance - (base+1)` is `distance slot`-dependent.

DD slots `0..3` encode the fixed distances `1..4`; they are unrelated to `OldDist`. Rep distances are reachable **only** through LD symbols `258..261` with the `RD` length table — there is no DD slot for them.

low-distance table (`LDD`) presence, as equivalences (pricing-critical): the low-distance table (`LDD`) symbol is read iff `dist_bits ≥ 4` iff `distance slot ≥ 10` iff `distance ≥ 33`. Slots `10..11` (`dist_bits = 4`) carry no raw high bits — the low-distance table (`LDD`) nibble is the entire offset; slots `≥ 12` carry `dist_bits − 4` raw high bits, then the low-distance table (`LDD`) symbol.

For `distance slot>=62` (`dist_bits>=30`) on 32-bit builds the distance would overflow 4 GiB — decoders on 32-bit must treat it as `0` (emit zeros) 64-bit decoders keep full `size_t`.

### Rep-match length

Same `length slot` via `RD` → `length` as above, but distance comes from `OldDist[distNum]` rotated. `LastLength` is updated. The distance-dependent increment does **not** apply: a rep (or a 257) covers exactly its decoded length. Consequently rep tokens have no distance caps — any `RD` length `≥ 2` is encodable at any rep distance, unlike fresh matches (§Admissibility under Length encoding).

### Encoder heuristics (method-dependent, wire-compatible)

The wire format is identical for `m1..m5`; encoders differ only in effort:

| Method | `MaxChain` | `NiceLen` | `Lazy` | Notes |
|--------|-----------|-----------|--------|-------|
| `1` | `4` | `256` | `0` | Fast, shallow hash chain. |
| `2` | `8` | `512` | `0` | |
| `3` | `32` | `1024` | `1` | Lazy at `len<NiceLen` and next position better by `>1`. |
| `4` | `128` | `2048` | `1` | |
| `5` | `512` | `4096` | `1` | Deep, exhaustive. |

These values are reference-encoder heuristics, **not format**: any
`MaxChain`/`NiceLen`/`Lazy` combination produces wire-legal streams for
every method. OpenRAR's shipped table has been tuned against that
freedom (v1.31 M3 sweep: `m4` depth `64`, `m5` depth `128`, `m1`–`m3` at
the reference values; rationale and measurements in
`docs/v1.31-implementation-plan.md` M3) — the authoritative shipped
values live in `Compressor50::init_match_params()`.

Additional encoder rule (integrity-preserving, not wire-visible): `FailCount` heuristic — after `0x100` consecutive positions where the finder yields no admissible match, skip `3/4` of subsequent positions (`FailCount>0x100 → skip 3/4`, `>0x400 → 7/8`, `>0x800 → 15/16`, `>0x1000 → 31/32`). Reset `FailCount` when a match `len>=8` is found. The admission floor is 3 at every method since v1.33.1: the v1.33 experiment admitting length-2 matches at m1–m3 measured neutral on re-gate and suppressed table reuse at content boundaries, so the wire-legal slot-0 class is not emitted. This does not affect decodability; it trades ~0.0002 ratio for 2–3× speed.

### Encoder contract: repeat-last-length (slot 257) emission

Slot `257` re-emits exactly `(OldDist[0], LastLength)` at the cost of one
Huffman symbol — no extra bits. It is the format's mechanism for
collapsing long runs (a fresh match followed by 257 continuations
expresses an arbitrarily long logical match; reference encoders use it
this way — 15,871 × 257 after 512 fresh matches in WinRAR 7.20's m1
encoding of 64 MiB of zeros). An encoder that emits `257` must mirror
the decoder's state machine exactly:

1. **Byte verification:** the decoder copies unconditionally; the
   encoder emits `257` only when the bytes at `OldDist[0]` are verified
   by comparison to match the current position for the full
   `LastLength`. Shadow-state equality alone is never sufficient.
2. **Coverage is exactly `LastLength`:** there is no "257 with extra
   length"; a longer repetition re-decides at the next position.
3. **Distance thread:** `257` reads `OldDist[0]` and does NOT rotate
   `OldDist`; continuations of `OldDist[1..3]` use the rep-token path.
4. **`LastLength` lifecycle:** set on fresh matches INCLUDING the
   distance increment; set on rep matches WITHOUT it; unchanged by
   literals, filters, and `257` itself; carried across solid members;
   reset per non-solid file (a `257` before any match is illegal — the
   decoder fails the stream on the unset `OldDist[0]` sentinel).
5. **Region bounds:** the copied span must respect the same limits as
   any match — distance within the written prefix/window, and (for
   filter-chunked encoders) the copied length must not cross a filter
   region end.

---

## Block Framing and Flush

* Tokens are appended until `tokens≥32768` or `inputSinceBlock≥0x80000` (512 KiB), then the block is closed: build the tables (`LD/DD/LDD/RD` + `BD`), emit the table description (BC lengths + `BD` Huffman + `LD/DD/LDD/RD` lengths via `BD`), then emit the Huffman-coded tokens with their extra bits. Whether the writer flushes early is invisible on the wire — the decoder only sees block boundaries via `block_size`/`block_bit_size`.

* `block_bit_size` is `TotalBits - (block_size-1)*8`, clamped `1..8`. The last byte of the payload contributes only `block_bit_size` MSB bits.

* After each block, if `LastBlock` (`0x40`) is set, the file ends; otherwise the next byte is the next block header (byte-aligned).

---

## Checksums

The compressed stream itself is not checksummed per block beyond the block header `checksum` (`0x5A ^ Flags ^ block_size ^ (block_size>>8) ^ (block_size>>16)`). End-to-end integrity is the file header `Data CRC32` / `FHEXTRA_HASH` BLAKE2sp over the unpacked bytes, not over the stream.

---

## Clean-Room Checklist

* Implement absolute `Table[pos]=num` (not delta) in table decode.
* Reject `pos==0` with `16/17`.
* Handle `BC` escape `15` correctly on both encode and decode.
* Support `TABLE_SIZE=430` (RAR5) and `TABLE_SIZEX=446` (RAR7) based on `ExtraDist` (dict `>4 GiB`).
* Honor `FCI_SOLID` persistence and `LastLength`/`OldDist`.
* Implement distance `dist_bits` split (low-distance table (`LDD`) for low 4 bits when `dist_bits>=4`).
* Match admissibility: `L ≥ 2 + inc(D)` — filter unrepresentable pairs, never clamp (§Admissibility under Length encoding).
* Tables: the encoder sets `0x80` and writes a description on **every** block; it never emits flag-clear (§Table lifecycle). Flag-clear blocks keep the tables in force and consume no description bits; never decode against empty tables. Do not reintroduce reuse — see §Reopening table reuse.
* Zero bit-length = symbol absent (infinite encoder cost; corrupt stream if decoded).
* Every non-empty encoder Huffman table (`BD`, `LD`, `DD`, `LDD`, `RD`) must have Kraft sum `= 1` (pair single-symbol tables with a dummy length-`1` sibling); decoder continues to accept incomplete tables for foreign archives.
* low-distance table (`LDD`) only when `distance slot ≥ 10` (`dist_bits ≥ 4`, `distance ≥ 33`); DD slots 0–3 are the fixed distances 1–4, not rep slots.
* Encoder must respect `MaxDist` and `AvailableAt` bounds.
