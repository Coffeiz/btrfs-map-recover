// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{Context, Result};
use std::fs::create_dir_all;
use std::path::Path;
use std::time::Duration;

/// Wall-clock time spent actually reading from / writing to storage, kept
/// separate from `IoScheduleStats` because it is not meaningful to
/// serialize a raw `Duration` and because it is purely a timing side-channel
/// -- it never influences scheduling decisions, only the reported
/// throughput numbers.
#[derive(Debug, Default)]
pub(crate) struct RunTimers {
    pub(crate) read: Duration,
    pub(crate) write: Duration,
}

/// Low-invasion phase timing inside the read path: never restructures a
/// function, only brackets specific existing operations with
/// `Instant::now()`/`.elapsed()` and accumulates into one thread-local
/// counter set (this whole codebase is single-threaded again after the
/// pipelined-execution experiment was reverted, so a thread-local avoids
/// threading a new parameter through every call site). Purely
/// observational -- read separately into a report only when
/// `--phase-timing-report` is given; never influences any recovery
/// decision.
#[derive(Debug, Default, Clone, Copy, serde::Serialize)]
pub(crate) struct PhaseTimers {
    /// Time inside `read_exact_at` (the actual `pread`-equivalent syscall).
    pub(crate) pread_seconds: f64,
    /// Time inside `sha256_bytes` (the `content_sha256` computed for every
    /// readable candidate, unconditionally -- not just under
    /// `--verify-copies`).
    pub(crate) checksum_seconds: f64,
    /// Time inside the actual zlib/zstd decode call.
    pub(crate) decompress_seconds: f64,
    /// `read_mapped_segment`'s own overhead (candidate bookkeeping,
    /// `DataCandidateAttempt`/`SelectedDataSegment` construction, mismatch
    /// detection) -- computed as that function's own wall time minus
    /// whatever of pread/checksum/allocation/buffer_copy happened inside
    /// it, so it is never double-counted with those.
    pub(crate) candidate_attempts_seconds: f64,
    /// Time in buffer-duplication points: `RangeVariant` construction
    /// (clones every readable candidate's bytes again), the segment ->
    /// extent `extend_from_slice` concatenation, and the final decoded/
    /// inline slice `.to_vec()` copies.
    pub(crate) buffer_copy_seconds: f64,
    /// Time in `vec![0; n]` / `Vec::with_capacity(n)` allocation calls.
    pub(crate) allocation_seconds: f64,
    /// Time in the per-extent retry loop that runs after a merged read is
    /// rejected (oversized or failed) and falls back to reading each of
    /// its member extents individually.
    pub(crate) fallback_seconds: f64,
}

impl PhaseTimers {
    fn sum_seconds(&self) -> f64 {
        self.pread_seconds + self.checksum_seconds + self.decompress_seconds + self.candidate_attempts_seconds + self.buffer_copy_seconds + self.allocation_seconds + self.fallback_seconds
    }
}

thread_local! {
    static PHASE_TIMERS: std::cell::RefCell<PhaseTimers> = std::cell::RefCell::new(PhaseTimers::default());
}

pub(crate) fn phase_reset() {
    PHASE_TIMERS.with(|t| *t.borrow_mut() = PhaseTimers::default());
}

pub(crate) fn phase_snapshot() -> PhaseTimers {
    PHASE_TIMERS.with(|t| *t.borrow())
}

pub(crate) fn phase_add_pread(d: Duration) {
    PHASE_TIMERS.with(|t| t.borrow_mut().pread_seconds += d.as_secs_f64());
}

pub(crate) fn phase_add_checksum(d: Duration) {
    PHASE_TIMERS.with(|t| t.borrow_mut().checksum_seconds += d.as_secs_f64());
}

pub(crate) fn phase_add_decompress(d: Duration) {
    PHASE_TIMERS.with(|t| t.borrow_mut().decompress_seconds += d.as_secs_f64());
}

pub(crate) fn phase_add_candidate_attempts(d: Duration) {
    PHASE_TIMERS.with(|t| t.borrow_mut().candidate_attempts_seconds += d.as_secs_f64());
}

pub(crate) fn phase_add_buffer_copy(d: Duration) {
    PHASE_TIMERS.with(|t| t.borrow_mut().buffer_copy_seconds += d.as_secs_f64());
}

pub(crate) fn phase_add_allocation(d: Duration) {
    PHASE_TIMERS.with(|t| t.borrow_mut().allocation_seconds += d.as_secs_f64());
}

pub(crate) fn phase_add_fallback(d: Duration) {
    PHASE_TIMERS.with(|t| t.borrow_mut().fallback_seconds += d.as_secs_f64());
}

#[derive(Debug, Clone, serde::Serialize)]
struct PhaseTimingReport {
    total_seconds: f64,
    accounted_seconds: f64,
    pread_seconds: f64,
    pread_pct: f64,
    checksum_seconds: f64,
    checksum_pct: f64,
    decompress_seconds: f64,
    decompress_pct: f64,
    candidate_attempts_seconds: f64,
    candidate_attempts_pct: f64,
    buffer_copy_seconds: f64,
    buffer_copy_pct: f64,
    allocation_seconds: f64,
    allocation_pct: f64,
    fallback_seconds: f64,
    fallback_pct: f64,
}

pub(crate) fn write_phase_timing_report(path: &Path, total_seconds: f64) -> Result<()> {
    let timers = phase_snapshot();
    let accounted = timers.sum_seconds();
    let pct = |v: f64| if accounted > 0.0 { v / accounted * 100.0 } else { 0.0 };
    let report = PhaseTimingReport {
        total_seconds,
        accounted_seconds: accounted,
        pread_seconds: timers.pread_seconds,
        pread_pct: pct(timers.pread_seconds),
        checksum_seconds: timers.checksum_seconds,
        checksum_pct: pct(timers.checksum_seconds),
        decompress_seconds: timers.decompress_seconds,
        decompress_pct: pct(timers.decompress_seconds),
        candidate_attempts_seconds: timers.candidate_attempts_seconds,
        candidate_attempts_pct: pct(timers.candidate_attempts_seconds),
        buffer_copy_seconds: timers.buffer_copy_seconds,
        buffer_copy_pct: pct(timers.buffer_copy_seconds),
        allocation_seconds: timers.allocation_seconds,
        allocation_pct: pct(timers.allocation_seconds),
        fallback_seconds: timers.fallback_seconds,
        fallback_pct: pct(timers.fallback_seconds),
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_dir_all(parent)?;
        }
    }
    std::fs::write(path, serde_json::to_string_pretty(&report)?)
        .with_context(|| format!("failed to write phase timing report to {}", path.display()))?;
    Ok(())
}
