// SPDX-License-Identifier: GPL-3.0-or-later

//! Cross-file physical read planning.
//!
//! This module only decides *how many* physical reads the exporter issues
//! and *in what order/grouping* -- it never touches fs-map, chunk-map,
//! extent validation, inode parsing, or checksum logic, and it has no
//! knowledge of files, inodes, or the database at all. Callers hand it an
//! opaque `id` per pending read plus its physical address (if any) and
//! length; it hands back an execution order where physically-contiguous
//! reads are merged into one, and everything else is scheduled individually
//! in physical-address order. Every input `id` appears in the output
//! exactly once, so this cannot change *what* gets read -- only how the
//! reads are grouped and sequenced.

/// One pending physical read, described just enough for scheduling.
#[derive(Debug, Clone, Copy)]
pub struct PlanInput {
    /// Caller-defined opaque identifier (e.g. an index into the caller's own
    /// list of pending reads). Not interpreted by this module.
    pub id: usize,
    /// The physical address this read would start at, if it has one and is
    /// eligible for merging (a plain, uncompressed, on-disk regular extent).
    /// `None` covers everything else -- inline data, prealloc, sparse holes,
    /// compressed extents -- which the caller must always read individually
    /// with its own logic; this module just orders them after everything
    /// with a real address.
    pub physical_addr: Option<u64>,
    pub read_len: u64,
}

/// One group of the resulting execution plan.
#[derive(Debug, Clone)]
pub enum PlannedGroup {
    /// Read this one input on its own.
    Single(usize),
    /// Issue a single read spanning `[start, start + length)` and covering
    /// every listed member; `(id, offset_within_merged_buffer)` tells the
    /// caller where in the merged buffer each member's bytes start.
    Merged {
        start: u64,
        length: u64,
        members: Vec<(usize, u64)>,
    },
}

/// Order `inputs` by physical address (a scan/elevator ordering that
/// minimizes total seek distance on a single spinning head) and merge
/// physically-contiguous entries into one group each. Entries without a
/// physical address (inline/compressed/prealloc/sparse) are scheduled last,
/// each as its own `Single` group, in their original relative order --
/// reordering them has no I/O benefit since the caller doesn't read them via
/// a physical address at all.
///
/// This function is pure: it does no I/O and holds no state, so it can be
/// tested and reasoned about entirely apart from the exporter, the
/// database, or any real device.
pub fn plan_reads(inputs: &[PlanInput]) -> Vec<PlannedGroup> {
    let mut ordered: Vec<&PlanInput> = inputs.iter().collect();
    // Stable sort: ties (including all the `None`s) keep their relative
    // input order.
    ordered.sort_by_key(|input| (input.physical_addr.is_none(), input.physical_addr));

    let mut groups = Vec::new();
    let mut index = 0;
    while index < ordered.len() {
        let input = ordered[index];
        let Some(start) = input.physical_addr else {
            groups.push(PlannedGroup::Single(input.id));
            index += 1;
            continue;
        };

        let mut members = vec![(input.id, 0_u64)];
        let mut cursor = start + input.read_len;
        let mut next = index + 1;
        while next < ordered.len() {
            let candidate = ordered[next];
            match candidate.physical_addr {
                Some(addr) if addr == cursor => {
                    members.push((candidate.id, cursor - start));
                    cursor += candidate.read_len;
                    next += 1;
                }
                _ => break,
            }
        }

        if members.len() == 1 {
            groups.push(PlannedGroup::Single(input.id));
        } else {
            groups.push(PlannedGroup::Merged {
                start,
                length: cursor - start,
                members,
            });
        }
        index = next;
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids_in_order(groups: &[PlannedGroup]) -> Vec<usize> {
        let mut ids = Vec::new();
        for group in groups {
            match group {
                PlannedGroup::Single(id) => ids.push(*id),
                PlannedGroup::Merged { members, .. } => {
                    ids.extend(members.iter().map(|(id, _)| *id))
                }
            }
        }
        ids
    }

    #[test]
    fn every_input_id_appears_exactly_once() {
        let inputs = vec![
            PlanInput { id: 10, physical_addr: Some(500), read_len: 10 },
            PlanInput { id: 11, physical_addr: Some(100), read_len: 10 },
            PlanInput { id: 12, physical_addr: None, read_len: 4 },
            PlanInput { id: 13, physical_addr: Some(110), read_len: 10 },
        ];
        let plan = plan_reads(&inputs);
        let mut ids = ids_in_order(&plan);
        ids.sort();
        assert_eq!(ids, vec![10, 11, 12, 13]);
    }

    #[test]
    fn contiguous_cross_file_extents_merge_into_one_read() {
        // Simulates file A's extent ending exactly where file B's begins.
        let inputs = vec![
            PlanInput { id: 0 /* file A extent */, physical_addr: Some(100_000_000), read_len: 100_000_000 },
            PlanInput { id: 1 /* file B extent */, physical_addr: Some(200_000_000), read_len: 100_000_000 },
        ];
        let plan = plan_reads(&inputs);
        assert_eq!(plan.len(), 1);
        match &plan[0] {
            PlannedGroup::Merged { start, length, members } => {
                assert_eq!(*start, 100_000_000);
                assert_eq!(*length, 200_000_000);
                assert_eq!(members, &vec![(0, 0), (1, 100_000_000)]);
            }
            other => panic!("expected a merged group, got {other:?}"),
        }
    }

    #[test]
    fn noncontiguous_extents_are_not_merged() {
        let inputs = vec![
            PlanInput { id: 0, physical_addr: Some(100), read_len: 10 },
            PlanInput { id: 1, physical_addr: Some(1_000_000), read_len: 10 },
        ];
        let plan = plan_reads(&inputs);
        assert_eq!(plan.len(), 2);
        assert!(plan.iter().all(|group| matches!(group, PlannedGroup::Single(_))));
    }

    #[test]
    fn three_contiguous_extents_merge_into_a_single_read() {
        let inputs = vec![
            PlanInput { id: 5, physical_addr: Some(100_000_000), read_len: 10_000_000 }, // 100-110MB
            PlanInput { id: 6, physical_addr: Some(110_000_000), read_len: 10_000_000 }, // 110-120MB
            PlanInput { id: 7, physical_addr: Some(120_000_000), read_len: 10_000_000 }, // 120-130MB
        ];
        let plan = plan_reads(&inputs);
        assert_eq!(plan.len(), 1);
        match &plan[0] {
            PlannedGroup::Merged { start, length, members } => {
                assert_eq!(*start, 100_000_000);
                assert_eq!(*length, 30_000_000);
                assert_eq!(members, &vec![(5, 0), (6, 10_000_000), (7, 20_000_000)]);
            }
            other => panic!("expected a merged group, got {other:?}"),
        }
    }

    #[test]
    fn entries_without_a_physical_address_are_scheduled_individually_and_last() {
        let inputs = vec![
            PlanInput { id: 0, physical_addr: None, read_len: 4 }, // e.g. inline
            PlanInput { id: 1, physical_addr: Some(100), read_len: 10 },
            PlanInput { id: 2, physical_addr: Some(110), read_len: 10 },
            PlanInput { id: 3, physical_addr: None, read_len: 4 }, // e.g. compressed
        ];
        let plan = plan_reads(&inputs);
        // The two addressed entries merge into one group; the two
        // address-less ones each stay their own Single group.
        assert_eq!(plan.len(), 3);
        let merged = plan
            .iter()
            .filter(|g| matches!(g, PlannedGroup::Merged { .. }))
            .count();
        assert_eq!(merged, 1);
        let singles = ids_in_order(
            &plan
                .iter()
                .filter(|g| matches!(g, PlannedGroup::Single(_)))
                .cloned()
                .collect::<Vec<_>>(),
        );
        assert_eq!(singles, vec![0, 3]);
    }

    #[test]
    fn out_of_order_input_is_still_grouped_correctly() {
        // Deliberately shuffled input order; only physical_addr should
        // determine grouping, not input order.
        let inputs = vec![
            PlanInput { id: 2, physical_addr: Some(220), read_len: 10 },
            PlanInput { id: 0, physical_addr: Some(200), read_len: 10 },
            PlanInput { id: 1, physical_addr: Some(210), read_len: 10 },
        ];
        let plan = plan_reads(&inputs);
        assert_eq!(plan.len(), 1);
        match &plan[0] {
            PlannedGroup::Merged { start, members, .. } => {
                assert_eq!(*start, 200);
                assert_eq!(members, &vec![(0, 0), (1, 10), (2, 20)]);
            }
            other => panic!("expected a merged group, got {other:?}"),
        }
    }
}
