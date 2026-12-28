//! Fixed cases, each a named scenario run on its own and judged like any
//! random run, then checked for what makes it the scenario it is.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use senta_protocol::telemetry::{
    LastStored, OpenStream, ReceiverConnection, ReceiverOutput, ReceiverStream, RecordBatch,
    TelemetryMessage,
};
use senta_protocol::telemetry_codes::{DropReason, TelemetryError};
use uuid::Uuid;

use crate::fixture::{
    E1, E2, ENDPOINT,
    Kind::{Net, Proc1, Proc2},
    Kinds,
    Kinds::{All, NoNet, OnlyNet, Proc1Only},
    List, Mark,
    Size::{Huge, Normal},
    expected_hash, make_record, wire,
};
use crate::harness::World;
use crate::ingress::TestStore;
use crate::judge;
use crate::ops::{
    Entry,
    Op::{
        Advance, Collect, Connect, Disconnect, EntryClear, EntryRestore, EntrySnapshot, Exchange,
        FailEntryWrite, Hello, LoseReply, LoseState, Prune, Rollback, Session, SetEntries,
        Snapshot, Tick, ToEndpoint, ToEntry,
    },
    Setup, Step,
};
use crate::trace::{CommitItem, Ev, Item, LinkId, Recovery, Reset, Trace};

pub fn world(setup: Setup) -> World {
    World::new(setup)
}

fn run(world: &mut World, ops: &[crate::ops::Op]) {
    for op in ops {
        world.run(*op);
    }
}

/// Drains, judges, and returns the trace of a run that must pass.
pub fn finish(world: World, kinds: Kinds) -> Trace {
    let trace = world.finish(kinds);
    if let Err(failures) = judge::judge(&trace) {
        panic!("{failures}");
    }
    trace
}

pub fn recoveries(trace: &Trace, reset: Option<Reset>) -> Vec<(usize, &Recovery)> {
    trace
        .recoveries
        .iter()
        .enumerate()
        .filter(|(_, r)| r.reset == reset)
        .collect()
}

fn lost_recovery(trace: &Trace) -> (usize, &Recovery) {
    let found: Vec<_> = trace
        .recoveries
        .iter()
        .enumerate()
        .filter(|(_, r)| matches!(r.reset, Some(Reset::Lost { .. })))
        .collect();
    assert_eq!(found.len(), 1, "one A < K transition: {found:?}");
    found[0]
}

/// The messages the endpoint sent after event `ev`, with their links.
pub fn sent_after(trace: &Trace, ev: usize) -> Vec<(LinkId, TelemetryMessage)> {
    trace.events[ev..]
        .iter()
        .filter_map(|e| match e {
            Ev::Emit { link, msg, .. } => Some((*link, msg.clone())),
            _ => None,
        })
        .collect()
}

fn record_commits(trace: &Trace, mark: Mark) -> Vec<(Uuid, usize, Uuid, u64)> {
    trace
        .commits
        .iter()
        .filter_map(|c| match &c.item {
            CommitItem::Record {
                mark: Some(m),
                key,
                seq,
                ..
            } if *m == mark => Some((c.entry, c.ev, key.stream, *seq)),
            _ => None,
        })
        .collect()
}

fn lor_commits(trace: &Trace) -> Vec<(u64, u64)> {
    trace
        .commits
        .iter()
        .filter_map(|c| match &c.item {
            CommitItem::Lor { range, .. } => Some((range.from, range.to)),
            _ => None,
        })
        .collect()
}

fn marks(list: &[Item]) -> Vec<Option<Mark>> {
    list.iter()
        .map(|item| match item {
            Item::Record { mark, .. } => Some(*mark),
            Item::Dropped { .. } => None,
        })
        .collect()
}

fn kinds_sent(messages: &[(LinkId, TelemetryMessage)]) -> Vec<&'static str> {
    messages.iter().map(|(_, m)| m.t()).collect()
}

/// A connection to the target, its `hello_ack` with `kinds`, and the
/// endpoint's `open_stream` delivered and answered: the reconnection
/// judgment has run when this returns, nothing else delivered.
fn reconnect(world: &mut World, kinds: Kinds) {
    run(world, &[Connect, Hello(kinds), ToEntry(1), ToEndpoint(1)]);
}

const SHORT: Setup = Setup {
    collect_limit: 64,
    queue_limit: 1 << 20,
    retention_hours: 2,
    list: List::E123,
};

/// The minimized counterexample: the endpoint rolls back to a state
/// holding record 2 unacknowledged, a retry fails, then the entry restores
/// a snapshot that already holds it. The drain resumes at A = 2, without
/// committing record 2 again.
pub fn rollback_then_entry_restore() -> World {
    let mut w = world(Setup {
        collect_limit: 1,
        queue_limit: 1_500,
        retention_hours: 2,
        list: List::E1,
    });
    run(
        &mut w,
        &[
            Collect(Proc1, Normal),
            Session(All),
            Collect(Proc1, Normal),
            Snapshot,
            EntrySnapshot(Entry::E1),
            Session(All),
            EntrySnapshot(Entry::E1),
            FailEntryWrite(Entry::E1),
            EntryRestore(Entry::E1, 6),
            Tick,
            Rollback(0),
            Session(All),
            EntryRestore(Entry::E1, 103),
            Collect(Proc1, Normal),
        ],
    );
    w
}

#[test]
fn a_rollback_then_entry_restore_keeps_a_record_acknowledged_on_resume() {
    let trace = finish(rollback_then_entry_restore(), All);
    let commits = record_commits(&trace, 2);
    assert_eq!(commits.len(), 1);
    let (id, recovery) = trace
        .recoveries
        .iter()
        .enumerate()
        .rfind(|(_, r)| r.targets.contains(&2))
        .unwrap();
    assert!(trace.final_state.lineage.contains(&id));
    assert!(commits[0].1 < recovery.ev);
    let restored = trace
        .events
        .iter()
        .enumerate()
        .find(|(ev, event)| {
            *ev > recovery.ev
                && matches!(event, Ev::EntryRestored { entry, records }
                    if *entry == E1 && records.contains(&2))
        })
        .unwrap()
        .0;
    assert!(trace.recoveries.iter().any(|r| {
        r.ev > restored && r.reset.is_none() && r.stream == recovery.stream && r.start >= 3
    }));
}

#[test]
fn a_lost_ack_then_an_expired_body_acknowledged_at_step_6_is_lost_on_reset() {
    let mut w = world(SHORT);
    run(&mut w, &[Session(All), EntrySnapshot(Entry::E1)]);
    w.collect(Proc1, Normal);
    w.collect(Proc1, Normal);
    run(
        &mut w,
        &[
            Tick,
            ToEntry(5),
            LoseReply,
            LoseReply,
            Advance(Step::Retention),
            Tick,
        ],
    );
    run(&mut w, &[Disconnect, Session(All)]);
    // Step 6 acknowledged 1 and 2 without a copy of either.
    run(&mut w, &[EntryRestore(Entry::E1, 0), Session(All)]);
    let trace = finish(w, All);
    let (_, r) = lost_recovery(&trace);
    assert_eq!(r.reset, Some(Reset::Lost { a: 0 }));
    assert_eq!(r.notices.as_ref().unwrap().lost, [(1, 2)]);
    assert!(r.targets.is_empty());
    assert_eq!(lor_commits(&trace), [(1, 2)]);
}

/// Shared by mutation tests: an `A < K` transition with no copy left of
/// 1 to 3.
pub fn a_below_k_with_no_copy() -> World {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), EntrySnapshot(Entry::E1)]);
    for _ in 0..3 {
        w.collect(Proc1, Normal);
    }
    run(&mut w, &[Exchange, Advance(Step::Day), Tick]);
    run(&mut w, &[EntryRestore(Entry::E1, 0), Session(All)]);
    w
}

#[test]
fn a_below_k_with_no_copy_reports_every_number() {
    let trace = finish(a_below_k_with_no_copy(), All);
    let (_, r) = lost_recovery(&trace);
    assert_eq!(r.notices.as_ref().unwrap().lost, [(1, 3)]);
    assert!(r.list.is_empty());
}

#[test]
fn a_below_k_with_some_copies_resends_them_and_reports_the_rest() {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), EntrySnapshot(Entry::E1)]);
    w.collect(Proc1, Normal);
    w.collect(Proc1, Normal);
    w.run(Exchange);
    w.advance(SignedDuration::from_hours(12));
    let r3 = w.collect(Proc1, Normal);
    let r4 = w.collect(Proc1, Normal);
    w.run(Exchange);
    w.advance(SignedDuration::from_hours(13));
    run(&mut w, &[Tick, EntryRestore(Entry::E1, 0), Session(All)]);
    let trace = finish(w, All);
    let (_, r) = lost_recovery(&trace);
    assert_eq!(r.notices.as_ref().unwrap().lost, [(1, 2)]);
    assert_eq!(marks(&r.list), [Some(r3), Some(r4)]);
}

#[test]
fn a_below_k_leaves_an_announced_loss_out() {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), EntrySnapshot(Entry::E1)]);
    w.collect(Proc1, Normal);
    w.collect(Proc1, Huge);
    w.collect(Proc1, Normal);
    run(&mut w, &[Exchange, Advance(Step::Day), Tick]);
    run(&mut w, &[EntryRestore(Entry::E1, 0), Session(All)]);
    let trace = finish(w, All);
    let (_, r) = lost_recovery(&trace);
    assert_eq!(r.notices.as_ref().unwrap().lost, [(1, 1), (3, 3)]);
}

/// Shared by a mutation test: a resumption of the same stream whose
/// `(A, M]` holds a dropped number between records.
pub fn same_stream_with_dropped_and_records() -> (World, Mark) {
    let mut w = world(Setup::default());
    w.run(Session(All));
    w.collect(Proc1, Normal);
    w.collect(Proc1, Huge);
    let r3 = w.collect(Proc1, Normal);
    run(&mut w, &[ToEntry(1), Disconnect, Session(All)]);
    (w, r3)
}

#[test]
fn a_resumed_stream_resends_dropped_numbers_and_records_in_place() {
    let (w, r3) = same_stream_with_dropped_and_records();
    let trace = finish(w, All);
    let resumed: Vec<_> = recoveries(&trace, None)
        .into_iter()
        .filter(|(_, r)| r.start == 2)
        .collect();
    assert_eq!(resumed.len(), 1);
    let r = resumed[0].1;
    assert_eq!(
        r.list.first(),
        Some(&Item::Dropped {
            reason: DropReason::TooLarge,
            assign: match r.list[0] {
                Item::Dropped { assign, .. } | Item::Record { assign, .. } => assign,
            },
        })
    );
    assert_eq!(marks(&r.list), [None, Some(r3)]);
}

#[test]
fn narrower_kinds_close_the_old_stream_and_its_late_data_is_closed() {
    let mut w = world(Setup::default());
    w.run(Session(All));
    let n1 = w.collect(Net, Normal);
    w.collect(Proc1, Normal);
    w.collect(Proc1, Normal);
    let late = w
        .trace
        .events
        .iter()
        .find_map(|ev| match ev {
            Ev::Emit {
                msg: TelemetryMessage::RecordBatch(batch),
                ..
            } => Some(batch.clone()),
            _ => None,
        })
        .unwrap();
    run(&mut w, &[Disconnect, Session(NoNet)]);
    let answer = w.poke(TelemetryMessage::RecordBatch(late.clone()));
    let trace = finish(w, All);
    let same = recoveries(&trace, Some(Reset::Same));
    assert_eq!(same.len(), 1);
    let r = same[0].1;
    assert!(r.notices.as_ref().unwrap().lost.is_empty());
    assert_eq!(r.returned, [n1]);
    let after = sent_after(&trace, r.ev);
    assert_eq!(kinds_sent(&after[..2]), ["close_stream", "open_stream"]);
    assert_eq!(
        answer,
        ReceiverOutput::Reply(vec![TelemetryMessage::ErrorMessage(
            senta_protocol::telemetry::ErrorMessage {
                stream: Some(late.stream()),
                error: TelemetryError::Closed,
            }
        )])
    );
}

#[test]
fn a_below_k_with_narrower_kinds_returns_copies_committed_once_widened() {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), EntrySnapshot(Entry::E1)]);
    let p1 = w.collect(Proc1, Normal);
    let n2 = w.collect(Net, Normal);
    let p3 = w.collect(Proc1, Normal);
    run(
        &mut w,
        &[Exchange, EntryRestore(Entry::E1, 0), Session(NoNet)],
    );
    run(&mut w, &[Session(All)]);
    let trace = finish(w, All);
    let (_, r) = lost_recovery(&trace);
    assert!(r.notices.as_ref().unwrap().lost.is_empty());
    assert!(r.notices.as_ref().unwrap().close);
    assert_eq!(marks(&r.list), [Some(p1), Some(p3)]);
    assert_eq!(r.returned, [n2]);
    assert!(
        record_commits(&trace, n2)
            .iter()
            .any(|(entry, ev, _, _)| *entry == E1 && *ev > r.ev)
    );
}

/// Shared by a mutation test: an `A < K` transition whose copy goes back
/// to a full collection buffer, which deletes it with an older waiting
/// record.
pub fn copy_deleted_by_a_full_buffer_with_a_waiting_record() -> World {
    let mut w = world(Setup {
        collect_limit: 2,
        ..Setup::default()
    });
    run(&mut w, &[Session(NoNet), EntrySnapshot(Entry::E1)]);
    w.collect(Net, Normal);
    w.collect(Proc2, Normal);
    w.collect(Proc2, Normal);
    w.collect(Net, Normal);
    run(
        &mut w,
        &[Exchange, EntryRestore(Entry::E1, 0), Session(Proc1Only)],
    );
    w
}

#[test]
fn a_copy_deleted_by_a_full_buffer_with_a_waiting_record_is_lost_on_reset() {
    let w = copy_deleted_by_a_full_buffer_with_a_waiting_record();
    let trace = finish(w, Proc1Only);
    let (_, r) = lost_recovery(&trace);
    // Copy 1 went, copy 2 stayed; the waiting record older than both was
    // deleted with it and counted as unsupported.
    assert_eq!(r.notices.as_ref().unwrap().lost, [(1, 1)]);
    assert_eq!((r.unsupported_expected, r.unsupported_observed), (1, 1));
    assert_eq!(lor_commits(&trace), [(1, 1)]);
}

#[test]
fn a_copy_deleted_by_a_full_buffer_alone_is_lost_on_reset_and_not_unsupported() {
    let mut w = world(Setup {
        collect_limit: 1,
        ..Setup::default()
    });
    run(&mut w, &[Session(NoNet), EntrySnapshot(Entry::E1)]);
    w.collect(Proc2, Normal);
    w.collect(Net, Normal);
    run(
        &mut w,
        &[Exchange, EntryRestore(Entry::E1, 0), Session(Proc1Only)],
    );
    let trace = finish(w, Proc1Only);
    let (_, r) = lost_recovery(&trace);
    assert_eq!(r.notices.as_ref().unwrap().lost, [(1, 1)]);
    assert_eq!((r.unsupported_expected, r.unsupported_observed), (0, 0));
}

/// The copies overflow the smaller limit as they are renumbered, at step
/// 1: at an `A < K` transition the move of step 2 never has anything to
/// move (see `World::restart_with_queue_limit`), so the case of step 2 is
/// the entry change below.
#[test]
fn a_renumbered_copy_dropped_by_the_queue_limit_is_reported_by_the_new_stream_only() {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), EntrySnapshot(Entry::E1)]);
    let r1 = w.collect(Proc1, Normal);
    let r2 = w.collect(Proc1, Normal);
    let r3 = w.collect(Proc1, Normal);
    run(&mut w, &[Exchange, Disconnect]);
    let len = u64::try_from(w.sent_bytes(r1).len()).unwrap();
    w.restart_with_queue_limit(2 * len);
    run(&mut w, &[EntryRestore(Entry::E1, 0), Session(All)]);
    let trace = finish(w, All);
    let (_, r) = lost_recovery(&trace);
    assert!(r.notices.as_ref().unwrap().lost.is_empty());
    assert_eq!(marks(&r.list), [None, Some(r2), Some(r3)]);
    let reported = trace.commits.iter().any(|c| match &c.item {
        CommitItem::Dropped {
            reason, assigns, ..
        } => {
            *reason == DropReason::BufferOverflow
                && assigns.iter().any(|a| trace.assign_of(*a).mark == r1)
        }
        _ => false,
    });
    assert!(reported);
}

/// The move of step 2 pushes the queue past its limit, a configuration
/// fixed for the whole run, and deletes a record step 1 renumbered: a new
/// stream's lowest number goes first, as `BufferOverflow`.
#[test]
fn a_record_renumbered_then_pushed_out_by_the_move_of_step_2_is_dropped_by_the_new_stream() {
    // Marks are given out from 1, so the lengths are known up front.
    let len = |mark, kind, seq| {
        crate::fixture::Template::new(make_record(mark, kind, Normal)).len_at(seq)
    };
    let limit = len(1, Proc1, 1) + len(2, Proc1, 2) + len(3, Net, 3) - 1;
    let mut w = world(Setup {
        queue_limit: limit,
        ..Setup::default()
    });
    run(&mut w, &[Session(NoNet), Disconnect]);
    let r1 = w.collect(Proc1, Normal);
    let r2 = w.collect(Proc1, Normal);
    // Refused by E1, it waits in the collection buffer.
    let n3 = w.collect(Net, Normal);
    assert_eq!((r1, r2, n3), (1, 2, 3));
    run(&mut w, &[SetEntries(List::E2), Session(All)]);
    let trace = finish(w, All);
    let (_, r) = recoveries(&trace, Some(Reset::EntryChanged))[0];
    assert_eq!(r.entry, E2);
    assert_eq!(r.targets, [r1, r2].into());
    assert_eq!(marks(&r.list), [None, Some(r2), Some(n3)]);
    assert!(matches!(
        &r.list[0],
        Item::Dropped {
            reason: DropReason::BufferOverflow,
            ..
        }
    ));
    let reported = trace.commits.iter().any(|c| match &c.item {
        CommitItem::Dropped {
            key,
            reason,
            assigns,
            ..
        } => {
            key.stream == r.stream
                && *reason == DropReason::BufferOverflow
                && assigns.iter().any(|a| trace.assign_of(*a).mark == r1)
        }
        _ => false,
    });
    assert!(reported);
    assert!(record_commits(&trace, r1).is_empty());
}

/// Shared by a mutation test: a record the endpoint stored, then lost by
/// going back to a snapshot from before it was collected, and got back
/// from the records left over.
pub fn record_recovered_after_a_rollback() -> (World, Mark) {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), Snapshot]);
    let p = w.collect(Proc1, Normal);
    run(&mut w, &[Exchange, Rollback(0)]);
    w.recover_marks(&[p]);
    w.run(Session(All));
    (w, p)
}

#[test]
fn a_record_recovered_after_a_rollback_is_judged_again() {
    let (w, p) = record_recovered_after_a_rollback();
    let trace = finish(w, All);
    assert!(trace.final_state.known.contains(&p));
    assert!(!trace.final_state.erased.contains(&p));
    let fresh = recoveries(&trace, Some(Reset::Fresh));
    let (_, r) = fresh.last().unwrap();
    assert!(r.allowed);
    assert_eq!(marks(&r.list), [Some(p)]);
    let commits = record_commits(&trace, p);
    assert_eq!(commits.len(), 2);
    assert!(commits[1].1 > r.ev);
}

/// Shared by a mutation test: the endpoint goes back to a snapshot, its
/// first reconnection changes the entry, the new stream's `resume_info` is
/// lost, and a later connection resumes there with a record to send.
pub fn entry_changed_after_a_rollback_then_resumed() -> (World, Mark) {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), Snapshot, Rollback(0)]);
    run(
        &mut w,
        &[
            SetEntries(List::E2),
            Connect,
            Hello(All),
            ToEntry(1),
            LoseReply,
            Disconnect,
        ],
    );
    let r = w.collect(Proc1, Normal);
    w.run(Session(All));
    (w, r)
}

#[test]
fn only_the_first_reconnection_after_a_rollback_is_allowed_by_it() {
    let (w, r) = entry_changed_after_a_rollback_then_resumed();
    let trace = finish(w, All);
    let (_, changed) = recoveries(&trace, Some(Reset::EntryChanged))[0];
    assert!(changed.allowed);
    // The reconnection right after the entry change: no other came between.
    let resumed: Vec<_> = recoveries(&trace, None)
        .into_iter()
        .filter(|(_, x)| x.entry == E2)
        .collect();
    let (_, resumed) = resumed[0];
    assert_eq!(resumed.stream, changed.stream);
    assert!(resumed.targets.contains(&r));
    assert!(!resumed.allowed);
}

/// Shared by a mutation test: a record waits in the collection buffer of a
/// snapshot, is stored, and waits there again once the endpoint goes back
/// to that snapshot.
pub fn stored_record_waiting_again_after_a_rollback() -> (World, Mark) {
    let mut w = world(Setup::default());
    let p = w.collect(Proc1, Normal);
    run(&mut w, &[Snapshot, Session(All), Rollback(0), Session(All)]);
    (w, p)
}

#[test]
fn a_stored_record_a_rollback_puts_back_to_wait_is_stored_once_more() {
    let (w, p) = stored_record_waiting_again_after_a_rollback();
    let trace = finish(w, All);
    let fresh = recoveries(&trace, Some(Reset::Fresh));
    assert_eq!(fresh.len(), 2);
    let (_, again) = fresh[1];
    assert!(again.allowed);
    assert!(again.targets.is_empty());
    assert_eq!(again.waiting, [p].into());
    let commits = record_commits(&trace, p);
    assert_eq!(commits.len(), 2);
    assert!(commits[0].1 < again.ev && again.ev < commits[1].1);
}

/// A record stored at E2, unacknowledged again once the endpoint starts
/// from the records left over, sent back to the collection buffer by the
/// recovery at E1 that refuses its kind, then stored at E2 again after an
/// entry change whose targets it is not among.
#[test]
fn a_record_sent_back_at_one_entry_is_stored_again_at_another_after_an_entry_change() {
    let mut w = world(Setup {
        list: List::E21,
        ..Setup::default()
    });
    w.run(Session(NoNet));
    let p = w.collect(Proc2, Normal);
    w.run(Exchange);
    w.recover_marks(&[p]);
    run(
        &mut w,
        &[
            SetEntries(List::E1),
            Session(Kinds::NoProc2),
            SetEntries(List::E2),
            Session(All),
        ],
    );
    let trace = finish(w, All);
    let fresh = recoveries(&trace, Some(Reset::Fresh));
    let (_, back) = fresh.last().unwrap();
    assert_eq!(back.entry, E1);
    assert!(back.allowed);
    assert_eq!(back.returned, [p]);
    let (_, changed) = recoveries(&trace, Some(Reset::EntryChanged))[0];
    assert_eq!(changed.entry, E2);
    assert!(changed.allowed);
    assert!(!changed.targets.contains(&p));
    assert!(changed.waiting.contains(&p));
    let commits = record_commits(&trace, p);
    assert_eq!(commits.len(), 2);
    assert!(commits.iter().all(|c| c.0 == E2));
    assert!(commits[0].1 < changed.ev && changed.ev < commits[1].1);
}

/// Shared by a mutation test: a record stored and acknowledged at E1 is
/// lost there, the `A < K` transition that follows closes the old stream,
/// and the endpoint goes back to a snapshot that holds the record as
/// acknowledged on that stream. With `restore` the transition stores the
/// record again before the endpoint goes back; without, it does not. The
/// state gone back to reopens the old stream and gets `closed`.
pub fn closed_after_an_undone_transition(restore: bool) -> (World, Mark) {
    let mut w = world(Setup::default());
    w.run(Session(All));
    let p = w.collect(Proc1, Normal);
    run(
        &mut w,
        &[Exchange, Snapshot, Disconnect, EntryClear(Entry::E1)],
    );
    reconnect(&mut w, All);
    // `close_stream` and `open_stream` of the new stream; with `restore`,
    // the new stream's `resume_info` and the batch that carries the
    // record again too.
    w.run(ToEntry(2));
    if restore {
        run(&mut w, &[ToEndpoint(1), ToEntry(1)]);
    }
    run(&mut w, &[Rollback(0), Session(All)]);
    (w, p)
}

/// Checks the shape both runs of `closed_after_an_undone_transition` share:
/// the `A < K` transition that targeted the record was undone, and the
/// state gone back to got `closed` for the stream it closed, and resent
/// the record it held as acknowledged on the stream it opened then.
/// Returns the undone transition and the one on `closed`.
fn undone_then_closed(trace: &Trace, p: Mark) -> (&Recovery, &Recovery) {
    let (id, lost) = lost_recovery(trace);
    assert!(lost.targets.contains(&p));
    assert!(!trace.final_state.lineage.contains(&id));
    let closed = recoveries(trace, Some(Reset::Closed));
    assert_eq!(closed.len(), 1);
    let (closed_id, c) = closed[0];
    assert!(trace.final_state.lineage.contains(&closed_id));
    assert_eq!((c.entry, c.old_stream), (lost.entry, lost.old_stream));
    assert!(c.ev > lost.ev);
    assert!(c.targets.contains(&p));
    assert_eq!(marks(&c.list), [Some(p)]);
    (lost, c)
}

/// A record a transition the endpoint undid stored at E1 again is stored
/// once more by the stream the state gone back to opens on `closed` for
/// the stream that transition closed: not missing, and duplicated only
/// as a rollback allows.
#[test]
fn a_record_stored_again_by_a_transition_later_undone_is_not_missing() {
    let (w, p) = closed_after_an_undone_transition(true);
    let trace = w.finish(All);
    if let Err(failures) = judge::judge(&trace) {
        panic!("{failures}");
    }
    let (lost, closed) = undone_then_closed(&trace, p);
    // Stored first, again by the undone transition, and once more by the
    // stream opened on `closed`: a duplicate bounded by the copy's hold.
    let commits = record_commits(&trace, p);
    assert_eq!(commits.len(), 3);
    assert_eq!(commits[1].0, E1);
    assert!(lost.ev < commits[1].1 && commits[1].1 < closed.ev);
    assert_eq!((commits[2].0, commits[2].2), (E1, closed.stream));
    assert!(commits[2].1 > closed.ev);
}

/// A recovery that answered only the endpoint's own loss, undone, asks
/// nothing of the record: the entry still holds it on the stream the
/// state gone back to reopens. That stream was closed by the undone
/// recovery's, so the state gets `closed` and stores its acknowledged
/// copy again, the duplicate a rollback is allowed.
#[test]
fn an_undone_recovery_of_a_record_the_entry_still_holds_binds_nothing() {
    let mut w = world(Setup::default());
    w.run(Session(All));
    let p = w.collect(Net, Normal);
    run(&mut w, &[Exchange, Snapshot]);
    w.recover_marks(&[p]);
    // E1 refuses the record now: it goes back to wait, and is not stored
    // again before the endpoint goes back to the snapshot.
    run(&mut w, &[Session(NoNet), Rollback(0)]);
    let trace = w.finish(All);
    if let Err(failures) = judge::judge(&trace) {
        panic!("{failures}");
    }
    let fresh = recoveries(&trace, Some(Reset::Fresh));
    let (id, undone) = fresh.last().unwrap();
    assert!(undone.targets.contains(&p));
    assert!(!trace.final_state.lineage.contains(id));
    let closed = recoveries(&trace, Some(Reset::Closed));
    assert_eq!(closed.len(), 1);
    let (closed_id, c) = closed[0];
    assert!(trace.final_state.lineage.contains(&closed_id));
    assert!(c.targets.contains(&p));
    let commits = record_commits(&trace, p);
    assert_eq!(commits.len(), 2);
    assert_eq!((commits[1].0, commits[1].2), (E1, c.stream));
}

#[test]
fn a_too_large_number_carried_to_the_new_stream_reports_its_record() {
    let mut w = world(Setup::default());
    w.run(Session(All));
    w.collect(Net, Normal);
    let big = w.collect(Proc1, Huge);
    run(&mut w, &[Disconnect, Session(NoNet)]);
    let trace = finish(w, All);
    let (_, r) = recoveries(&trace, Some(Reset::Same))[0];
    let carried = trace.commits.iter().any(|c| match &c.item {
        CommitItem::Dropped {
            key,
            reason,
            assigns,
            ..
        } => {
            key.stream == r.stream
                && *reason == DropReason::TooLarge
                && assigns.iter().any(|a| {
                    let assign = trace.assign_of(*a);
                    assign.mark == big && assign.stream == r.stream
                })
        }
        _ => false,
    });
    assert!(carried);
}

#[test]
fn an_empty_store_opens_a_new_stream_at_the_first_hello_ack() {
    let mut w = world(Setup::default());
    w.run(Session(All));
    w.collect(Proc1, Normal);
    run(&mut w, &[Exchange, LoseState, Session(All)]);
    let trace = finish(w, All);
    let fresh = recoveries(&trace, Some(Reset::Fresh));
    let (_, r) = fresh.last().unwrap();
    let after = sent_after(&trace, r.ev);
    assert_eq!(kinds_sent(&after[..1]), ["open_stream"]);
    assert_eq!(after[0].0, r.link.unwrap());
    assert!(r.notices.as_ref().unwrap().lost.is_empty());
    assert!(!r.notices.as_ref().unwrap().close);
}

#[test]
fn records_left_without_sequence_state_are_renumbered_and_refused_ones_wait() {
    let mut w = world(Setup::default());
    w.run(Session(All));
    let p1 = w.collect(Proc1, Normal);
    let n2 = w.collect(Net, Normal);
    let p3 = w.collect(Proc1, Normal);
    w.run(Exchange);
    w.recover_marks(&[p1, n2, p3]);
    w.run(Session(NoNet));
    let trace = finish(w, NoNet);
    let fresh = recoveries(&trace, Some(Reset::Fresh));
    let (_, r) = fresh.last().unwrap();
    assert_eq!(marks(&r.list), [Some(p1), Some(p3)]);
    assert_eq!(r.returned, [n2]);
    let after = sent_after(&trace, r.ev);
    assert_eq!(kinds_sent(&after[..1]), ["open_stream"]);
    assert!(trace.final_state.collected.contains(&n2));
}

#[test]
fn a_loss_announced_in_a_state_rolled_back_is_announced_again_on_a_new_stream() {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), EntrySnapshot(Entry::E1)]);
    w.collect(Proc1, Normal);
    run(&mut w, &[Exchange, Disconnect]);
    let big = w.collect(Proc1, Huge);
    // The snapshot holds 2 dropped and not yet announced.
    w.run(Snapshot);
    run(&mut w, &[Session(All), Advance(Step::Day), Tick]);
    // The entry's `A` covers 2, which the state gone back to never sent:
    // step 5 opens a new stream, where 2 is dropped number 1. Announced
    // there, it is left out of the losses of the `A < K` transition that
    // follows.
    run(&mut w, &[Rollback(0), Session(All)]);
    run(&mut w, &[EntryRestore(Entry::E1, 0), Session(All)]);
    let trace = finish(w, All);
    let same = recoveries(&trace, Some(Reset::Same));
    assert_eq!(same.len(), 1);
    let (same_id, same) = same[0];
    assert!(trace.final_state.lineage.contains(&same_id));
    let [Item::Dropped { reason, assign }] = same.list.as_slice() else {
        panic!("{:?}", same.list);
    };
    assert_eq!(*reason, DropReason::TooLarge);
    let assign = trace.assign_of(*assign);
    assert_eq!(
        (assign.mark, assign.stream, assign.seq),
        (big, same.stream, 1)
    );
    let (_, r) = lost_recovery(&trace);
    assert!(r.ev > same.ev);
    assert_eq!(r.reset, Some(Reset::Lost { a: 0 }));
    assert_eq!(r.old_stream, Some(same.stream));
    assert!(r.notices.as_ref().unwrap().lost.is_empty());
}

#[test]
fn a_refused_record_between_copies_and_unacknowledged_ones_goes_back() {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), EntrySnapshot(Entry::E1)]);
    let c1 = w.collect(Proc1, Normal);
    let n2 = w.collect(Net, Normal);
    run(&mut w, &[Exchange, Disconnect]);
    let u3 = w.collect(Proc1, Normal);
    run(&mut w, &[EntryRestore(Entry::E1, 0), Session(NoNet)]);
    let trace = finish(w, NoNet);
    let (_, r) = lost_recovery(&trace);
    assert_eq!(marks(&r.list), [Some(c1), Some(u3)]);
    assert_eq!(r.returned, [n2]);
    assert!(r.notices.as_ref().unwrap().lost.is_empty());
}

#[test]
fn back_at_the_first_entry_before_the_other_hello_ack_the_stream_carries_on() {
    let mut w = world(Setup::default());
    w.run(Session(All));
    let r1 = w.collect(Proc1, Normal);
    run(&mut w, &[Exchange, Disconnect]);
    let r2 = w.collect(Proc1, Normal);
    run(
        &mut w,
        &[SetEntries(List::E2), Connect, SetEntries(List::E1)],
    );
    w.run(Session(All));
    let trace = finish(w, All);
    assert!(recoveries(&trace, Some(Reset::EntryChanged)).is_empty());
    assert_eq!(record_commits(&trace, r1).len(), 1);
    let commits = record_commits(&trace, r2);
    assert_eq!(commits.len(), 1);
    assert_eq!((commits[0].0, commits[0].3), (E1, 2));
}

#[test]
fn back_at_the_first_entry_after_the_other_hello_ack_a_new_stream_opens() {
    let mut w = world(Setup::default());
    w.run(Session(All));
    let r1 = w.collect(Proc1, Normal);
    run(&mut w, &[Exchange, SetEntries(List::E2), Session(All)]);
    let r2 = w.collect(Proc1, Normal);
    run(&mut w, &[Disconnect, SetEntries(List::E1), Session(All)]);
    let trace = finish(w, All);
    let changed = recoveries(&trace, Some(Reset::EntryChanged));
    assert_eq!(changed.len(), 2);
    let (_, back) = changed[1];
    assert_eq!(back.entry, E1);
    assert_eq!(marks(&back.list), [Some(r2)]);
    assert_eq!(record_commits(&trace, r1).len(), 1);
    assert!(record_commits(&trace, r2).iter().all(|c| c.0 == E1));
    assert!(
        recoveries(&trace, Some(Reset::EntryChanged))
            .iter()
            .all(|(_, r)| r.notices.as_ref().unwrap()
                == &crate::trace::Notices {
                    lost: Vec::new(),
                    close: false,
                    links: BTreeMap::new(),
                })
    );
}

#[test]
fn a_lost_on_reset_dropped_by_an_entry_change_before_it_is_stored_excuses_its_record() {
    let mut w = world(Setup {
        collect_limit: 1,
        ..Setup::default()
    });
    run(&mut w, &[Session(NoNet), EntrySnapshot(Entry::E1)]);
    let c = w.collect(Proc2, Normal);
    w.collect(Net, Normal);
    run(&mut w, &[Exchange, EntryRestore(Entry::E1, 0)]);
    reconnect(&mut w, Proc1Only);
    run(
        &mut w,
        &[Disconnect, SetEntries(List::E2), Session(Proc1Only)],
    );
    let trace = finish(w, Proc1Only);
    let (_, r) = lost_recovery(&trace);
    assert_eq!(r.notices.as_ref().unwrap().lost, [(1, 1)]);
    assert!(lor_commits(&trace).is_empty());
    assert!(
        record_commits(&trace, c)
            .iter()
            .all(|(_, ev, _, _)| *ev < r.ev)
    );
}

#[test]
fn a_rolled_back_endpoint_reopening_a_closed_stream_gets_closed_and_opens_a_new_one() {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), Snapshot]);
    w.collect(Net, Normal);
    run(
        &mut w,
        &[Disconnect, Session(NoNet), Rollback(0), Session(All)],
    );
    let trace = finish(w, All);
    let closed = recoveries(&trace, Some(Reset::Closed));
    assert_eq!(closed.len(), 1);
    let (_, r) = closed[0];
    let after = sent_after(&trace, r.ev);
    assert_eq!(kinds_sent(&after[..1]), ["open_stream"]);
    assert_eq!(after[0].0, r.link.unwrap());
    assert!(
        after
            .iter()
            .take_while(|(_, m)| !matches!(m, TelemetryMessage::RecordBatch(_)))
            .all(|(_, m)| matches!(m, TelemetryMessage::OpenStream(_)))
    );
}

/// Shared by mutation tests: the endpoint, rolled back, reopens a stream
/// whose closed state the entry forgot; the old lifetime holds a loss of
/// sequence number 1, the new one assigns 1 to another record.
pub fn forgotten_stream_reopened() -> (World, Mark, Mark) {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), Snapshot]);
    let old = w.collect(Proc1, Huge);
    w.run(Exchange);
    w.collect(Net, Normal);
    run(&mut w, &[Disconnect, Session(NoNet)]);
    run(
        &mut w,
        &[Advance(Step::Month), Prune(Entry::E1), Rollback(0)],
    );
    let new = w.collect(Proc1, Normal);
    (w, old, new)
}

#[test]
fn a_rolled_back_endpoint_reopening_a_forgotten_stream_starts_it_anew() {
    let (mut w, _, new) = forgotten_stream_reopened();
    w.run(Session(All));
    let trace = finish(w, All);
    let stream = trace.assign_of(0).stream;
    let reopened = trace.events.iter().any(|ev| {
        matches!(ev, Ev::Deliver {
            msg: TelemetryMessage::OpenStream(OpenStream { stream: s }),
            output: ReceiverOutput::Reply(replies),
            ..
        } if *s == stream && matches!(replies.as_slice(),
            [TelemetryMessage::ResumeInfo(info)] if info.a == 0 && info.last_stored.is_none())
            && trace.events.iter().any(|e| matches!(e, Ev::Pruned)))
    });
    assert!(reopened);
    let old_loss = trace.commits.iter().find(|c| match &c.item {
        CommitItem::Dropped { key, range, .. } => key.stream == stream && range.from == 1,
        _ => false,
    });
    let commits = record_commits(&trace, new);
    assert_eq!((commits[0].2, commits[0].3), (stream, 1));
    let new_lt = trace
        .commits
        .iter()
        .find(|c| matches!(&c.item, CommitItem::Record { mark: Some(m), .. } if *m == new))
        .unwrap()
        .lt;
    assert_ne!(old_loss.unwrap().lt, new_lt);
}

/// Shared by a mutation test: a body the endpoint lists for a new stream
/// expires before its `resume_info`, and goes out as a dropped number.
pub fn expired_between_transition_and_resume() -> (World, Mark) {
    let mut w = world(SHORT);
    w.run(Session(All));
    w.collect(Net, Normal);
    let p = w.collect(Proc1, Normal);
    w.run(Disconnect);
    reconnect(&mut w, NoNet);
    run(
        &mut w,
        &[Advance(Step::Retention), ToEntry(2), ToEndpoint(1)],
    );
    (w, p)
}

#[test]
fn a_listed_body_expiring_before_it_is_sent_goes_out_as_a_dropped_number() {
    let (w, _) = expired_between_transition_and_resume();
    let trace = finish(w, All);
    let (_, r) = recoveries(&trace, Some(Reset::Same))[0];
    let dropped = trace.events.iter().any(|ev| {
        matches!(ev, Ev::Emit { msg: TelemetryMessage::DroppedRange(d), .. }
            if d.stream == r.stream && d.from == 1 && d.reason == DropReason::RetentionExpired)
    });
    assert!(dropped);
    assert!(matches!(r.list.as_slice(), [Item::Record { .. }]));
}

#[test]
fn step_6_clears_dropped_numbers_a_new_stream_then_does_not_carry() {
    let mut w = world(Setup::default());
    w.run(Session(All));
    w.collect(Proc1, Huge);
    w.collect(Net, Normal);
    run(&mut w, &[ToEntry(1), LoseReply, Disconnect, Session(NoNet)]);
    let trace = finish(w, All);
    let same = recoveries(&trace, Some(Reset::Same));
    assert_eq!(same.len(), 1);
    assert!(same[0].1.list.is_empty());
}

#[test]
fn a_dropped_range_already_covered_changes_nothing_and_acknowledges_a() {
    let mut w = world(Setup::default());
    w.run(Session(All));
    w.collect(Proc1, Huge);
    w.collect(Proc1, Normal);
    w.run(ToEntry(1));
    w.deliver_again();
    let trace = finish(w, All);
    let again: Vec<_> = trace
        .events
        .iter()
        .filter_map(|ev| match ev {
            Ev::Deliver {
                msg: TelemetryMessage::DroppedRange(d),
                before: Some((_, state)),
                output,
                ..
            } if state.a >= d.to => Some(output.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(again.len(), 1);
    assert!(matches!(&again[0], ReceiverOutput::Reply(r)
        if matches!(r.as_slice(), [TelemetryMessage::Ack(ack)] if ack.a == 1)));
}

#[test]
fn a_dropped_range_whose_write_fails_is_sent_again() {
    let mut w = world(Setup::default());
    w.run(Session(All));
    w.collect(Proc1, Huge);
    run(
        &mut w,
        &[FailEntryWrite(Entry::E1), ToEntry(1), Session(All)],
    );
    let trace = finish(w, All);
    let failed = trace.events.iter().any(|ev| {
        matches!(
            ev,
            Ev::Deliver {
                msg: TelemetryMessage::DroppedRange(_),
                injected: true,
                output: ReceiverOutput::Disconnect,
                ..
            }
        )
    });
    assert!(failed);
    let stored = trace
        .commits
        .iter()
        .filter(|c| matches!(&c.item, CommitItem::Dropped { range, .. } if range.from == 1))
        .count();
    assert_eq!(stored, 1);
}

/// Shared by mutation tests: the entry goes back to a point at `A = K`
/// after storing a record whose `ack` was lost, and gets it again.
pub fn entry_restored_at_k() -> (World, Mark) {
    let mut w = world(Setup::default());
    w.run(Session(All));
    w.collect(Proc1, Normal);
    run(&mut w, &[Exchange, EntrySnapshot(Entry::E1)]);
    let r2 = w.collect(Proc1, Normal);
    run(&mut w, &[ToEntry(1), LoseReply, EntryRestore(Entry::E1, 0)]);
    (w, r2)
}

#[test]
fn an_entry_restored_to_a_at_or_above_k_gets_the_rest_again() {
    let (mut w, r2) = entry_restored_at_k();
    w.run(Session(All));
    let trace = finish(w, All);
    let resumed: Vec<_> = recoveries(&trace, None)
        .into_iter()
        .filter(|(_, r)| r.allowed)
        .collect();
    assert_eq!(resumed.len(), 1);
    assert_eq!(marks(&resumed[0].1.list), [Some(r2)]);
    assert_eq!(record_commits(&trace, r2).len(), 2);
}

/// Shared by a mutation test: the notices of an `A < K` transition fail
/// to be stored twice, the entry going back between the two tries.
pub fn notices_failing_twice() -> World {
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), EntrySnapshot(Entry::E1)]);
    w.collect(Proc1, Normal);
    run(
        &mut w,
        &[
            Exchange,
            Advance(Step::Day),
            Tick,
            EntryRestore(Entry::E1, 0),
        ],
    );
    reconnect(&mut w, All);
    // lost_on_reset fails.
    run(&mut w, &[FailEntryWrite(Entry::E1), ToEntry(1)]);
    // lost_on_reset is stored, close_stream fails.
    reconnect_notices(&mut w);
    run(&mut w, &[ToEntry(1), FailEntryWrite(Entry::E1), ToEntry(1)]);
    // The entry goes back again, and the notices then go through.
    run(&mut w, &[EntryRestore(Entry::E1, 0), Session(All)]);
    w
}

fn reconnect_notices(world: &mut World) {
    run(world, &[Connect, Hello(All)]);
}

#[test]
fn notices_failing_to_be_stored_go_again_before_the_open_stream() {
    let w = notices_failing_twice();
    let trace = finish(w, All);
    let (_, r) = lost_recovery(&trace);
    assert_eq!(r.notices.as_ref().unwrap().lost, [(1, 1)]);
    // Stored before the second restore and again after it.
    assert_eq!(lor_commits(&trace), [(1, 1), (1, 1)]);
    let failures: Vec<&str> = trace
        .events
        .iter()
        .filter_map(|ev| match ev {
            Ev::Deliver {
                msg,
                injected: true,
                ..
            } => Some(msg.t()),
            _ => None,
        })
        .collect();
    assert_eq!(failures, ["lost_on_reset", "close_stream"]);
    let groups = trace
        .events
        .iter()
        .filter(|ev| {
            matches!(
                ev,
                Ev::Emit {
                    msg: TelemetryMessage::CloseStream(_),
                    ..
                }
            )
        })
        .count();
    assert_eq!(groups, 3);
}

/// A run whose `A < K` transition reports ranges past what one frame
/// holds: an old stream with an announced loss after every record.
/// `entry_changes` drops the notices after the first is stored;
/// otherwise they go through after a failed write.
fn a_lost_on_reset_past_64_kib(entry_changes: bool) -> Trace {
    const PAIRS: u64 = 4_400;
    let mut w = world(Setup::default());
    run(&mut w, &[Session(All), EntrySnapshot(Entry::E1)]);
    for _ in 0..PAIRS {
        w.collect(Proc1, Normal);
        w.collect(Proc1, Huge);
    }
    run(
        &mut w,
        &[
            Exchange,
            Advance(Step::Day),
            Tick,
            EntryRestore(Entry::E1, 0),
        ],
    );
    reconnect(&mut w, All);
    run(&mut w, &[ToEntry(1), FailEntryWrite(Entry::E1), ToEntry(1)]);
    if entry_changes {
        run(&mut w, &[SetEntries(List::E2), Session(All)]);
    } else {
        w.run(Session(All));
    }
    let trace = finish(w, All);
    let (_, r) = lost_recovery(&trace);
    let expected: Vec<(u64, u64)> = (0..PAIRS).map(|i| (2 * i + 1, 2 * i + 1)).collect();
    assert_eq!(r.notices.as_ref().unwrap().lost, expected);
    // One message would be past the frame limit.
    let one = TelemetryMessage::LostOnReset(senta_protocol::telemetry::LostOnReset {
        old_stream: r.old_stream.unwrap(),
        ranges: crate::fixture::seq_ranges(&expected),
    });
    assert!(wire(&one).1 > 65_536);
    let messages = trace
        .events
        .iter()
        .filter(|ev| {
            matches!(
                ev,
                Ev::Emit {
                    msg: TelemetryMessage::LostOnReset(_),
                    ..
                }
            )
        })
        .count();
    assert!(messages >= 3, "the ranges went out in several messages");
    trace
}

#[test]
fn a_lost_on_reset_past_64_kib_finishes_at_the_same_entry() {
    let trace = a_lost_on_reset_past_64_kib(false);
    assert_eq!(lor_commits(&trace).len(), 4_400);
}

#[test]
fn a_lost_on_reset_past_64_kib_is_dropped_when_the_entry_changes() {
    let trace = a_lost_on_reset_past_64_kib(true);
    let stored = lor_commits(&trace).len();
    assert!(stored > 0 && stored < 4_400);
    assert!(trace.events.iter().any(|ev| matches!(
        ev,
        Ev::NoticesDropped {
            entry_changed: true,
            ..
        }
    )));
}

/// Adds `key` with an unknown value to a CBOR map.
fn with_unknown(map: ciborium::Value, key: &str) -> ciborium::Value {
    let ciborium::Value::Map(mut entries) = map else {
        panic!("not a map");
    };
    entries.push((
        ciborium::Value::Text(key.to_owned()),
        ciborium::Value::Array(vec![
            ciborium::Value::Integer(7.into()),
            ciborium::Value::Text("from a later version".to_owned()),
        ]),
    ));
    ciborium::Value::Map(entries)
}

#[test]
fn a_receiver_stores_unknown_fields_as_sent_and_hashes_those_bytes() {
    let stream = Uuid::from_u128(0x77);
    let mut record = make_record(1, Proc1, Normal);
    record.header.endpoint_id = ENDPOINT;
    record.header.stream = stream;
    record.header.seq = 1;
    let known = record.to_bytes().unwrap();
    let value: ciborium::Value = ciborium::from_reader(known.as_slice()).unwrap();
    let ciborium::Value::Map(entries) = value else {
        panic!("a record is a map");
    };
    let entries = entries
        .into_iter()
        .map(|(key, value)| {
            if key == ciborium::Value::Text("header".to_owned()) {
                (key, with_unknown(value, "x-header-field"))
            } else {
                (key, value)
            }
        })
        .collect();
    let value = with_unknown(ciborium::Value::Map(entries), "x-top-field");
    let mut bytes = Vec::new();
    ciborium::into_writer(&value, &mut bytes).unwrap();
    assert_ne!(bytes, known);

    let store = TestStore::new(E1);
    let mut machine = ReceiverStream::restore(E1, store.clone()).unwrap();
    let now = crate::fixture::base_time();
    let mut conn = ReceiverConnection::new(ENDPOINT, All.list());
    let open = TelemetryMessage::OpenStream(OpenStream { stream });
    let opened = machine.receive(&mut conn, wire(&open).0, now);
    assert!(matches!(opened, ReceiverOutput::Reply(ref r) if r.len() == 1));
    let batch =
        TelemetryMessage::RecordBatch(RecordBatch::new(stream, vec![bytes.clone()]).unwrap());
    let answer = machine.receive(&mut conn, wire(&batch).0, now);
    assert!(matches!(answer, ReceiverOutput::Reply(ref r) if r.len() == 1));
    assert_eq!(store.contents().records[0].bytes, bytes);

    let mut conn = ReceiverConnection::new(ENDPOINT, All.list());
    let answer = machine.receive(&mut conn, wire(&open).0, now);
    let expected = LastStored {
        seq: 1,
        hash: expected_hash(&bytes),
    };
    assert_eq!(
        answer,
        ReceiverOutput::Reply(vec![TelemetryMessage::ResumeInfo(
            senta_protocol::telemetry::ResumeInfo {
                stream,
                a: 1,
                last_stored: Some(expected),
            }
        )])
    );
}

/// A defect the paired property test found: after the endpoint goes back
/// to a snapshot, a sequence number dropped before is assigned to another
/// record that is dropped too, and the entry's `A`, which covers the
/// first loss, let step 5 and 6 acknowledge the second without it ever
/// being sent: that record was neither stored nor reported lost. Step 5
/// now passes only dropped numbers no higher than `S`, so the entry's `A`
/// past `S` opens a new stream that reports the second loss.
#[test]
fn defect_a_number_dropped_again_after_a_rollback_is_acknowledged_unreported() {
    let mut w = world(Setup {
        list: List::E1,
        ..Setup::default()
    });
    run(&mut w, &[Session(All), Snapshot]);
    w.collect(Proc1, Huge);
    run(&mut w, &[Exchange, Rollback(0)]);
    w.collect(Proc1, Huge);
    w.run(Session(All));
    let trace = w.finish(All);
    if let Err(failures) = judge::judge(&trace) {
        panic!("{failures}");
    }
}

/// The record dropped again after the rollback is reported by the
/// stream step 5 opens, as number 1 with its own reason.
#[test]
fn the_number_dropped_again_after_a_rollback_is_reported_on_a_new_stream() {
    let mut w = world(Setup {
        list: List::E1,
        ..Setup::default()
    });
    run(&mut w, &[Session(All), Snapshot]);
    let first = w.collect(Proc1, Huge);
    run(&mut w, &[Exchange, Rollback(0)]);
    let again = w.collect(Proc1, Huge);
    w.run(Session(All));
    let trace = finish(w, All);
    let same = recoveries(&trace, Some(Reset::Same));
    assert_eq!(same.len(), 1);
    let (_, r) = same[0];
    assert!(r.notices.as_ref().unwrap().lost.is_empty());
    assert!(r.notices.as_ref().unwrap().close);
    let trace = &trace;
    let reported: Vec<(Mark, Uuid, u64, u64, DropReason)> = trace
        .commits
        .iter()
        .filter_map(|c| match &c.item {
            CommitItem::Dropped {
                key,
                range,
                reason,
                assigns,
            } => Some((key, range, reason, assigns)),
            _ => None,
        })
        .flat_map(|(key, range, reason, assigns)| {
            assigns.iter().map(move |a| {
                (
                    trace.assign_of(*a).mark,
                    key.stream,
                    range.from,
                    range.to,
                    reason.clone(),
                )
            })
        })
        .collect();
    assert_eq!(
        reported.iter().filter(|(mark, ..)| *mark == again).count(),
        1,
        "{reported:?}"
    );
    assert!(reported.contains(&(again, r.stream, 1, 1, DropReason::TooLarge)));
    assert!(reported.iter().any(|(mark, ..)| *mark == first));
}

/// A defect the paired property test found. E1 loses a record the
/// endpoint holds as acknowledged; the `A < K` transition that follows
/// closes the old stream at E1 and makes the record a target; the
/// endpoint goes back to a snapshot from before it, which holds the
/// record as acknowledged on that stream. That state reopens the stream
/// and gets `closed`. Its new stream used to carry only the records it
/// held as unacknowledged, so the record was neither stored again at E1
/// nor reported lost. `closed` says nothing of what the entry
/// acknowledged, so the new stream now resends every copy held too.
#[test]
fn defect_an_acknowledged_record_lost_before_an_undone_transition_is_dropped_on_closed() {
    let (w, _) = closed_after_an_undone_transition(false);
    let trace = w.finish(All);
    if let Err(failures) = judge::judge(&trace) {
        panic!("{failures}");
    }
}

/// The record the undone transition targeted is stored again at E1 by
/// the stream opened on `closed`, as its number 1.
#[test]
fn the_acknowledged_record_lost_before_an_undone_transition_is_stored_on_closed() {
    let (w, p) = closed_after_an_undone_transition(false);
    let trace = finish(w, All);
    let (lost, closed) = undone_then_closed(&trace, p);
    let notices = closed.notices.as_ref().unwrap();
    assert!(notices.lost.is_empty());
    assert!(!notices.close);
    let commits = record_commits(&trace, p);
    assert_eq!(commits.len(), 2);
    assert!(commits[0].1 < lost.ev);
    assert_eq!(commits[1], (E1, commits[1].1, closed.stream, 1));
    assert!(commits[1].1 > closed.ev);
}

/// The record the undone transition targeted is no longer held when the
/// state gone back to gets `closed`: its acknowledged copy's 24 hours
/// ended at that connection's `hello_ack`. Knowing nothing of what the
/// entry lost, the endpoint neither resends nor reports it, as the rule
/// for `closed` says, and the judges hold it to nothing more.
#[test]
fn a_copy_no_longer_held_when_the_state_gone_back_to_gets_closed_is_not_resent() {
    let mut w = world(Setup {
        collect_limit: 1,
        queue_limit: 4000,
        retention_hours: 2,
        list: List::E1,
    });
    run(&mut w, &[EntrySnapshot(Entry::E1), Session(All)]);
    let p = w.collect(Proc2, Normal);
    run(
        &mut w,
        &[
            Exchange,
            Session(All),
            Session(All),
            Snapshot,
            EntryRestore(Entry::E1, 0),
            Session(OnlyNet),
            Advance(Step::Day),
            Rollback(0),
        ],
    );
    let trace = finish(w, OnlyNet);
    let (id, lost) = lost_recovery(&trace);
    assert!(lost.targets.contains(&p));
    assert!(!trace.final_state.lineage.contains(&id));
    let closed = recoveries(&trace, Some(Reset::Closed));
    assert_eq!(closed.len(), 1);
    let (closed_id, c) = closed[0];
    assert!(trace.final_state.lineage.contains(&closed_id));
    assert_eq!((c.entry, c.old_stream), (lost.entry, lost.old_stream));
    assert!(!c.targets.contains(&p));
    assert!(c.notices.as_ref().unwrap().lost.is_empty());
    assert_eq!(record_commits(&trace, p).len(), 1);
}

/// A run the paired property test found, which the judges failed though
/// nothing was lost in silence. Record 1 goes out as number 1; the
/// endpoint goes back to before it was collected and gives number 1 to
/// record 2, whose loss to the retention E1 records; the endpoint goes
/// back again, to where number 1 is record 1's and sent, and drops it for
/// the retention too. E1's `A` covers number 1 with a recorded loss, so
/// the endpoint takes record 1's loss as reported and sends nothing more.
pub fn number_dropped_in_two_states() -> (Setup, [crate::ops::Op; 13]) {
    (
        Setup {
            collect_limit: 1,
            queue_limit: 1500,
            retention_hours: 2,
            list: List::E123,
        },
        [
            SetEntries(List::E1),
            Session(All),
            Snapshot,
            Collect(Proc1, Normal),
            Snapshot,
            Snapshot,
            Rollback(129),
            Collect(Proc1, Normal),
            Advance(Step::Retention),
            Session(All),
            Snapshot,
            Snapshot,
            Rollback(4),
        ],
    )
}

#[test]
fn a_loss_covered_by_the_one_recorded_for_another_states_number_is_reported() {
    let (setup, ops) = number_dropped_in_two_states();
    assert_eq!(crate::run_case(setup, &ops), Ok(()));
}
