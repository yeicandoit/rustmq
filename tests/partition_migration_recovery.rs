use std::{collections::BTreeSet, path::Path, sync::Arc};

use openraft::{
    storage::RaftStateMachine, CommittedLeaderId, Entry, EntryPayload, LogId, Membership,
    RaftSnapshotBuilder,
};
use rustmq::cluster::{
    open_rocks_storage, MetadataCommand, MetadataCommandV2, MetadataNode, MetadataRaftConfig,
    MetadataRequest, MetadataResult, MetadataStateReader, MigrationPhase, NodeId,
    PartitionAssignment, PartitionFenceError, PartitionMigration, PartitionWriteFence,
    RocksStateMachine,
};

const PARTITION: u32 = 7;
const SOURCE: NodeId = NodeId::new(1);
const TARGET: NodeId = NodeId::new(2);

fn open(path: &Path) -> Arc<RocksStateMachine> {
    open_rocks_storage(path).expect("open RocksDB").1
}

fn entry(index: u64, payload: EntryPayload<MetadataRaftConfig>) -> Entry<MetadataRaftConfig> {
    Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, SOURCE), index),
        payload,
    }
}

async fn apply(
    state: &mut Arc<RocksStateMachine>,
    index: u64,
    request_id: &str,
    command: MetadataCommandV2,
) -> MetadataResult {
    apply_versioned(state, index, request_id, MetadataCommand::V2(command)).await
}
async fn apply_versioned(
    state: &mut Arc<RocksStateMachine>,
    index: u64,
    request_id: &str,
    command: MetadataCommand,
) -> MetadataResult {
    let request = MetadataRequest {
        request_id: request_id.to_owned(),
        command,
    };
    let responses = state
        .apply([entry(index, EntryPayload::Normal(request))])
        .await
        .expect("apply committed entry");
    let [response]: [_; 1] = responses.try_into().expect("one response per entry");
    assert_eq!(response.request_id, request_id);
    response.result
}

fn updated(result: MetadataResult, phase: MigrationPhase) -> PartitionMigration {
    let MetadataResult::MigrationUpdated { migration } = result else {
        panic!("expected migration update, got {result:?}");
    };
    assert_eq!(migration.phase, phase);
    migration
}

async fn assert_migration(state: &RocksStateMachine, expected: &PartitionMigration) {
    let migration = state.partition_migration(PARTITION).await.unwrap();
    assert_eq!(migration.as_ref(), Some(expected));
}

async fn assert_authority(
    state: &RocksStateMachine,
    expected: &PartitionAssignment,
    other_owner: NodeId,
    other_epoch: u64,
) {
    let assignment = state.partition_assignment(PARTITION).await.unwrap();
    assert_eq!(assignment.as_ref(), Some(expected));
    let fence = PartitionWriteFence {
        partition_id: PARTITION,
        source_node: SOURCE,
        target_owner: expected.owner,
        ownership_epoch: expected.ownership_epoch,
    };
    let validate = |fence| state.validate_partition_write(fence);
    assert_eq!(validate(fence).await.unwrap(), Ok(expected.clone()));
    assert_eq!(
        validate(PartitionWriteFence {
            target_owner: other_owner,
            ..fence
        })
        .await
        .unwrap(),
        Err(PartitionFenceError::NotCurrentOwner {
            target_owner: other_owner,
            current_owner: expected.owner,
        })
    );
    assert_eq!(
        validate(PartitionWriteFence {
            ownership_epoch: other_epoch,
            ..fence
        })
        .await
        .unwrap(),
        Err(PartitionFenceError::StaleEpoch {
            provided_epoch: other_epoch,
            current_epoch: expected.ownership_epoch,
        })
    );
}

#[tokio::test]
async fn migration_resumes_after_restart_and_snapshot_without_a_second_cutover() {
    use MigrationPhase::{CatchUp, Cleanup, Cutover, Prepare};

    let original = tempfile::tempdir().unwrap();
    let restored = tempfile::tempdir().unwrap();
    let mut state = open(original.path());
    let voters = BTreeSet::from([SOURCE, TARGET]);
    let nodes = std::collections::BTreeMap::from([
        (SOURCE, MetadataNode::default()),
        (TARGET, MetadataNode::default()),
    ]);
    let membership = Membership::new(vec![voters], nodes);
    state
        .apply([entry(1, EntryPayload::Membership(membership))])
        .await
        .unwrap();

    let assign = MetadataCommandV2::AssignPartition {
        partition_id: PARTITION,
        owner: SOURCE,
        replicas: BTreeSet::from([SOURCE]),
        expected_epoch: Some(0),
    };
    let MetadataResult::PartitionAssigned {
        assignment: source,
        previous: None,
    } = apply(&mut state, 2, "assign", assign).await
    else {
        panic!("expected initial assignment");
    };
    assert_eq!(source.owner, SOURCE);
    assert_eq!(source.replicas, BTreeSet::from([SOURCE]));
    assert_eq!(source.ownership_epoch, 1);
    let next_epoch = source.ownership_epoch + 1;
    let prepare = MetadataCommandV2::PrepareMigration {
        partition_id: PARTITION,
        expected_epoch: source.ownership_epoch,
        target_owner: TARGET,
        target_replicas: BTreeSet::from([TARGET]),
    };
    let result = apply(&mut state, 3, "prepare", prepare.clone()).await;
    let prepared = updated(result, Prepare);
    assert_eq!(prepared.source, source);
    assert_eq!(prepared.target_owner, TARGET);
    assert_eq!(prepared.target_replicas, BTreeSet::from([TARGET]));
    drop(state);

    let mut state = open(original.path());
    assert_migration(&state, &prepared).await;
    assert_authority(&state, &source, TARGET, next_epoch).await;
    let advance = |phase| MetadataCommandV2::AdvanceMigration {
        partition_id: PARTITION,
        migration_id: prepared.migration_id,
        phase,
    };
    let result = apply(&mut state, 4, "catch-up", advance(CatchUp)).await;
    let catching_up = updated(result, CatchUp);
    drop(state);

    let mut state = open(original.path());
    assert_migration(&state, &catching_up).await;
    let snapshot = state.build_snapshot().await.unwrap();
    assert_eq!(snapshot.meta.last_log_id.unwrap().index, 4);
    let mut receiver = open(restored.path());
    receiver
        .install_snapshot(&snapshot.meta, snapshot.snapshot)
        .await
        .unwrap();
    drop(receiver);
    drop(state);

    // Both histories resume from CatchUp; the receiver got no preceding log entries.
    for path in [original.path(), restored.path()] {
        let mut state = open(path);
        assert_migration(&state, &catching_up).await;
        let replay = apply(&mut state, 5, "prepare", prepare.clone()).await;
        assert_eq!(updated(replay, Prepare), prepared);
        assert_migration(&state, &catching_up).await;
        assert_authority(&state, &source, TARGET, next_epoch).await;

        // Old logs never recorded target continuity. A new proposal cannot infer
        // it from current membership, while replaying a committed V2 cutover must work.
        let guarded = apply_versioned(
            &mut state,
            6,
            "guarded-cutover",
            MetadataCommand::V3(advance(Cutover)),
        )
        .await;
        assert!(
            matches!(guarded, MetadataResult::Rejected { message } if message.contains("continuity"))
        );
        let result = apply(&mut state, 7, "cutover", advance(Cutover)).await;
        let cutover = updated(result, Cutover);
        drop(state);
        let mut state = open(path);
        assert_migration(&state, &cutover).await;
        let target = state
            .partition_assignment(PARTITION)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(target.owner, TARGET);
        assert_eq!(target.replicas, prepared.target_replicas);
        assert_eq!(target.ownership_epoch, next_epoch);
        assert_authority(&state, &target, SOURCE, source.ownership_epoch).await;

        let result = apply(&mut state, 8, "cleanup", advance(Cleanup)).await;
        let cleanup = updated(result, Cleanup);
        drop(state);
        let mut state = open(path);
        assert_migration(&state, &cleanup).await;
        // Retrying the epoch-changing entry must return its old result, not rewind Cleanup.
        let replay = apply(&mut state, 9, "cutover", advance(Cutover)).await;
        assert_eq!(updated(replay, Cutover), cutover);
        assert_migration(&state, &cleanup).await;
        assert_authority(&state, &target, SOURCE, source.ownership_epoch).await;
    }
}

#[tokio::test]
async fn owner_readmission_after_restart_rotates_epoch_once_and_aborts_pending_migration() {
    use MigrationPhase::{Aborted, CatchUp, Prepare};

    let membership = |index, voters: &[NodeId], members: &[NodeId]| {
        let nodes = members
            .iter()
            .map(|&id| (id, MetadataNode::default()))
            .collect::<std::collections::BTreeMap<_, _>>();
        entry(
            index,
            EntryPayload::Membership(Membership::new(
                vec![voters.iter().copied().collect()],
                nodes,
            )),
        )
    };
    let both = [SOURCE, TARGET];
    for pending_phase in [Prepare, CatchUp] {
        let dir = tempfile::tempdir().unwrap();
        let mut state = open(dir.path());
        state.apply([membership(1, &both, &both)]).await.unwrap();
        let assign = MetadataCommandV2::AssignPartition {
            partition_id: PARTITION,
            owner: TARGET,
            replicas: BTreeSet::from([TARGET]),
            expected_epoch: Some(0),
        };
        let MetadataResult::PartitionAssigned { assignment, .. } =
            apply(&mut state, 2, "assign", assign).await
        else {
            panic!("expected initial assignment");
        };
        let old_epoch = assignment.ownership_epoch;
        let fence = PartitionWriteFence {
            partition_id: PARTITION,
            source_node: SOURCE,
            target_owner: TARGET,
            ownership_epoch: old_epoch,
        };

        // Demote the owner to learner, then promote it without removing its NodeId.
        for role_change in [membership(3, &[SOURCE], &both), membership(4, &both, &both)] {
            state.apply([role_change]).await.unwrap();
            let valid = state
                .validate_partition_write(fence)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(valid.ownership_epoch, old_epoch);
        }
        let prepare = MetadataCommandV2::PrepareMigration {
            partition_id: PARTITION,
            expected_epoch: old_epoch,
            target_owner: SOURCE,
            target_replicas: BTreeSet::from([SOURCE]),
        };
        let mut pending = updated(apply(&mut state, 5, "prepare", prepare).await, Prepare);
        let mut removal_index = 6;
        if pending_phase == CatchUp {
            let advance = MetadataCommandV2::AdvanceMigration {
                partition_id: PARTITION,
                migration_id: pending.migration_id,
                phase: CatchUp,
            };
            pending = updated(apply(&mut state, 6, "catch-up", advance).await, CatchUp);
            removal_index += 1;
        }
        state
            .apply([membership(removal_index, &[SOURCE], &[SOURCE])])
            .await
            .unwrap();
        let missing = Err(PartitionFenceError::TargetNotCommitted {
            target_owner: TARGET,
        });
        assert_eq!(
            state.validate_partition_write(fence).await.unwrap(),
            missing
        );
        // Recover one phase from disk and the other on a fresh snapshot receiver.
        let receiver = tempfile::tempdir().unwrap();
        let recovery_path = if pending_phase == CatchUp {
            let snapshot = state.build_snapshot().await.unwrap();
            open(receiver.path())
                .install_snapshot(&snapshot.meta, snapshot.snapshot)
                .await
                .unwrap();
            receiver.path()
        } else {
            dir.path()
        };
        drop(state);
        let mut state = open(recovery_path);
        assert_eq!(
            state.validate_partition_write(fence).await.unwrap(),
            missing
        );
        assert_migration(&state, &pending).await;
        let absent = state
            .partition_assignment(PARTITION)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(absent.ownership_epoch, old_epoch);

        let next_epoch = old_epoch + 1;
        let aborted = PartitionMigration {
            phase: Aborted,
            ..pending
        };
        for index in [removal_index + 1, removal_index + 2] {
            state
                .apply([membership(index, &both, &both)])
                .await
                .unwrap();
            let current = state
                .partition_assignment(PARTITION)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(current.owner, TARGET);
            assert_eq!(current.ownership_epoch, next_epoch);
            assert_authority(&state, &current, SOURCE, old_epoch).await;
            assert_migration(&state, &aborted).await;
        }
    }
}

#[tokio::test]
async fn cutover_requires_continuous_target_membership_across_snapshot_and_restart() {
    use MigrationPhase::{Aborted, CatchUp, Cutover, Prepare};
    let learner = NodeId::new(3);
    let all = [SOURCE, TARGET, learner];
    let membership = |index, members: &[NodeId]| {
        entry(
            index,
            EntryPayload::Membership(Membership::new(
                vec![BTreeSet::from([SOURCE])],
                members
                    .iter()
                    .map(|&id| (id, MetadataNode::default()))
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )),
        )
    };
    // A replacement target owner and a replacement non-owner replica both invalidate catch-up.
    for removed in [TARGET, learner] {
        let dir = tempfile::tempdir().unwrap();
        let mut state = open(dir.path());
        state.apply([membership(1, &all)]).await.unwrap();
        let result = apply(
            &mut state,
            2,
            "assign",
            MetadataCommandV2::AssignPartition {
                partition_id: PARTITION,
                owner: SOURCE,
                replicas: [SOURCE].into(),
                expected_epoch: Some(0),
            },
        )
        .await;
        let MetadataResult::PartitionAssigned { assignment, .. } = result else {
            panic!("expected assignment")
        };
        let prepare = MetadataCommand::V3(MetadataCommandV2::PrepareMigration {
            partition_id: PARTITION,
            expected_epoch: assignment.ownership_epoch,
            target_owner: TARGET,
            target_replicas: [TARGET, learner].into(),
        });
        let migration = updated(
            apply_versioned(&mut state, 3, "prepare", prepare.clone()).await,
            Prepare,
        );
        let advance = |migration_id, phase| {
            MetadataCommand::V3(MetadataCommandV2::AdvanceMigration {
                partition_id: PARTITION,
                migration_id,
                phase,
            })
        };
        updated(
            apply_versioned(
                &mut state,
                4,
                "catchup",
                advance(migration.migration_id, CatchUp),
            )
            .await,
            CatchUp,
        );
        state
            .apply([
                membership(
                    5,
                    &all.into_iter()
                        .filter(|id| *id != removed)
                        .collect::<Vec<_>>(),
                ),
                membership(6, &all),
            ])
            .await
            .unwrap();
        let receiver = tempfile::tempdir().unwrap();
        let snapshot = state.build_snapshot().await.unwrap();
        open(receiver.path())
            .install_snapshot(&snapshot.meta, snapshot.snapshot)
            .await
            .unwrap();
        drop(state);
        for path in [dir.path(), receiver.path()] {
            let mut state = open(path);
            let cutover = apply_versioned(
                &mut state,
                7,
                "cutover",
                advance(migration.migration_id, Cutover),
            )
            .await;
            assert!(
                matches!(cutover, MetadataResult::Rejected { message } if message.contains("continuity"))
            );
            assert_eq!(
                state.partition_assignment(PARTITION).await.unwrap(),
                Some(assignment.clone())
            );
            updated(
                apply_versioned(
                    &mut state,
                    8,
                    "abort",
                    advance(migration.migration_id, Aborted),
                )
                .await,
                Aborted,
            );
            let fresh = updated(
                apply_versioned(&mut state, 9, "reprepare", prepare.clone()).await,
                Prepare,
            );
            assert_ne!(fresh.migration_id, migration.migration_id);
            updated(
                apply_versioned(
                    &mut state,
                    10,
                    "recatchup",
                    advance(fresh.migration_id, CatchUp),
                )
                .await,
                CatchUp,
            );
            let sealed = updated(
                apply_versioned(
                    &mut state,
                    11,
                    "seal",
                    advance(fresh.migration_id, MigrationPhase::Sealing),
                )
                .await,
                MigrationPhase::Sealing,
            );
            // A receiver with only the snapshot (no original log or transport
            // connection) must still fence the source's otherwise valid epoch.
            let snapshot = state.build_snapshot().await.unwrap();
            let copy = tempfile::tempdir().unwrap();
            open(copy.path())
                .install_snapshot(&snapshot.meta, snapshot.snapshot)
                .await
                .unwrap();
            let mut restored = open(copy.path());
            assert_migration(&restored, &sealed).await;
            let fence = PartitionWriteFence {
                partition_id: PARTITION,
                source_node: TARGET,
                target_owner: SOURCE,
                ownership_epoch: assignment.ownership_epoch,
            };
            assert_eq!(
                restored.validate_partition_write(fence).await.unwrap(),
                Err(PartitionFenceError::PartitionSealed {
                    partition_id: PARTITION,
                    migration_id: fresh.migration_id
                })
            );
            updated(
                apply_versioned(
                    &mut restored,
                    12,
                    "abort-seal",
                    advance(fresh.migration_id, Aborted),
                )
                .await,
                Aborted,
            );
            assert_eq!(
                restored.validate_partition_write(fence).await.unwrap(),
                Ok(assignment.clone())
            );
            updated(
                apply_versioned(
                    &mut state,
                    12,
                    "recutover",
                    MetadataCommand::V4Cutover {
                        partition_id: PARTITION,
                        migration_id: fresh.migration_id,
                        sealed_source: Some(SOURCE),
                    },
                )
                .await,
                Cutover,
            );
            let current = state
                .partition_assignment(PARTITION)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                (current.owner, current.ownership_epoch),
                (TARGET, assignment.ownership_epoch + 1)
            );
        }
    }
}
