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
    let request = MetadataRequest {
        request_id: request_id.to_owned(),
        command: MetadataCommand::V2(command),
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

        let result = apply(&mut state, 6, "cutover", advance(Cutover)).await;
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

        let result = apply(&mut state, 7, "cleanup", advance(Cleanup)).await;
        let cleanup = updated(result, Cleanup);
        drop(state);
        let mut state = open(path);
        assert_migration(&state, &cleanup).await;
        // Retrying the epoch-changing entry must return its old result, not rewind Cleanup.
        let replay = apply(&mut state, 8, "cutover", advance(Cutover)).await;
        assert_eq!(updated(replay, Cutover), cutover);
        assert_migration(&state, &cleanup).await;
        assert_authority(&state, &target, SOURCE, source.ownership_epoch).await;
    }
}
