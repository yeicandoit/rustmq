use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::{
    MetadataCommandV2, MetadataResult, MigrationPhase, NodeId, PartitionAssignment,
    PartitionFenceError, PartitionMigration, PartitionWriteFence,
};

pub(crate) mod removal;

const MAX_PARTITION_REPLICAS: usize = 64;
const RENDEZVOUS_DOMAIN: &[u8] = b"rustmq-partition-rendezvous-v1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PartitionCandidate {
    pub partition_id: u32,
    pub owner: NodeId,
    pub replicas: BTreeSet<NodeId>,
}

pub fn rendezvous_partition_candidate(
    partition_id: u32,
    committed_voters: &BTreeSet<NodeId>,
    replication_factor: usize,
) -> Result<PartitionCandidate> {
    if replication_factor == 0 {
        bail!("partition replication factor must be greater than zero");
    }
    if replication_factor > MAX_PARTITION_REPLICAS {
        bail!("partition replication factor exceeds 64 nodes");
    }
    if committed_voters.contains(&NodeId::UNSET) {
        bail!("committed voter node ID must not be zero");
    }
    if replication_factor > committed_voters.len() {
        bail!(
            "partition replication factor {replication_factor} exceeds {} committed voters",
            committed_voters.len()
        );
    }

    let mut ranked = committed_voters
        .iter()
        .copied()
        .map(|node_id| {
            let mut input = Vec::with_capacity(RENDEZVOUS_DOMAIN.len() + 12);
            input.extend_from_slice(RENDEZVOUS_DOMAIN);
            input.extend_from_slice(&partition_id.to_be_bytes());
            input.extend_from_slice(&node_id.get().to_be_bytes());
            let digest = ring::digest::digest(&ring::digest::SHA256, &input);
            let mut score = [0_u8; 32];
            score.copy_from_slice(digest.as_ref());
            (node_id, score)
        })
        .collect::<Vec<_>>();
    ranked.sort_unstable_by(|(left_id, left_score), (right_id, right_score)| {
        right_score
            .cmp(left_score)
            .then_with(|| left_id.cmp(right_id))
    });
    let owner = ranked
        .first()
        .map(|(node_id, _)| *node_id)
        .context("partition candidate requires at least one committed voter")?;
    let replicas = ranked
        .into_iter()
        .take(replication_factor)
        .map(|(node_id, _)| node_id)
        .collect();
    Ok(PartitionCandidate {
        partition_id,
        owner,
        replicas,
    })
}

pub(crate) fn validate_partition_write(
    assignments: &BTreeMap<u32, PartitionAssignment>,
    migrations: &BTreeMap<u32, PartitionMigration>,
    committed_nodes: &BTreeSet<NodeId>,
    removal: Option<&super::types::MemberRemoval>,
    fence: PartitionWriteFence,
) -> std::result::Result<PartitionAssignment, PartitionFenceError> {
    if let Some(r) =
        removal.filter(|r| r.node_id == fence.source_node || r.node_id == fence.target_owner)
    {
        return Err(PartitionFenceError::MemberRevoking {
            node_id: r.node_id,
            generation: r.generation,
        });
    }
    if !committed_nodes.contains(&fence.source_node) {
        return Err(PartitionFenceError::SourceNotCommitted {
            source_node: fence.source_node,
        });
    }
    if !committed_nodes.contains(&fence.target_owner) {
        return Err(PartitionFenceError::TargetNotCommitted {
            target_owner: fence.target_owner,
        });
    }
    let assignment = assignments.get(&fence.partition_id).cloned().ok_or(
        PartitionFenceError::AssignmentNotFound {
            partition_id: fence.partition_id,
        },
    )?;
    if fence.target_owner != assignment.owner {
        return Err(PartitionFenceError::NotCurrentOwner {
            target_owner: fence.target_owner,
            current_owner: assignment.owner,
        });
    }
    if fence.ownership_epoch != assignment.ownership_epoch {
        return Err(PartitionFenceError::StaleEpoch {
            provided_epoch: fence.ownership_epoch,
            current_epoch: assignment.ownership_epoch,
        });
    }
    if let Some(migration) = migrations.get(&fence.partition_id) {
        if migration.phase == MigrationPhase::Sealing {
            return Err(PartitionFenceError::PartitionSealed {
                partition_id: fence.partition_id,
                migration_id: migration.migration_id,
            });
        }
    }
    Ok(assignment)
}

/// Apply this in the same state-machine transaction as the committed membership.
/// A NodeId can be reused: an owner returning as a learner is a new admission,
/// whereas promotion/demotion without removal does not change its authority.
pub(crate) fn apply_partition_membership(
    assignments: &mut BTreeMap<u32, PartitionAssignment>,
    migrations: &mut BTreeMap<u32, PartitionMigration>,
    revision: &mut u64,
    previous: &openraft::StoredMembership<NodeId, super::MetadataNode>,
    next: &openraft::Membership<NodeId, super::MetadataNode>,
) -> std::io::Result<()> {
    // A rejoined NodeId is not evidence that the replacement caught up. Record
    // removal even if the target is a non-owner learner. Never reset this bit
    // on re-admission; only a new Prepare can establish continuity again.
    for migration in migrations.values_mut() {
        if matches!(
            migration.phase,
            MigrationPhase::Prepare | MigrationPhase::CatchUp | MigrationPhase::Sealing
        ) && migration.target_membership_intact
            && migration
                .target_replicas
                .iter()
                .any(|id| next.get_node(id).is_none())
        {
            migration.target_membership_intact = false;
        }
    }
    let added: BTreeSet<_> = next
        .nodes()
        .map(|(id, _)| *id)
        .filter(|id| previous.membership().get_node(id).is_none())
        .collect();
    if added.is_empty() {
        return Ok(());
    }
    let affected: Vec<_> = assignments
        .values_mut()
        .filter(|a| added.contains(&a.owner))
        .collect();
    if affected.is_empty() {
        return Ok(());
    }
    let next_revision = revision
        .checked_add(1)
        .ok_or_else(|| std::io::Error::other("metadata revision exhausted"))?;
    // Check for overflow before mutating even the volatile state machine.
    if affected.iter().any(|a| a.ownership_epoch == u64::MAX) {
        return Err(std::io::Error::other("partition ownership epoch exhausted"));
    }
    for assignment in affected {
        assignment.ownership_epoch += 1;
        assignment.revision = next_revision;
        if let Some(migration) = migrations.get_mut(&assignment.partition_id) {
            if matches!(
                migration.phase,
                MigrationPhase::Prepare | MigrationPhase::CatchUp | MigrationPhase::Sealing
            ) {
                migration.phase = MigrationPhase::Aborted;
            }
        }
    }
    *revision = next_revision;
    Ok(())
}
pub(crate) fn apply_partition_command(
    assignments: &mut BTreeMap<u32, PartitionAssignment>,
    migrations: &mut BTreeMap<u32, PartitionMigration>,
    revision: &mut u64,
    committed_nodes: &BTreeSet<NodeId>,
    command: MetadataCommandV2,
    guarded: bool,
) -> MetadataResult {
    let plan = matches!(command, MetadataCommandV2::PlanPartition { .. });
    match command {
        MetadataCommandV2::AssignPartition {
            partition_id,
            owner,
            replicas,
            expected_epoch,
        }
        | MetadataCommandV2::PlanPartition {
            partition_id,
            owner,
            replicas,
            expected_epoch,
        } => {
            if migrations
                .get(&partition_id)
                .is_some_and(|m| m.phase.active())
            {
                return rejected("partition migration is in progress");
            }
            if plan {
                if let Some(source) = assignments.get(&partition_id) {
                    if source.owner != owner || source.replicas != replicas {
                        return prepare_migration(
                            migrations,
                            revision,
                            committed_nodes,
                            source,
                            expected_epoch.unwrap_or(source.ownership_epoch),
                            owner,
                            replicas,
                            guarded,
                        );
                    }
                }
            }
            apply_assignment(
                assignments,
                revision,
                committed_nodes,
                partition_id,
                owner,
                replicas,
                expected_epoch,
            )
        }
        MetadataCommandV2::PrepareMigration {
            partition_id,
            expected_epoch,
            target_owner,
            target_replicas,
        } => {
            let Some(source) = assignments.get(&partition_id) else {
                return rejected("cannot migrate an unassigned partition");
            };
            prepare_migration(
                migrations,
                revision,
                committed_nodes,
                source,
                expected_epoch,
                target_owner,
                target_replicas,
                guarded,
            )
        }
        MetadataCommandV2::AdvanceMigration {
            partition_id,
            migration_id,
            phase: MigrationPhase::Cutover,
        } => apply_cutover(
            assignments,
            migrations,
            revision,
            committed_nodes,
            partition_id,
            migration_id,
            CutoverAuthority::Legacy { guarded },
        ),
        MetadataCommandV2::AdvanceMigration {
            partition_id,
            migration_id,
            phase,
        } => {
            let Some(migration) = migrations.get_mut(&partition_id) else {
                return rejected("partition has no migration");
            };
            if migration.migration_id != migration_id {
                return rejected("stale partition migration ID");
            }
            if phase == migration.phase {
                return MetadataResult::MigrationUpdated {
                    migration: migration.clone(),
                };
            }
            use MigrationPhase::{Aborted, CatchUp, Cleanup, Cutover, Prepare, Sealing};
            match (migration.phase, phase) {
                (CatchUp, Sealing) if !migration.target_membership_intact => {
                    return rejected("target membership continuity not established; abort and prepare a new migration");
                }
                (Prepare, CatchUp)
                | (CatchUp, Sealing)
                | (Cutover, Cleanup)
                | (Prepare | CatchUp | Sealing, Aborted) => {
                    let Some(next) = revision.checked_add(1) else {
                        return rejected("metadata revision exhausted");
                    };
                    *revision = next;
                }
                _ => return rejected("invalid partition migration phase transition"),
            }
            migration.phase = phase;
            MetadataResult::MigrationUpdated {
                migration: migration.clone(),
            }
        }
    }
}

pub(crate) enum CutoverAuthority {
    Legacy { guarded: bool },
    Sealed(Option<NodeId>),
}
pub(crate) fn apply_cutover(
    assignments: &mut BTreeMap<u32, PartitionAssignment>,
    migrations: &mut BTreeMap<u32, PartitionMigration>,
    revision: &mut u64,
    committed_nodes: &BTreeSet<NodeId>,
    partition_id: u32,
    migration_id: u64,
    authority: CutoverAuthority,
) -> MetadataResult {
    use MigrationPhase::{CatchUp, Cutover, Sealing};
    let Some(migration) = migrations.get_mut(&partition_id) else {
        return rejected("partition has no migration");
    };
    if migration.migration_id != migration_id {
        return rejected("stale partition migration ID");
    }
    if migration.phase != Cutover {
        let require_continuity = match (migration.phase, authority) {
            (CatchUp, CutoverAuthority::Legacy { guarded }) => guarded,
            (Sealing, CutoverAuthority::Sealed(source)) => {
                if source != Some(migration.source.owner) {
                    return rejected("cutover requires confirmation from the sealed source owner");
                }
                true
            }
            _ => return rejected("invalid partition migration phase transition"),
        };
        if require_continuity && !migration.target_membership_intact {
            return rejected(
                "target membership continuity not established; abort and prepare a new migration",
            );
        }
        let result = apply_assignment(
            assignments,
            revision,
            committed_nodes,
            partition_id,
            migration.target_owner,
            migration.target_replicas.clone(),
            Some(migration.source.ownership_epoch),
        );
        if !matches!(result, MetadataResult::PartitionAssigned { .. }) {
            return result;
        }
        migration.phase = Cutover;
    }
    MetadataResult::MigrationUpdated {
        migration: migration.clone(),
    }
}
#[allow(clippy::too_many_arguments)]
fn prepare_migration(
    migrations: &mut BTreeMap<u32, PartitionMigration>,
    revision: &mut u64,
    committed_nodes: &BTreeSet<NodeId>,
    source: &PartitionAssignment,
    expected_epoch: u64,
    target_owner: NodeId,
    target_replicas: BTreeSet<NodeId>,
    target_membership_intact: bool,
) -> MetadataResult {
    let partition_id = source.partition_id;
    if source.ownership_epoch != expected_epoch {
        return MetadataResult::PartitionEpochConflict {
            partition_id,
            current: Some(source.clone()),
        };
    }
    if migrations
        .get(&partition_id)
        .is_some_and(|m| m.phase.active())
    {
        return rejected("partition migration is in progress");
    }
    if source.owner == target_owner && source.replicas == target_replicas {
        return rejected("migration must change the partition placement");
    }
    if let Err(message) = validate_placement(committed_nodes, target_owner, &target_replicas) {
        return rejected(&message);
    }
    let Some(migration_id) = revision.checked_add(1) else {
        return rejected("metadata revision exhausted");
    };
    let migration = PartitionMigration {
        migration_id,
        phase: MigrationPhase::Prepare,
        source: source.clone(),
        target_owner,
        target_replicas,
        target_membership_intact,
    };
    migrations.insert(partition_id, migration.clone());
    *revision = migration_id;
    MetadataResult::MigrationUpdated { migration }
}

fn validate_placement(
    committed_nodes: &BTreeSet<NodeId>,
    owner: NodeId,
    replicas: &BTreeSet<NodeId>,
) -> Result<(), String> {
    if !owner.is_set() {
        return Err("partition owner node ID must not be zero".into());
    }
    if replicas.is_empty() {
        return Err("partition replica set must not be empty".into());
    }
    if replicas.len() > MAX_PARTITION_REPLICAS {
        return Err("partition replica set exceeds 64 nodes".into());
    }
    if replicas.contains(&NodeId::UNSET) {
        return Err("partition replica node ID must not be zero".into());
    }
    if !replicas.contains(&owner) {
        return Err("partition replica set must include the owner".into());
    }
    if !committed_nodes.contains(&owner) {
        return Err("partition owner must be a committed Raft member".into());
    }
    if let Some(node) = replicas.iter().find(|node| !committed_nodes.contains(node)) {
        return Err(format!(
            "partition replica {node} must be a committed Raft member"
        ));
    }
    Ok(())
}

fn apply_assignment(
    assignments: &mut BTreeMap<u32, PartitionAssignment>,
    revision: &mut u64,
    committed_nodes: &BTreeSet<NodeId>,
    partition_id: u32,
    owner: NodeId,
    replicas: BTreeSet<NodeId>,
    expected_epoch: Option<u64>,
) -> MetadataResult {
    if let Err(message) = validate_placement(committed_nodes, owner, &replicas) {
        return rejected(&message);
    }

    let current = assignments.get(&partition_id).cloned();
    let current_epoch = current
        .as_ref()
        .map_or(0, |assignment| assignment.ownership_epoch);
    if expected_epoch.is_some_and(|expected| expected != current_epoch) {
        return MetadataResult::PartitionEpochConflict {
            partition_id,
            current,
        };
    }
    if let Some(current) = current.as_ref() {
        if current.owner == owner && current.replicas == replicas {
            return MetadataResult::PartitionUnchanged {
                assignment: current.clone(),
            };
        }
    }

    let Some(ownership_epoch) = current_epoch.checked_add(1) else {
        return rejected("partition ownership epoch exhausted");
    };
    let Some(next_revision) = revision.checked_add(1) else {
        return rejected("metadata revision exhausted");
    };
    let assignment = PartitionAssignment {
        partition_id,
        owner,
        replicas,
        ownership_epoch,
        revision: next_revision,
    };
    *revision = next_revision;
    assignments.insert(partition_id, assignment.clone());
    MetadataResult::PartitionAssigned {
        assignment,
        previous: current,
    }
}

fn rejected(message: &str) -> MetadataResult {
    MetadataResult::Rejected {
        message: message.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(owner: u64, replicas: &[u64], expected_epoch: Option<u64>) -> MetadataCommandV2 {
        MetadataCommandV2::AssignPartition {
            partition_id: 7,
            owner: NodeId::new(owner),
            replicas: replicas.iter().copied().map(NodeId::new).collect(),
            expected_epoch,
        }
    }

    #[test]
    fn partition_write_fence_rejects_stale_owner_epoch_and_uncommitted_source() {
        let members = [NodeId::new(1), NodeId::new(2)].into_iter().collect();
        let assignments = BTreeMap::from([(
            7,
            PartitionAssignment {
                partition_id: 7,
                owner: NodeId::new(2),
                replicas: BTreeSet::from([NodeId::new(1), NodeId::new(2)]),
                ownership_epoch: 3,
                revision: 9,
            },
        )]);
        let valid = PartitionWriteFence {
            partition_id: 7,
            source_node: NodeId::new(1),
            target_owner: NodeId::new(2),
            ownership_epoch: 3,
        };
        assert_eq!(
            validate_partition_write(&assignments, &BTreeMap::new(), &members, None, valid)
                .expect("valid partition fence")
                .owner,
            NodeId::new(2)
        );
        assert!(matches!(
            validate_partition_write(
                &assignments,
                &BTreeMap::new(),
                &members,
                None,
                PartitionWriteFence {
                    target_owner: NodeId::new(1),
                    ..valid
                },
            ),
            Err(PartitionFenceError::NotCurrentOwner { current_owner, .. })
                if current_owner == NodeId::new(2)
        ));
        assert!(matches!(
            validate_partition_write(
                &assignments,
                &BTreeMap::new(),
                &members,
                None,
                PartitionWriteFence {
                    ownership_epoch: 2,
                    ..valid
                },
            ),
            Err(PartitionFenceError::StaleEpoch {
                current_epoch: 3,
                ..
            })
        ));
        assert!(matches!(
            validate_partition_write(
                &assignments,
                &BTreeMap::new(),
                &members,
                None,
                PartitionWriteFence {
                    source_node: NodeId::new(3),
                    ..valid
                },
            ),
            Err(PartitionFenceError::SourceNotCommitted { .. })
        ));
    }

    #[test]
    fn rendezvous_candidates_are_stable_bounded_and_use_only_committed_voters() {
        let voters = [NodeId::new(9), NodeId::new(2), NodeId::new(5)]
            .into_iter()
            .collect();
        let first = rendezvous_partition_candidate(42, &voters, 2).expect("candidate");
        let second = rendezvous_partition_candidate(42, &voters, 2).expect("stable candidate");
        assert_eq!(first, second);
        assert_eq!(first.replicas.len(), 2);
        assert!(first.replicas.contains(&first.owner));
        assert!(first.replicas.is_subset(&voters));

        assert!(rendezvous_partition_candidate(42, &voters, 0).is_err());
        assert!(rendezvous_partition_candidate(42, &voters, 4).is_err());
    }

    #[test]
    fn assignment_epochs_increase_only_when_committed_ownership_changes() {
        let members = [1, 2, 3].into_iter().map(NodeId::new).collect();
        let mut assignments = BTreeMap::new();
        let mut migrations = BTreeMap::new();
        let mut revision = 0;

        let first = apply_partition_command(
            &mut assignments,
            &mut migrations,
            &mut revision,
            &members,
            command(1, &[1, 2], Some(0)),
            true,
        );
        let MetadataResult::PartitionAssigned { assignment, .. } = first else {
            panic!("expected assignment");
        };
        assert_eq!(assignment.ownership_epoch, 1);
        assert_eq!(assignment.revision, 1);

        let unchanged = apply_partition_command(
            &mut assignments,
            &mut migrations,
            &mut revision,
            &members,
            command(1, &[1, 2], Some(1)),
            true,
        );
        assert!(matches!(
            unchanged,
            MetadataResult::PartitionUnchanged { assignment }
                if assignment.ownership_epoch == 1
        ));
        assert_eq!(revision, 1);

        let changed = apply_partition_command(
            &mut assignments,
            &mut migrations,
            &mut revision,
            &members,
            command(2, &[2, 3], Some(1)),
            true,
        );
        let MetadataResult::PartitionAssigned {
            assignment,
            previous,
        } = changed
        else {
            panic!("expected changed assignment");
        };
        assert_eq!(assignment.ownership_epoch, 2);
        assert_eq!(assignment.revision, 2);
        assert_eq!(previous.expect("previous assignment").owner, NodeId::new(1));
    }

    #[test]
    fn migration_blocks_competing_commands_and_can_abort_after_member_removal() {
        use MigrationPhase::{Aborted, CatchUp, Cleanup, Cutover, Prepare};

        let (one, two) = (NodeId::new(1), NodeId::new(2));
        let members = BTreeSet::from([one, two]);
        let remaining = BTreeSet::from([one]);
        let (mut assignments, mut migrations, mut revision) = Default::default();
        let mut apply = |members: &BTreeSet<_>, cmd| {
            apply_partition_command(
                &mut assignments,
                &mut migrations,
                &mut revision,
                members,
                cmd,
                true,
            )
        };
        let prepare = MetadataCommandV2::PrepareMigration {
            partition_id: 7,
            expected_epoch: 1,
            target_owner: two,
            target_replicas: BTreeSet::from([two]),
        };
        let advance = |migration_id, phase| MetadataCommandV2::AdvanceMigration {
            partition_id: 7,
            migration_id,
            phase,
        };
        let rejected = |result| {
            assert!(
                matches!(result, MetadataResult::Rejected { .. }),
                "{result:?}"
            )
        };
        rejected(apply(&members, prepare.clone()));
        assert!(matches!(
            apply(&members, command(1, &[1], Some(0))),
            MetadataResult::PartitionAssigned { .. }
        ));
        rejected(apply(&remaining, prepare.clone()));
        let MetadataResult::MigrationUpdated { migration } = apply(&members, prepare.clone())
        else {
            panic!("expected a migration");
        };
        let id = migration.migration_id;
        assert_eq!((id, migration.phase), (2, Prepare));
        rejected(apply(&members, advance(id, Cutover)));
        rejected(apply(&members, advance(id, Cleanup)));
        rejected(apply(&members, prepare.clone()));
        rejected(apply(&members, command(2, &[2], None)));
        assert!(matches!(
            apply(&members, advance(id, CatchUp)),
            MetadataResult::MigrationUpdated { .. }
        ));
        rejected(apply(&remaining, advance(id, Cutover)));
        assert!(matches!(
            apply(&remaining, advance(id, Aborted)),
            MetadataResult::MigrationUpdated { .. }
        ));

        let MetadataResult::MigrationUpdated {
            migration: replacement,
        } = apply(&members, prepare)
        else {
            panic!("aborting must leave the source epoch available to replan");
        };
        assert_eq!(
            (replacement.migration_id, replacement.source.ownership_epoch),
            (5, 1)
        );
        rejected(apply(&members, advance(id, CatchUp)));
        for phase in [CatchUp, Cutover] {
            assert!(matches!(
                apply(&members, advance(5, phase)),
                MetadataResult::MigrationUpdated { .. }
            ));
        }
        rejected(apply(&members, advance(5, Aborted)));
        rejected(apply(&members, command(1, &[1], Some(2))));
        assert!(matches!(
            apply(&members, advance(5, Cleanup)),
            MetadataResult::MigrationUpdated { .. }
        ));
        assert_eq!(revision, 8);
        assert_eq!(
            (assignments[&7].owner, assignments[&7].ownership_epoch),
            (two, 2)
        );
    }

    #[test]
    fn stale_epochs_and_uncommitted_replicas_fail_closed() {
        let members = [1, 2].into_iter().map(NodeId::new).collect();
        let mut assignments = BTreeMap::new();
        let mut migrations = BTreeMap::new();
        let mut revision = 0;
        let _ = apply_partition_command(
            &mut assignments,
            &mut migrations,
            &mut revision,
            &members,
            command(1, &[1, 2], Some(0)),
            true,
        );

        assert!(matches!(
            apply_partition_command(
                &mut assignments,
                &mut migrations,
                &mut revision,
                &members,
                command(2, &[1, 2], Some(0)),
                true,
            ),
            MetadataResult::PartitionEpochConflict { current: Some(current), .. }
                if current.ownership_epoch == 1
        ));
        assert!(matches!(
            apply_partition_command(
                &mut assignments,
                &mut migrations,
                &mut revision,
                &members,
                command(1, &[1, 3], Some(1)),
                true,
            ),
            MetadataResult::Rejected { message }
                if message.contains("committed Raft member")
        ));
        assert_eq!(revision, 1);
    }
}
