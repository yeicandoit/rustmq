use std::collections::{BTreeMap, BTreeSet};

use openraft::{LogId, Membership, StoredMembership};

use crate::cluster::{
    types::MemberRemoval, MetadataNode, MetadataResult, NodeId, PartitionAssignment,
};

pub(crate) fn begin(
    pending: &mut Option<MemberRemoval>,
    revision: &mut u64,
    assignments: &BTreeMap<u32, PartitionAssignment>,
    membership: &StoredMembership<NodeId, MetadataNode>,
    node_id: NodeId,
    expected_membership: LogId<NodeId>,
) -> MetadataResult {
    if membership.log_id() != &Some(expected_membership) {
        return super::rejected("membership changed before removal");
    }
    if membership.membership().get_node(&node_id).is_none() {
        return super::rejected("node is not a committed member");
    }
    if membership.voter_ids().eq(std::iter::once(node_id)) {
        return super::rejected("cannot remove the last voter");
    }
    if let Some(removal) = pending {
        return if removal.node_id == node_id {
            MetadataResult::RemovalPrepared {
                removal: removal.clone(),
            }
        } else {
            super::rejected("another member removal is in progress")
        };
    }
    let Some(generation) = revision.checked_add(1) else {
        return super::rejected("metadata revision exhausted");
    };
    // Sources can send to any partition, not just partitions they replicate.
    let owners = assignments
        .values()
        .map(|a| a.owner)
        .filter(|id| membership.membership().get_node(id).is_some())
        .collect();
    let removal = MemberRemoval {
        node_id,
        generation,
        owners,
    };
    *pending = Some(removal.clone());
    *revision = generation;
    MetadataResult::RemovalPrepared { removal }
}

pub(crate) fn placement_nodes(
    membership: &StoredMembership<NodeId, MetadataNode>,
    pending: Option<&MemberRemoval>,
) -> BTreeSet<NodeId> {
    membership
        .nodes()
        .map(|(id, _)| *id)
        .filter(|id| !pending.is_some_and(|r| r.node_id == *id))
        .collect()
}

pub(crate) fn finish_if_absent(
    pending: &mut Option<MemberRemoval>,
    membership: &Membership<NodeId, MetadataNode>,
) {
    if pending
        .as_ref()
        .is_some_and(|r| membership.get_node(&r.node_id).is_none())
    {
        *pending = None;
    }
}
