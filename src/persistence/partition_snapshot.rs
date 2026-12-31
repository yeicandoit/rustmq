//! Read-only source image for partition catch-up. No metadata or broker side effects.
use super::*;
use crate::cluster::forward::key_partition;

/// A repeatable point-in-time view. Drop promptly to release old redb pages.
/// A consumer must discard its staged image if `visit` returns an error.
pub struct PartitionSnapshot {
    pub(super) capture: std::sync::Weak<()>,
    partition: u32,
    transaction: redb::ReadTransaction,
}
impl PartitionSnapshot {
    pub(super) fn new(partition: u32, transaction: redb::ReadTransaction) -> Self {
        Self {
            capture: Default::default(),
            partition,
            transaction,
        }
    }
    pub fn partition(&self) -> u32 {
        self.partition
    }
    /// Stream one record at a time. The revision index includes deleted keys, unlike
    /// the value tables. Session and pending Will share the client ID partition.
    pub fn visit(&self, mut emit: impl FnMut(StoreOperation) -> Result<()>) -> Result<()> {
        let mut cursor = SnapshotCursor::new(self)?;
        while let Some(op) = cursor.next(usize::MAX, || false)? {
            emit(op)?;
        }
        Ok(())
    }
}
// redb's owned range and table keep the original read transaction pinned.
pub(super) struct SnapshotCursor {
    partition: u32,
    families: std::vec::IntoIter<Family>,
    current: Option<Family>,
}
struct Family {
    prefix: &'static str,
    revisions: redb::Range<'static, &'static str, &'static [u8]>,
    values: redb::ReadOnlyTable<&'static str, &'static [u8]>,
}
impl SnapshotCursor {
    pub(super) fn new(snapshot: &PartitionSnapshot) -> Result<Self> {
        let revisions = snapshot.transaction.open_table(META)?;
        let mut families = Vec::new();
        for (prefix, table) in [
            (SESSION_REVISION_PREFIX, SESSIONS),
            (WILL_REVISION_PREFIX, WILLS),
            (RETAINED_REVISION_PREFIX, RETAINED),
        ] {
            families.push(Family {
                prefix,
                revisions: revisions.range(prefix..)?,
                values: snapshot.transaction.open_table(table)?,
            });
        }
        let mut families = families.into_iter();
        Ok(Self {
            partition: snapshot.partition,
            current: families.next(),
            families,
        })
    }
    pub(super) fn next(
        &mut self,
        limit: usize,
        stopped: impl Fn() -> bool,
    ) -> Result<Option<StoreOperation>> {
        while let Some(family) = self.current.as_mut() {
            for entry in family.revisions.by_ref() {
                anyhow::ensure!(!stopped(), "partition export dropped");
                let (key, rev) = entry?;
                let Some(id) = key.value().strip_prefix(family.prefix) else {
                    break;
                };
                if key_partition(id) != self.partition {
                    continue;
                }
                let value = family.values.get(id)?;
                let bytes = value.as_ref().map(|v| v.value());
                anyhow::ensure!(
                    id.len().saturating_add(bytes.map_or(0, <[u8]>::len)) <= limit,
                    "partition export record exceeds byte limit"
                );
                return decode_business_record(
                    family.prefix,
                    id,
                    serde_json::from_slice(rev.value())?,
                    bytes,
                )
                .map(Some);
            }
            self.current = self.families.next();
        }
        Ok(None)
    }
}
// Shared by the pinned base image and the committed batches that follow it.
pub(super) fn decode_business_record(
    prefix: &str,
    id: &str,
    revision: u64,
    value: Option<&[u8]>,
) -> Result<StoreOperation> {
    anyhow::ensure!(
        revision > 0 && revision < u64::MAX,
        "invalid partition snapshot revision"
    );
    let op = match (prefix, value) {
        (SESSION_REVISION_PREFIX, Some(bytes)) => {
            let record = serde_json::from_slice(bytes)?;
            validate_session(id, &record)?;
            StoreOperation::PutSession {
                client_id: id.into(),
                record,
            }
        }
        (WILL_REVISION_PREFIX, Some(bytes)) => {
            let record = serde_json::from_slice(bytes)?;
            validate_pending_will(id, &record)?;
            StoreOperation::PutWill {
                client_id: id.into(),
                record,
            }
        }
        (RETAINED_REVISION_PREFIX, Some(bytes)) => {
            let record = serde_json::from_slice(bytes)?;
            validate_retained(id, &record)?;
            StoreOperation::PutRetained {
                topic: id.into(),
                record,
            }
        }
        (SESSION_REVISION_PREFIX, None) => {
            validate_client_id(id)?;
            StoreOperation::DeleteSession {
                client_id: id.into(),
                revision,
            }
        }
        (WILL_REVISION_PREFIX, None) => {
            validate_client_id(id)?;
            StoreOperation::DeleteWill {
                client_id: id.into(),
                revision,
            }
        }
        (RETAINED_REVISION_PREFIX, None) => {
            validate_topic_name(id)?;
            StoreOperation::DeleteRetained {
                topic: id.into(),
                revision,
            }
        }
        _ => bail!("unknown business record family"),
    };
    anyhow::ensure!(
        op.revision() == revision,
        "partition snapshot record/revision mismatch"
    );
    Ok(op)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::forward::topic_partition;

    #[test]
    fn invalid_retained_value_cannot_be_exported_as_valid_data() {
        let dir = tempfile::tempdir().unwrap();
        let config = PersistenceConfig {
            enabled: true,
            path: dir.path().join("source.redb"),
            ..Default::default()
        };
        let (store, _) = open_store(&config).unwrap();
        store
            .apply_immediate(vec![StoreOperation::PutRetained {
                topic: "original".into(),
                record: PersistentRetained {
                    revision: 1,
                    publish: PersistentPublish {
                        topic: "different".into(),
                        payload: vec![1],
                        qos: 0,
                        dup: false,
                        retain: true,
                        packet_id: None,
                        expires_at_epoch_ms: None,
                        subscription_identifiers: vec![],
                    },
                },
            }])
            .unwrap();
        let err = store
            .partition_snapshot(topic_partition("original"))
            .unwrap()
            .visit(|_| panic!("invalid value emitted"))
            .unwrap_err();
        assert!(err.to_string().contains("key/topic mismatch"));
    }
    #[test]
    fn queued_atomic_batches_are_visible_as_a_unit_and_tombstones_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let config = PersistenceConfig {
            enabled: true,
            sync: false,
            path: dir.path().join("source.redb"),
            ..Default::default()
        };
        let id = "snapshot_client";
        let partition = topic_partition(id);
        assert_eq!(partition, 125);
        let other = "forward/other-1522";
        assert_ne!(topic_partition(other), partition);
        let (store, _) = open_store(&config).unwrap();
        let publish = PersistentPublish {
            dup: false,
            qos: 1,
            retain: true,
            topic: id.into(),
            packet_id: None,
            payload: vec![19],
            expires_at_epoch_ms: Some(5000),
            subscription_identifiers: vec![],
        };
        let session = PersistentSession {
            client_id: id.into(),
            revision: 1,
            principal: None,
            online: false,
            online_generation: None,
            last_alive_epoch_ms: 12,
            expiry_interval: u32::MAX,
            expires_at_epoch_ms: None,
            active_will: None,
            receive_maximum: 32,
            subscriptions: vec![],
            inflight: vec![],
            offline_queue: vec![PersistentQueuedDelivery {
                publish: publish.clone(),
            }],
        };
        let will = PersistentPendingWill {
            client_id: id.into(),
            revision: 2,
            generation: 6,
            principal: None,
            publisher_username: None,
            publisher_peerhost: "127.0.0.1".into(),
            will: PersistentWillMessage {
                topic: other.into(),
                payload: vec![1],
                qos: 1,
                retain: false,
                delay_interval: 1,
                message_expiry_interval: None,
            },
            fire_at_epoch_ms: 1000,
            firing: false,
        };
        store
            .apply(vec![
                StoreOperation::PutSession {
                    client_id: id.into(),
                    record: session,
                },
                StoreOperation::PutWill {
                    client_id: id.into(),
                    record: will,
                },
                StoreOperation::PutRetained {
                    topic: id.into(),
                    record: PersistentRetained {
                        revision: 3,
                        publish,
                    },
                },
                StoreOperation::DeleteRetained {
                    topic: other.into(),
                    revision: 4,
                },
                StoreOperation::DeleteDashboardUser {
                    username: id.into(),
                    revision: 5,
                },
            ])
            .unwrap();
        let before = store.partition_snapshot(partition).unwrap();
        store
            .apply_immediate(vec![
                StoreOperation::DeleteSession {
                    client_id: id.into(),
                    revision: 7,
                },
                StoreOperation::DeleteWill {
                    client_id: id.into(),
                    revision: 8,
                },
                StoreOperation::DeleteRetained {
                    topic: id.into(),
                    revision: 9,
                },
            ])
            .unwrap();
        let mut image = vec![];
        before
            .visit(|op| {
                image.push(op);
                Ok(())
            })
            .unwrap();
        assert!(
            matches!(&image[..], [StoreOperation::PutSession { record: s, .. }, StoreOperation::PutWill { record: w, .. }, StoreOperation::PutRetained { record: r, .. }] if s.offline_queue[0].publish.payload == [19] && w.will.topic == other && r.publish.expires_at_epoch_ms == Some(5000))
        );
        drop(before);
        drop(store);
        let (store, _) = open_store(&config).unwrap();
        let snapshot = store.partition_snapshot(partition).unwrap();
        let mut deleted = vec![];
        snapshot
            .visit(|op| {
                deleted.push(op);
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            &deleted[..],
            [
                StoreOperation::DeleteSession { revision: 7, .. },
                StoreOperation::DeleteWill { revision: 8, .. },
                StoreOperation::DeleteRetained { revision: 9, .. }
            ]
        ));
        assert!(store.partition_snapshot(1024).is_err());
    }
}
