use super::*;
use crate::cluster::forward::key_partition;
use serde_json::{json, Value};

const KEY: &str = "snapshot_client";
fn store() -> (tempfile::TempDir, Arc<dyn DurableStore>) {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = open_store(&PersistenceConfig {
        enabled: true,
        sync: false,
        path: dir.path().join("source.redb"),
        ..Default::default()
    })
    .unwrap();
    (dir, store)
}
fn export(store: &dyn DurableStore) -> PartitionExport {
    let (base, tail) = store.partition_catch_up(key_partition(KEY)).unwrap();
    PartitionExport::new(base, tail).unwrap()
}
fn put(revision: u64, size: usize) -> StoreOperation {
    StoreOperation::PutRetained {
        topic: KEY.into(),
        record: PersistentRetained {
            revision,
            publish: PersistentPublish {
                topic: KEY.into(),
                qos: 0,
                retain: true,
                dup: false,
                packet_id: None,
                expires_at_epoch_ms: None,
                subscription_identifiers: vec![],
                payload: vec![255; size],
            },
        },
    }
}
fn delete(revision: u64) -> StoreOperation {
    StoreOperation::DeleteRetained {
        topic: KEY.into(),
        revision,
    }
}
async fn frame(export: &mut PartitionExport) -> (Value, usize) {
    let mut bytes = vec![];
    let mut count = 0;
    loop {
        let chunk = export.next_chunk().await.unwrap().unwrap();
        assert!((1..=CHUNK_BYTES).contains(&chunk.len()));
        count += 1;
        bytes.extend(chunk);
        if bytes.ends_with(b"\n") {
            break;
        }
    }
    (serde_json::from_slice(&bytes).unwrap(), count)
}
#[tokio::test]
async fn large_records_span_chunks_and_commits_follow_the_base() {
    let (_dir, store) = store();
    let size = CHUNK_BYTES + 1;
    store.apply(vec![put(1, size)]).unwrap();
    let mut stream = export(&*store);
    store
        .apply(vec![
            delete(2),
            put(3, size),
            StoreOperation::DeleteDashboardUser {
                username: KEY.into(),
                revision: 4,
            },
        ])
        .unwrap();
    assert_eq!(
        frame(&mut stream).await.0,
        json!({"type":"snapshot_begin","format":"rustmq.partition","partition":key_partition(KEY),"version":1})
    );
    for revision in [1, 3] {
        let (row, chunks) = frame(&mut stream).await;
        assert!(chunks > 1);
        assert_eq!(row["type"], "put_retained");
        assert_eq!(row["topic"], KEY);
        let record: PersistentRetained = serde_json::from_value(row["record"].clone()).unwrap();
        assert_eq!(record.revision, revision);
        assert_eq!(record.publish.payload, vec![255; size]);
        if revision == 1 {
            assert_eq!(frame(&mut stream).await.0, json!({"type":"snapshot_end"}));
            assert_eq!(
                frame(&mut stream).await.0,
                json!({"type":"transaction_begin","position":1})
            );
            assert_eq!(
                frame(&mut stream).await.0,
                json!({"type":"delete_retained","topic":KEY,"revision":2})
            );
        }
    }
    assert_eq!(
        frame(&mut stream).await.0,
        json!({"type":"transaction_end","position":1})
    );
    assert!(stream.next_chunk().await.unwrap().is_none());
    assert!(stream.next_chunk().await.unwrap().is_none());
    store.apply(vec![delete(5)]).unwrap();
    assert_eq!(
        frame(&mut stream).await.0,
        json!({"type":"transaction_begin","position":2})
    );
    assert_eq!(frame(&mut stream).await.0["revision"], 5);
    assert_eq!(
        frame(&mut stream).await.0,
        json!({"type":"transaction_end","position":2})
    );
    assert!(stream.next_chunk().await.unwrap().is_none());
}

#[test]
fn canceled_tail_poll_retains_the_read_and_drop_releases_capture() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let (_dir, store) = store();
        let mut stream = export(&*store);
        assert_eq!(frame(&mut stream).await.0["type"], "snapshot_begin");
        assert_eq!(frame(&mut stream).await.0["type"], "snapshot_end");
        store.apply(vec![put(1, CHUNK_BYTES)]).unwrap();
        // Occupy the only blocking slot so cancellation occurs precisely after
        // dispatch and before delivery, independent of scheduling speed.
        let (release, held) = mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || held.recv());
        tokio::select! { biased;
            _ = stream.next_chunk() => panic!("queued worker unexpectedly completed"),
            _ = std::future::ready(()) => {}
        }
        assert!(stream.pending.is_some());
        release.send(()).unwrap();
        blocker.await.unwrap().unwrap();
        assert_eq!(
            frame(&mut stream).await.0,
            json!({"type":"transaction_begin","position":1})
        );
        assert_eq!(
            stream.next_chunk().await.unwrap().unwrap().len(),
            CHUNK_BYTES
        );
        assert!(stream.pending.is_none()); // no worker parked behind a slow reader
        drop(stream);
        let _fresh = export(&*store);
    });
}

#[tokio::test]
async fn snapshot_is_lazy_and_rejects_an_oversized_row_before_encoding_it() {
    let (_dir, store) = store();
    // The session tombstone precedes the oversized retained record. It must be
    // readable before the exporter even tries to decode that second record.
    store
        .apply(vec![
            StoreOperation::DeleteSession {
                client_id: KEY.into(),
                revision: 1,
            },
            put(2, SNAPSHOT_ROW_BYTES / 4),
        ])
        .unwrap();
    let mut stream = export(&*store);
    assert_eq!(frame(&mut stream).await.0["type"], "snapshot_begin");
    assert_eq!(frame(&mut stream).await.0["type"], "delete_session");
    assert!(stream
        .next_chunk()
        .await
        .unwrap_err()
        .to_string()
        .contains("exceeds byte limit"));
    assert!(stream.next_chunk().await.is_err());
    let _fresh = export(&*store);
}

#[test]
fn rejects_unpaired_snapshot_and_advanced_cursor() {
    let (_dir, store) = store();
    let p = key_partition(KEY);
    let (base, mut tail) = store.partition_catch_up(p).unwrap();
    let unrelated = store.partition_snapshot(p).unwrap();
    assert!(PartitionExport::new(unrelated, tail.clone()).is_err());
    store.apply(vec![delete(1)]).unwrap();
    tail.next_batch().unwrap().unwrap();
    assert!(PartitionExport::new(base, tail).is_err());
}

#[tokio::test]
async fn invalid_replay_row_never_closes_a_partial_transaction() {
    let (_dir, store) = store();
    let mut stream = export(&*store);
    let mut invalid = put(2, 0);
    if let StoreOperation::PutRetained { record, .. } = &mut invalid {
        record.publish.topic = "wrong".into();
    }
    store.apply(vec![delete(1), invalid]).unwrap();
    for expected in [
        "snapshot_begin",
        "snapshot_end",
        "transaction_begin",
        "delete_retained",
    ] {
        assert_eq!(frame(&mut stream).await.0["type"], expected);
    }
    assert!(stream
        .next_chunk()
        .await
        .unwrap_err()
        .to_string()
        .contains("key/topic mismatch"));
    assert!(stream.next_chunk().await.is_err());
}

#[tokio::test]
async fn exported_snapshot_and_deltas_install_in_an_isolated_image() {
    let (_source_dir, store) = store();
    let target = tempfile::tempdir().unwrap();
    let partition = key_partition(KEY);
    let mut stage = ReplicaStage::open(target.path(), partition).unwrap();
    store
        .apply(vec![
            put(1, CHUNK_BYTES),
            StoreOperation::DeleteSession {
                client_id: KEY.into(),
                revision: 7,
            },
        ])
        .unwrap();
    let mut stream = export(&*store);
    store.apply(vec![delete(2), put(3, 2)]).unwrap();
    store
        .apply(vec![StoreOperation::DeleteWill {
            client_id: KEY.into(),
            revision: 1,
        }])
        .unwrap();
    let mut positions = vec![];
    while let Some(chunk) = stream.next_chunk().await.unwrap() {
        for part in chunk.chunks(1021) {
            stage.push(part).unwrap();
        }
        if let Some(p) = stage.position() {
            positions.push(p);
        }
    }
    assert_eq!(positions, [0, 1, 2]);
    // Drop after staging a delete, in the middle of its closing frame.
    stage
        .push(b"{\"type\":\"transaction_begin\",\"position\":3}\n")
        .unwrap();
    stage
        .push(&Frame::business(delete(4)).unwrap().line().unwrap())
        .unwrap();
    stage.push(b"{\"type\":\"transaction_end\"").unwrap();
    assert_eq!(stage.position(), None);
    drop(stage);
    assert!(ReplicaStage::open(target.path(), partition).is_err());
    let db = Database::open(target.path().join("replica.redb")).unwrap();
    let read = db.begin_read().unwrap();
    assert_eq!(
        read.open_table(META)
            .unwrap()
            .get("replica/position")
            .unwrap()
            .unwrap()
            .value(),
        b"2"
    );
    let image = PartitionSnapshot::new(partition, read);
    let mut rows = vec![];
    image
        .visit(|op| {
            rows.push(op);
            Ok(())
        })
        .unwrap();
    assert!(
        matches!(&rows[..], [StoreOperation::DeleteSession {revision:7,..}, StoreOperation::DeleteWill {revision:1,..}, StoreOperation::PutRetained {record,..}] if record.revision == 3 && record.publish.payload == [255,255])
    );
}
