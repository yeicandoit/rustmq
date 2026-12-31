use super::*;
const HEADER: &[u8] = b"{\"type\":\"snapshot_begin\",\"format\":\"rustmq.partition\",\"version\":1,\"partition\":125}\n";
const END: &[u8] = b"{\"type\":\"snapshot_end\"}\n";
const DELETE: &[u8] =
    b"{\"type\":\"delete_retained\",\"topic\":\"snapshot_client\",\"revision\":2}\n";
const BEGIN: &[u8] = b"{\"type\":\"transaction_begin\",\"position\":1}\n";
fn stage() -> (tempfile::TempDir, ReplicaStage) {
    let dir = tempfile::tempdir().unwrap();
    let stage = ReplicaStage::open(dir.path(), 125).unwrap();
    (dir, stage)
}
#[test]
fn rejects_bad_headers_order_and_tombstones_without_publishing_snapshot() {
    for (prefix, bad) in [
        (&b""[..], END),
        (&b""[..], BEGIN),
        (&b""[..], b"{\"type\":\"snapshot_begin\",\"format\":\"other\",\"version\":1,\"partition\":125}\n"),
        (&b""[..], b"{\"type\":\"snapshot_begin\",\"format\":\"rustmq.partition\",\"version\":2,\"partition\":125}\n"),
        (&b""[..], b"{\"type\":\"snapshot_begin\",\"format\":\"rustmq.partition\",\"version\":1,\"partition\":126}\n"),
        (HEADER, HEADER), (HEADER, BEGIN),
        (HEADER, b"{\"type\":\"snapshot_end\",\"unexpected\":1}\n"),
        (HEADER, b"{\"type\":\"delete_session\",\"client_id\":\"\",\"revision\":1}\n"),
        (HEADER, b"{\"type\":\"delete_will\",\"client_id\":\"snapshot_client\",\"revision\":18446744073709551615}\n"),
        (HEADER, b"{\"type\":\"delete_retained\",\"topic\":\"snapshot_client\",\"revision\":0}\n"),
        (HEADER, b"{\"type\":\"delete_retained\",\"topic\":\"other\",\"revision\":1}\n"),
        (HEADER, b"{\"type\":\"put_ban\"}\n"),
    ] {
        let (dir, mut stage) = stage();
        stage.push(prefix).unwrap();
        assert!(stage.push(bad).is_err(), "accepted {bad:?}");
        assert!(stage.push(END).is_err());
        drop(stage);
        let db = Database::open(dir.path().join(IMAGE)).unwrap();
        assert_eq!(db.begin_read().unwrap().list_tables().unwrap().count(), 0);
    }
}
#[test]
fn errors_after_a_commit_roll_back_only_the_open_unit() {
    let newer = b"{\"type\":\"delete_retained\",\"topic\":\"snapshot_client\",\"revision\":3}\n";
    for (prefix, bad) in [
        (&b""[..], HEADER),
        (
            &b""[..],
            &b"{\"type\":\"transaction_begin\",\"position\":2}\n"[..],
        ),
        (
            BEGIN,
            &b"{\"type\":\"transaction_end\",\"position\":1}\n"[..],
        ),
        (BEGIN, DELETE),
        (&[BEGIN, newer].concat()[..], DELETE),
        (
            &[BEGIN, newer].concat()[..],
            b"{\"type\":\"transaction_end\",\"position\":2}\n",
        ),
    ] {
        let (dir, mut stage) = stage();
        stage.push(&[HEADER, DELETE, END].concat()).unwrap();
        assert_eq!(stage.position(), Some(0));
        stage.push(prefix).unwrap();
        stage.push(&bad[..1]).unwrap(); // Even a partial header hides position.
        assert_eq!(stage.position(), None);
        assert!(stage.push(&bad[1..]).is_err());
        drop(stage);
        let db = Database::open(dir.path().join(IMAGE)).unwrap();
        let meta = db.begin_read().unwrap().open_table(META).unwrap();
        assert_eq!(meta.get(POSITION).unwrap().unwrap().value(), b"0");
        assert_eq!(
            meta.get("revision/retained/snapshot_client")
                .unwrap()
                .unwrap()
                .value(),
            b"2"
        );
    }
}
#[test]
fn framing_unit_and_image_limits_fail_closed() {
    let (_dir, mut s) = stage();
    s.push(&vec![b' '; FRAME_BYTES]).unwrap();
    assert!(s.push(b"\n").is_err());
    for (rows, bytes, keys) in [
        (UNIT_ROWS, 0, 0),
        (0, UNIT_BYTES - DELETE.len() + 1, 0),
        (0, 0, IMAGE_KEYS),
    ] {
        let (_dir, mut s) = stage();
        s.push(HEADER).unwrap();
        let unit = s.unit.as_mut().unwrap();
        unit.rows = rows;
        unit.bytes = bytes;
        s.image_keys = keys;
        assert!(s.push(DELETE).is_err());
        assert!(s.db.begin_read().unwrap().open_table(META).is_err());
    }
    let file = CappedFile(FileBackend::new(tempfile::tempfile().unwrap()).unwrap());
    assert!(file.set_len(FILE_BYTES + 1).is_err());
    assert!(file.write(FILE_BYTES, &[1]).is_err());
    assert_eq!(file.len().unwrap(), 0);
}

fn id() -> MigrationStreamId {
    use crate::cluster::NodeId;
    MigrationStreamId {
        partition: 125,
        migration_id: 23,
        source: NodeId::new(1),
        source_epoch: 9,
        target: NodeId::new(2),
        capture_id: [7; 16],
    }
}

#[test]
fn recovery_requires_every_field_of_the_committed_stream() {
    use crate::cluster::NodeId;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let mut stage = ReplicaStage::open_bound(path, id()).unwrap();
    stage.push(&[HEADER, END].concat()).unwrap();
    drop(stage);
    for other in [
        MigrationStreamId {
            partition: 126,
            ..id()
        },
        MigrationStreamId {
            migration_id: 24,
            ..id()
        },
        MigrationStreamId {
            source: NodeId::new(3),
            ..id()
        },
        MigrationStreamId {
            source_epoch: 10,
            ..id()
        },
        MigrationStreamId {
            target: NodeId::new(3),
            ..id()
        },
        MigrationStreamId {
            capture_id: [8; 16],
            ..id()
        },
    ] {
        assert!(
            ReplicaStage::recover_position(path, other).is_err(),
            "{other:?}"
        );
    }
    assert!(ReplicaStage::open_bound(path, id()).is_err());
    assert_eq!(ReplicaStage::recover_position(path, id()).unwrap(), 0);
}

#[test]
fn recovery_sees_only_completed_bound_units() {
    let dir = tempfile::tempdir().unwrap();
    let mut partial = ReplicaStage::open_bound(dir.path(), id()).unwrap();
    partial.push(&[HEADER, DELETE].concat()).unwrap();
    drop(partial);
    assert!(ReplicaStage::recover_position(dir.path(), id()).is_err());
    let db = Database::open(dir.path().join(IMAGE)).unwrap();
    assert!(db.begin_read().unwrap().open_table(META).is_err());

    let dir = tempfile::tempdir().unwrap();
    let mut stage = ReplicaStage::open_bound(dir.path(), id()).unwrap();
    stage
        .push(
            &[
                HEADER,
                END,
                BEGIN,
                DELETE,
                b"{\"type\":\"transaction_end\",\"position\":1}\n",
                b"{\"type\":\"transaction_begin\",\"position\":2}\n",
                b"{\"type\":\"delete_retained\",\"topic\":\"snapshot_client\",\"revision\":3}\n",
            ]
            .concat(),
        )
        .unwrap();
    drop(stage);
    assert_eq!(ReplicaStage::recover_position(dir.path(), id()).unwrap(), 1);
    let db = Database::open(dir.path().join(IMAGE)).unwrap();
    let meta = db.begin_read().unwrap().open_table(META).unwrap();
    assert_eq!(
        meta.get("revision/retained/snapshot_client")
            .unwrap()
            .unwrap()
            .value(),
        b"2"
    );
}

#[test]
fn rejects_unbound_incomplete_or_malformed_metadata() {
    let (dir, mut legacy) = stage();
    legacy.push(&[HEADER, END].concat()).unwrap();
    drop(legacy);
    assert!(ReplicaStage::recover_position(dir.path(), id()).is_err());
    for (key, value) in [
        (PARTITION, Some(&b"124"[..])),
        (STREAM, Some(&b"{}"[..])),
        (POSITION, None),
        (POSITION, Some(&b"-1"[..])),
        (POSITION, Some(&b"123456789012345678901"[..])),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut stage = ReplicaStage::open_bound(dir.path(), id()).unwrap();
        stage.push(&[HEADER, END].concat()).unwrap();
        let tx = stage.db.begin_write().unwrap();
        {
            let mut meta = tx.open_table(META).unwrap();
            if let Some(bytes) = value {
                meta.insert(key, bytes).unwrap();
            } else {
                meta.remove(key).unwrap();
            }
        }
        tx.commit().unwrap();
        drop(stage);
        assert!(ReplicaStage::recover_position(dir.path(), id()).is_err());
    }
}

#[test]
fn missing_empty_and_oversized_images_are_not_initialized() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    assert!(ReplicaStage::recover_position(&missing, id()).is_err());
    assert!(!missing.exists());
    assert!(ReplicaStage::recover_position(dir.path(), id()).is_err());
    assert!(ReplicaStage::open_bound(
        dir.path(),
        MigrationStreamId {
            partition: PARTITION_COUNT,
            ..id()
        }
    )
    .is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    let file = fs::File::create(dir.path().join(IMAGE)).unwrap();
    for len in [0, FILE_BYTES + 1] {
        file.set_len(len).unwrap();
        assert!(ReplicaStage::recover_position(dir.path(), id()).is_err());
        assert_eq!(file.metadata().unwrap().len(), len);
    }
}

#[test]
fn truncated_committed_image_returns_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut stage = ReplicaStage::open_bound(dir.path(), id()).unwrap();
    stage.push(&[HEADER, END].concat()).unwrap();
    drop(stage);
    let file = fs::File::options()
        .write(true)
        .open(dir.path().join(IMAGE))
        .unwrap();
    file.set_len(4096).unwrap(); // retain the complete redb header, lose its pages
    drop(file);
    assert!(ReplicaStage::recover_position(dir.path(), id()).is_err());
}
#[cfg(unix)]
#[test]
fn rejects_directory_ancestor_and_image_links_including_dangling_links() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    let link = dir.path().join("linked");
    symlink(target.path(), &link).unwrap();
    fs::create_dir(target.path().join("subdir")).unwrap();
    for path in [&link, &link.join("subdir")] {
        assert!(ReplicaStage::open_bound(path, id()).is_err());
        assert!(!path.join(IMAGE).exists());
    }
    let mut stage = ReplicaStage::open_bound(target.path(), id()).unwrap();
    stage.push(&[HEADER, END].concat()).unwrap();
    drop(stage);
    assert!(ReplicaStage::recover_position(&link, id()).is_err());
    for leaf in [IMAGE, "missing"] {
        let child = dir.path().join(leaf);
        fs::create_dir(&child).unwrap();
        symlink(target.path().join(leaf), child.join(IMAGE)).unwrap();
        assert!(ReplicaStage::recover_position(&child, id()).is_err());
        assert!(ReplicaStage::open_bound(&child, id()).is_err());
    }
    assert!(!target.path().join("missing").exists());
    assert_eq!(
        ReplicaStage::recover_position(target.path(), id()).unwrap(),
        0
    );
}
