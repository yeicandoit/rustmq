# Architecture

## Source mapping

RustMQ keeps the responsibility boundaries observed in the Apache-2.0 core of EMQX 5.8.9 without transliterating Erlang code:

| EMQX responsibility | RustMQ module |
|---|---|
| `emqx_frame` incremental framing | `src/protocol.rs` |
| `emqx_connection` / `emqx_channel` / `emqx_ws_connection` / `emqx_quic_stream` connection state | `src/server.rs` |
| `emqx_session` / `emqx_session_mem` | session records in `src/broker.rs` |
| `emqx_broker` / `emqx_router` | broker and first-level topic buckets in `src/broker.rs` |
| `emqx_shared_sub` | grouped round-robin dispatch in `src/broker.rs` |
| `emqx_retainer` | retained map in `src/broker.rs` |
| management and Prometheus apps | Axum routes in `src/server.rs` |

The protocol subset is implemented directly rather than through a general MQTT crate. This keeps packet limits, incremental framing, supported MQTT 5 properties, and malformed-input behavior explicit. Expanding MQTT 5 property support should remain test-driven.

## P0 data plane

- One Tokio task owns each plain TCP, TLS, WebSocket, or QUIC-control-stream connection and its protocol state. All listeners feed the same transport-generic MQTT state machine; TLS negotiation, WebSocket framing, and QUIC stream establishment remain listener-local. The Axum WebSocket listener enforces `/mqtt`-style routing and MQTT subprotocol negotiation, then bridges binary messages through bounded Tokio duplex I/O. Outbound stream bytes are reassembled at MQTT packet boundaries before becoming WebSocket messages. The Quinn endpoint requires ALPN `mqtt`, combines its first bidirectional receive/send stream with Tokio `io::join`, limits each QUIC connection to that control stream, and uses bounded graceful shutdown.
- Each client has a bounded `mpsc` outbound queue. `try_send` prevents a slow consumer from blocking publishers; overflow increments `dropped` and requests disconnect.
- Payloads use `bytes::Bytes`, so fan-out clones reference-counted data rather than payload buffers.
- Shared state uses sharded `DashMap` instances. No map guard is held across `.await`.
- Subscription lookup uses a first-topic-level bucket plus a wildcard bucket. This avoids an unbounded scan of all subscriptions for ordinary topics. A compressed topic trie is the P1 replacement when wildcard cardinality becomes material.
- MQTT 5 subscription state stores QoS, No Local, Retain As Published, and Retain Handling. Overlapping regular subscriptions are coalesced per client; shared subscriptions remain online-only round-robin groups.
- Sessions retain outbound QoS 1/2 inflight entries and a bounded FIFO offline queue in memory. QoS 1 waits for PUBACK; QoS 2 transitions from PUBLISH/PUBREC to PUBREL/PUBCOMP. Retry and reconnect replay reuse packet identifiers, resending DUP PUBLISH or PUBREL according to phase.
- Inflight and offline queue persistence is process-local only. A broker restart loses both; durable storage remains a later milestone.
- Session Expiry Interval is read from CONNECT and may be reduced/changed by MQTT 5 DISCONNECT (except zero may not be raised). It is enforced lazily on reconnect, publish, and status reads. Zero removes the session at disconnect, finite values set an in-memory deadline, and `0xFFFFFFFF` retains it until process exit or Clean Start.
- MQTT 5 Receive Maximum limits QoS 1/2 PUBLISH packets awaiting PUBACK/PUBREC. QoS 2 releases a client PUBLISH slot at PUBREC while remaining in the server inflight table until PUBCOMP. Reconnect with a smaller value replays old inflight incrementally.
- Message Expiry is represented as an absolute monotonic deadline shared by live delivery, inflight retry, offline queues, and retained storage. MQTT 5 serialization emits the remaining lifetime; expired `Ack`/`Rec` and queued messages are removed, while QoS 2 `Comp` remains until PUBCOMP so protocol state is not corrupted.
- Pending Will messages are keyed by Client ID and guarded by a generation number. They fire at `min(Will Delay, Session Expiry)`, are cancelled by a successful session resume, and are published immediately for Clean Start takeover, zero-delay takeover, or DISCONNECT reason `0x04`. Will Message Expiry starts when the Will is actually published.
- QoS 2 inbound state is connection-local: PUBLISH is staged, PUBREL routes once, repeated PUBREL receives PUBCOMP without re-routing.

## Cluster boundary: implemented metadata and explicit forwarding

RustMQ 0.1.0 keeps broker business state on one node. It has a static metadata cluster and an explicit node-to-owner forwarding API, but not automatic multi-node MQTT routing or business-state replication.

The intended P1 control plane is:

1. `openraft` for linearizable cluster metadata and membership changes.
2. RocksDB (through a maintained Rust binding) for Raft log, state-machine snapshots, durable sessions, retained messages, and offline queues.
3. SWIM-style failure detection for fast liveness hints. SWIM must never be the source of truth for committed membership; only Raft commits membership.
4. Rendezvous hashing maps session/topic partitions to owners. Ownership epochs come from Raft to fence stale owners.
5. Quinn serves two distinct protocols: client MQTT over QUIC and explicit node-to-owner forwarding. Raft control RPC remains on TCP.

The metadata-group storage and runtime now exist, but broker business state is not connected to the metadata group. A disabled-by-default `[cluster]` configuration defines the stable numeric node ID, an explicit one-node-only bootstrap flag, listen/advertise addresses, desired static voters, RocksDB directory, mutual-TLS files, per-node leaf-certificate SHA-256 fingerprints, startup/catch-up/RPC timeouts, backoff/concurrency and frame bounds, Raft heartbeat/election timing, and snapshot thresholds. Enabled configurations are validated fail-closed for duplicate or mismatched identities, unsafe advertised addresses, incomplete TLS material, malformed or reused certificate fingerprints, and invalid timing relationships.

`cluster.snapshot_log_retention` (environment: `RUSTMQ_CLUSTER_SNAPSHOT_LOG_RETENTION`) sets how many entries covered by a metadata snapshot to retain for log replication. The default of 1000 preserves the previous behavior. Zero makes all covered entries eligible for purge. A smaller value reduces retained history, but a voter offline past that history must transfer a snapshot instead. This setting does not change when snapshots are taken or purge entries beyond a snapshot.

The authenticated cluster transport uses reusable Tokio TCP connections with mutual rustls authentication, certificate-to-NodeId fingerprint binding, bounded MessagePack frames, request deadlines, exponential retry backoff, global concurrency limits, and explicit protocol-version negotiation. It carries OpenRaft `AppendEntries`, `Vote`, and `InstallSnapshot` RPCs plus idempotent metadata proposals. Cluster startup opens and recovers RocksDB, starts the authenticated RPC listener, bootstraps only when explicitly configured, waits for a leader, and validates committed membership before MQTT or HTTP listeners bind. A leader adds newly configured static members as learners, waits for catch-up, and promotes them to voters. Configuration cannot silently remove committed members or change their names/addresses; operators must remove a node through Raft before updating all static configurations and re-adding it. End-to-end tests cover certificate and fingerprint rejection, connection reuse, first bootstrap, an existing cluster admitting a new static node, full restart/rejoin, leader election, snapshot catch-up, post-snapshot replication, and address-change rejection. The RocksDB durability policy is deliberately fail-closed:

- every acknowledged Raft log, vote, committed index, state-machine, membership, or snapshot mutation uses WAL with synchronous full `fsync`;
- startup uses absolute-consistency WAL recovery, paranoid checks, CRC32c table checksums, and a full checksum scan of every column family;
- startup rejects unknown column families, keys, malformed serialized consensus records, invalid snapshots, and data in the unused default column family;
- retained log indexes must be consecutive and terms may not decrease, including between a persisted purge marker and the first retained entry;
- RocksDB's directory `LOCK` provides single-process ownership for the lifetime of the store handle;
- the first runtime I/O or persisted-record decoding failure is latched across cloned log/state-machine handles, and later reads and writes return an error instead of serving partial state.

Partition ownership now has a versioned Raft state-machine command (`MetadataCommand::V2`). Each committed assignment stores a partition ID, owner, complete replica set, global metadata revision, and per-partition ownership epoch. Initial assignment starts at epoch 1; changing owner or replicas increments the epoch exactly once, while an identical assignment is a no-op. Optional expected-epoch compare-and-set rejects stale planners. The state machine rejects zero IDs, empty or oversized replica sets, owners outside the replica set, and owners/replicas absent from committed Raft membership. Assignments persist atomically with the existing application state, survive RocksDB restart and snapshots, and default to empty when older metadata records are decoded. Candidate placement uses domain-separated SHA-256 rendezvous hashing over the partition ID and the linearizably read committed voter set. Candidate order is deterministic across input order; invalid replication factors fail before proposal. A candidate has no authority until the V2 command commits, and repeated identical plans do not advance the ownership epoch.

The placement planner installs an initial assignment immediately. A new proposal that changes an existing placement only prepares a migration, even if it uses the legacy `AssignPartition` request. Previously committed assignment entries replay with their original semantics. Upgrade all metadata nodes before proposing the new commands; mixed-version migration is not supported.

| Committed migration phase | Who passes the write fence? | Next action |
|---|---|---|
| `prepare` | Source at the original epoch | Start catch-up, or abort. |
| `catch_up` | Source at the original epoch | Request `sealing` when ready to stop source writes, or abort. |
| `sealing` | Neither owner after the source applies this phase | Confirm the source has stopped writing, then cut over; or abort to resume on the source. |
| `cutover` | Target at epoch + 1 | Clean up the old placement, then acknowledge cleanup. No rollback. |
| `cleanup` / `aborted` | Current assignment (unchanged by this step) | The next migration can start. |

Only one handoff per partition may be active. Prepare records the source assignment and target placement; its global revision is the migration ID for all later commands. Cutover rechecks the target against committed membership and commits the new assignment, epoch and phase in one state-machine write. If a target is removed before cutover, abort and replan. After a crash or lost reply, read `partition_migration_linearizable(partition_id)` from the leader and resume the recorded phase. Use a distinct request ID per step and the same ID to retry that step. The migration record and request receipts survive RocksDB restart and snapshot installation. These are metadata checkpoints only: metadata Raft catch-up is not proof of MQTT data readiness, and no automatic worker copies or deletes broker data.

New cutovers require an explicit `sealing` step after `catch_up`. The source applies it under the same state-machine lock as forward dispatch and replay. RocksDB commits the phase before the source can confirm it, and snapshots preserve it. The leader checks the source locally or asks the pinned source node over control RPC v3 for the exact partition and migration ID. A caller cannot supply its own confirmation. If the source is unavailable or has not applied the seal, retry cutover with the same request ID. There is no timeout-based takeover. A committed abort restores the original assignment; a delayed confirmation cannot move an aborted or replacement migration. Upgrade every node before using `sealing` or proposing a cutover. Historical V2/V3 cutover log entries retain their replay semantics. This migration interlock does not replicate broker data.

`MetadataGroup::remove_node(id)` first commits a single pending removal with a unique revision and the distinct current owners. A member can send to any partition, so the list includes owners outside its own replica sets. Under the dispatch lock, an owner that has applied the intent rejects new writes and receipts involving `id` as sender or owner. New placements cannot assign it as a replica or owner. The leader waits for **every** frozen owner to confirm that generation (locally or via pinned control RPC v4) before demoting the voter and removing the member. Applying the membership without `id` clears the record, at which point the ordinary membership fence rejects it. No MQTT state is copied or deleted.

Upgrade all nodes before requesting a removal. Inspect `member_removal_linearizable()` on the leader if `remove_node` fails. Restore any unavailable owner and retry on the current leader. Cancellation, timeout, demotion and cluster restart do not undo a pending revocation; there is no forced completion. Other membership edits wait until the removal is finished. During recovery, static reconciliation does not promote a pending learner. After completion update `initial_members` before restarting, since a configured missing member may otherwise be explicitly readmitted by static reconciliation.

Every inter-node partition write must carry `PartitionWriteFence`: partition ID, authenticated source NodeId, intended target owner, and ownership epoch. Validation runs after a fresh prefix proof or a linearizable Raft barrier and reads committed membership plus assignment under one state-machine read lock. It returns machine-readable failures for missing assignment, uncommitted source/target, stale owner, and stale epoch. The QUIC data receiver uses this fence before dispatch; no hash-derived candidate can bypass the committed assignment.

`ClusterRuntime::forward(target, publish)` sends an explicit, already-authorized publication to a remote owner. The broker binds Quinn on UDP at the cluster listen address, independently of the TCP control endpoint and client-facing MQTT listeners. Data ALPN `rustmq-forward/2` requires mTLS, static leaf pins in both directions and a completed handshake. It deliberately does not negotiate `/1`: those owners have no replay ledger. Upgrade both ends before forwarding; the control RPC protocol and the MQTT listeners are unchanged.

Each sender bounds active plus waiting forwards globally, per destination (`forward_node_capacity`), and per destination/partition (`forward_partition_capacity`). A full queue rejects before dialing. Admitted calls wait FIFO for `max_inflight_rpcs` active slots; cancellation releases all queue reservations. Queueing, handshake, backoff and stream exchanges share one deadline: `min(rpc_timeout_ms, 30 s)`. A reset, truncated reply, or attempt timeout can open another stream (three attempts total), but only on the original authenticated connection with identical request content. Protocol errors and semantic ACKs are not retried. After an ambiguous send, a new connection or owner is not a safe automatic retry target.

The owner keys receipts by authenticated source, partition, committed epoch and 16-byte message ID. Within 60 seconds of completion, an identical replay returns the original outcome without dispatch; different content for the same key returns `Invalid`. `forward_dedup_capacity` bounds receipts plus in-progress admissions. If full, new identities receive `Unavailable` before delivery; live receipts are never evicted to make room. Receipts are process-local, not a durable exactly-once guarantee across restart, failover or expiry. A later failure to confirm an earlier attempt does not undo that attempt. Locally applied epochs can reject older requests before the queue, on dequeue/retry and before the owner's quorum read. They cannot authorize dispatch or a cached success.

Protocol v2 preserves the v1 partition mapping: the high 10 bits of SHA-256 over the canonical UTF-8 topic. After checking the claim, the owner shares a fresh proof of the applied metadata prefix among a **closed batch** of already-admitted requests (all QoS levels, at most `min(max_inflight_rpcs, 256)` tickets). The collection delay is at most 2 ms or one sixteenth of the RPC timeout, whichever is smaller. An idle owner does no polling. A request arriving after the batch closes needs a second proof even if the numeric read index has not changed. A full queue, failed proof or apply timeout cannot authorize a publish. `ClusterRuntime::forward_authority_rounds()` counts rounds started, including failures.

By default a single-partition batch can skip the leader read if assigned voting replicas confirm the same prefix over control RPC v2. The witnesses must form a majority of both the replica set and the stable voter set, and their committed votes must match the prefix's leader. The first newer global commit intersects that voter quorum.

After **all** metadata writers have upgraded to enforce source sealing and member revocation, set `[cluster].partition_witnesses = true` on owners to use partition majorities instead. Disable the option on all owners before downgrading any writer. On each startup the owner must complete a leader quorum read and apply its index before opening the data listener. This prevents a pre-upgrade assignment from authorizing writes after restart.

In this mode the owner and a majority of the full assigned replica set (including the owner) must confirm the same applied and committed LogId for each closed batch. A singleton needs only the owner; learners count, but absent and revoking members do not. Remote confirmations use pinned control RPC v5. Each witness checks the durable log suffix and purge marker. This proves agreement on the partition assignment, **not** freshness of unrelated metadata. An isolated owner may continue until it applies a seal or revocation; cutover and final removal cannot complete before the affected owners have durably applied their fences. The proof does not replicate the publication.

Batches mixing partitions or epochs, locally observed joint membership and insufficient matching confirmations fall back to a fresh leader quorum read and local apply within the original proof budget. If that fails, no delivery or successful replay is authorized. `forward_witness_rounds()` counts successful direct proofs in either mode.

Only the index is shared. Each caller, including a replay, still checks source membership, target and epoch against the applied state under the same read lock as its own dispatch. A cancelled caller cannot leave a detached delivery behind. Nothing is appended to metadata Raft for PUBLISH, replay receipts or ACKs. Concurrent traffic no longer needs a read per packet, but even an isolated single publish needs fresh authority; there is no locally cached lease. The owner checks bans and absolute message expiry (nodes need synchronized clocks). Its ACK describes local routing/retention, not replication or an MQTT client PUBACK/PUBCOMP.

For outbound QoS 1/2, local session persistence follows changes to recoverable state: insertion/removal of Control inflight or offline records, promotion/eviction/expiry, and the first PUBREC phase change. A repeated PUBREC still emits PUBREL without writing that phase again. Retransmitting an unchanged packet, dropping a new delivery at capacity without evicting anything, and data-stream-only queue changes need no outbound session write. A data stream evicting a Control record from their shared FIFO *does* change recoverable state. Zero-expiry delivery state is not recoverable; the active Will is still recorded by CONNECT. Retained writes remain independent of the incoming QoS. These are local store boundaries, not a replicated partition log.

OpenRaft and RocksDB replicate static metadata only. MQTT ingress, Wills, and management publish do not yet select remote owners automatically. Session state, subscriptions, retained messages, inflight state, offline queues, API credentials, users, and bans are not replicated. Cross-node subscriber discovery, durable deduplication after owner failure and SWIM remain unimplemented.

### Source snapshot for business partition catch-up

`DurableStore::partition_snapshot(partition)` queues a read transaction on the redb writer. It sees every batch queued before it and none queued after it, including with asynchronous persistence. The caller scans that pinned view outside the writer thread. `visit` emits one validated `StoreOperation` at a time; drop the view promptly so redb can reclaim old pages. If a read, validation, or visitor fails, discard the partial image.

Session records (including Control subscriptions, active Will, inflight and offline queue) and pending Wills use the high 10 SHA-256 bits of the client ID's UTF-8 bytes. Retained records use the existing topic partition. The scan covers the three business revision indexes so it includes tombstones and excludes API keys, bans and Dashboard users. It scans keys across all partitions but reads values only for the requested one. The snapshot alone is neither an ownership proof nor a catch-up confirmation.

Use `partition_catch_up(partition)` when writes must continue during the scan. One writer command pins the base image and opens its process-local change window at position zero. `PartitionChanges::next_batch()` returns the requested partition’s operations from one subsequent committed redb transaction, in write order. The sequence counts nonempty partition batches, not record revisions; rejected stale revisions and changes to other partitions or management records do not advance it. Clone the cursor before processing a batch to retry from the same point. Drop the base image once it has been scanned.

Each writer allows one capture. Its replay window retains at most 256 batches with an 8 MiB accounting budget for keys, encoded values and rows. A single batch exceeding that budget or 4,096 partition rows invalidates the capture without failing the source commit. A cursor that falls behind eviction gets a gap error. Release all cursors before starting a replacement capture. A writer restart invalidates all old cursors. `None` means there was no later partition commit at that read boundary; the source may write again immediately. This cursor does not establish a final seal position or authorize cutover.

`ClusterRuntime::open_migration_export(partition, migration_id, target)` opens an export from the bound broker's store. The source must still own the original assignment, the migration must be in `catch_up` or `sealing`, and the target must be an eligible replica with continuous membership. A pending removal of the source or any target replica blocks export. Opening the handle and releasing each chunk require a fresh leader quorum read and local apply. An error closes the handle; discarding it and reopening starts a new capture.

Chunks are at most 64 KiB. Each carries the partition, migration ID, source NodeId and epoch, target NodeId, random capture ID and zero-based sequence. A consumer must not combine different captures, even for the same migration. Concatenating payloads yields `rustmq.partition` v1 newline-delimited JSON; a chunk can split a record. Stage the base image through `snapshot_end` and each incremental commit through its matching `transaction_end`. A snapshot row above 8 MiB (key plus stored JSON) fails export. The export API alone does not send data to a peer. Reaching the live tail, including during `sealing`, does not confirm final business-state catch-up.

### Transfer to an isolated target image

Both nodes must support cluster protocol v6 and bind brokers with persistence enabled. `open_migration_transfer(partition, migration_id, target)` opens one new pinned-mTLS connection for this capture. `send_next()` sends at most one chunk; its ACK carries a position only at a complete image boundary. `Idle` reports the source's current tail and sends nothing. The stream does not occupy a pooled Raft connection. An idle socket expires after `rpc_timeout_ms`. On cancellation, timeout, disconnect or ambiguous ACK, start a new capture rather than retrying the chunk.

The target binds the OPEN source to the peer certificate and the target ID to itself. At OPEN and before each write it performs its own leader quorum read and checks the applied migration, source epoch and target membership. Sequences start at zero. The snapshot and each successive delta commit in separate redb transactions, with the position in the same transaction as the records and tombstones. A failed or incomplete unit is never acknowledged as committed. The target does not open, merge into, or replace its serving broker database.

Images are stored below `cluster.data_dir/business-replicas-v1/`, in new directories identified by partition, migration, endpoints, epoch and capture ID. Each node receives one stream at a time. There is room for eight capture directories, at most 256 MiB per image. A unit is limited to 65,536 rows and 64 MiB of row frames; individual frames are limited to 16 MiB. Normal disconnect before a complete snapshot drops the incomplete image. Completed captures and crash leftovers count against the quota; a full directory rejects OPEN without evicting data. Inspect and archive obsolete captures offline. There is no automatic selection, activation or garbage collection of these images. Position zero means a durable base snapshot; a higher position identifies a committed delta in **that capture only**. Neither is a final seal or cutover acknowledgment.

A new target image commits its full `MigrationStreamId` (partition, migration, source node and epoch, target node, and capture ID) with its base snapshot. After closing the transfer or restarting the target runtime, trusted local callers can use `replica_capture_position(id)` to verify a known capture or `replica_capture_positions(partition, migration_id, source, source_epoch)` to discover captures without a saved capture ID. Both share the receive slot, read the committed image metadata, and recheck current migration authority before returning. Discovery checks at most eight directories (one extra entry detects overflow); a matching but incomplete, corrupt or legacy unbound image fails the query rather than yielding a partial list. A pre-upgrade image without a stored stream ID cannot be verified by its directory name; take a new capture. Results sort by capture ID, not time. Positions cannot be compared across captures. The calls neither attach the image to the broker nor resume a stream, free quota, or authorize cutover.

## Consistency boundaries

Linearizable through Raft:

- node membership and ownership epochs;
- authentication/authorization configuration revisions;
- durable-session owner changes;
- partition assignment and failover fencing.

Partition-ordered and replicated:

- QoS 1/2 inflight transitions;
- durable session subscriptions and offline queues;
- retained-message updates for an owned partition.

Eventually consistent:

- route advertisements and cache invalidation;
- metrics, node load, liveness hints;
- transient online-client locations, provided ownership epochs fence stale writes.

The PUBLISH hot path must not append every QoS 0 message to a global Raft group. It routes locally or to the partition owner; only durability-requiring state uses the partition replication log.

## Failure semantics and migration

- P0 process failure loses all in-memory sessions, retained messages, QoS inflight state, offline queues, and pending Will timers. Network reconnect within the same process preserves/cancels them according to Session Expiry and Will Delay.
- P1 should use one Raft group for metadata and multiple partition groups for data; quorum loss makes affected durable partitions unavailable rather than accepting split-brain writes.
- Node forwarding must include partition epoch and message identity. A receiver rejects stale epochs and deduplicates QoS message identities.
- Migration sequence: durable local store → metadata Raft → static two-node forwarding → replicated partitions → SWIM discovery → online resharding.
- Rolling upgrades require a versioned inter-node protocol and snapshot schema before multi-node mode is enabled.

## Security and overload

Static credentials use constant-time byte comparison. The packet-size limit is enforced before frame allocation. The optional rustls listener loads a PEM certificate chain and private key at startup, runs alongside plain TCP, and cancels incomplete handshakes during graceful shutdown. Optional mTLS builds a rustls client verifier from the configured CA bundle and requires every TLS client to present a trusted certificate. Certificate identity is not yet propagated into MQTT authentication or authorization. Production follow-up must add certificate reload, certificate-to-principal mapping, per-listener policies, authorization, rate limits, connection quotas, revocation handling, and secret-provider integration.
