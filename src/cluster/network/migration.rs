//! v6 dedicated PUSH: a framed stream ID and OPEN result, followed by
//! (big-endian sequence:u64, length:u32, raw bytes) and one framed result per chunk.
use super::*;
use crate::cluster::runtime::MigrationStreamId;
use std::{future::Future, pin::Pin};

const MAX_CHUNK: usize = 64 * 1024;
pub type MigrationFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

pub trait MigrationReceiver: Send + Sync {
    /// Authorize this capture and create a fresh session. The transport already
    /// checked the source certificate and target, but not migration authority.
    fn open(&self, id: MigrationStreamId) -> MigrationFuture<'_, Box<dyn MigrationSession>>;
}
pub trait MigrationSession: Send {
    /// Acknowledges only this transfer. Dropping the session does not commit a cutover.
    fn chunk(&mut self, sequence: u64, bytes: Vec<u8>) -> MigrationFuture<'_, Option<u64>>;
}

pub struct MigrationPush {
    stream: Option<ClientTlsStream<TcpStream>>,
    budget: Duration,
}
impl ClusterNetworkFactory {
    /// Dial once, independently of the Raft pool. Opening never resumes an old socket.
    pub async fn open_migration_push(&self, id: MigrationStreamId) -> Result<MigrationPush> {
        let client = &self.client;
        if id.source != client.node_id || id.target == client.node_id {
            bail!("invalid migration push endpoints");
        }
        let peer = *client
            .peers
            .get(&id.target)
            .context("migration target is not a static member")?;
        let budget = client.rpc_timeout;
        timeout(budget, async {
            let (mut stream, _) = client
                .connect(id.target, peer, ConnectionMode::MigrationPush)
                .await?;
            write_frame(&mut stream, &id, HANDSHAKE_FRAME_LIMIT).await?;
            let reply: Result<(), String> = read_frame(&mut stream, HANDSHAKE_FRAME_LIMIT).await?;
            reply.map_err(anyhow::Error::msg)?;
            Ok(MigrationPush {
                stream: Some(stream),
                budget,
            })
        })
        .await
        .context("migration OPEN timed out")?
    }
}
impl MigrationPush {
    /// No retry: cancellation, transport failure or receiver rejection closes the session.
    pub async fn send(&mut self, sequence: u64, bytes: &[u8]) -> Result<Option<u64>> {
        if bytes.len() > MAX_CHUNK {
            bail!("migration chunk exceeds 64 KiB");
        }
        let mut stream = self.stream.take().context("migration push is closed")?;
        let ack = timeout(self.budget, async {
            stream.write_u64(sequence).await?;
            stream.write_u32(bytes.len() as u32).await?;
            stream.write_all(bytes).await?;
            stream.flush().await?;
            read_frame::<_, Result<Option<u64>, String>>(&mut stream, HANDSHAKE_FRAME_LIMIT).await
        })
        .await
        .context("migration chunk timed out")??
        .map_err(anyhow::Error::msg)?;
        self.stream = Some(stream);
        Ok(ack)
    }
}

pub(super) async fn receive<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    source: NodeId,
    local: NodeId,
    receiver: Option<&dyn MigrationReceiver>,
    budget: Duration,
) -> Result<()> {
    let id: MigrationStreamId = timeout(budget, read_frame(stream, HANDSHAKE_FRAME_LIMIT))
        .await
        .context("migration OPEN timed out")??;
    let opened = match receiver {
        _ if id.source != source || id.target != local => {
            Err("migration OPEN endpoints do not match authenticated connection".into())
        }
        None => Err("migration receiver unavailable".into()),
        Some(handler) => timeout(budget, handler.open(id))
            .await
            .context("migration receiver OPEN timed out")?,
    };
    let reply = opened.as_ref().map(|_| ()).map_err(String::as_str);
    timeout(budget, write_frame(stream, &reply, HANDSHAKE_FRAME_LIMIT))
        .await
        .context("migration OPEN reply timed out")??;
    let Ok(mut session) = opened else {
        return Ok(());
    };
    loop {
        let (sequence, bytes) = timeout(budget, async {
            let sequence = stream.read_u64().await?;
            let len = stream.read_u32().await? as usize;
            if len > MAX_CHUNK {
                bail!("migration chunk exceeds 64 KiB");
            }
            let mut bytes = vec![0; len];
            stream.read_exact(&mut bytes).await?;
            Ok::<_, anyhow::Error>((sequence, bytes))
        })
        .await
        .context("migration chunk read timed out")??;
        let ack = timeout(budget, session.chunk(sequence, bytes))
            .await
            .context("migration receiver timed out")?;
        timeout(budget, write_frame(stream, &ack, HANDSHAKE_FRAME_LIMIT))
            .await
            .context("migration ACK write timed out")??;
        if ack.is_err() {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests;
