//! Content attachments for a separately approved file collection. Only a small
//! manifest is replicated. Parts are fetched by hash on explicit demand.
use super::*;
use std::io::{self, Read, Seek, SeekFrom, Write};

pub const PART_BYTES: usize = 512 * 1024;
pub const MAX_FILE: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub bytes: u64,
    pub digest: [u8; 32],
    parts: Vec<[u8; 32]>,
}

impl Attachment {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.bytes > 0
                && self.bytes <= MAX_FILE
                && self.parts.len() as u64 == self.bytes.div_ceil(PART_BYTES as u64),
            "invalid file manifest"
        );
        Ok(())
    }
}

/// A catalog entry and a reachable source are different facts. A cached part
/// never counts as a local file. Apps decide how long a presence check lasts.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Availability {
    pub local: bool,
    pub peer_online: bool,
    pub home_online: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Local,
    Peer,
    Home,
}
impl Availability {
    pub fn preferred(self) -> Option<Source> {
        if self.local {
            Some(Source::Local)
        } else if self.peer_online {
            Some(Source::Peer)
        } else if self.home_online {
            Some(Source::Home)
        } else {
            None
        }
    }
    pub fn can_download(self) -> bool {
        !self.local && (self.peer_online || self.home_online)
    }
}

pub struct Files {
    home: Home,
    ep: Endpoint,
    addr: EndpointAddr,
    namespace: String,
    aad: Vec<u8>,
    cipher: E2eCipher,
    digest_key: Zeroizing<[u8; 32]>,
    db: Connection,
}

impl Home {
    /// The queue lock protects cursor updates only. Release it before any
    /// network or file I/O so a player never blocks ordinary replication.
    pub async fn files(&self) -> Result<Files> {
        let Replica {
            scoped,
            app,
            node,
            address,
            key,
            mut aad,
            cipher,
            namespace,
            digest_key,
            db,
            ..
        } = self.connect()?;
        ensure!(
            scoped && app == App::LyttMedia,
            "This collection does not grant file access"
        );
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS stored_parts(
            digest BLOB PRIMARY KEY, hash BLOB NOT NULL)",
        )?;
        let ep = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .secret_key(key)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await?;
        aad.extend_from_slice(b"/parts");
        Ok(Files {
            home: self.clone(),
            ep,
            addr: EndpointAddr::new(node).with_ip_addr(address),
            cipher,
            digest_key,
            aad,
            namespace: format!("{namespace}/parts"),
            db,
        })
    }
}

impl Files {
    async fn rpc(&self, request: Request) -> Result<Response> {
        ensure!(self.home.enabled(), "File sync is paused");
        Replica::rpc_at(&self.ep, self.addr.clone(), true, request).await
    }
    pub async fn close(self) {
        self.ep.close().await;
    }

    /// Remember acknowledged parts across interruptions. Publishing the
    /// returned manifest is the caller's final, separate atomic operation.
    pub async fn upload(&self, mut input: impl Read, length: u64) -> Result<Attachment> {
        ensure!(
            (1..=MAX_FILE).contains(&length),
            "invalid attachment length"
        );
        let mut whole = blake3::Hasher::new();
        let mut buf = vec![0; PART_BYTES];
        let mut left = length;
        let mut parts = Vec::new();
        while left > 0 {
            ensure!(self.home.enabled(), "File sync is paused");
            let n = left.min(PART_BYTES as u64) as usize;
            let piece = &mut buf[..n];
            input.read_exact(piece)?;
            whole.update(piece);
            let local = blake3::keyed_hash(&self.digest_key, piece);
            let known: Option<[u8; 32]> = self
                .db
                .query_row(
                    "SELECT hash FROM stored_parts WHERE digest=?1",
                    [local.as_bytes()],
                    |r| r.get(0),
                )
                .optional()?;
            let hash = if let Some(hash) = known {
                hash
            } else {
                let ciphertext = self.cipher.seal(piece, &self.aad)?;
                let hash = *blake3::hash(&ciphertext).as_bytes();
                let response = self
                    .rpc(Request::PutEnvelope {
                        app: self.home.app().as_str().into(),
                        namespace: self.namespace.clone(),
                        envelope_hash: hash,
                        ciphertext,
                    })
                    .await?;
                ensure!(
                    matches!(response, Response::Stored { local_seq } if local_seq > 0),
                    "File part was not stored"
                );
                self.db.execute(
                    "INSERT OR REPLACE INTO stored_parts VALUES(?1,?2)",
                    (local.as_bytes(), hash),
                )?;
                hash
            };
            parts.push(hash);
            left -= n as u64;
        }
        ensure!(
            input.read(&mut [0u8])? == 0,
            "File changed while backing up"
        );
        Ok(Attachment {
            bytes: length,
            digest: *whole.finalize().as_bytes(),
            parts,
        })
    }
    /// Each part is independently authenticated before returning any bytes.
    pub async fn part(&self, file: &Attachment, index: usize) -> Result<Vec<u8>> {
        file.validate()?;
        let hash = *file.parts.get(index).context("invalid file offset")?;
        let Response::Envelope {
            ciphertext: Some(sealed),
        } = self
            .rpc(Request::GetEnvelope {
                app: self.home.app().as_str().into(),
                namespace: self.namespace.clone(),
                envelope_hash: hash,
            })
            .await?
        else {
            bail!("File unavailable on Heim")
        };
        ensure!(
            sealed.len() <= PART_BYTES + 40 && *blake3::hash(&sealed).as_bytes() == hash,
            "file part mismatch"
        );
        let bytes = self.cipher.open(&sealed, &self.aad)?;
        let expected = (file.bytes - index as u64 * PART_BYTES as u64).min(PART_BYTES as u64);
        ensure!(bytes.len() as u64 == expected, "wrong part length");
        Ok(bytes)
    }
    /// Write into a private staging file. Callers publish only after success.
    pub async fn restore(&self, file: &Attachment, mut output: impl Write) -> Result<()> {
        file.validate()?;
        let mut whole = blake3::Hasher::new();
        for index in 0..file.parts.len() {
            let bytes = self.part(file, index).await?;
            whole.update(&bytes);
            output.write_all(&bytes)?;
        }
        ensure!(
            *whole.finalize().as_bytes() == file.digest,
            "restored file mismatch"
        );
        Ok(())
    }
}

/// A read-only view of the chunks currently held by a range reader.
/// Offsets are half-open byte ranges. Seeking alone does not fill a gap.
#[derive(Clone, Default)]
pub struct BufferedRanges(std::sync::Arc<std::sync::Mutex<Vec<std::ops::Range<u64>>>>);

impl BufferedRanges {
    pub fn snapshot(&self) -> Vec<std::ops::Range<u64>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// A seekable window onto an immutable file. Run on a worker, never on the
/// UI thread or the audio callback. No read or seek creates a durable copy.
pub struct RangeReader<F> {
    length: u64,
    cursor: u64,
    load: F,
    cache_parts: usize,
    buffered: BufferedRanges,
    recent: std::collections::VecDeque<(usize, Vec<u8>)>,
}
impl<F: FnMut(usize) -> io::Result<Vec<u8>>> RangeReader<F> {
    pub fn new(length: u64, load: F) -> io::Result<Self> {
        if !(1..=MAX_FILE).contains(&length) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            length,
            cursor: 0,
            load,
            cache_parts: 2,
            buffered: Default::default(),
            recent: Default::default(),
        })
    }

    /// Keep decoder read-ahead resident while bounding memory per stream.
    /// This never fetches extra parts. The default is two (1 MiB).
    pub fn with_cache_parts(mut self, parts: usize) -> Self {
        self.cache_parts = parts.clamp(2, 8);
        self
    }

    pub fn buffered(&self) -> BufferedRanges {
        self.buffered.clone()
    }
}
impl<F: FnMut(usize) -> io::Result<Vec<u8>>> Read for RangeReader<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cursor >= self.length || buf.is_empty() {
            return Ok(0);
        }
        let index = (self.cursor / PART_BYTES as u64) as usize;
        let offset = (self.cursor % PART_BYTES as u64) as usize;
        if self.recent.front().map(|p| p.0) != Some(index) {
            if let Some(hit) = self.recent.iter().position(|p| p.0 == index) {
                let part = self.recent.remove(hit).expect("cache hit");
                self.recent.push_front(part);
            } else {
                let chunk = (self.load)(index)?;
                let expected =
                    (self.length - index as u64 * PART_BYTES as u64).min(PART_BYTES as u64);
                if chunk.len() as u64 != expected {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.recent.truncate(self.cache_parts - 1);
                self.recent.push_front((index, chunk));
                let mut ranges = self.buffered.0.lock().unwrap_or_else(|e| e.into_inner());
                ranges.clear();
                ranges.extend(self.recent.iter().map(|(idx, bytes)| {
                    let start = (*idx * PART_BYTES) as u64;
                    start..start + bytes.len() as u64
                }));
                ranges.sort_unstable_by_key(|r| r.start);
            }
        }
        let n = (&self.recent[0].1[offset..]).read(buf)?;
        self.cursor += n as u64;
        Ok(n)
    }
}
impl<F> Seek for RangeReader<F> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let next = match from {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.cursor.checked_add_signed(n),
            SeekFrom::End(n) => self.length.checked_add_signed(n),
        }
        .ok_or(io::ErrorKind::InvalidInput)?;
        self.cursor = next;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reachability_and_durability_are_independent() {
        for bits in 0..8 {
            let a = Availability {
                local: bits & 1 != 0,
                peer_online: bits & 2 != 0,
                home_online: bits & 4 != 0,
            };
            assert_eq!(
                a.preferred(),
                [
                    None,
                    Some(Source::Local),
                    Some(Source::Peer),
                    Some(Source::Local),
                    Some(Source::Home),
                    Some(Source::Local),
                    Some(Source::Peer),
                    Some(Source::Local)
                ][bits]
            );
            assert_eq!(a.can_download(), matches!(bits, 2 | 4 | 6));
        }
    }
    #[test]
    fn read_ahead_cache_evicts_the_least_recent_and_preserves_holes() -> Result<()> {
        let n = PART_BYTES as u64;
        let mut calls = vec![];
        let mut r = RangeReader::new(12 * n, |i| {
            calls.push(i);
            Ok(vec![0; PART_BYTES])
        })?
        .with_cache_parts(3);
        for i in [0, 1, 2, 0, 7] {
            r.seek(SeekFrom::Start(i * n))?;
            r.read_exact(&mut [0])?;
        }
        assert_eq!(r.buffered().snapshot(), [0..n, 2 * n..3 * n, 7 * n..8 * n]);
        assert_eq!(calls, [0, 1, 2, 7]);
        Ok(())
    }

    #[test]
    fn reads_are_demand_driven_bounded_and_seekable() -> Result<()> {
        let mut calls = vec![];
        let mut r = RangeReader::new((3 * PART_BYTES + 3) as u64, |i| {
            calls.push(i);
            Ok(vec![i as u8; if i == 3 { 3 } else { PART_BYTES }])
        })?;
        let buffered = r.buffered();
        assert!(buffered.snapshot().is_empty());
        let mut b = [0; 4];
        r.seek(SeekFrom::Start((PART_BYTES - 2) as u64))?;
        r.read_exact(&mut b)?;
        assert_eq!(b, [0, 0, 1, 1]);
        r.seek(SeekFrom::End(-3))?;
        let n = PART_BYTES as u64;
        assert_eq!(buffered.snapshot(), [0..n, n..2 * n]);
        assert_eq!(r.read(&mut b)?, 3);
        assert_eq!(buffered.snapshot(), [n..2 * n, 3 * n..3 * n + 3]);
        assert_eq!(r.read(&mut b)?, 0);
        assert!(r.seek(SeekFrom::Start(0)).is_ok());
        assert!(r.seek(SeekFrom::Current(-1)).is_err());
        r.read_exact(&mut b)?;
        assert_eq!(calls, [0, 1, 3, 0]);
        let mut bad = RangeReader::new(128, |_| Ok(vec![0; 127]))?;
        assert!(bad.read(&mut b).is_err());
        Ok(())
    }
}
