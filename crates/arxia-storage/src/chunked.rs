//! Values larger than a backend can hold, stored as chunks.
//!
//! An embedded backend bounds its values: the flash backend stores at
//! most 256 bytes per value. Post-quantum objects are larger:
//! - a hybrid witness confirmation is 2,548 bytes;
//! - a version 2 roster certificate is about 21 KB;
//! - a batch certificate is about 7.7 KB.
//!
//! [`ChunkedStorage`] wraps any [`StorageBackend`] and stores each value
//! under its key as a one-byte form tag followed by:
//! - **inline** (tag 0): the value itself, when it fits;
//! - **chunked** (tag 1): the chunk count (u16, big-endian) and the total
//!   length (u32, big-endian). The chunks live under
//!   `CHUNK_PREFIX ‖ key ‖ index (u16, big-endian)`.
//!
//! # Atomicity
//!
//! Every write is one [`StorageBackend::apply_batch`] of the inner store.
//! That batch writes the head and every chunk, and deletes the chunks a
//! shorter new value no longer uses. The inner store's atomicity is
//! therefore the wrapper's: after a power cut a value is old or new,
//! never a mixture of chunks.
//!
//! # Namespace
//!
//! Keys starting with [`CHUNK_PREFIX`] belong to the chunks. A write
//! there is refused with [`StorageFault::ReservedKey`]. Reads and scans
//! answer as if such keys did not exist.
//!
//! # Scans
//!
//! A scan of the inner store is stopped at each chunked value, the
//! chunks are read, the value is visited, and the scan resumes after
//! that key. This never asks the inner store for a read while a scan of
//! it is running, and it holds one value at a time.

use crate::{BatchOp, StorageBackend};
#[allow(unused_imports)]
use alloc::{vec, vec::Vec};
use arxia_core::{ArxiaError, StorageFault};

/// First byte of every chunk key.
pub const CHUNK_PREFIX: u8 = 0xFF;
const INLINE: u8 = 0;
const CHUNKED: u8 = 1;
const HEAD_LEN: usize = 1 + 2 + 4;

/// A [`StorageBackend`] that stores values of any length on top of one
/// whose values are bounded. See the module documentation.
#[derive(Debug)]
pub struct ChunkedStorage<S> {
    inner: S,
    chunk: usize,
}

fn undecodable() -> ArxiaError {
    ArxiaError::Storage {
        fault: StorageFault::RecordUndecodable,
    }
}

fn reserved() -> ArxiaError {
    ArxiaError::Storage {
        fault: StorageFault::ReservedKey,
    }
}

fn chunk_key(key: &[u8], index: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len() + 3);
    out.push(CHUNK_PREFIX);
    out.extend_from_slice(key);
    out.extend_from_slice(&index.to_be_bytes());
    out
}

/// What a stored head says.
enum Head {
    Inline(Vec<u8>),
    Chunked { count: u16, total: u32 },
}

fn read_head(stored: &[u8]) -> Result<Head, ArxiaError> {
    match stored.split_first() {
        Some((&INLINE, value)) => Ok(Head::Inline(value.to_vec())),
        Some((&CHUNKED, rest)) if rest.len() == HEAD_LEN - 1 => Ok(Head::Chunked {
            count: u16::from_be_bytes([rest[0], rest[1]]),
            total: u32::from_be_bytes([rest[2], rest[3], rest[4], rest[5]]),
        }),
        _ => Err(undecodable()),
    }
}

impl<S: StorageBackend> ChunkedStorage<S> {
    /// Wrap `inner`, whose values may be up to `max_value` bytes long
    /// (256 for the flash backend). Values up to `max_value - 1` bytes
    /// are stored inline; longer ones in chunks of `max_value` bytes.
    ///
    /// # Panics
    ///
    /// If `max_value` is below the 7 bytes a chunked head takes.
    pub fn new(inner: S, max_value: usize) -> Self {
        assert!(max_value >= HEAD_LEN, "a chunked head takes 7 bytes");
        Self {
            inner,
            chunk: max_value,
        }
    }

    /// The wrapped store.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Give the wrapped store back.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// The chunk count of what is stored under `key` now (0 if inline
    /// or absent).
    fn stored_chunks(&self, key: &[u8]) -> Result<u16, ArxiaError> {
        Ok(match self.inner.get(key)? {
            Some(stored) => match read_head(&stored)? {
                Head::Inline(_) => 0,
                Head::Chunked { count, .. } => count,
            },
            None => 0,
        })
    }

    fn assemble(&self, key: &[u8], head: Head) -> Result<Vec<u8>, ArxiaError> {
        match head {
            Head::Inline(value) => Ok(value),
            Head::Chunked { count, total } => {
                let mut value = Vec::with_capacity(total as usize);
                for index in 0..count {
                    let part = self
                        .inner
                        .get(&chunk_key(key, index))?
                        .ok_or_else(undecodable)?;
                    value.extend_from_slice(&part);
                }
                if value.len() != total as usize {
                    return Err(undecodable());
                }
                Ok(value)
            }
        }
    }
}

impl<S: StorageBackend> StorageBackend for ChunkedStorage<S> {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), ArxiaError> {
        self.apply_batch(&[BatchOp::Put { key, value }])
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ArxiaError> {
        if key.first() == Some(&CHUNK_PREFIX) {
            return Ok(None);
        }
        match self.inner.get(key)? {
            Some(stored) => Ok(Some(self.assemble(key, read_head(&stored)?)?)),
            None => Ok(None),
        }
    }

    fn delete(&mut self, key: &[u8]) -> Result<bool, ArxiaError> {
        if key.first() == Some(&CHUNK_PREFIX) || !self.inner.contains(key)? {
            return Ok(false);
        }
        self.apply_batch(&[BatchOp::Delete { key }])?;
        Ok(true)
    }

    fn contains(&self, key: &[u8]) -> Result<bool, ArxiaError> {
        if key.first() == Some(&CHUNK_PREFIX) {
            return Ok(false);
        }
        self.inner.contains(key)
    }

    fn scan_prefix(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), ArxiaError> {
        if prefix.first() == Some(&CHUNK_PREFIX) {
            return Ok(());
        }
        let mut after: Option<Vec<u8>> = None;
        loop {
            let mut pending: Option<(Vec<u8>, u16, u32)> = None;
            let mut stop = false;
            let mut fault: Option<ArxiaError> = None;
            self.inner.scan_prefix(prefix, &mut |key, stored| {
                if key.first() == Some(&CHUNK_PREFIX)
                    || after.as_deref().is_some_and(|last| key <= last)
                {
                    return true;
                }
                match read_head(stored) {
                    Ok(Head::Inline(value)) => {
                        if !visit(key, &value) {
                            stop = true;
                            return false;
                        }
                        true
                    }
                    Ok(Head::Chunked { count, total }) => {
                        pending = Some((key.to_vec(), count, total));
                        false
                    }
                    Err(error) => {
                        fault = Some(error);
                        false
                    }
                }
            })?;
            if let Some(error) = fault {
                return Err(error);
            }
            match pending {
                Some((key, count, total)) if !stop => {
                    let value = self.assemble(&key, Head::Chunked { count, total })?;
                    if !visit(&key, &value) {
                        return Ok(());
                    }
                    after = Some(key);
                }
                _ => return Ok(()),
            }
        }
    }

    fn apply_batch(&mut self, ops: &[BatchOp<'_>]) -> Result<(), ArxiaError> {
        // Owned inner operations: (key, Some(value)) puts, (key, None) deletes.
        let mut inner: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        // Chunk counts as the batch leaves them, for keys written earlier
        // in this same batch.
        let mut counts: Vec<(Vec<u8>, u16)> = Vec::new();
        for op in ops {
            let key = match op {
                BatchOp::Put { key, .. } | BatchOp::Delete { key } => *key,
            };
            if key.first() == Some(&CHUNK_PREFIX) {
                return Err(reserved());
            }
            let before = match counts.iter().rev().find(|(held, _)| held == key) {
                Some((_, count)) => *count,
                None => self.stored_chunks(key)?,
            };
            let after = match op {
                BatchOp::Put { value, .. } if value.len() < self.chunk => {
                    let mut stored = vec![INLINE];
                    stored.extend_from_slice(value);
                    inner.push((key.to_vec(), Some(stored)));
                    0
                }
                BatchOp::Put { value, .. } => {
                    let parts: Vec<&[u8]> = value.chunks(self.chunk).collect();
                    let count = u16::try_from(parts.len()).map_err(|_| ArxiaError::Storage {
                        fault: StorageFault::CapacityExceeded {
                            what: arxia_core::CapacityKind::Value,
                            got: value.len(),
                            limit: self.chunk * usize::from(u16::MAX),
                        },
                    })?;
                    let total = u32::try_from(value.len()).map_err(|_| undecodable())?;
                    for (index, part) in parts.iter().enumerate() {
                        inner.push((chunk_key(key, index as u16), Some(part.to_vec())));
                    }
                    let mut head = vec![CHUNKED];
                    head.extend_from_slice(&count.to_be_bytes());
                    head.extend_from_slice(&total.to_be_bytes());
                    inner.push((key.to_vec(), Some(head)));
                    count
                }
                BatchOp::Delete { .. } => {
                    inner.push((key.to_vec(), None));
                    0
                }
            };
            for index in after..before {
                inner.push((chunk_key(key, index), None));
            }
            counts.push((key.to_vec(), after));
        }
        let batch: Vec<BatchOp<'_>> = inner
            .iter()
            .map(|(key, value)| match value {
                Some(value) => BatchOp::Put { key, value },
                None => BatchOp::Delete { key },
            })
            .collect();
        self.inner.apply_batch(&batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryStorage;

    fn store() -> ChunkedStorage<MemoryStorage> {
        ChunkedStorage::new(MemoryStorage::new(), 8)
    }

    #[test]
    fn values_of_every_length_round_trip() {
        let mut s = store();
        for len in [0usize, 1, 6, 7, 8, 9, 16, 17, 100, 2548] {
            let key = [b'v', len as u8, (len >> 8) as u8];
            let value: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            s.put(&key, &value).unwrap();
            assert_eq!(s.get(&key).unwrap(), Some(value), "len {len}");
        }
    }

    #[test]
    fn a_shorter_value_leaves_no_chunks_behind() {
        let mut s = store();
        s.put(b"k", &[1u8; 50]).unwrap();
        s.put(b"k", &[2u8; 20]).unwrap();
        assert_eq!(s.get(b"k").unwrap(), Some(vec![2u8; 20]));
        let mut chunks = 0;
        s.inner()
            .scan_prefix(&[CHUNK_PREFIX], &mut |_, _| {
                chunks += 1;
                true
            })
            .unwrap();
        assert_eq!(chunks, 3, "20 bytes in chunks of 8");
        s.put(b"k", b"tiny").unwrap();
        assert!(s.delete(b"k").unwrap());
        let mut left = 0;
        s.inner()
            .scan_prefix(b"", &mut |_, _| {
                left += 1;
                true
            })
            .unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn scans_visit_inline_and_chunked_values_in_key_order() {
        let mut s = store();
        s.put(b"p/a", b"1").unwrap();
        s.put(b"p/b", &[9u8; 30]).unwrap();
        s.put(b"p/c", b"3").unwrap();
        s.put(b"p/d", &[8u8; 17]).unwrap();
        s.put(b"q/x", &[7u8; 30]).unwrap();
        let mut seen: Vec<(Vec<u8>, usize)> = Vec::new();
        s.scan_prefix(b"p/", &mut |k, v| {
            seen.push((k.to_vec(), v.len()));
            true
        })
        .unwrap();
        assert_eq!(
            seen,
            vec![
                (b"p/a".to_vec(), 1),
                (b"p/b".to_vec(), 30),
                (b"p/c".to_vec(), 1),
                (b"p/d".to_vec(), 17)
            ]
        );
        let mut first = Vec::new();
        s.scan_prefix(b"p/", &mut |k, _| {
            first.push(k.to_vec());
            first.len() < 2
        })
        .unwrap();
        assert_eq!(first, vec![b"p/a".to_vec(), b"p/b".to_vec()]);
        let mut all = 0;
        s.scan_prefix(b"", &mut |_, _| {
            all += 1;
            true
        })
        .unwrap();
        assert_eq!(all, 5, "chunk keys are hidden");
    }

    #[test]
    fn the_chunk_namespace_is_refused_and_hidden() {
        let mut s = store();
        let refused = s.put(&[CHUNK_PREFIX, 1], b"x");
        assert!(matches!(
            refused,
            Err(ArxiaError::Storage {
                fault: StorageFault::ReservedKey
            })
        ));
        s.put(b"k", &[5u8; 40]).unwrap();
        assert_eq!(s.get(&chunk_key(b"k", 0)).unwrap(), None);
        assert!(!s.contains(&chunk_key(b"k", 0)).unwrap());
    }

    #[test]
    fn one_batch_resolves_repeated_keys_in_order() {
        let mut s = store();
        s.put(b"k", &[1u8; 40]).unwrap();
        s.apply_batch(&[
            BatchOp::Put {
                key: b"k",
                value: &[2u8; 24],
            },
            BatchOp::Put {
                key: b"k",
                value: b"x",
            },
            BatchOp::Put {
                key: b"j",
                value: &[3u8; 9],
            },
        ])
        .unwrap();
        assert_eq!(s.get(b"k").unwrap(), Some(b"x".to_vec()));
        assert_eq!(s.get(b"j").unwrap(), Some(vec![3u8; 9]));
        let mut chunks = 0;
        s.inner()
            .scan_prefix(&[CHUNK_PREFIX], &mut |_, _| {
                chunks += 1;
                true
            })
            .unwrap();
        assert_eq!(chunks, 2, "only j's chunks remain");
    }
}
