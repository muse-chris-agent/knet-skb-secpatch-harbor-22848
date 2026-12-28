//! Socket-buffer reference counting with hook detach.
//!
//! A network hook owns a socket buffer. Readers acquire a guard before
//! touching the payload; the hook may detach only when no reader is
//! in flight. The security invariants are:
//!
//! * detach never invalidates a live reader guard,
//! * the reference count never underflows,
//! * after a successful detach, new readers are rejected.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

/// Errors returned by socket-buffer operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SockError {
    /// Readers are still in flight; detach must be retried later.
    Busy { readers: usize },
    /// The buffer has already been detached.
    AlreadyDetached,
    /// The buffer is detached and rejects new readers.
    Detached,
}

impl fmt::Display for SockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy { readers } => write!(f, "detach busy: {readers} readers in flight"),
            Self::AlreadyDetached => write!(f, "socket buffer already detached"),
            Self::Detached => write!(f, "socket buffer is detached"),
        }
    }
}

impl std::error::Error for SockError {}

struct Inner {
    data: Vec<u8>,
    detached: AtomicBool,
    readers: AtomicUsize,
    refcount: AtomicUsize,
}

/// Owner handle for a socket buffer.
#[derive(Clone)]
pub struct SocketBuffer {
    inner: Arc<Inner>,
}

impl fmt::Debug for SocketBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocketBuffer")
            .field("len", &self.inner.data.len())
            .field("detached", &self.is_detached())
            .field("readers", &self.readers())
            .field("refcount", &self.refcount())
            .finish()
    }
}

impl SocketBuffer {
    #[must_use]
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            inner: Arc::new(Inner {
                data,
                detached: AtomicBool::new(false),
                readers: AtomicUsize::new(0),
                // One reference for the owner handle.
                refcount: AtomicUsize::new(1),
            }),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.data.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.data.is_empty()
    }

    #[must_use]
    pub fn is_detached(&self) -> bool {
        self.inner.detached.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn readers(&self) -> usize {
        self.inner.readers.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn refcount(&self) -> usize {
        self.inner.refcount.load(Ordering::SeqCst)
    }

    /// Acquire a reader guard. The guard keeps the payload readable
    /// until it is dropped.
    ///
    /// # Errors
    /// Returns an error when the buffer is detached.
    pub fn acquire(&self) -> Result<ReadGuard, SockError> {
        if self.is_detached() {
            return Err(SockError::Detached);
        }
        self.inner.readers.fetch_add(1, Ordering::SeqCst);
        self.inner.refcount.fetch_add(1, Ordering::SeqCst);
        // Re-check after registering: if detach raced us, back out.
        if self.is_detached() {
            self.inner.readers.fetch_sub(1, Ordering::SeqCst);
            self.inner.refcount.fetch_sub(1, Ordering::SeqCst);
            return Err(SockError::Detached);
        }
        Ok(ReadGuard {
            inner: Arc::clone(&self.inner),
        })
    }

    /// Detach the hook from this buffer.
    ///
    /// Detach is only legal when no reader guard is alive. A second
    /// detach is an error, never a second reference drop.
    ///
    /// # Errors
    /// Returns `Busy` while readers are in flight and
    /// `AlreadyDetached` on a repeated detach.
    pub fn detach(&self) -> Result<(), SockError> {
        // BUG (CWE-362/416): detach ignores in-flight readers. It marks
        // the buffer detached and drops two references (owner plus one
        // assumed reader) even while a guard is alive, so the guard's
        // payload becomes unreadable and its later drop underflows the
        // reference count to a huge wrapped value. A repeated detach
        // drops references again instead of erroring.
        self.inner.detached.store(true, Ordering::SeqCst);
        self.inner.refcount.fetch_sub(2, Ordering::SeqCst);
        Ok(())
    }
}

/// A live reader guard. Dropping it releases the reader reference.
pub struct ReadGuard {
    inner: Arc<Inner>,
}

impl fmt::Debug for ReadGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadGuard")
            .field("len", &self.inner.data.len())
            .finish()
    }
}

impl ReadGuard {
    /// Read the payload through this guard.
    ///
    /// # Errors
    /// Returns an error when the buffer has been detached.
    pub fn bytes(&self) -> Result<&[u8], SockError> {
        if self.inner.detached.load(Ordering::SeqCst) {
            return Err(SockError::Detached);
        }
        Ok(&self.inner.data)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.data.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.data.is_empty()
    }
}

impl Drop for ReadGuard {
    fn drop(&mut self) {
        self.inner.readers.fetch_sub(1, Ordering::SeqCst);
        self.inner.refcount.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A small registry of named socket buffers, modelling a hook table.
#[derive(Debug, Default)]
pub struct HookTable {
    entries: Vec<(u32, SocketBuffer)>,
}

impl HookTable {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn insert(&mut self, hook_id: u32, buffer: SocketBuffer) {
        self.entries.retain(|(id, _)| *id != hook_id);
        self.entries.push((hook_id, buffer));
    }

    #[must_use]
    pub fn get(&self, hook_id: u32) -> Option<&SocketBuffer> {
        self.entries
            .iter()
            .find(|(id, _)| *id == hook_id)
            .map(|(_, buffer)| buffer)
    }

    ///
    /// # Errors
    /// Returns an error when the hook buffer cannot detach yet.
    pub fn detach_hook(&mut self, hook_id: u32) -> Result<bool, SockError> {
        match self.get(hook_id) {
            Some(buffer) => {
                buffer.detach()?;
                self.entries.retain(|(id, _)| *id != hook_id);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
