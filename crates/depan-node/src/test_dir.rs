//! A scratch directory for tests that is removed again when it goes out of
//! scope, also when the test fails halfway.

use std::ops::Deref;
use std::path::{Path, PathBuf};

/// `depan-<name>-<process id>` in the system temp directory, empty at the
/// start and gone once this is dropped. Declare it before the nodes that use
/// it: locals are dropped in reverse order, so the nodes have let go of their
/// files by the time it is removed.
#[doc(hidden)]
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("depan-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        TempDir(dir)
    }
}

impl Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
