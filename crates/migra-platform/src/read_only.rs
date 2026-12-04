//! Opened native files for verifiers that cannot stage, spawn or use IPC.
use super::*;
#[cfg(unix)]
pub use crate::unix::Directory;
#[cfg(unix)]
use crate::unix::{Change, Identity, OpenFile};
#[cfg(windows)]
pub use crate::windows::Directory;
#[cfg(windows)]
use crate::windows::{Change, Identity, OpenFile};

pub struct ReadOnlyTypes;
pub enum Disabled {}

impl PlatformTypes for ReadOnlyTypes {
    type Identity = Identity;
    type Change = Change;
    type Root = Directory;
    type Read = OpenFile;
    type Stage = Disabled;
    type Guard = Disabled;
    type Executable = Disabled;
    type Child = Disabled;
    type NativeHandle = Disabled;
    type Io = Disabled;
    type Listener = Disabled;
    type Channel = Disabled;
}

impl ReadHandle for OpenFile {
    type Types = ReadOnlyTypes;

    fn observe(&self) -> Result<FileObservation<Self::Types>, PlatformError> {
        let current = OpenFile::observe(self)?;
        self.require_unchanged(&current.change)?;
        Ok(FileObservation {
            identity: current.identity,
            change: current.change,
            byte_length: current.byte_length,
            regular_file: true,
        })
    }

    fn capture_evidence(
        &self,
        generation: Vec<u8>,
        marker: &Self,
        relative: RelativePath,
        sha256: Sha256Bytes,
    ) -> Result<NativeFileEvidence, PlatformError> {
        OpenFile::capture_evidence(self, generation, marker, relative, sha256)
    }

    fn read(&mut self, range: NativeReadRange) -> Result<NativeChunk, PlatformError> {
        self.read_chunk(range)
    }

    fn close(self) -> Result<(), PlatformError> {
        ReadHandle::observe(&self).map(|_| ())
    }
}

impl RootMutationGuard for Disabled {}
impl ExecutableHandle for Disabled {}
impl OwnedNativeHandle for Disabled {}

impl StagingHandle for Disabled {
    type Types = ReadOnlyTypes;
    fn create_entry(&mut self, _: StageEntry) -> Result<(), PlatformError> {
        match *self {}
    }
    fn write(&mut self, _: Option<RelativePath>, _: u64, _: &[u8]) -> Result<u64, PlatformError> {
        match *self {}
    }
    fn sync(&mut self) -> Result<NativeDurability, PlatformError> {
        match *self {}
    }
    fn observe(
        &self,
        _: Option<RelativePath>,
    ) -> Result<FileObservation<Self::Types>, PlatformError> {
        match *self {}
    }
}

impl ChildHandle for Disabled {
    type Types = ReadOnlyTypes;
    fn observe(&self) -> Result<WaitResult, PlatformError> {
        match *self {}
    }
    fn wait(&mut self, _: PlatformContext) -> Result<WaitResult, PlatformError> {
        match *self {}
    }
    fn request_stop(&mut self, _: StopRequest) -> StopResult {
        match *self {}
    }
    fn take_pipe(&mut self, _: PipeName) -> Result<Self, PlatformError> {
        match *self {}
    }
    fn close(self) -> Result<(), PlatformError> {
        match self {}
    }
}

impl IoHandle for Disabled {
    fn read(&mut self, _: u64, _: PlatformContext) -> Result<NativeChunk, PlatformError> {
        match *self {}
    }
    fn write(&mut self, _: &[u8], _: PlatformContext) -> Result<u64, PlatformError> {
        match *self {}
    }
    fn close(self) -> Result<(), PlatformError> {
        match self {}
    }
}

impl IpcListenerHandle for Disabled {
    type Types = ReadOnlyTypes;
    fn accept(&mut self, _: PlatformContext) -> Result<Self, PlatformError> {
        match *self {}
    }
    fn close(self) -> Result<(), PlatformError> {
        match self {}
    }
}

impl IpcChannelHandle for Disabled {
    fn peer(&self) -> PeerObservation {
        match *self {}
    }
    fn read(&mut self, _: u64, _: PlatformContext) -> Result<NativeChunk, PlatformError> {
        match *self {}
    }
    fn write(&mut self, _: &[u8], _: PlatformContext) -> Result<u64, PlatformError> {
        match *self {}
    }
    fn close(self) -> Result<(), PlatformError> {
        match self {}
    }
}
