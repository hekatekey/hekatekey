//! Shared by the tests that run the binary.

use std::process::{Child, Command};

/// `hekatekey serve`, stopped when the test ends, however it ends: a failed
/// assertion must not leave it running.
pub struct Server(Child);

impl Server {
    pub fn start(command: &mut Command) -> Self {
        Self(command.spawn().expect("start serve"))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
