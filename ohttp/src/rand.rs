// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use ::rand::{Rng as _, rand_core::UnwrapErr, rngs::SysRng};

/// Generate a randomized buffer.
///
/// This reads from the operating system on every call.  A generator that
/// keeps its state in the process, like `rand::rng()`, is not reseeded after
/// a fork or when a snapshot is restored, so copies of a process would
/// produce identical response nonces.
///
/// # Panics
///
/// If the operating system cannot provide randomness.
#[must_use]
pub fn random(size: usize) -> Vec<u8> {
    let mut buf = vec![0; size];
    UnwrapErr(SysRng).fill_bytes(&mut buf);
    buf
}
