// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

// Compiled for Windows, this is refused as `unknown_library.rt`. In a build for Linux the condition doesn't hold, so the
// block has no `#[link(..)]`, and the link for Windows takes the `listen` of the list, which nothing else here reaches.
#[cfg_attr(windows, link(name = "mylib"))]
unsafe extern "win64" {
    fn listen(socket: usize, backlog: i32) -> i32;
}

fn main() -> u8 {
    if unsafe { listen(0, 0) } == 0 { 0 } else { 1 }
}
