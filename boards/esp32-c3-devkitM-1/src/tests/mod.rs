// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

use crate::BOARD;
use crate::MAIN_CAP;
use crate::PANIC_RESOURCES;
use crate::PLATFORM;
use kernel::debug;

fn run_kernel_op(loops: usize) {
    unsafe {
        let chip = PANIC_RESOURCES.get().and_then(|pr| pr.chip.get()).unwrap();

        for _i in 0..loops {
            // Interrupts remain masked, as the kernel isn't running.
            chip.poll_interrupts();
            BOARD
                .unwrap()
                .execute_kernel_work(PLATFORM.unwrap(), MAIN_CAP.unwrap());
        }
    }
}

#[test_case]
fn trivial_assertion() {
    debug!("trivial assertion... ");
    run_kernel_op(10000);

    assert_eq!(1, 1);

    debug!("    [ok]");
    run_kernel_op(10000);
}

mod multi_alarm;
