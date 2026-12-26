// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

#include <stdint.h>

struct large {
    uint64_t words[393216];
};

// Reads both ends of the argument, so that the copy is observable.
int32_t sum_ends(struct large large) {
    return (int32_t) (large.words[0] + large.words[393215]);
}
