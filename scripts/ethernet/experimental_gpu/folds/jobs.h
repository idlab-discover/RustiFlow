#pragma once
#include "folds.h"

#define RF_FOLD_THREADS 32u

// Within an upload, all jobs for the same slot form a list in producer
// order. Low bits are the one-based successor (zero = end). Only the first
// job in a list gets an executing thread.
#define RF_FOLLOWER 0x80000000u
typedef struct {
    RfFold input;
    uint32_t next;
} RfJob;

enum {
    RF_ARGUMENT = -1,
    RF_MEMORY = -2,
    RF_LAYOUT = -3,
    RF_RANGE = -4,
    RF_EMPTY = -5
};
