//! Fee by network load. The minimum fee of the next block follows from the previous block:
//! more transfers than the target raise it, fewer lower it, never below the floor from genesis.
//! The rule uses chain data only, so every node gets the same result and blocks need no extra field.
//! While load stays at or below the target the fee equals the floor, so blocks produced before this rule remain valid.

/// Target load: this many transfers per block interval (1 s) pass at the lowest price.
pub const TARGET_TXS: u64 = 50;
/// Largest change per interval: 1/8 (12.5 %).
pub const MAX_CHANGE: u128 = 8;
/// Price step: 0.000001 ABM.
pub const STEP: u128 = 1_000_000_000_000;
/// Ceiling: 1 ABM. A transfer never costs more, even under attack.
pub const CEILING: u128 = 1_000_000_000_000_000_000;

fn round_up(v: u128) -> u128 {
    v.div_ceil(STEP).max(1) * STEP
}

/// Minimum fee of the next block. `fee` was in force in this block, `txs` is its number of transfers,
/// `elapsed_ms` the time since the previous block, `slot_ms` the block interval from genesis.
pub fn next(fee: u128, floor: u128, txs: u32, elapsed_ms: u64, slot_ms: u64) -> u128 {
    let slot = slot_ms.max(1);
    let slots = ((elapsed_ms.saturating_add(slot / 2)) / slot).max(1);
    let target = TARGET_TXS.saturating_mul(slots) as u128;
    let n = txs as u128;
    let top = CEILING.max(floor);
    if n > target {
        let over = (n - target).min(target);
        return (fee + round_up(fee * over / target / MAX_CHANGE)).clamp(floor, top);
    }
    if n == target {
        return fee.clamp(floor, top);
    }
    let mut f = fee;
    for _ in 0..slots.min(1000) {
        if f <= floor {
            break;
        }
        f = f.saturating_sub(round_up(f * (target - n) / target / MAX_CHANGE));
    }
    f.clamp(floor, top)
}

/// What to suggest to a wallet: exactly the minimum in a calm network, 25 % more under load,
/// so the transfer passes even if the fee rises two more steps while the user signs.
pub fn suggested(next: u128, floor: u128) -> u128 {
    if next <= floor {
        floor
    } else {
        round_up(next + next / 4).min(CEILING.max(floor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FLOOR: u128 = 100_000_000_000_000; // 0.0001 ABM

    #[test]
    fn quiet_network_stays_at_the_floor() {
        for txs in [0, 1, 49, 50] {
            assert_eq!(next(FLOOR, FLOOR, txs, 1000, 1000), FLOOR);
        }
        assert_eq!(next(FLOOR, FLOOR, 0, 30_000, 1000), FLOOR);
        assert_eq!(suggested(FLOOR, FLOOR), FLOOR);
    }
    #[test]
    fn grows_under_load_by_at_most_an_eighth() {
        assert_eq!(next(FLOOR, FLOOR, 100, 1000, 1000), 113_000_000_000_000); // +12.5 %, rounded to the step
        assert_eq!(next(FLOOR, FLOOR, 10_000, 1000, 1000), 113_000_000_000_000);
        assert!(next(FLOOR, FLOOR, 51, 1000, 1000) > FLOOR);
        // the same 100 transfers over 30 seconds are no load
        assert_eq!(next(FLOOR, FLOOR, 100, 30_000, 1000), FLOOR);
        let mut f = FLOOR;
        for _ in 0..500 {
            let n = next(f, FLOOR, 10_000, 1000, 1000);
            assert!(n >= f && n <= f + f / 8 + STEP);
            f = n;
        }
        assert_eq!(f, CEILING);
        assert_eq!(suggested(f, FLOOR), CEILING);
    }
    #[test]
    fn falls_back_when_the_load_is_gone() {
        let mut f = CEILING;
        let mut blocks = 0;
        while f > FLOOR {
            let n = next(f, FLOOR, 0, 1000, 1000);
            assert!(n < f);
            f = n;
            blocks += 1;
        }
        assert_eq!(f, FLOOR);
        assert!(blocks < 120, "{blocks}");
        // 30 s of silence count as 30 intervals; a long silence neither loops forever nor goes below the floor
        assert!(next(CEILING, FLOOR, 0, 30_000, 1000) < CEILING / 40);
        assert_eq!(next(CEILING, FLOOR, 0, u64::MAX, 1000), FLOOR);
        assert_eq!(next(CEILING, FLOOR, 0, u64::MAX, 0), FLOOR);
    }
    #[test]
    fn suggestion_survives_two_more_steps() {
        let f = 500_000_000_000_000;
        let s = suggested(f, FLOOR);
        let after = next(next(f, FLOOR, 10_000, 1000, 1000), FLOOR, 90, 1000, 1000);
        assert!(s >= next(f, FLOOR, 10_000, 1000, 1000) && s + s / 50 >= after, "{s} {after}");
    }
}
