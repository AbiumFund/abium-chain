pub const TARGET_TXS: u64 = 50;
pub const MAX_CHANGE: u128 = 8;
pub const STEP: u128 = 1_000_000_000_000;
pub const CEILING: u128 = 1_000_000_000_000_000_000;

fn round_up(v: u128) -> u128 {
    v.div_ceil(STEP).max(1) * STEP
}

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
    const FLOOR: u128 = 100_000_000_000_000;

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
        assert_eq!(next(FLOOR, FLOOR, 100, 1000, 1000), 113_000_000_000_000);
        assert_eq!(next(FLOOR, FLOOR, 10_000, 1000, 1000), 113_000_000_000_000);
        assert!(next(FLOOR, FLOOR, 51, 1000, 1000) > FLOOR);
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
        assert!(next(CEILING, FLOOR, 0, 30_000, 1000) < CEILING / 40);
        assert_eq!(next(CEILING, FLOOR, 0, u64::MAX, 1000), FLOOR);
        assert_eq!(next(CEILING, FLOOR, 0, u64::MAX, 0), FLOOR);
    }
    #[test]
    fn suggestion_survives_two_more_steps() {
        let f = 500_000_000_000_000;
        let s = suggested(f, FLOOR);
        let after = next(next(f, FLOOR, 10_000, 1000, 1000), FLOOR, 90, 1000, 1000);
        assert!(
            s >= next(f, FLOOR, 10_000, 1000, 1000) && s + s / 50 >= after,
            "{s} {after}"
        );
    }
}
