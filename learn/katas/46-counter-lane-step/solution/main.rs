/// Shifts a counter lane index with wrapping and fail-closed bounds checks.
pub fn step_counter_lane(lane: usize, delta: i8, lanes: usize) -> Option<usize> {
    if lanes == 0 || lane >= lanes {
        return None;
    }
    let span = i128::try_from(lanes).ok()?;
    let cur = i128::try_from(lane).ok()?;
    let next = (cur + i128::from(delta)).rem_euclid(span);
    usize::try_from(next).ok()
}

#[cfg(test)]
mod tests {
    use super::step_counter_lane;

    #[test]
    fn steps_counter_lane_with_wrapping_fail_closed() {
        assert_eq!(step_counter_lane(0, 1, 0), None);
        assert_eq!(step_counter_lane(4, 1, 4), None);
        assert_eq!(step_counter_lane(0, -1, 4), Some(3));
        assert_eq!(step_counter_lane(3, 1, 4), Some(0));
        assert_eq!(step_counter_lane(1, 2, 4), Some(3));
    }
}

fn main() {}
