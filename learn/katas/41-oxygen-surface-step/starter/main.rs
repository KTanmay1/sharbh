/// Step submarine oxygen level.
/// Returns `100` when `surfaced` is `true`. Otherwise clamps `o2` to `100`
/// and subtracts `drain` with saturating arithmetic.
pub fn step_oxygen(o2: u32, drain: u32, surfaced: bool) -> u32 {
    let _ = (o2, drain, surfaced);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_sub_oxygen_drain_and_surface_refill() {
        assert_eq!(step_oxygen(40, 10, true), 100);
        assert_eq!(step_oxygen(80, 15, false), 65);
        assert_eq!(step_oxygen(10, 25, false), 0);
        assert_eq!(step_oxygen(120, 5, false), 95);
    }
}
