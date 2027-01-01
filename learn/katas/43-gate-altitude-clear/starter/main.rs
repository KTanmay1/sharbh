/// Returns true when ship altitude `alt` clears a barrier gate window `[gap_low, gap_high]`.
/// Inverted ranges (`gap_low > gap_high`) always return `false`.
pub fn clears_fortress_gate(alt: i32, gap_low: i32, gap_high: i32) -> bool {
    let _ = (alt, gap_low, gap_high);
    // TODO: Return gap_low <= gap_high && alt >= gap_low && alt <= gap_high.
    false
}

fn main() {}

#[cfg(test)]
mod tests {
    use super::clears_fortress_gate;

    #[test]
    fn checks_ship_altitude_inside_barrier_gate_window() {
        assert!(clears_fortress_gate(30, 20, 40));
        assert!(clears_fortress_gate(20, 20, 40));
        assert!(clears_fortress_gate(40, 20, 40));
        assert!(!clears_fortress_gate(19, 20, 40));
        assert!(!clears_fortress_gate(41, 20, 40));
        assert!(!clears_fortress_gate(30, 40, 20));
    }
}
