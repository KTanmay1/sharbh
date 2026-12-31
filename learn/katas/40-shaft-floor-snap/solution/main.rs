/// Snap an elevator car height (in tenths) to the nearest valid floor index.
/// Return `0` if `floor_height <= 0`, `max_floor <= 0`, or `y_tenths <= 0`.
/// Otherwise round half-up using `saturating_add(floor_height / 2) / floor_height`,
/// clamped to `max_floor`.
pub fn snap_floor(y_tenths: i32, floor_height: i32, max_floor: i32) -> i32 {
    if floor_height <= 0 || max_floor <= 0 || y_tenths <= 0 {
        return 0;
    }
    (y_tenths.saturating_add(floor_height / 2) / floor_height).min(max_floor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snaps_elevator_car_to_nearest_valid_floor() {
        assert_eq!(snap_floor(0, 26, 4), 0);
        assert_eq!(snap_floor(12, 26, 4), 0);
        assert_eq!(snap_floor(13, 26, 4), 1);
        assert_eq!(snap_floor(52, 26, 4), 2);
        assert_eq!(snap_floor(200, 26, 4), 4);
        assert_eq!(snap_floor(-10, 26, 4), 0);
        assert_eq!(snap_floor(50, 0, 4), 0);
    }
}
