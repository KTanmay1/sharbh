/// Maps a bolt angle in degrees onto a rotating ring with `sectors` equal segments.
/// Returns `None` when `sectors == 0`.
pub fn hit_ring_sector(angle_deg: i32, rot_deg: i32, sectors: u32) -> Option<usize> {
    let _ = (angle_deg, rot_deg, sectors);
    // TODO: Guard sectors == 0, wrap (angle_deg - rot_deg) with rem_euclid(360), then scale to sectors.
    None
}

fn main() {}

#[cfg(test)]
mod tests {
    use super::hit_ring_sector;

    #[test]
    fn maps_angle_to_rotating_ring_sector() {
        assert_eq!(hit_ring_sector(0, 0, 0), None);
        assert_eq!(hit_ring_sector(0, 0, 12), Some(0));
        assert_eq!(hit_ring_sector(35, 0, 12), Some(1));
        assert_eq!(hit_ring_sector(35, 30, 12), Some(0));
        assert_eq!(hit_ring_sector(-15, 0, 12), Some(11));
        assert_eq!(hit_ring_sector(370, 20, 12), Some(11));
    }
}
