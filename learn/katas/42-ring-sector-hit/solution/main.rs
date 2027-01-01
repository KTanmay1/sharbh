/// Maps a bolt angle in degrees onto a rotating ring with `sectors` equal segments.
/// Returns `None` when `sectors == 0`.
pub fn hit_ring_sector(angle_deg: i32, rot_deg: i32, sectors: u32) -> Option<usize> {
    if sectors == 0 {
        return None;
    }
    let rel = (angle_deg - rot_deg).rem_euclid(360) as u32;
    Some(((rel * sectors) / 360) as usize)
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
