/// Reflects a light-disc velocity across hit arena walls using saturating negation.
pub fn reflect_disc_velocity(vx: i32, vy: i32, hit_x_wall: bool, hit_y_wall: bool) -> (i32, i32) {
    (
        if hit_x_wall { vx.saturating_neg() } else { vx },
        if hit_y_wall { vy.saturating_neg() } else { vy },
    )
}

#[cfg(test)]
mod tests {
    use super::reflect_disc_velocity;

    #[test]
    fn reflects_disc_velocity_on_wall_impact_safely() {
        assert_eq!(reflect_disc_velocity(0, 0, true, true), (0, 0));
        assert_eq!(reflect_disc_velocity(5, -7, true, false), (-5, -7));
        assert_eq!(reflect_disc_velocity(5, -7, false, true), (5, 7));
        assert_eq!(reflect_disc_velocity(5, -7, true, true), (-5, 7));
        assert_eq!(
            reflect_disc_velocity(i32::MIN, i32::MIN, true, true),
            (i32::MAX, i32::MAX)
        );
    }
}

fn main() {}
