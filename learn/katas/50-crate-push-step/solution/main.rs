/// Validates a single Sokoban worker step on a row-major grid.
/// Tiles: `0 = floor`, `1 = wall`, `2 = crate`. Returns `Some((nx, ny))` when valid.
pub fn crate_push_step(
    grid: &[u8],
    w: usize,
    h: usize,
    px: usize,
    py: usize,
    dx: i8,
    dy: i8,
) -> Option<(usize, usize)> {
    let total = w.checked_mul(h)?;
    if grid.len() < total || px >= w || py >= h || (dx == 0 && dy == 0) {
        return None;
    }
    if dx.unsigned_abs() + dy.unsigned_abs() != 1 {
        return None;
    }
    let nx = px.checked_add_signed(isize::from(dx))?;
    let ny = py.checked_add_signed(isize::from(dy))?;
    if nx >= w || ny >= h {
        return None;
    }
    match grid[ny * w + nx] {
        0 => Some((nx, ny)),
        2 => {
            let bx = nx.checked_add_signed(isize::from(dx))?;
            let by = ny.checked_add_signed(isize::from(dy))?;
            if bx < w && by < h && grid[by * w + bx] == 0 {
                Some((nx, ny))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::crate_push_step;

    #[test]
    fn validates_sokoban_crate_push_step_fail_closed() {
        let grid = [1, 1, 1, 1, 1, 1, 0, 2, 0, 1, 1, 1, 1, 1, 1];
        assert_eq!(crate_push_step(&grid, 5, 3, 1, 1, 1, 0), Some((2, 1)));
        assert_eq!(crate_push_step(&grid, 5, 3, 1, 1, -1, 0), None);
        assert_eq!(crate_push_step(&grid, 5, 3, 3, 1, -1, 0), Some((2, 1)));
        assert_eq!(crate_push_step(&grid, 5, 3, 1, 1, 0, 0), None);
        assert_eq!(crate_push_step(&grid[..4], 5, 3, 1, 1, 1, 0), None);
        let blocked = [1, 1, 1, 1, 1, 0, 2, 2, 1, 1, 1, 1];
        assert_eq!(crate_push_step(&blocked, 4, 3, 1, 1, 1, 0), None);
    }
}

fn main() {}
