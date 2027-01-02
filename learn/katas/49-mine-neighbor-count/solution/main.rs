/// Counts adjacent mine markers (`1`) around `(col, row)` in a row-major grid.
/// Returns `0` when coordinates are out of bounds or `grid` is too short.
pub fn mine_neighbor_count(
    grid: &[u8],
    width: usize,
    height: usize,
    col: usize,
    row: usize,
) -> u8 {
    let Some(total) = width.checked_mul(height) else {
        return 0;
    };
    if grid.len() < total || col >= width || row >= height {
        return 0;
    }
    let mut count = 0u8;
    for dy in -1isize..=1 {
        for dx in -1isize..=1 {
            if dx == 0 && dy == 0 {
                continue;
            }
            let Some(nx) = col.checked_add_signed(dx) else {
                continue;
            };
            let Some(ny) = row.checked_add_signed(dy) else {
                continue;
            };
            if nx < width && ny < height && grid[ny * width + nx] != 0 {
                count += 1;
            }
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::mine_neighbor_count;

    #[test]
    fn counts_adjacent_mines_with_edge_and_bounds_guards() {
        let grid = [1, 0, 1, 0, 0, 0, 1, 1, 0];
        assert_eq!(mine_neighbor_count(&grid, 3, 3, 1, 1), 4);
        assert_eq!(mine_neighbor_count(&grid, 3, 3, 0, 0), 0);
        assert_eq!(mine_neighbor_count(&grid, 3, 3, 2, 2), 1);
        assert_eq!(mine_neighbor_count(&grid, 3, 3, 3, 0), 0);
        assert_eq!(mine_neighbor_count(&grid[..4], 3, 3, 1, 1), 0);
    }
}

fn main() {}
