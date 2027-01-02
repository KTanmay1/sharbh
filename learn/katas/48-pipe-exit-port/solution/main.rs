/// Routes a fluid entry port (0=N,1=E,2=S,3=W) through pipe kind (0..=6), fail-closed.
pub fn pipe_exit_port(kind: u8, entry_dir: u8) -> Option<u8> {
    match (kind, entry_dir) {
        (0, 1) => Some(3),
        (0, 3) => Some(1),
        (1, 0) => Some(2),
        (1, 2) => Some(0),
        (2, 0) => Some(1),
        (2, 1) => Some(0),
        (3, 0) => Some(3),
        (3, 3) => Some(0),
        (4, 2) => Some(1),
        (4, 1) => Some(2),
        (5, 2) => Some(3),
        (5, 3) => Some(2),
        (6, d) if d < 4 => Some((d + 2) % 4),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::pipe_exit_port;

    #[test]
    fn routes_pipe_exit_port_fail_closed() {
        assert_eq!(pipe_exit_port(0, 3), Some(1));
        assert_eq!(pipe_exit_port(0, 0), None);
        assert_eq!(pipe_exit_port(2, 0), Some(1));
        assert_eq!(pipe_exit_port(6, 2), Some(0));
        assert_eq!(pipe_exit_port(6, 4), None);
        assert_eq!(pipe_exit_port(7, 1), None);
    }
}

fn main() {}
