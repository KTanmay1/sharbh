/// Routes a fluid entry port (0=N,1=E,2=S,3=W) through pipe kind (0..=6), fail-closed.
pub fn pipe_exit_port(kind: u8, entry_dir: u8) -> Option<u8> {
    let _ = (kind, entry_dir);
    None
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
