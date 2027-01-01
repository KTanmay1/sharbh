/// Returns true when all segments on an ingredient slab have been stepped on.
pub fn slab_fully_stepped(segments_hit: u8, segment_count: u8) -> bool {
    let _ = (segments_hit, segment_count);
    false
}

#[cfg(test)]
mod tests {
    use super::slab_fully_stepped;

    #[test]
    fn triggers_slab_drop_only_when_all_segments_stepped() {
        assert!(!slab_fully_stepped(0, 0));
        assert!(!slab_fully_stepped(3, 0));
        assert!(!slab_fully_stepped(2, 3));
        assert!(slab_fully_stepped(3, 3));
        assert!(slab_fully_stepped(4, 3));
    }
}

fn main() {}
