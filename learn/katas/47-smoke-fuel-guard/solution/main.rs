/// Spends smoke-screen fuel and returns None when cost is zero or fuel is insufficient.
pub fn spend_smoke_fuel(fuel: u32, cost: u32) -> Option<u32> {
    if cost == 0 || fuel < cost {
        return None;
    }
    Some(fuel - cost)
}

#[cfg(test)]
mod tests {
    use super::spend_smoke_fuel;

    #[test]
    fn spends_smoke_fuel_fail_closed() {
        assert_eq!(spend_smoke_fuel(50, 0), None);
        assert_eq!(spend_smoke_fuel(7, 8), None);
        assert_eq!(spend_smoke_fuel(8, 8), Some(0));
        assert_eq!(spend_smoke_fuel(100, 8), Some(92));
    }
}

fn main() {}
