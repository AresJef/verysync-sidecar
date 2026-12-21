pub fn require(matches: bool, role: &'static str) -> Result<(), &'static str> {
    if matches {
        Ok(())
    } else {
        Err(role)
    }
}
