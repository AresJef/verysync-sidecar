pub fn validate(ready: &serde_json::Value, name: &str, tls: bool) -> Result<(), &'static str> {
    if ready["protocol"].as_str() != Some(name)
        || ready["ready"] != true
        || ready["loopback_only"] != true
        || ready["tls"] != tls
    {
        return Err("service has no matching private readiness");
    }
    Ok(())
}
