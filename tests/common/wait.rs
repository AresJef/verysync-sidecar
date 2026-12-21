use tokio::time::{sleep_until, timeout_at, Duration, Instant};

pub async fn wait_until<T, E: From<&'static str>>(
    deadline: Instant,
    interval: Duration,
    stage: &'static str,
    mut probe: impl AsyncFnMut() -> Result<Option<T>, E>,
) -> Result<T, E> {
    loop {
        if Instant::now() >= deadline {
            return Err(stage.into());
        }
        if let Some(value) = timeout_at(deadline, probe())
            .await
            .map_err(|_| E::from(stage))??
        {
            return Ok(value);
        }
        sleep_until(deadline.min(Instant::now() + interval)).await;
    }
}
