//! A limit on how often one calling organization may call (gateway rule 16).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// At most `max` calls from one organization in each `window`. A call over the
/// limit is told how long to wait.
pub struct RateLimiter {
    max: u32,
    window: Duration,
    state: Mutex<HashMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    pub fn new(max: u32, window: Duration) -> Self {
        RateLimiter {
            max,
            window,
            state: Mutex::new(HashMap::new()),
        }
    }

    /// Count a call. `Err(wait)` when the organization is over its limit.
    pub fn check(&self, organization: &str) -> Result<(), Duration> {
        let mut state = self.state.lock().unwrap();
        if state.len() > 4096 {
            let window = self.window;
            state.retain(|_, (start, _)| start.elapsed() < window);
        }
        let entry = state
            .entry(organization.to_string())
            .or_insert((Instant::now(), 0));
        if entry.0.elapsed() >= self.window {
            *entry = (Instant::now(), 0);
        }
        if entry.1 >= self.max {
            return Err(self
                .window
                .saturating_sub(entry.0.elapsed())
                .max(Duration::from_secs(1)));
        }
        entry.1 += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_each_organization_apart() {
        let r = RateLimiter::new(2, Duration::from_secs(60));
        assert!(r.check("a.example").is_ok());
        assert!(r.check("a.example").is_ok());
        let wait = r.check("a.example").unwrap_err();
        assert!(wait.as_secs() >= 1 && wait.as_secs() <= 60);
        assert!(r.check("b.example").is_ok());
    }
}
