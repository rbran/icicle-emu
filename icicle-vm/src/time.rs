pub trait HostClock {
    type HostTime: HostTime;
    fn now(&self) -> Self::HostTime;
}

pub trait HostTime: Clone {
    fn duration_since(&self, earlier: Self) -> std::time::Duration;
}

pub struct StdClock;
impl HostClock for StdClock {
    type HostTime = std::time::Instant;

    fn now(&self) -> Self::HostTime {
        std::time::Instant::now()
    }
}
impl HostTime for std::time::Instant {
    fn duration_since(&self, earlier: Self) -> std::time::Duration {
        std::time::Instant::duration_since(&self, earlier)
    }
}
