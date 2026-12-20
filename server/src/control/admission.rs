#[cfg(test)]
mod tests {
    use super::*;
    fn quota() -> Capacity {
        Capacity {
            count: 2,
            cpu: 4,
            memory: 4096,
            disk: 100,
        }
    }
    #[test]
    fn every_limit_is_inclusive() {
        let q = quota();
        assert!(q.fits(&q));
        for request in [
            Capacity { count: 3, ..q },
            Capacity { cpu: 5, ..q },
            Capacity { memory: 4097, ..q },
            Capacity { disk: 101, ..q },
        ] {
            assert!(!request.fits(&q));
        }
    }
    #[test]
    fn stopped_still_reserves_disk() {
        assert_eq!(
            quota().held("stopped"),
            Capacity {
                disk: 100,
                ..Default::default()
            }
        );
        for state in ["starting", "running", "stopping", "quarantined", "unknown"] {
            assert_eq!(quota().held(state), quota());
        }
    }
    #[test]
    fn quotas_include_inflight_work() {
        let q = quota();
        let next = Capacity {
            count: 1,
            ..Default::default()
        };
        assert_eq!(admit(q, q, next, q, q), Err("user quota reached"));
        assert_eq!(
            admit(Default::default(), q, next, q, q),
            Err("host quota reached")
        );
        assert_eq!(
            admit(Default::default(), Default::default(), q, q, q),
            Ok(())
        );
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Capacity {
    pub count: u64,
    pub cpu: u64,
    pub memory: u64,
    pub disk: u64,
}
impl Capacity {
    pub fn held(self, state: &str) -> Self {
        match state {
            "stopped" | "error" => Self {
                disk: self.disk,
                ..Self::default()
            },
            _ => self,
        }
    }
    fn fits(&self, q: &Self) -> bool {
        self.count <= q.count && self.cpu <= q.cpu && self.memory <= q.memory && self.disk <= q.disk
    }
}
impl std::ops::Add for Capacity {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self {
            count: self.count.saturating_add(rhs.count),
            cpu: self.cpu.saturating_add(rhs.cpu),
            memory: self.memory.saturating_add(rhs.memory),
            disk: self.disk.saturating_add(rhs.disk),
        }
    }
}
pub(crate) fn admit(
    user: Capacity,
    host: Capacity,
    request: Capacity,
    user_limit: Capacity,
    host_limit: Capacity,
) -> Result<(), &'static str> {
    if !(user + request).fits(&user_limit) {
        return Err("user quota reached");
    }
    admit_host(host, request, host_limit)
}

pub(super) fn admit_host(
    host: Capacity,
    request: Capacity,
    limit: Capacity,
) -> Result<(), &'static str> {
    if !(host + request).fits(&limit) {
        return Err("host quota reached");
    }
    Ok(())
}
