use std::sync::{Mutex, OnceLock};
use sysinfo::System;
pub async fn snapshot() -> (Option<u64>, Option<u64>, Option<f32>) {
    static HOST: OnceLock<Mutex<System>> = OnceLock::new();
    tokio::task::spawn_blocking(|| {
        let Ok(mut sys) = HOST.get_or_init(|| Mutex::new(System::new())).lock() else {
            return (None, None, None);
        };
        let first = sys.cpus().is_empty();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        (
            Some(sys.used_memory() / 1048576),
            Some(sys.total_memory() / 1048576),
            (!first).then(|| sys.global_cpu_usage()),
        )
    })
    .await
    .unwrap_or_default()
}
