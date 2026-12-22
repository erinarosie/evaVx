use crate::storage::append_event;
use crate::{Platform, ProcessContext, SecurityEvent, Severity};

use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn parse_process_stat(stat: &str) -> Option<(u32, u64, String)> {
    let end = stat.rfind(')')?;
    let fields: Vec<&str> = stat[end + 1..].split_whitespace().collect();

    let state = fields.first()?.to_string();
    let parent_pid = fields.get(1)?.parse::<u32>().ok()?;
    let start_ticks = fields.get(19)?.parse::<u64>().ok()?;

    Some((parent_pid, start_ticks, state))
}

fn process_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find(|line| line.starts_with("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn username_for_uid(uid: u32) -> Option<String> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;

    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 3 && fields[2].parse::<u32>().ok() == Some(uid) {
            Some(fields[0].to_string())
        } else {
            None
        }
    })
}

fn hash_executable(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];

    loop {
        let count = file.read(&mut buffer).ok()?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }

    Some(hex::encode(hasher.finalize()))
}

fn timestamp_now() -> Result<String, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?;

    Ok(format!("{}.{:09}Z", now.as_secs(), now.subsec_nanos()))
}

pub fn run_monitor(storage_path: &str, interval: u64) -> Result<(), String> {
    let hostname = fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "linux-host".to_string())
        .trim()
        .to_string();

    // PID -> kernel process start time.
    // This detects PID reuse instead of treating a new process as an old one.
    let mut observed: HashMap<u32, u64> = HashMap::new();
    let mut process_metadata: HashMap<u32, (u64, u32, String)> = HashMap::new();

    println!("evaVx Linux Agent started.");
    println!("Hostname: {}", hostname);
    println!("Storage: {}", storage_path);
    println!("Monitoring process lifecycle and metadata. Press Ctrl+C to stop.");

    loop {
        let entries =
            fs::read_dir("/proc").map_err(|error| format!("Cannot access /proc: {}", error))?;

        let mut present_pids = HashSet::new();

        for entry in entries.flatten() {
            let pid_text = entry.file_name().to_string_lossy().to_string();

            let Ok(pid) = pid_text.parse::<u32>() else {
                continue;
            };

            present_pids.insert(pid);

            let process_dir = entry.path();

            let Ok(stat) = fs::read_to_string(process_dir.join("stat")) else {
                continue;
            };

            let Some((parent_pid, start_ticks, state)) = parse_process_stat(&stat) else {
                continue;
            };

            if observed.get(&pid) == Some(&start_ticks) {
                continue;
            }

            let comm = stat
                .rfind(')')
                .map(|end| stat[1..end].to_string())
                .unwrap_or_else(|| "unknown".to_string());

            let executable_path = fs::read_link(process_dir.join("exe")).ok();
            let executable = executable_path
                .as_ref()
                .map(|path| path.to_string_lossy().to_string());

            let sha256 = executable_path.as_deref().and_then(hash_executable);

            let command_line = fs::read(process_dir.join("cmdline")).ok().map(|bytes| {
                String::from_utf8_lossy(&bytes)
                    .replace('\0', " ")
                    .trim()
                    .to_string()
            });

            let parent_process_name = fs::read_to_string(format!("/proc/{}/comm", parent_pid))
                .ok()
                .map(|name| name.trim().to_string());

            let status = fs::read_to_string(process_dir.join("status")).unwrap_or_default();
            let uid = process_uid(&status);
            let username = uid.and_then(username_for_uid);

            let timestamp = timestamp_now()?;
            let event_id = format!(
                "linux-{}-{}-{}",
                pid,
                start_ticks,
                timestamp.replace(['.', ':'], "-")
            );

            let event = SecurityEvent {
                schema_version: "1.0".to_string(),
                event_id,
                timestamp,
                hostname: hostname.clone(),
                platform: Platform::Linux,
                category: "process".to_string(),
                event_type: "process_started".to_string(),
                severity: Severity::Informational,
                username,
                process: Some(ProcessContext {
                    pid,
                    parent_pid: Some(parent_pid),
                    executable,
                    command_line,
                    sha256,
                }),
                source: "evavx_linux_agent".to_string(),
                details: json!({
                    "description": "New process detected by evaVx Linux agent",
                    "process_name": comm,
                    "process_state": state,
                    "process_uid": uid,
                    "process_start_ticks": start_ticks,
                    "pid": pid,
                    "parent_pid": parent_pid,
                    "parent_process_name": parent_process_name
                }),
            };

            match append_event(storage_path, &event) {
                Ok(()) => {
                    println!(
                        "[PROCESS STARTED] PID: {} | Name: {} | UID: {:?}",
                        pid, comm, uid
                    );
                    observed.insert(pid, start_ticks);
                    process_metadata.insert(pid, (start_ticks, parent_pid, comm.clone()));
                }
                Err(error) => {
                    eprintln!("Could not store PID {}: {}", pid, error);
                }
            }
        }

        // Remove processes that no longer exist. A later process reusing
        // their PID will therefore be detected as a new process.
        let exited: Vec<u32> = observed
            .keys()
            .filter(|pid| !present_pids.contains(pid))
            .copied()
            .collect();

        for pid in exited {
            if let Some((start_ticks, parent_pid, process_name)) = process_metadata.remove(&pid) {
                let timestamp = timestamp_now()?;
                let event = SecurityEvent {
                    schema_version: "1.0".to_string(),
                    event_id: format!(
                        "linux-exit-{}-{}-{}",
                        pid,
                        start_ticks,
                        timestamp.replace(['.', ':'], "-")
                    ),
                    timestamp,
                    hostname: hostname.clone(),
                    platform: Platform::Linux,
                    category: "process".to_string(),
                    event_type: "process_terminated".to_string(),
                    severity: Severity::Informational,
                    username: None,
                    process: Some(ProcessContext {
                        pid,
                        parent_pid: Some(parent_pid),
                        executable: None,
                        command_line: None,
                        sha256: None,
                    }),
                    source: "evavx_linux_agent".to_string(),
                    details: json!({
                        "description": "Previously observed process disappeared from /proc",
                        "process_name": process_name,
                        "process_start_ticks": start_ticks,
                        "pid": pid,
                        "parent_pid": parent_pid,
                        "termination_status": "unknown"
                    }),
                };

                match append_event(storage_path, &event) {
                    Ok(()) => {
                        println!("[PROCESS TERMINATED] PID: {} | Name: {}", pid, process_name)
                    }
                    Err(error) => eprintln!(
                        "Could not store termination event for PID {}: {}",
                        pid, error
                    ),
                }
            }
            observed.remove(&pid);
        }

        thread::sleep(Duration::from_secs(interval.max(1)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_process_stat() {
        // Fields after the closing parenthesis begin with state (field 3).
        let stat = "123 (test process) S 45 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 98765";

        let result = parse_process_stat(stat).unwrap();

        assert_eq!(result.0, 45);
        assert_eq!(result.1, 98765);
        assert_eq!(result.2, "S");
    }

    #[test]
    fn rejects_invalid_process_stat() {
        assert!(parse_process_stat("invalid").is_none());
    }

    #[test]
    fn parses_process_uid() {
        let status = "Name:\ttest\nState:\tR\nUid:\t1000\t1000\t1000\t1000\n";

        assert_eq!(process_uid(status), Some(1000));
    }

    #[test]
    fn missing_uid_returns_none() {
        assert_eq!(process_uid("Name:\ttest\n"), None);
    }
}
