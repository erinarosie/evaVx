#[cfg(target_os = "linux")]
pub mod agent;
pub mod brain;
pub mod database;
pub mod detection;
#[cfg(target_os = "linux")]
pub mod fim;
pub mod forensics;
pub mod ingestion;
pub mod intel;
#[cfg(target_os = "linux")]
pub mod network;
pub mod pipeline;
pub mod process_graph;
pub mod reverse;
pub mod simulator;
pub mod storage;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub schema_version: String,
    pub event_id: String,
    pub timestamp: String,
    pub hostname: String,
    pub platform: Platform,
    pub category: String,
    pub event_type: String,
    pub severity: Severity,
    pub username: Option<String>,
    pub process: Option<ProcessContext>,
    pub source: String,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Windows,
    Linux,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessContext {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub executable: Option<String>,
    pub command_line: Option<String>,
    pub sha256: Option<String>,
}

impl SecurityEvent {
    pub fn validate(&self) -> Result<(), String> {
        const MAX_SCHEMA_VERSION: usize = 32;
        const MAX_EVENT_ID: usize = 256;
        const MAX_TIMESTAMP: usize = 64;
        const MAX_HOSTNAME: usize = 255;
        const MAX_CATEGORY: usize = 128;
        const MAX_EVENT_TYPE: usize = 128;
        const MAX_SOURCE: usize = 128;
        const MAX_USERNAME: usize = 256;
        const MAX_EXECUTABLE: usize = 4 * 1024;
        const MAX_COMMAND_LINE: usize = 32 * 1024;
        const MAX_DETAILS_BYTES: usize = 512 * 1024;

        fn check_required(name: &str, value: &str, max_bytes: usize) -> Result<(), String> {
            if value.trim().is_empty() {
                return Err(format!("{name} cannot be empty"));
            }
            if value.len() > max_bytes {
                return Err(format!(
                    "{name} exceeds the maximum length of {max_bytes} bytes"
                ));
            }
            Ok(())
        }

        check_required("schema_version", &self.schema_version, MAX_SCHEMA_VERSION)?;
        check_required("event_id", &self.event_id, MAX_EVENT_ID)?;
        check_required("timestamp", &self.timestamp, MAX_TIMESTAMP)?;
        check_required("hostname", &self.hostname, MAX_HOSTNAME)?;
        check_required("category", &self.category, MAX_CATEGORY)?;
        check_required("event_type", &self.event_type, MAX_EVENT_TYPE)?;
        check_required("source", &self.source, MAX_SOURCE)?;

        if let Some(username) = &self.username
            && username.len() > MAX_USERNAME
        {
            return Err("username exceeds the maximum length of 256 bytes".into());
        }

        if let Some(process) = &self.process {
            if let Some(executable) = &process.executable
                && executable.len() > MAX_EXECUTABLE
            {
                return Err("process executable exceeds 4096 bytes".into());
            }

            if let Some(command_line) = &process.command_line
                && command_line.len() > MAX_COMMAND_LINE
            {
                return Err("process command_line exceeds 32768 bytes".into());
            }

            if let Some(sha256) = &process.sha256
                && (sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err("process sha256 must contain exactly 64 hexadecimal characters".into());
            }
        }

        let details_size = serde_json::to_vec(&self.details)
            .map_err(|error| format!("could not serialize event details: {error}"))?
            .len();

        if details_size > MAX_DETAILS_BYTES {
            return Err("event details exceed the maximum size of 524288 bytes".into());
        }

        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn create_test_event() -> SecurityEvent {
        SecurityEvent {
            schema_version: "1.0".into(),
            event_id: "test-event-001".into(),
            timestamp: "2026-12-18T14:30:00Z".into(),
            hostname: "test-machine".into(),
            platform: Platform::Linux,
            category: "process".into(),
            event_type: "process_started".into(),
            severity: Severity::Informational,
            username: Some("tester".into()),
            process: Some(ProcessContext {
                pid: 1234,
                parent_pid: Some(1000),
                executable: Some("/usr/bin/test".into()),
                command_line: Some("test --safe".into()),
                sha256: None,
            }),
            source: "evaVx-test".into(),
            details: json!({
                "purpose": "unit testing",
                "safe": true
            }),
        }
    }

    #[test]
    fn valid_event_passes_validation() {
        let event = create_test_event();
        assert!(event.validate().is_ok());
    }

    #[test]
    fn empty_event_id_fails_validation() {
        let mut event = create_test_event();
        event.event_id = String::new();

        assert!(event.validate().is_err());
    }

    #[test]
    fn oversized_hostname_fails_validation() {
        let mut event = create_test_event();
        event.hostname = "h".repeat(256);

        assert!(event.validate().is_err());
    }

    #[test]
    fn oversized_command_line_fails_validation() {
        let mut event = create_test_event();
        event.process.as_mut().unwrap().command_line = Some("x".repeat(32 * 1024 + 1));

        assert!(event.validate().is_err());
    }

    #[test]
    fn invalid_process_sha256_fails_validation() {
        let mut event = create_test_event();
        event.process.as_mut().unwrap().sha256 = Some("not-a-valid-sha256".into());

        assert!(event.validate().is_err());
    }

    #[test]
    fn oversized_details_fail_validation() {
        let mut event = create_test_event();
        event.details = json!({
            "payload": "x".repeat(512 * 1024)
        });

        assert!(event.validate().is_err());
    }

    #[test]
    fn event_serializes_to_json() {
        let event = create_test_event();
        let serialized = serde_json::to_string(&event);

        assert!(serialized.is_ok());
        assert!(serialized.unwrap().contains("test-event-001"));
    }
}

pub mod api_database;

pub mod auth;

pub mod email;

#[cfg(target_os = "windows")]
pub mod windows_agent;

#[cfg(target_os = "windows")]
pub mod windows_fim;
