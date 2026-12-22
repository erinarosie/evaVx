#[cfg(target_os = "linux")]
use evavx_core::agent::run_monitor;
#[cfg(target_os = "linux")]
use evavx_core::detection::{evaluate_event_with_context, load_rules, write_alerts};
#[cfg(target_os = "linux")]
use evavx_core::fim::run_fim_monitor;
#[cfg(target_os = "linux")]
use evavx_core::forensics::create_timeline;
#[cfg(target_os = "linux")]
use evavx_core::network::run_network_monitor;
#[cfg(target_os = "linux")]
use evavx_core::process_graph::ProcessGraph;
#[cfg(target_os = "linux")]
use evavx_core::storage::read_events;

#[cfg(target_os = "linux")]
use std::collections::HashSet;
#[cfg(target_os = "linux")]
use std::env;
#[cfg(target_os = "linux")]
use std::fs::{self, OpenOptions};
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
fn load_existing_alert_ids(path: &str) -> HashSet<String> {
    let mut ids = HashSet::new();

    let Ok(content) = fs::read_to_string(path) else {
        return ids;
    };

    for line in content.lines().filter(|line| !line.trim().is_empty()) {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(line)
            && let Some(id) = value["event_id"].as_str()
        {
            ids.insert(id.to_string());
        }
    }

    ids
}

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = env::args().collect();

    let events_path = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "data/live/events.jsonl".into());

    let alerts_path = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "data/live/alerts.jsonl".into());

    let rules_path = args
        .get(3)
        .cloned()
        .unwrap_or_else(|| "config/vxrules.json".into());

    let interval = args
        .get(4)
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(3);

    let timeline_path = args
        .get(5)
        .cloned()
        .unwrap_or_else(|| "data/live/timeline.json".into());

    let graph_path = args
        .get(6)
        .cloned()
        .unwrap_or_else(|| "data/live/process_graph.json".into());

    let rules = load_rules(&rules_path).expect("Could not load VxRules");

    if let Some(parent) = std::path::Path::new(&alerts_path).parent() {
        fs::create_dir_all(parent).expect("Could not create alert directory");
    }

    OpenOptions::new()
        .create(true)
        .append(true)
        .open(&alerts_path)
        .expect("Could not initialize alert file");

    if let Some(parent) = std::path::Path::new(&timeline_path).parent() {
        fs::create_dir_all(parent).expect("Could not create timeline directory");
    }

    println!("evaVx continuous pipeline started.");
    println!("Events: {}", events_path);
    println!("Alerts: {}", alerts_path);
    println!("Timeline: {}", timeline_path);
    println!("Process graph: {}", graph_path);
    println!("Endpoint monitors: process + network + file integrity");
    println!("Rules: {}", rules_path);
    println!("Interval: {} seconds", interval);
    println!("Loaded rules: {}", rules.len());

    let agent_path = events_path.clone();

    thread::spawn(move || {
        if let Err(error) = run_monitor(&agent_path, interval) {
            eprintln!("Linux agent stopped: {}", error);
        }
    });

    let network_path = events_path.clone();

    thread::spawn(move || {
        if let Err(error) = run_network_monitor(&network_path, interval) {
            eprintln!("Linux network monitor stopped: {}", error);
        }
    });

    let fim_events_path = events_path.clone();
    let fim_baseline_path = "data/live/fim_baseline.json".to_string();
    let fim_config_path = "config/fim_paths.json".to_string();

    thread::spawn(move || {
        if let Err(error) = run_fim_monitor(
            &fim_events_path,
            &fim_baseline_path,
            &fim_config_path,
            interval,
        ) {
            eprintln!("Linux file integrity monitor stopped: {}", error);
        }
    });

    let mut processed = load_existing_alert_ids(&alerts_path);

    loop {
        match read_events(&events_path) {
            Ok(events) => {
                let mut graph = ProcessGraph::default();

                for event in &events {
                    graph.ingest(event);
                }

                match graph.save(&graph_path) {
                    Ok(()) => println!(
                        "[PROCESS GRAPH] Updated: {} process instance(s)",
                        graph.processes.len()
                    ),
                    Err(error) => eprintln!("Process graph storage failed: {}", error),
                }

                for event in &events {
                    if processed.contains(&event.event_id) {
                        continue;
                    }

                    let alerts = evaluate_event_with_context(event, &events, &rules);

                    if !alerts.is_empty() {
                        match write_alerts(&alerts_path, &alerts) {
                            Ok(()) => {
                                println!("[ALERT] {} | {} match(es)", event.event_id, alerts.len());
                            }
                            Err(error) => {
                                eprintln!("Alert storage failed: {}", error);
                                continue;
                            }
                        }
                    }

                    processed.insert(event.event_id.clone());
                }
            }
            Err(error) => {
                eprintln!("Event reading failed: {}", error);
            }
        }

        match create_timeline(&events_path, &alerts_path, &timeline_path) {
            Ok(count) => {
                println!("[FORENSICS] Timeline updated: {} entries", count);
            }
            Err(error) => {
                eprintln!("Timeline generation failed: {}", error);
            }
        }

        thread::sleep(Duration::from_secs(interval));
    }
}

#[cfg(target_os = "windows")]
fn load_existing_windows_alert_ids(path: &str) -> std::collections::HashSet<String> {
    let mut ids = std::collections::HashSet::new();

    if let Ok(content) = std::fs::read_to_string(path) {
        for line in content.lines().filter(|line| !line.trim().is_empty()) {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(line) {
                if let Some(id) = value["event_id"].as_str() {
                    ids.insert(id.to_string());
                }
            }
        }
    }

    ids
}

#[cfg(target_os = "windows")]
fn main() {
    use evavx_core::brain::analyze_incident;
    use evavx_core::detection::{evaluate_event_with_context, load_rules, write_alerts};
    use evavx_core::forensics::create_timeline;
    use evavx_core::process_graph::ProcessGraph;
    use evavx_core::storage::read_events;
    use evavx_core::windows_agent::run_windows_process_monitor;
    use evavx_core::windows_fim::run_windows_fim_monitor;

    use std::fs::{self, OpenOptions};
    use std::thread;
    use std::time::Duration;

    let args: Vec<String> = std::env::args().collect();

    let events_path = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "data/live/events.jsonl".into());

    let alerts_path = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "data/live/alerts.jsonl".into());

    let rules_path = args
        .get(3)
        .cloned()
        .unwrap_or_else(|| "config/windows_vxrules.json".into());

    let interval = args
        .get(4)
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(3);

    let timeline_path = args
        .get(5)
        .cloned()
        .unwrap_or_else(|| "data/live/timeline.json".into());

    let graph_path = args
        .get(6)
        .cloned()
        .unwrap_or_else(|| "data/live/process_graph.json".into());

    let iocs_path = args
        .get(7)
        .cloned()
        .unwrap_or_else(|| "data/intel/iocs.json".into());

    let brain_path = args
        .get(8)
        .cloned()
        .unwrap_or_else(|| "data/live/brain_report.json".into());

    let rules = load_rules(&rules_path).unwrap_or_else(|error| {
        eprintln!("Cannot load detection rules: {error}");
        std::process::exit(1);
    });

    for path in [
        &events_path,
        &alerts_path,
        &timeline_path,
        &graph_path,
        &brain_path,
    ] {
        if let Some(parent) = std::path::Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(error) = fs::create_dir_all(parent) {
                    eprintln!("Cannot create output directory: {error}");
                    std::process::exit(1);
                }
            }
        }
    }

    if let Err(error) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&alerts_path)
    {
        eprintln!("Cannot initialize alert storage: {error}");
        std::process::exit(1);
    }

    println!("evaVx Windows security pipeline started.");
    println!("Events: {events_path}");
    println!("Alerts: {alerts_path}");
    println!("Rules: {rules_path}");
    println!("Timeline: {timeline_path}");
    println!("Process graph: {graph_path}");
    println!("BRAIN report: {brain_path}");
    println!("IOC database: {iocs_path}");
    println!("Interval: {interval} seconds");
    println!("Loaded detection rules: {}", rules.len());
    println!("Monitors: processes + network + file integrity");

    let process_events = events_path.clone();
    thread::spawn(move || {
        if let Err(error) = run_windows_process_monitor(&process_events, interval) {
            eprintln!("Windows process/network agent stopped: {error}");
        }
    });

    let fim_events = events_path.clone();
    thread::spawn(move || {
        if let Err(error) = run_windows_fim_monitor(
            &fim_events,
            "config/windows_fim_paths.json",
            "data/live/windows_fim_baseline.json",
            interval,
        ) {
            eprintln!("Windows FIM stopped: {error}");
        }
    });

    let mut processed = load_existing_windows_alert_ids(&alerts_path);

    loop {
        match read_events(&events_path) {
            Ok(events) => {
                let mut graph = ProcessGraph::default();

                for event in &events {
                    graph.ingest(event);
                }

                if let Err(error) = graph.save(&graph_path) {
                    eprintln!("Process graph storage failed: {error}");
                }

                for event in &events {
                    if processed.contains(&event.event_id) {
                        continue;
                    }

                    let alerts = evaluate_event_with_context(event, &events, &rules);

                    if !alerts.is_empty() {
                        match write_alerts(&alerts_path, &alerts) {
                            Ok(()) => {
                                println!(
                                    "[ALERT] {} | {} detection match(es)",
                                    event.event_id,
                                    alerts.len()
                                );
                            }
                            Err(error) => {
                                eprintln!("Alert storage failed: {error}");
                                continue;
                            }
                        }
                    }

                    processed.insert(event.event_id.clone());
                }
            }
            Err(error) => {
                eprintln!("Event reading failed: {error}");
            }
        }

        match create_timeline(&events_path, &alerts_path, &timeline_path) {
            Ok(count) => {
                println!("[FORENSICS] Timeline updated: {count} entries");
            }
            Err(error) => {
                eprintln!("Timeline generation failed: {error}");
            }
        }

        if std::path::Path::new(&iocs_path).exists() {
            match analyze_incident(&events_path, &alerts_path, &iocs_path) {
                Ok(report) => match serde_json::to_vec_pretty(&report) {
                    Ok(data) => {
                        if let Err(error) = fs::write(&brain_path, data) {
                            eprintln!("BRAIN report write failed: {error}");
                        } else {
                            println!(
                                "[BRAIN] Analyzed {} events, {} alerts, {} IOC matches",
                                report.total_events, report.total_alerts, report.ioc_matches
                            );
                        }
                    }
                    Err(error) => {
                        eprintln!("BRAIN report serialization failed: {error}");
                    }
                },
                Err(error) => {
                    eprintln!("BRAIN analysis failed: {error}");
                }
            }
        }

        thread::sleep(Duration::from_secs(interval));
    }
}
