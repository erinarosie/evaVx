use std::collections::HashMap;
use std::env;
use std::fs;
use std::process;

use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[cfg(target_os = "linux")]
use evavx_core::agent::run_monitor;
use evavx_core::brain::analyze_incident;
use evavx_core::database::{import_events, query_events as query_database};
use evavx_core::detection::{evaluate_event, load_rules, write_alerts};
use evavx_core::forensics::{create_timeline, replay_timeline};
use evavx_core::intel::{load_iocs, match_ioc};
#[cfg(target_os = "linux")]
use evavx_core::network::run_network_monitor;
use evavx_core::pipeline::process_json_event;
use evavx_core::reverse::analyze_file;
use evavx_core::simulator::{generate_scenario, generate_windows_scenario};
use evavx_core::storage::read_events;
use evavx_core::{Platform, Severity};

fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::fmt().with_env_filter(filter).init();

    info!("evaVx core starting");

    let args: Vec<String> = env::args().collect();

    match args.get(1).map(String::as_str) {
        Some("ingest") if args.len() == 4 => {
            ingest_event(&args[2], &args[3]);
        }

        Some("query") if args.len() >= 3 => {
            query_events(&args[2], &args[3..]);
        }

        #[cfg(target_os = "linux")]
        Some("monitor") if args.len() == 4 => {
            let interval = args[3].parse::<u64>().unwrap_or(5);
            if let Err(err) = run_monitor(&args[2], interval) {
                error!("Monitor failed: {}", err);
                process::exit(1);
            }
        }

        #[cfg(target_os = "linux")]
        Some("network") if args.len() == 4 => {
            let interval = args[3].parse::<u64>().unwrap_or(5);
            if let Err(err) = run_network_monitor(&args[2], interval) {
                error!("Network monitor failed: {}", err);
                process::exit(1);
            }
        }

        Some("db-import") if args.len() == 4 => match import_events(&args[2], &args[3]) {
            Ok(count) => println!("Imported {} new event(s) into SQLite.", count),
            Err(err) => {
                error!("Database import failed: {}", err);
                process::exit(1);
            }
        },

        Some("db-query") if args.len() == 3 => match query_database(&args[2]) {
            Ok(events) => {
                println!("Found {} event(s):", events.len());
                for event in events {
                    println!("{}", serde_json::to_string_pretty(&event).unwrap());
                    println!("------------------------------");
                }
            }
            Err(err) => {
                error!("Database query failed: {}", err);
                process::exit(1);
            }
        },

        Some("forensics") if args.len() == 5 => {
            match create_timeline(&args[2], &args[3], &args[4]) {
                Ok(count) => {
                    println!("Forensic timeline created.");
                    println!("Timeline entries: {}", count);
                    println!("Output: {}", args[4]);
                }
                Err(err) => {
                    error!("Forensics failed: {}", err);
                    process::exit(1);
                }
            }
        }

        Some("replay") if args.len() == 3 => {
            if let Err(err) = replay_timeline(&args[2]) {
                error!("Replay failed: {}", err);
                process::exit(1);
            }
        }

        Some("simulate-windows") if args.len() == 4 => {
            let count = match args[3].parse::<usize>() {
                Ok(value) if value > 0 => value,
                _ => {
                    error!("Event count must be a positive integer.");
                    process::exit(1);
                }
            };

            match generate_windows_scenario(&args[2], count) {
                Ok(generated) => {
                    println!("Windows simulation completed.");
                    println!("Synthetic Windows events generated: {}", generated);
                    println!("Output: {}", args[2]);
                }
                Err(err) => {
                    error!("Windows simulation failed: {}", err);
                    process::exit(1);
                }
            }
        }

        Some("simulate") if args.len() == 4 => {
            let count = match args[3].parse::<usize>() {
                Ok(value) if value > 0 => value,
                _ => {
                    error!("Event count must be a positive integer.");
                    process::exit(1);
                }
            };

            match generate_scenario(&args[2], count) {
                Ok(generated) => {
                    println!("Simulation completed.");
                    println!("Synthetic events generated: {}", generated);
                    println!("Output: {}", args[2]);
                }
                Err(err) => {
                    error!("Simulation failed: {}", err);
                    process::exit(1);
                }
            }
        }

        Some("detect") if args.len() == 5 => {
            let events = match read_events(&args[2]) {
                Ok(events) => events,
                Err(err) => {
                    error!("Event loading failed: {}", err);
                    process::exit(1);
                }
            };

            let rules = match load_rules(&args[3]) {
                Ok(rules) => rules,
                Err(err) => {
                    error!("Rule loading failed: {}", err);
                    process::exit(1);
                }
            };

            let mut alerts = Vec::new();

            for event in &events {
                alerts.extend(evaluate_event(event, &rules));
            }

            if let Err(err) = write_alerts(&args[4], &alerts) {
                error!("Alert writing failed: {}", err);
                process::exit(1);
            }

            println!("Events analyzed: {}", events.len());
            println!("Rules loaded: {}", rules.len());
            println!("Alerts generated: {}", alerts.len());
            println!("Alert storage: {}", args[4]);
        }

        Some("brain") if args.len() == 5 => match analyze_incident(&args[2], &args[3], &args[4]) {
            Ok(report) => {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            }
            Err(err) => {
                error!("BRAIN analysis failed: {}", err);
                process::exit(1);
            }
        },

        Some("intel") if args.len() == 5 => {
            let iocs = match load_iocs(&args[2]) {
                Ok(value) => value,
                Err(err) => {
                    error!("{}", err);
                    process::exit(1);
                }
            };

            let matches = match_ioc(&args[4], &args[3], &iocs);

            if matches.is_empty() {
                println!("No IOC match found.");
            } else {
                println!("{}", serde_json::to_string_pretty(&matches).unwrap());
            }
        }

        Some("analyze") if args.len() == 3 => match analyze_file(&args[2]) {
            Ok(report) => {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            }
            Err(err) => {
                error!("File analysis failed: {}", err);
                process::exit(1);
            }
        },

        _ => {
            print_usage();
            process::exit(1);
        }
    }
}

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  evavx-core db-import <source.jsonl> <database.db>");
    eprintln!("  evavx-core db-query <database.db>");
    eprintln!("  evavx-core network <storage.jsonl> <interval_seconds>");
    eprintln!("  evavx-core ingest <input.json> <output.jsonl>");
    eprintln!("  evavx-core query <storage.jsonl> [filters]");
    eprintln!("  evavx-core monitor <storage.jsonl> <interval_seconds>");
    eprintln!("  evavx-core analyze <file_path>");
    eprintln!("  evavx-core intel <ioc_database> <type> <value>");
    eprintln!("  evavx-core brain <events.jsonl> <alerts.jsonl> <iocs.json>");
    eprintln!("  evavx-core detect <events.jsonl> <rules.json> <alerts.jsonl>");
    eprintln!("  evavx-core simulate <output.jsonl> <count>");
    eprintln!("  evavx-core forensics <events.jsonl> <alerts.jsonl> <timeline.json>");
    eprintln!("  evavx-core replay <timeline.json>");
    eprintln!();
    eprintln!("Available filters:");
    eprintln!("  --severity <informational|low|medium|high|critical>");
    eprintln!("  --category <category>");
    eprintln!("  --type <event_type>");
    eprintln!("  --hostname <hostname>");
    eprintln!("  --platform <linux|windows>");
}

fn ingest_event(input_path: &str, output_path: &str) {
    let input = match fs::read_to_string(input_path) {
        Ok(content) => content,
        Err(err) => {
            error!("Could not read input file: {}", err);
            process::exit(1);
        }
    };

    match process_json_event(&input, output_path) {
        Ok(event) => {
            info!(
                event_id = %event.event_id,
                event_type = %event.event_type,
                "Security event processed and stored"
            );

            println!("Event successfully processed.");
            println!("Event ID: {}", event.event_id);
            println!("Storage: {}", output_path);
        }
        Err(err) => {
            error!("Pipeline failed: {}", err);
            process::exit(1);
        }
    }
}

fn query_events(storage_path: &str, filter_args: &[String]) {
    if !filter_args.len().is_multiple_of(2) {
        eprintln!("Error: Every filter requires a value.");
        print_usage();
        process::exit(1);
    }

    let mut filters = HashMap::new();

    for pair in filter_args.chunks(2) {
        let key = pair[0].as_str();
        let value = pair[1].clone();

        if !matches!(
            key,
            "--severity" | "--category" | "--type" | "--hostname" | "--platform"
        ) {
            eprintln!("Unknown filter: {}", key);
            print_usage();
            process::exit(1);
        }

        filters.insert(key.to_string(), value);
    }

    let events = match read_events(storage_path) {
        Ok(events) => events,
        Err(err) => {
            error!("Could not read stored events: {}", err);
            process::exit(1);
        }
    };

    let filtered_events: Vec<_> = events
        .into_iter()
        .filter(|event| {
            let severity_matches = filters.get("--severity").is_none_or(|value| {
                let severity = match value.to_lowercase().as_str() {
                    "informational" => Some(Severity::Informational),
                    "low" => Some(Severity::Low),
                    "medium" => Some(Severity::Medium),
                    "high" => Some(Severity::High),
                    "critical" => Some(Severity::Critical),
                    _ => None,
                };

                severity == Some(event.severity.clone())
            });

            let platform_matches = filters.get("--platform").is_none_or(|value| {
                let platform = match value.to_lowercase().as_str() {
                    "linux" => Some(Platform::Linux),
                    "windows" => Some(Platform::Windows),
                    _ => None,
                };

                platform == Some(event.platform.clone())
            });

            let category_matches = filters
                .get("--category")
                .is_none_or(|value| event.category == *value);

            let type_matches = filters
                .get("--type")
                .is_none_or(|value| event.event_type == *value);

            let hostname_matches = filters
                .get("--hostname")
                .is_none_or(|value| event.hostname == *value);

            severity_matches
                && platform_matches
                && category_matches
                && type_matches
                && hostname_matches
        })
        .collect();

    if filtered_events.is_empty() {
        println!("No matching events found.");
        return;
    }

    println!("Found {} matching event(s):\n", filtered_events.len());

    for event in filtered_events {
        match serde_json::to_string_pretty(&event) {
            Ok(json) => println!("{}", json),
            Err(err) => {
                error!("Could not format event: {}", err);
                process::exit(1);
            }
        }

        println!("------------------------------");
    }
}
