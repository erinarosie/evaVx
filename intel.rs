use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IOC {
    pub id: String,
    #[serde(rename = "type")]
    pub indicator_type: String,
    pub value: String,
    pub description: String,
    pub severity: String,
}

#[derive(Debug, Serialize)]
pub struct IOCMatch {
    pub indicator: IOC,
    pub matched_value: String,
}

pub fn load_iocs(path: &str) -> Result<Vec<IOC>, String> {
    let content =
        fs::read_to_string(path).map_err(|e| format!("Unable to read IOC database: {e}"))?;

    serde_json::from_str(&content).map_err(|e| format!("Invalid IOC database: {e}"))
}

pub fn match_ioc(value: &str, indicator_type: &str, iocs: &[IOC]) -> Vec<IOCMatch> {
    iocs.iter()
        .filter(|ioc| {
            ioc.indicator_type.eq_ignore_ascii_case(indicator_type)
                && ioc.value.eq_ignore_ascii_case(value)
        })
        .map(|ioc| IOCMatch {
            indicator: ioc.clone(),
            matched_value: value.to_string(),
        })
        .collect()
}
