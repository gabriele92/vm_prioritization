use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use wasm_bindgen::prelude::*;

fn default_crit() -> u8 {
    3
}

#[derive(Deserialize, Clone)]
struct Finding {
    cve: String,
    asset: String,
    cvss: f64,
    #[serde(default)]
    epss: f64, // 0.0 - 1.0
    #[serde(default)]
    kev: bool, // presente nel catalogo KEV
    #[serde(default)]
    exposure: String, // "internet" | "internal"
    #[serde(default = "default_crit")]
    criticality: u8, // 1-5
    #[serde(default)]
    has_fix: bool,
}

#[derive(Serialize)]
struct Triaged {
    cve: String,
    asset: String,
    cvss: f64,
    epss: f64,
    kev: bool,
    score: f64,
    priority: &'static str,
    reasons: Vec<String>,
    assets_affected: usize,
    duplicates: usize,
}

fn score(f: &Finding, reasons: &mut Vec<String>) -> f64 {
    let cvss = f.cvss.clamp(0.0, 10.0);
    let epss = f.epss.clamp(0.0, 1.0);
    let crit = f.criticality.clamp(1, 5);

    let mut s = cvss / 10.0 * 40.0 + epss * 25.0;

    if f.kev {
        s += 20.0;
        reasons.push("Sfruttata attivamente (KEV)".into());
    }
    if f.exposure == "internet" {
        s += 10.0;
        reasons.push("Asset esposto su internet".into());
    }
    s += (crit as f64 - 1.0) / 4.0 * 5.0;
    if crit >= 4 {
        reasons.push(format!("Asset critico ({}/5)", crit));
    }
    if cvss >= 9.0 {
        reasons.push(format!("CVSS {:.1}", cvss));
    }
    if epss >= 0.5 {
        reasons.push(format!("EPSS alto ({:.0}%)", epss * 100.0));
    }
    s.min(100.0)
}

fn priority(score: f64, kev: bool, exposure: &str) -> &'static str {
    if score >= 70.0 || (kev && exposure == "internet") {
        "P0"
    } else if score >= 55.0 {
        "P1"
    } else if score >= 35.0 {
        "P2"
    } else {
        "P3"
    }
}

#[wasm_bindgen]
pub fn triage(input: &str) -> Result<String, JsError> {
    let findings: Vec<Finding> = serde_json::from_str(input)?;

    // 1. Deduplica per (cve, asset): tieni il record con CVSS più alto
    let mut unique: HashMap<(String, String), (Finding, usize)> = HashMap::new();
    for f in findings {
        let key = (f.cve.to_uppercase(), f.asset.to_lowercase());
        unique
            .entry(key)
            .and_modify(|(cur, n)| {
                *n += 1;
                if f.cvss > cur.cvss {
                    *cur = f.clone();
                }
            })
            .or_insert((f, 0));
    }

    // 2. Correlazione: quanti asset distinti per CVE
    let mut per_cve: HashMap<&str, HashSet<&str>> = HashMap::new();
    for ((cve, asset), _) in &unique {
        per_cve
            .entry(cve.as_str())
            .or_default()
            .insert(asset.as_str());
    }
    let spread: HashMap<String, usize> = per_cve
        .iter()
        .map(|(k, v)| (k.to_string(), v.len()))
        .collect();

    // 3. Scoring e priorità
    let mut out: Vec<Triaged> = unique
        .into_iter()
        .map(|((cve, asset), (f, dups))| {
            let mut reasons = Vec::new();
            let sc = score(&f, &mut reasons);
            let n = spread[&cve];
            if n >= 5 {
                reasons.push(format!("Diffusa su {} asset", n));
            }
            if f.has_fix {
                reasons.push("Fix disponibile".into());
            }
            Triaged {
                priority: priority(sc, f.kev, &f.exposure),
                score: (sc * 10.0).round() / 10.0,
                cvss: f.cvss,
                epss: f.epss,
                kev: f.kev,
                cve,
                asset,
                reasons,
                assets_affected: n,
                duplicates: dups,
            }
        })
        .collect();

    // 4. Sort by urgency tier, then score and affected asset count.
    out.sort_by(|a, b| {
        a.priority
            .cmp(b.priority)
            .then(b.score.total_cmp(&a.score))
            .then(b.assets_affected.cmp(&a.assets_affected))
            .then(a.cve.cmp(&b.cve))
    });

    Ok(serde_json::to_string(&out)?)
}
