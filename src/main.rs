mod prioritization;

use std::{env, fs};

fn pretty_json(json: &str) -> Result<String, serde_json::Error> {
    let value: serde_json::Value = serde_json::from_str(json)?;
    serde_json::to_string_pretty(&value)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let first_arg = args.next();
    if first_arg.as_deref() == Some("--generate-random") {
        let length = args
            .next()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Usage: vm_prioritization --generate-random <length> [output.json]",
                )
            })?
            .parse::<usize>()?;
        let output_path = args
            .next()
            .unwrap_or_else(|| "random_findings.json".to_string());
        if args.next().is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Usage: vm_prioritization --generate-random <length> [output.json]",
            )
            .into());
        }

        let result = prioritization::generate_random_findings(length)?;
        fs::write(&output_path, pretty_json(&result)?)?;
        println!("{result}");
        return Ok(());
    }

    let input_path = first_arg.unwrap_or_else(|| "findings.json".to_string());
    let output_path = args
        .next()
        .unwrap_or_else(|| "prioritized.json".to_string());
    let input = fs::read_to_string(&input_path)?;
    let result = match prioritization::triage(&input) {
        Ok(result) => result,
        Err(error) => {
            return Err(
                std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{error:?}")).into(),
            );
        }
    };

    fs::write(&output_path, pretty_json(&result)?)?;
    println!("{result}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::pretty_json;

    #[test]
    fn pretty_json_indents_json_arrays() {
        let formatted = pretty_json(r#"[{"cve":"CVE-2024-0001"}]"#).unwrap();
        assert_eq!(formatted, "[\n  {\n    \"cve\": \"CVE-2024-0001\"\n  }\n]");
    }
}
