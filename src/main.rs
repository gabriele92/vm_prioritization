mod prioritization;

use std::{env, fs};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let input_path = args.next().unwrap_or_else(|| "findings.json".to_string());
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

    fs::write(&output_path, &result)?;
    println!("{result}");
    Ok(())
}
