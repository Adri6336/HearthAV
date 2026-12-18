// SPDX-License-Identifier: GPL-2.0-only
//! Paired, offline candidate review. Reads only local aggregate counts and
//! per-case node bitsets. Never switches scorers or grants deployment.
#![forbid(unsafe_code)]
use std::{
    io::{self, BufRead, Read},
    process::ExitCode,
};

#[derive(Default)]
struct Evaluation {
    days: u32,
    false_major: u64,
    interventions: u64,
    cases: u64,
    reference: u64,
    candidate: u64,
    wins: u64,
    losses: u64,
}

impl Evaluation {
    fn update(&mut self, line: &str) -> Result<(), &'static str> {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        match fields.as_slice() {
            ["day", index, alarms, interventions] => {
                let number = |s: &str| s.parse::<u32>().map_err(|_| "invalid day or count");
                if number(index)? != self.days + 1 || self.days >= 30 {
                    return Err("expected consecutive days 1 through 30");
                }
                self.false_major += u64::from(number(alarms)?);
                self.interventions += u64::from(number(interventions)?);
                self.days += 1;
            }
            ["case", truth, a, b] => {
                let mask = |s: &str| u128::from_str_radix(s, 16).map_err(|_| "invalid node mask");
                let expected = mask(truth)?;
                if expected == 0 {
                    return Err("empty ground truth");
                }
                // Exact set equality. Extra attribution to a benign sibling
                // fails just as missing the principal node does.
                let baseline = expected == mask(a)?;
                let challenger = expected == mask(b)?;
                self.cases += 1;
                self.reference += u64::from(baseline);
                self.candidate += u64::from(challenger);
                self.wins += u64::from(challenger && !baseline);
                self.losses += u64::from(baseline && !challenger);
            }
            _ => return Err("expected day or case row"),
        }
        Ok(())
    }

    fn eligible(&self) -> bool {
        // Conservative, one-sided Hoeffding bound for paired discordant
        // cases. Assumes independent held-out cases and prechosen candidate.
        let diff = self.wins.saturating_sub(self.losses) as f64;
        let n = (self.wins + self.losses) as f64;
        self.days == 30 && self.false_major == 0 && n > 0. && (-diff * diff / (2. * n)).exp() < 0.01
    }
}

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut result = Evaluation::default();
    let mut input = io::stdin().lock();
    let mut line = String::new();
    loop {
        line.clear();
        if (&mut input).take(256).read_line(&mut line)? == 0 {
            break;
        }
        if line.len() >= 256 {
            return Err("row too long".into());
        }
        result.update(&line)?;
    }
    let eligible = result.eligible();
    println!(
        "Days {}/30, false Major Alarms {}, false interventions {}",
        result.days, result.false_major, result.interventions
    );
    println!(
        "Exact node sets out of {} cases, baseline {}, candidate {}",
        result.cases, result.reference, result.candidate
    );
    println!(
        "{}",
        if eligible {
            "Eligible for independent review"
        } else {
            "Keep statistical v1"
        }
    );
    Ok(if eligible {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_all_days_and_a_decisive_paired_win() {
        let mut q = Evaluation::default();
        assert!(q.update("case 0 0 0").is_err());
        for i in 1..30 {
            q.update(&format!("day {i} 0 0")).unwrap()
        }
        q.update("case 5 1 7").unwrap();
        assert_eq!(q.candidate, 0);
        for _ in 0..20 {
            q.update("case 5 1 5").unwrap()
        }
        assert!(!q.eligible());
        q.update("day 30 0 2").unwrap();
        assert!(q.eligible());
        assert_eq!(q.interventions, 2);
        assert!(q.update("day 30 0 0").is_err());
        for _ in 0..19 {
            q.update("case 5 5 4").unwrap()
        }
        assert!(!q.eligible());
        q.false_major = 1;
        for _ in 0..100 {
            q.update("case 5 4 5").unwrap()
        }
        assert!(!q.eligible());
    }
}
