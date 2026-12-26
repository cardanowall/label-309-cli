//! USD money helpers shared by the anchoring commands: rendering micro-cent
//! decimal strings for humans and parsing user-supplied dollar amounts.
//!
//! Money crosses the gateway wire as decimal strings of USD micro-cents
//! (1 USD = 1,000,000 micros) so values survive without float precision loss;
//! these helpers convert between that representation and the `$1.50` /
//! `--max-usd 1.50` forms the terminal uses.

/// Render USD micro-cents as dollars, exactly: at least two decimals and as
/// many more as the amount has, up to the six a micro-cent needs (`$1.50`,
/// `$0.004`). A price is never rounded, so the amount a person is asked about
/// is the amount that is charged.
#[must_use]
pub fn format_usd_micros(micros_str: &str) -> String {
    let Ok(micros) = micros_str.parse::<i128>() else {
        return micros_str.to_string();
    };
    let sign = if micros < 0 { "-" } else { "" };
    let abs = micros.unsigned_abs();
    let fraction = format!("{:06}", abs % 1_000_000);
    let shown = fraction.trim_end_matches('0');
    let decimals = if shown.len() < 2 {
        &fraction[..2]
    } else {
        shown
    };
    format!("{sign}${}.{decimals}", abs / 1_000_000)
}

/// Parse a user-supplied decimal USD amount (`"10"`, `"1.50"`, `"0.000001"`)
/// into micro-cents.
///
/// Accepts an optional leading `$`, requires at least one digit, and allows at
/// most six fraction digits (the micro-cent resolution — anything finer would
/// silently truncate, so it is rejected instead).
///
/// # Errors
///
/// Returns a human-readable description of why the value is not a valid USD
/// amount.
pub fn parse_usd_to_micros(text: &str) -> Result<i128, String> {
    let trimmed = text.trim().strip_prefix('$').unwrap_or(text.trim());
    let (whole, fraction) = match trimmed.split_once('.') {
        Some((w, f)) => (w, f),
        None => (trimmed, ""),
    };
    if whole.is_empty() && fraction.is_empty() {
        return Err("expected a decimal USD amount like 1.50".to_string());
    }
    if !whole.bytes().all(|b| b.is_ascii_digit()) || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected only digits and at most one '.'".to_string());
    }
    if fraction.len() > 6 {
        return Err("at most 6 fraction digits are supported (micro-cent resolution)".to_string());
    }
    let dollars: i128 = if whole.is_empty() {
        0
    } else {
        whole
            .parse()
            .map_err(|_| "the dollar part is too large".to_string())?
    };
    let mut padded = fraction.to_string();
    while padded.len() < 6 {
        padded.push('0');
    }
    let micros_fraction: i128 = if padded.is_empty() {
        0
    } else {
        padded.parse().expect("six ASCII digits parse")
    };
    dollars
        .checked_mul(1_000_000)
        .and_then(|d| d.checked_add(micros_fraction))
        .ok_or_else(|| "the amount is too large".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_usd_micros() {
        assert_eq!(format_usd_micros("1500000"), "$1.50");
        assert_eq!(format_usd_micros("0"), "$0.00");
        assert_eq!(format_usd_micros("3000000"), "$3.00");
        assert_eq!(format_usd_micros("100000"), "$0.10");
        assert_eq!(format_usd_micros("-2500000"), "-$2.50");
        // A non-numeric string passes through untouched rather than panicking.
        assert_eq!(format_usd_micros("n/a"), "n/a");
    }

    #[test]
    fn an_amount_below_a_cent_is_shown_exactly() {
        assert_eq!(format_usd_micros("4000"), "$0.004");
        assert_eq!(format_usd_micros("1"), "$0.000001");
        assert_eq!(format_usd_micros("999995"), "$0.999995");
        assert_eq!(format_usd_micros("1234560"), "$1.23456");
        assert_eq!(format_usd_micros("-10500"), "-$0.0105");
    }

    #[test]
    fn parses_usd_amounts() {
        assert_eq!(parse_usd_to_micros("10"), Ok(10_000_000));
        assert_eq!(parse_usd_to_micros("1.5"), Ok(1_500_000));
        assert_eq!(parse_usd_to_micros("$1.50"), Ok(1_500_000));
        assert_eq!(parse_usd_to_micros("0.000001"), Ok(1));
        assert_eq!(parse_usd_to_micros(".25"), Ok(250_000));
        assert_eq!(parse_usd_to_micros("3."), Ok(3_000_000));
    }

    #[test]
    fn rejects_malformed_usd_amounts() {
        assert!(parse_usd_to_micros("").is_err());
        assert!(parse_usd_to_micros(".").is_err());
        assert!(parse_usd_to_micros("-1").is_err());
        assert!(parse_usd_to_micros("1.0000001").is_err());
        assert!(parse_usd_to_micros("1,50").is_err());
        assert!(parse_usd_to_micros("1.5e3").is_err());
    }
}
