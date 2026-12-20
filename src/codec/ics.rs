//! Minimal RFC 5545 iCalendar parser for `calendar_dedup` (5 flat properties, unfolding, `VALARM` skip).

use crate::domain::{IcsEvent, IcsMethod};

/// Outcome of parsing an RFC 5545 `text/calendar` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcsParseOutcome {
    /// Clean single-`VEVENT` metadata.
    Event(IcsEvent),
    /// Payload contained no `VEVENT` (e.g., empty or non-event calendar part).
    NoEvent,
    /// Payload contained a `VEVENT` that failed closed (multi-`VEVENT`, missing `UID`, or invalid `SEQUENCE`).
    FailedClosed,
}

/// Parses an RFC 5545 calendar text payload extracting `METHOD` (`VCALENDAR` scope) and
/// `UID`, `SEQUENCE`, `RECURRENCE-ID`, `DTSTART` (`VEVENT` scope), ignoring nested `VALARM`
/// blocks and failing closed on multi-`VEVENT` invitations.
#[must_use]
pub fn parse_ics_event(raw: &str) -> IcsParseOutcome {
    let lines = unfold_content_lines(raw);
    let mut method = IcsMethod::Other(String::new());
    let mut in_vevent = false;
    let mut valarm_depth = 0usize;
    let mut vevent_count = 0usize;
    let mut uid: Option<String> = None;
    let mut sequence: u32 = 0;
    let mut sequence_invalid = false;
    let mut recurrence_id: Option<String> = None;
    let mut dtstart: Option<String> = None;

    for line in lines {
        let Some(property) = split_property_line(&line) else {
            continue;
        };
        let upper_name = property.name.to_ascii_uppercase();
        let upper_val = property.value.trim().to_ascii_uppercase();

        if upper_name == "BEGIN" {
            match upper_val.as_str() {
                "VEVENT" => {
                    vevent_count += 1;
                    if vevent_count > 1 {
                        return IcsParseOutcome::FailedClosed;
                    }
                    in_vevent = true;
                }
                "VALARM" if in_vevent => {
                    valarm_depth += 1;
                }
                _ => {}
            }
            continue;
        }
        if upper_name == "END" {
            match upper_val.as_str() {
                "VEVENT" => {
                    in_vevent = false;
                    valarm_depth = 0;
                }
                "VALARM" if valarm_depth > 0 => {
                    valarm_depth -= 1;
                }
                _ => {}
            }
            continue;
        }

        if !in_vevent {
            if upper_name == "METHOD" {
                method = parse_method(property.value.trim());
            }
            continue;
        }
        if valarm_depth > 0 {
            continue;
        }

        match upper_name.as_str() {
            "UID" => {
                let trimmed = property.value.trim();
                if !trimmed.is_empty() {
                    uid = Some(trimmed.to_owned());
                }
            }
            "SEQUENCE" => match property.value.trim().parse::<u32>() {
                Ok(parsed) => sequence = parsed,
                Err(_) => sequence_invalid = true,
            },
            "RECURRENCE-ID" => {
                let trimmed = property.value.trim();
                if has_range_this_and_future(&property.params) {
                    return IcsParseOutcome::FailedClosed;
                }
                if !trimmed.is_empty() {
                    let canonical = format_canonical_recurrence_id(&property.params, trimmed);
                    recurrence_id = Some(canonical);
                }
            }
            "DTSTART" => {
                let trimmed = property.value.trim();
                if !trimmed.is_empty() {
                    dtstart = Some(trimmed.to_owned());
                }
            }
            _ => {}
        }
    }

    if vevent_count == 0 {
        return IcsParseOutcome::NoEvent;
    }
    if in_vevent || sequence_invalid {
        return IcsParseOutcome::FailedClosed;
    }
    let Some(valid_uid) = uid else {
        return IcsParseOutcome::FailedClosed;
    };
    IcsParseOutcome::Event(IcsEvent {
        method,
        uid: valid_uid,
        sequence,
        recurrence_id,
        dtstart,
    })
}

fn unfold_content_lines(raw: &str) -> Vec<String> {
    let normalized = raw.replace("\r\n", "\n");
    let mut unfolded: Vec<String> = Vec::new();
    for raw_line in normalized.split('\n') {
        if let Some(continuation) = raw_line
            .strip_prefix(' ')
            .or_else(|| raw_line.strip_prefix('\t'))
            && let Some(previous) = unfolded.last_mut()
        {
            previous.push_str(continuation);
            continue;
        }
        if !raw_line.is_empty() {
            unfolded.push(raw_line.to_owned());
        }
    }
    unfolded
}

struct PropertyLine<'a> {
    name: &'a str,
    params: Vec<(&'a str, &'a str)>,
    value: &'a str,
}

/// Splits `NAME(;PARAM="quoted:value")*:VALUE` honoring RFC 5545 quoted parameters containing `:`.
fn split_property_line(line: &str) -> Option<PropertyLine<'_>> {
    let mut in_quotes = false;
    let mut colon_index = None;
    for (index, byte) in line.bytes().enumerate() {
        match byte {
            b'"' => in_quotes = !in_quotes,
            b':' if !in_quotes => {
                colon_index = Some(index);
                break;
            }
            _ => {}
        }
    }
    let split = colon_index?;
    let header = &line[..split];
    let value = &line[split + 1..];
    let segments = split_header_segments(header);
    let name = segments.first()?.trim();
    if name.is_empty() {
        return None;
    }
    let mut params = Vec::new();
    for raw_param in segments.into_iter().skip(1) {
        if let Some((key, val)) = raw_param.split_once('=') {
            let trimmed_key = key.trim();
            let trimmed_val = val.trim().trim_matches('"');
            if !trimmed_key.is_empty() {
                params.push((trimmed_key, trimmed_val));
            }
        }
    }
    Some(PropertyLine {
        name,
        params,
        value,
    })
}

fn split_header_segments(header: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut start = 0usize;
    for (index, byte) in header.bytes().enumerate() {
        match byte {
            b'"' => in_quotes = !in_quotes,
            b';' if !in_quotes => {
                parts.push(&header[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&header[start..]);
    parts
}

fn has_range_this_and_future(params: &[(&str, &str)]) -> bool {
    params.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("RANGE") && value.eq_ignore_ascii_case("THISANDFUTURE")
    })
}

fn format_canonical_recurrence_id(params: &[(&str, &str)], value: &str) -> String {
    let mut kept: Vec<String> = params
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("TZID") || key.eq_ignore_ascii_case("VALUE"))
        .map(|(key, val)| format!("{}={val}", key.to_ascii_uppercase()))
        .collect();
    kept.sort();
    if kept.is_empty() {
        value.to_owned()
    } else {
        format!("{};{value}", kept.join(";"))
    }
}

fn parse_method(raw: &str) -> IcsMethod {
    match raw.to_ascii_uppercase().as_str() {
        "REQUEST" => IcsMethod::Request,
        "CANCEL" => IcsMethod::Cancel,
        "REPLY" => IcsMethod::Reply,
        other => IcsMethod::Other(other.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn parses_folded_uid_quoted_tzid_and_skips_valarm() {
        let ics = concat!(
            "BEGIN:VCALENDAR\r\n",
            "METHOD:REQUEST\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:event-12345\r\n",
            " -folded-tail@google.com\r\n",
            "SEQUENCE:3\r\n",
            "RECURRENCE-ID;TZID=\"America/New_York:EST\":20261220T100000\r\n",
            "DTSTART;TZID=\"Europe/Warsaw\":20261220T160000\r\n",
            "BEGIN:VALARM\r\n",
            "UID:ignored-alarm-uid\r\n",
            "TRIGGER:-PT10M\r\n",
            "END:VALARM\r\n",
            "END:VEVENT\r\n",
            "END:VCALENDAR\r\n",
        );

        let parsed = parse_ics_event(ics);
        assert_eq!(
            parsed,
            IcsParseOutcome::Event(IcsEvent {
                method: IcsMethod::Request,
                uid: "event-12345-folded-tail@google.com".to_owned(),
                sequence: 3,
                recurrence_id: Some("TZID=America/New_York:EST;20261220T100000".to_owned()),
                dtstart: Some("20261220T160000".to_owned()),
            })
        );
    }

    #[test]
    fn fails_closed_on_multi_vevent_payload() {
        let ics = concat!(
            "BEGIN:VCALENDAR\n",
            "METHOD:REQUEST\n",
            "BEGIN:VEVENT\n",
            "UID:first@example.com\n",
            "END:VEVENT\n",
            "BEGIN:VEVENT\n",
            "UID:second@example.com\n",
            "END:VEVENT\n",
            "END:VCALENDAR\n",
        );
        assert_eq!(parse_ics_event(ics), IcsParseOutcome::FailedClosed);
    }

    proptest! {
        #[test]
        fn unfolding_preserves_arbitrary_alphanumeric_uids(
            prefix in "[a-zA-Z0-9]{1,20}",
            suffix in "[a-zA-Z0-9]{1,20}",
            seq in 0u32..500
        ) {
            let lines = [
                "BEGIN:VCALENDAR",
                "METHOD:CANCEL",
                "BEGIN:VEVENT",
                &format!("UID:{prefix}"),
                &format!(" {suffix}"),
                &format!("SEQUENCE:{seq}"),
                "END:VEVENT",
                "END:VCALENDAR",
            ];
            let ics = lines.join("\r\n");
            let outcome = parse_ics_event(&ics);
            prop_assert_eq!(
                outcome,
                IcsParseOutcome::Event(IcsEvent {
                    method: IcsMethod::Cancel,
                    uid: format!("{prefix}{suffix}"),
                    sequence: seq,
                    recurrence_id: None,
                    dtstart: None,
                })
            );
        }
    }
}
