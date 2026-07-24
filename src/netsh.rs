//! Locale-tolerant parsers for the numeric parts of `netsh` output.

use std::net::IpAddr;

use crate::model::{AddressFamily, PortProxyEntry, PortRange, Protocol};

#[must_use]
pub fn parse_excluded_ranges(
    text: &str,
    protocol: Protocol,
    family: AddressFamily,
) -> Vec<PortRange> {
    let mut ranges: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let columns: Vec<_> = line.split_whitespace().collect();
            if columns.len() < 2 {
                return None;
            }
            let start = columns[0].parse::<u16>().ok()?;
            let end = columns[1].parse::<u16>().ok()?;
            (start <= end).then_some(PortRange {
                protocol,
                family,
                start,
                end,
                administered: columns[2..].contains(&"*"),
            })
        })
        .collect();
    merge_ranges(&mut ranges)
}

#[must_use]
pub fn parse_dynamic_range(
    text: &str,
    protocol: Protocol,
    family: AddressFamily,
) -> Vec<PortRange> {
    let values: Vec<u32> = text
        .lines()
        .filter_map(|line| {
            let (_, value) = line.rsplit_once(':')?;
            value.trim().parse::<u32>().ok()
        })
        .collect();
    if values.len() < 2 || values[0] > u16::MAX as u32 || values[1] == 0 {
        return Vec::new();
    }
    let end = values[0].saturating_add(values[1] - 1).min(u16::MAX as u32);
    vec![PortRange {
        protocol,
        family,
        start: values[0] as u16,
        end: end as u16,
        administered: false,
    }]
}

#[must_use]
pub fn parse_port_proxy(text: &str) -> Vec<PortProxyEntry> {
    text.lines()
        .filter_map(|line| {
            let columns: Vec<_> = line.split_whitespace().collect();
            if columns.len() != 4 {
                return None;
            }
            Some(PortProxyEntry {
                listen_address: columns[0].parse::<IpAddr>().ok()?,
                listen_port: columns[1].parse::<u16>().ok()?,
                connect_address: columns[2].parse::<IpAddr>().ok()?,
                connect_port: columns[3].parse::<u16>().ok()?,
            })
        })
        .collect()
}

#[must_use]
pub fn merge_ranges(ranges: &mut [PortRange]) -> Vec<PortRange> {
    ranges.sort_by_key(|range| {
        (
            protocol_key(range.protocol),
            family_key(range.family),
            range.administered,
            range.start,
            range.end,
        )
    });
    let mut merged: Vec<PortRange> = Vec::new();
    for range in ranges.iter() {
        if let Some(previous) = merged.last_mut() {
            let same_kind = previous.protocol == range.protocol
                && previous.family == range.family
                && previous.administered == range.administered;
            if same_kind && range.start <= previous.end.saturating_add(1) {
                previous.end = previous.end.max(range.end);
                continue;
            }
        }
        merged.push(range.clone());
    }
    merged
}

const fn protocol_key(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Tcp => 0,
        Protocol::Udp => 1,
    }
}

const fn family_key(family: AddressFamily) -> u8 {
    match family {
        AddressFamily::Ipv4 => 0,
        AddressFamily::Ipv6 => 1,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn parses_english_exclusions_and_administered_marker() {
        let text = include_str!("../tests/fixtures/netsh/excluded_en.txt");
        let ranges = parse_excluded_ranges(text, Protocol::Tcp, AddressFamily::Ipv4);

        assert_eq!(ranges.len(), 3);
        assert_eq!((ranges[1].start, ranges[1].end), (3997, 4096));
        assert!(ranges[2].administered);
    }

    #[test]
    fn translated_headings_do_not_affect_numeric_rows() {
        let text = include_str!("../tests/fixtures/netsh/excluded_translated.txt");
        let ranges = parse_excluded_ranges(text, Protocol::Tcp, AddressFamily::Ipv4);

        assert_eq!(ranges[0].start, 3997);
        assert_eq!(ranges[0].end, 4096);
    }

    #[test]
    fn malformed_and_empty_tables_are_safe() {
        assert!(
            parse_excluded_ranges(
                include_str!("../tests/fixtures/netsh/excluded_malformed.txt"),
                Protocol::Tcp,
                AddressFamily::Ipv4
            )
            .is_empty()
        );
        assert!(
            parse_excluded_ranges(
                include_str!("../tests/fixtures/netsh/excluded_empty.txt"),
                Protocol::Tcp,
                AddressFamily::Ipv4
            )
            .is_empty()
        );
    }

    #[test]
    fn overlapping_and_adjacent_ranges_are_merged() {
        let text = include_str!("../tests/fixtures/netsh/excluded_overlap.txt");
        let ranges = parse_excluded_ranges(text, Protocol::Tcp, AddressFamily::Ipv4);

        assert_eq!(ranges.len(), 1);
        assert_eq!((ranges[0].start, ranges[0].end), (1000, 1200));
    }

    #[test]
    fn parses_dynamic_range_by_numeric_values() {
        let text = include_str!("../tests/fixtures/netsh/dynamic_en.txt");
        let ranges = parse_dynamic_range(text, Protocol::Tcp, AddressFamily::Ipv4);

        assert_eq!((ranges[0].start, ranges[0].end), (1024, 15000));
    }

    #[test]
    fn parses_port_proxy_rows() {
        let text = include_str!("../tests/fixtures/netsh/portproxy_en.txt");
        let entries = parse_port_proxy(text);

        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].listen_port, 8080);
        assert_eq!(entries[1].connect_address, "::1".parse::<IpAddr>().unwrap());
    }

    proptest! {
        #[test]
        fn parses_valid_boundaries_with_arbitrary_whitespace(
            start in 0u16..=u16::MAX,
            length in 0u16..=1000,
            left_ws in "[ \\t]{1,8}",
            middle_ws in "[ \\t]{1,8}",
            newline in prop_oneof![Just("\n"), Just("\r\n")],
        ) {
            let end = start.saturating_add(length);
            let input = format!("{left_ws}{start}{middle_ws}{end}{newline}");
            let ranges = parse_excluded_ranges(&input, Protocol::Tcp, AddressFamily::Ipv4);
            prop_assert_eq!(ranges.len(), 1);
            prop_assert_eq!(ranges[0].start, start);
            prop_assert_eq!(ranges[0].end, end);
        }
    }
}
