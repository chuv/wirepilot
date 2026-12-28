//! ProxyBridge takes the entire UDP flow before it knows the port. Ask
//! the original resolver client to retry on TCP, which the profile leaves
//! on the system route. Never open a socket to a packet-supplied address.

fn offset(packet: &[u8]) -> Option<usize> {
    super::header_len(packet).filter(|&end| packet[end - 2..end] == [0, 53])
}

pub(super) fn is_dns(packet: &[u8]) -> bool {
    offset(packet).is_some()
}

// Keep the transaction ID, the complete question (including label case),
// and the SOCKS endpoint. No answers, authority records or invented IPs.
pub(super) fn reply(packet: &mut [u8]) -> Option<usize> {
    let header = offset(packet)?;
    let message = &mut packet[header..];
    // QUERY, RD/AD/CD permitted, one question and at most one EDNS OPT.
    let [_, _, hi, lo, 0, 1, 0, 0, 0, 0, 0, additional] = *message.get(..12)? else {
        return None;
    };
    if hi & !1 != 0 || lo & !0x30 != 0 || additional > 1 {
        return None;
    }
    let mut end = 12;
    loop {
        let label = usize::from(*message.get(end)?);
        end += 1 + label;
        // The first name cannot refer back to a preceding name.
        if label > 63 || end - 12 > 255 {
            return None;
        }
        if label == 0 {
            break;
        }
    }
    end += 4; // QTYPE and QCLASS
    let tail = message.get_mut(end..)?;
    if additional == 1 {
        // RFC 6891 section 7 requires an OPT even in a truncated response.
        // Keep DO but omit client options, including cookies and padding.
        let [0, 0, 41, _, _, 0, 0, flags, _, a, b, options @ ..] = tail else {
            return None;
        };
        if options.len() != usize::from(u16::from_be_bytes([*a, *b])) {
            return None;
        }
        let dnssec = *flags & 0x80;
        tail[3..11].copy_from_slice(&[2, 0, 0, 0, dnssec, 0, 0, 0]);
        end += 11;
    } else if !tail.is_empty() {
        return None;
    }
    message[2] = 0x82 | (hi & 1); // QR, TC, original RD
    message[3] = lo & 0x10; // CD, never assert authenticated data
    Some(header + end)
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: &[u8] = &[0, 0, 0, 1, 192, 0, 2, 1, 0, 53];
    const V6: &[u8] = &[
        0, 0, 0, 4, 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 53,
    ];
    const QUERY: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03aBc\x04test\x00\x00\x01\x00\x01";

    #[test]
    fn retry_keeps_the_endpoint_id_and_question_without_supplying_an_answer() {
        for endpoint in [V4, V6] {
            let mut packet = [endpoint, QUERY].concat();
            let mut expected = packet.clone();
            expected[endpoint.len() + 2] = 0x83;
            assert!(is_dns(&packet));
            assert_eq!(reply(&mut packet), Some(expected.len()));
            assert_eq!(packet, expected);
            assert_eq!(reply(&mut packet), None); // never answer a reply
        }
    }

    #[test]
    fn edns_retry_preserves_do_and_cd_but_strips_options_and_ad() {
        let mut query = QUERY.to_vec();
        query[2..4].copy_from_slice(&[0, 0x30]);
        query[11] = 1;
        query[23] = 28; // AAAA
        let opt = [0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 6, 0, 12, 0, 2, 0, 0];
        let mut packet = [V4, &query, &opt].concat();
        let end = V4.len() + query.len();
        assert_eq!(reply(&mut packet), Some(end + 11));
        query[2..4].copy_from_slice(&[0x82, 0x10]);
        assert_eq!(&packet[V4.len()..end], query);
        assert_eq!(
            &packet[end..end + 11],
            &[0, 0, 41, 2, 0, 0, 0, 128, 0, 0, 0]
        );
    }

    #[test]
    fn never_reflect_other_ports_fragments_malformed_names_or_incomplete_packets() {
        let packet = [V4, QUERY].concat();
        for n in 0..packet.len() {
            assert_eq!(reply(&mut packet[..n].to_vec()), None);
        }
        for (index, byte) in [
            (2, 1),
            (3, 3),
            (8, 1),
            (9, 54), // fragment, domain, other ports
            (12, 0x80),
            (12, 0x28),
            (13, 1),
            (15, 2),
            (17, 1),
            (19, 1),
            (21, 1),
            (21, 2),
            (22, 0xc0),
            (22, 64),
            (26, 63),
        ] {
            let mut bad = packet.clone();
            bad[index] = byte;
            assert_eq!(reply(&mut bad), None);
        }
        let mut extra = [V4, QUERY, &[0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 1]].concat();
        assert_eq!(reply(&mut extra), None);
        extra[V4.len() + 11] = 1;
        assert_eq!(reply(&mut extra), None);
    }

    #[test]
    fn question_name_is_bounded_even_with_individually_valid_labels() {
        for (last, accepted) in [(61, true), (62, false)] {
            let mut packet = [V4, &QUERY[..12]].concat();
            for n in [63, 63, 63, last] {
                packet.push(n);
                packet.extend(std::iter::repeat_n(b'x', n.into()));
            }
            packet.extend_from_slice(&[0, 0, 1, 0, 1]);
            assert_eq!(reply(&mut packet).is_some(), accepted);
        }
    }
}
