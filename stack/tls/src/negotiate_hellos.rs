//! The decisions of `negotiate` on hellos that this crate did not make: those of OpenSSL and curl and of
//! RFC 8448, and the second hello judged like a first. (A separate module so that a change to `negotiate`
//! has to be caught by the tests of its own guards in the first place.)

#[cfg(test)]
mod tests {
    use crate::builder::{Hello, X25519};
    use crate::client_hello::ClientHello;
    use crate::extension::{self, types};
    use crate::negotiate::harness::*;
    use crate::negotiate::{first_hello, Outcome, Policy};
    use crate::rfc8448::ITEMS;
    use crate::testing::unhex;
    use crate::AlertDescription as A;
    use crypto::mlkem768;

    #[test]
    fn the_hellos_of_openssl_and_curl_are_answered_and_none_is_refused() {
        let hellos = real_hellos();
        assert!(hellos.len() >= 11, "{}", hellos.len());
        let mut hybrid = 0;
        for (name, message) in &hellos {
            let answer = first_of(message, &[b"h2", b"http/1.1"]).unwrap_or_else(|a| panic!("{name}: {a:?}"));
            // Those that list X25519MLKEM768 sent a share for it and get the hybrid. Of the rest, those that
            // have a share for X25519 proceed, and the one that only has a P-256 share is asked for another (and
            // so is the second hello of OpenSSL's own retry, which has only that share).
            let parsed = ClientHello::parse_message(message).unwrap();
            let listed = parsed.supported_groups.unwrap().contains(0x11ec);
            let retry = matches!(*name, "openssl-p256-then-x25519" | "openssl-retry-5");
            assert_eq!(matches!(answer, Out::Retry(0x001d)), retry, "{name}: {answer:?}");
            assert_eq!(matches!(answer, Out::Hybrid { .. }), listed, "{name}: {answer:?}");
            if listed {
                hybrid += 1;
                // A key that a real program made passes the check of FIPS 203.
                let share = parsed.key_shares.unwrap().find(0x11ec).unwrap().key_exchange;
                let key = share[..mlkem768::ENCAPSULATION_KEY_LEN].try_into().unwrap();
                assert!(mlkem768::encapsulate(key, &[3; 32]).is_some(), "{name}");
            }
        }
        assert!(hybrid >= 2, "{hybrid}");
        // What the programs were told is what is answered.
        let named = |n: &str| hellos.iter().find(|h| h.0 == n).unwrap().1.clone();
        // (the harness's answer holds the names for X25519 only, so ask `negotiate` itself)
        let answered = |n: &str| {
            let message = named(n);
            let hello = ClientHello::parse_message(&message).unwrap();
            let ours = policy(&[b"h2", b"http/1.1"]);
            match first_hello(&hello, &Policy { alpn: &ours, signature_algorithm: SIGN }).unwrap() {
                Outcome::Proceed(c) => (c.alpn.map(<[u8]>::to_vec), c.server_name.map(String::from)),
                Outcome::Retry(group) => panic!("{n}: {group}"),
            }
        };
        assert_eq!(answered("openssl-sni-alpn"), (Some(b"h2".to_vec()), Some("example.com".to_string())));
        assert_eq!(answered("curl-http1.1").0, Some(b"http/1.1".to_vec()));
        assert_eq!(answered("openssl-default"), (None, None), "no ALPN in, none out");
    }

    #[test]
    fn the_client_hellos_of_rfc_8448_are_answered() {
        let mut seen = 0;
        for item in ITEMS.iter().filter(|i| i.from == "client" && i.kind == "handshake") {
            let payload = unhex(item.payload);
            if payload[0] != 1 {
                continue;
            }
            seen += 1;
            let answer = first_of(&payload, &[]);
            // Sections 3, 6 and 7 send a share for X25519, and so does the first hello of section 5 (its server
            // retried for P-256, ours would not). The second hello of section 5 carries the cookie of that
            // retry request, and ours never sends one: as a first hello it is `illegal_parameter`.
            if item.section == 5 && item.number == 3 {
                assert!(!matches!(answer, Ok(Out::Proceed { .. })), "{answer:?}");
            } else {
                let which = (item.section, item.number);
                assert!(matches!(answer, Ok(Out::Proceed { .. })), "{which:?}: {answer:?}");
            }
        }
        assert!(seen >= 5, "{seen}");
    }

    #[test]
    fn a_second_hello_is_judged_like_a_first_when_the_two_agree() {
        // Two equal hellos that this server cannot serve: the second is refused for the reason of a first.
        let mut h = Hello::tls13();
        h.suites = vec![0x13, 0x04];
        h.set(types::KEY_SHARE, shares(&[(X25519, 32, 0x44)]));
        assert_eq!(second_of(&h.message(), &h.message()), Err(A::HandshakeFailure));
        let mut h = Hello::tls13();
        h.remove(types::SUPPORTED_VERSIONS);
        assert_eq!(second_of(&h.message(), &h.message()), Err(A::ProtocolVersion));
        let mut h = Hello::tls13();
        h.set(types::ALPN, extension::write_alpn(&[b"spdy/3"]).unwrap());
        h.set(types::KEY_SHARE, shares(&[(X25519, 32, 0x44)]));
        assert_eq!(second_of(&h.message(), &h.message()), Err(A::NoApplicationProtocol));
    }
}
