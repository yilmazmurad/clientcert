//! Test vectors from RFC 9440 Appendix A.
use clientcert::{CLIENT_CERT, CLIENT_CERT_CHAIN, ClientCert, pem, sf};
use http::{HeaderMap, HeaderValue};

const PEM: &str = include_str!("data/rfc9440_chain.pem");
const CLIENT_CERT_VALUE: &str = include_str!("data/client_cert.txt");
const CHAIN_VALUE: &str = include_str!("data/client_cert_chain.txt");

#[test]
fn pem_figure1_has_three_der_certs() {
    let certs = pem::parse_certificates(PEM).unwrap();
    assert_eq!(certs.len(), 3);
    for c in &certs {
        assert_eq!(c[0], 0x30, "DER SEQUENCE");
    }
}

#[test]
fn encoding_matches_figure2_and_figure3() {
    let cert = ClientCert::from_pem(PEM).unwrap();
    assert_eq!(cert.client_cert_value(), CLIENT_CERT_VALUE.trim());
    assert_eq!(cert.client_cert_chain_value().unwrap(), CHAIN_VALUE.trim());
}

#[test]
fn parsing_figure2_and_figure3() {
    let mut h = HeaderMap::new();
    h.insert(
        CLIENT_CERT,
        HeaderValue::from_str(CLIENT_CERT_VALUE.trim()).unwrap(),
    );
    h.insert(
        CLIENT_CERT_CHAIN,
        HeaderValue::from_str(CHAIN_VALUE.trim()).unwrap(),
    );
    let parsed = ClientCert::from_headers(&h).unwrap().unwrap();
    assert_eq!(parsed, ClientCert::from_pem(PEM).unwrap());
    assert_eq!(parsed.chain_der().len(), 2);
    // Back to PEM gives the same certificates.
    assert_eq!(
        pem::parse_certificates(&parsed.to_pem_bundle()).unwrap(),
        pem::parse_certificates(PEM).unwrap()
    );
}

#[test]
fn rfc_note_pem_to_byte_sequence_shortcut() {
    // §2.1: replacing the BEGIN/END lines with ':' and removing line breaks
    // yields a valid item.
    let first_block: String = PEM
        .split("-----END CERTIFICATE-----")
        .next()
        .unwrap()
        .replace("-----BEGIN CERTIFICATE-----", "")
        .split_whitespace()
        .collect();
    let item = format!(":{first_block}:");
    assert_eq!(item, CLIENT_CERT_VALUE.trim());
    assert_eq!(
        sf::parse_byte_sequence(&item).unwrap(),
        pem::parse_certificates(PEM).unwrap()[0]
    );
}

#[test]
fn chain_split_across_field_lines() {
    let certs = pem::parse_certificates(PEM).unwrap();
    let mut h = HeaderMap::new();
    h.insert(
        CLIENT_CERT,
        HeaderValue::from_str(CLIENT_CERT_VALUE.trim()).unwrap(),
    );
    for c in &certs[1..] {
        h.append(
            CLIENT_CERT_CHAIN,
            HeaderValue::from_str(&sf::serialize_byte_sequence(c)).unwrap(),
        );
    }
    let parsed = ClientCert::from_headers(&h).unwrap().unwrap();
    assert_eq!(parsed.chain_der(), &certs[1..]);
}
