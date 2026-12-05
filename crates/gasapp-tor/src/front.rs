// SPDX-License-Identifier: Apache-2.0

//! TLS до сервера в самом мосте — чтобы соединения к серверу через Tor
//! можно было открывать вместе с TLS **заранее**.
//!
//! # Зачем
//!
//! Через Tor новое соединение — три круга по цепочке: открыть поток, TLS,
//! сам запрос. Поток мост уже открывает заранее (`WarmPool`), но TLS вела
//! платформа, и начать его до запроса она не умеет. Теперь на маршруте
//! встроенного Tor платформа говорит с мостом обычным HTTP на адрес
//! [`FRONT_HOST`], а мост сам ведёт TLS до сервера — и делает рукопожатие
//! на заранее открытых потоках: отправка — один круг через Tor вместо двух.
//!
//! # 🔐 Что остаётся прежним
//!
//! * TLS до самого сервера (до nginx onion-входа), как и раньше: onion
//!   шифрует путь, TLS — ещё раз, и сервер подтверждает себя сертификатом.
//! * Проверка цепочки до корня Mozilla (`webpki-roots`), имени, срока — и
//!   пиннинг SPKI SHA-256 хотя бы одного сертификата цепочки с набором из
//!   сборки, с тем же сроком действия набора, что у платформы
//!   (`network_security_config.xml`, `Pinning.swift`).
//! * Без возобновления сессий TLS: билет связал бы между собой соединения
//!   разных изоляций, которые сервер связать не должен.
//!
//! # 🔐 Почему открытый HTTP до моста безопасен
//!
//! Он идёт только по 127.0.0.1, внутри процесса, через SOCKS5 с паролем
//! на запуск. Адрес [`FRONT_HOST`] — в зоне `.invalid` (RFC 6761): такого
//! имени нет в DNS, и если платформа по ошибке пошла бы им мимо моста,
//! запрос упал бы, а не ушёл бы открытым в интернет.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};

use crate::TorError;

/// Адрес, по которому платформа говорит с сервером через мост открытым
/// HTTP; мост ведёт TLS сам. Зона `.invalid` в DNS не существует.
pub const FRONT_HOST: &str = "api.gasapp.invalid";

/// Порт [`FRONT_HOST`].
pub const FRONT_PORT: u16 = 80;

/// Длина пина: SHA-256.
const PIN_LEN: usize = 32;

/// Что нужно мосту для TLS до сервера.
#[derive(Debug, Clone)]
pub struct FrontSettings {
    /// Имя сервера: SNI и проверка сертификата.
    pub server_name: String,
    /// Порт сервера (на который ведёт onion-сопоставление).
    pub server_port: u16,
    /// Пины — SHA-256 от SPKI.
    pub pins: Vec<[u8; PIN_LEN]>,
    /// До какого времени (секунды Unix) пины действуют; `None` — всегда.
    pub pins_expire: Option<u64>,
}

/// Готовый TLS моста: имя сервера и настройки rustls.
#[derive(Clone)]
pub(crate) struct TlsFront {
    pub(crate) server_name: ServerName<'static>,
    pub(crate) connector: tokio_rustls::TlsConnector,
}

impl std::fmt::Debug for TlsFront {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsFront").finish_non_exhaustive()
    }
}

impl TlsFront {
    /// Собирает TLS моста.
    ///
    /// # Errors
    ///
    /// [`TorError::Config`] — имя сервера негодно, пинов меньше двух (как
    /// у `gasapp_net::pinning::PinSet`) либо rustls не собрался.
    pub(crate) fn new(settings: &FrontSettings) -> Result<Self, TorError> {
        if settings.pins.len() < 2 {
            return Err(TorError::Config);
        }
        let server_name =
            ServerName::try_from(settings.server_name.clone()).map_err(|_| TorError::Config)?;

        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let roots = Arc::new(roots);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner =
            WebPkiServerVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&provider))
                .build()
                .map_err(|_| TorError::Config)?;
        let verifier = PinnedVerifier {
            inner,
            pins: settings.pins.clone(),
            pins_expire: settings.pins_expire,
            algorithms: provider.signature_verification_algorithms,
        };

        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| TorError::Config)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        // Платформа говорит с мостом HTTP/1.1 — он и уходит внутри TLS.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        // 🔐 Без билетов и идентификаторов сессий: см. описание модуля.
        config.resumption = rustls::client::Resumption::disabled();

        Ok(Self {
            server_name,
            connector: tokio_rustls::TlsConnector::from(Arc::new(config)),
        })
    }
}

/// Проверка цепочки rustls (корни Mozilla, имя, срок) и сверху — пины.
#[derive(Debug)]
struct PinnedVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: Vec<[u8; PIN_LEN]>,
    pins_expire: Option<u64>,
    /// Алгоритмы подписи — те же, что у `inner`: путь до корня для пинов
    /// строится заново ([`PinnedVerifier::pinned_path`]).
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedVerifier {
    fn pins_active(&self, now: UnixTime) -> bool {
        self.pins_expire.is_none_or(|expire| now.as_secs() < expire)
    }

    /// Есть ли путь до корня Mozilla, на котором стоит пиннованный ключ.
    ///
    /// 🔐 Пины сверяются только с сертификатами **проверенного** пути: лист,
    /// промежуточные, которыми он действительно заверен, и корень. Прежде —
    /// со всем, что прислал сервер: центр, выпустивший поддельный
    /// сертификат на наше имя, дописывал в конец цепочки открытый настоящий
    /// сертификат сервера, его пин совпадал, и подделка проходила. webpki
    /// перебирает пути и берёт первый, на котором пин есть; лишний
    /// сертификат ни в какой путь не входит.
    fn pinned_path(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), rustls::Error> {
        let cert = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let on_path = |path: &webpki::VerifiedPath<'_>| -> Result<(), webpki::Error> {
            let anchor = pin_of(&der_sequence(&path.anchor().subject_public_key_info));
            let pinned =
                std::iter::once(pin_of(path.end_entity().subject_public_key_info().as_ref()))
                    .chain(
                        path.intermediate_certificates()
                            .map(|cert| pin_of(cert.subject_public_key_info().as_ref())),
                    )
                    .chain(std::iter::once(anchor))
                    .any(|pin| self.pins.contains(&pin));
            if pinned {
                Ok(())
            } else {
                // Не этот путь — webpki попробует следующий.
                Err(webpki::Error::UnknownIssuer)
            }
        };
        cert.verify_for_usage(
            self.algorithms.all,
            webpki_roots::TLS_SERVER_ROOTS,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            Some(&on_path),
        )
        .map(|_| ())
        .map_err(|_| {
            tracing::warn!("tor front: server key does not match the pins");
            rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        })
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        // После срока набора — только обычная проверка, как на платформах:
        // пиннинг «протухает», а не обрывает связь навсегда.
        if !self.pins_active(now) {
            return Ok(verified);
        }
        self.pinned_path(end_entity, intermediates, now)?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// SHA-256 от SPKI в DER.
fn pin_of(spki: &[u8]) -> [u8; PIN_LEN] {
    Sha256::digest(spki).into()
}

/// Оборачивает содержимое в DER `SEQUENCE`: корни хранят SPKI без неё, а
/// пин считается от полного SPKI (как `openssl ... -pubkey`).
fn der_sequence(content: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|byte| **byte == 0).count();
        let significant = bytes.get(skip..).unwrap_or_default();
        out.push(0x80 | u8::try_from(significant.len()).unwrap_or(0));
        out.extend_from_slice(significant);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_sequence_lengths() {
        assert_eq!(der_sequence(&[1, 2]), vec![0x30, 2, 1, 2]);
        let long = vec![7_u8; 300];
        let wrapped = der_sequence(&long);
        assert_eq!(wrapped.get(..4), Some(&[0x30, 0x82, 0x01, 0x2C][..]));
        assert_eq!(wrapped.len(), 304);
    }

    /// 🔐 Меньше двух пинов — отказ: набор из одного выглядит рабочим ровно
    /// до ротации ключа.
    #[test]
    fn fewer_than_two_pins_are_refused() {
        let settings = FrontSettings {
            server_name: "gasapp.example.org".to_owned(),
            server_port: 443,
            pins: vec![[1; PIN_LEN]],
            pins_expire: None,
        };
        assert!(TlsFront::new(&settings).is_err());
    }

    #[test]
    fn a_valid_front_builds() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let settings = FrontSettings {
            server_name: "gasapp.example.org".to_owned(),
            server_port: 443,
            pins: vec![[1; PIN_LEN], [2; PIN_LEN]],
            pins_expire: Some(4_000_000_000),
        };
        assert!(TlsFront::new(&settings).is_ok());
    }

    /// Настоящая цепочка сервера (`testdata/gasapp-chain-*.der`, снята
    /// `openssl s_client -showcerts` 2026-12-04, публичные сертификаты):
    /// api.gasapp.eu ← Let's Encrypt YE2 ← Root YE ← ISRG Root X2 ← X1.
    fn chain() -> Vec<CertificateDer<'static>> {
        [
            &include_bytes!("testdata/gasapp-chain-1.der")[..],
            &include_bytes!("testdata/gasapp-chain-2.der")[..],
            &include_bytes!("testdata/gasapp-chain-3.der")[..],
            &include_bytes!("testdata/gasapp-chain-4.der")[..],
        ]
        .iter()
        .map(|der| CertificateDer::from(der.to_vec()))
        .collect()
    }

    fn pin(base64: &str) -> [u8; PIN_LEN] {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(base64)
            .expect("base64")
            .try_into()
            .expect("32 байта")
    }

    /// Пин ключа сервера (`compute-pin.sh --host api.gasapp.eu:443`).
    const LEAF_PIN: &str = "MBTjAAasPRzKnp6gIy6c03Yf0VKluvRmF2pfpjwKHpo=";
    /// Пин промежуточного Let's Encrypt YE2.
    const INTERMEDIATE_PIN: &str = "s/tdAOmUzd8syaTuqfgGvFcn6DzA5Cmb+Vby1ST+U3Y=";

    fn verifier(pins: Vec<[u8; PIN_LEN]>, pins_expire: Option<u64>) -> PinnedVerifier {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        PinnedVerifier {
            inner: WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()
            .expect("проверка"),
            pins,
            pins_expire,
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }

    fn check(verifier: &PinnedVerifier, name: &str) -> Result<ServerCertVerified, rustls::Error> {
        let chain = chain();
        let (leaf, rest) = chain.split_first().expect("цепочка");
        let name = ServerName::try_from(name.to_owned()).expect("имя");
        // 2026-12-04 00:00 UTC (секунды Unix — так их и пишут): внутри срока
        // сертификата.
        #[allow(clippy::duration_suboptimal_units)]
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_796_342_400));
        verifier.verify_server_cert(leaf, rest, &name, &[], now)
    }

    /// 🔐 Пин ключа сервера либо промежуточного — принимается.
    #[test]
    fn the_real_chain_passes_with_its_pins() {
        for good in [LEAF_PIN, INTERMEDIATE_PIN] {
            let verifier = verifier(vec![pin(good), [9; PIN_LEN]], None);
            assert!(check(&verifier, "api.gasapp.eu").is_ok(), "{good}");
        }
    }

    /// 🔐 Цепочка верна, а ключ не тот, что в пинах, — отказ: подменённый
    /// сертификат, даже выпущенный настоящим центром, не проходит.
    #[test]
    fn a_valid_chain_with_foreign_pins_is_refused() {
        let verifier = verifier(vec![[1; PIN_LEN], [2; PIN_LEN]], None);
        assert!(check(&verifier, "api.gasapp.eu").is_err());
    }

    /// 🔐 Пин сертификата, который сервер прислал, но которым цепочка не
    /// заверена, не считается. Прежде считался: центр, выпустивший подделку
    /// на наше имя, дописывал к ней открытый пиннованный сертификат — и
    /// подделка проходила. Здесь дописан посторонний самоподписанный
    /// (`testdata/unrelated-self-signed.der`, отладочный CA из Android), и
    /// пин стоит только на нём.
    #[test]
    fn a_pinned_certificate_appended_off_the_path_does_not_count() {
        let appended =
            CertificateDer::from(include_bytes!("testdata/unrelated-self-signed.der").to_vec());
        let appended_pin = pin_of(
            webpki::EndEntityCert::try_from(&appended)
                .expect("разбор")
                .subject_public_key_info()
                .as_ref(),
        );
        let verifier = verifier(vec![appended_pin, [9; PIN_LEN]], None);

        let mut chain = chain();
        chain.push(appended);
        let (leaf, rest) = chain.split_first().expect("цепочка");
        let name = ServerName::try_from("api.gasapp.eu".to_owned()).expect("имя");
        #[allow(clippy::duration_suboptimal_units)]
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_796_342_400));
        assert!(
            verifier
                .verify_server_cert(leaf, rest, &name, &[], now)
                .is_err(),
            "пин постороннего сертификата открыл цепочку"
        );
    }

    /// 🔐 Пины не отменяют проверку имени: верный ключ под чужим именем —
    /// отказ.
    #[test]
    fn the_name_is_still_checked() {
        let verifier = verifier(vec![pin(LEAF_PIN), [9; PIN_LEN]], None);
        assert!(check(&verifier, "other.gasapp.eu").is_err());
    }

    /// После срока набора — только обычная проверка цепочки, как на
    /// платформах.
    #[test]
    fn after_expiry_only_the_chain_is_checked() {
        let verifier = verifier(vec![[1; PIN_LEN], [2; PIN_LEN]], Some(1_000));
        assert!(check(&verifier, "api.gasapp.eu").is_ok());
    }

    /// Пины действуют до срока и не после.
    #[test]
    fn pins_expire() {
        let settings = FrontSettings {
            server_name: "gasapp.example.org".to_owned(),
            server_port: 443,
            pins: vec![[1; PIN_LEN], [2; PIN_LEN]],
            pins_expire: Some(1_000),
        };
        let front = TlsFront::new(&settings).expect("собран");
        drop(front);
        let verifier = PinnedVerifier {
            inner: WebPkiServerVerifier::builder_with_provider(
                Arc::new({
                    let mut roots = RootCertStore::empty();
                    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                    roots
                }),
                Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()
            .expect("проверка"),
            pins: settings.pins.clone(),
            pins_expire: settings.pins_expire,
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        };
        assert!(
            verifier.pins_active(UnixTime::since_unix_epoch(std::time::Duration::from_secs(
                999
            )))
        );
        assert!(
            !verifier.pins_active(UnixTime::since_unix_epoch(std::time::Duration::from_secs(
                1_000
            )))
        );
    }
}
