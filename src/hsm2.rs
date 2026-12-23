//! Code related to the pkcs11 interface for hardware security modules

use std::{
    io::{Read, Write},
    sync::{Arc, Mutex},
};

use cert_common::{
    oid::{OID_ECDSA_P384_SHA384_SIGNING, OID_PKCS1_SHA256_RSA_ENCRYPTION},
    HttpsSigningMethod,
};
use cryptoki::object::Attribute;
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
use rustls_pki_types::{pem::PemObject, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

/// The trait that security module implements
#[enum_dispatch::enum_dispatch]
pub trait SecurityModuleTrait {
    /// Generate a keypair for certificate operations
    fn generate_https_keypair(
        &self,
        name: &str,
        method: HttpsSigningMethod,
        keysize: usize,
    ) -> Option<KeyPair>;
    /// list certificates
    fn list_certificates(&self);
    /// Load the cert with the given label
    fn load_with_label(&self, label: &str) -> Option<KeyPair>;
}

/// The keypair for a certificate in the hsm module
#[derive(Clone, Debug)]
#[enum_dispatch::enum_dispatch(KeyPairTrait)]
pub enum KeyPair {
    /// An rsa sha256 keypair
    RsaSha256(RsaSha256Keypair),
    /// An rsa sha256 keypair in software
    SoftRsaSha256(SsmRsaSha256Keypair),
    /// An ecdsa sha384 keypair in software
    SoftEcdsaSha384(SsmEcdsaSha384Keypair),
    /// An ecdsa sha384 keypair
    EcdsaSha384(EcdsaSha384Keypair),
}

impl KeyPair {
    /// Attempt to load the cert with the specified label from the given hsm.
    pub fn load_with_label(hsm: Arc<SecurityModule>, label: &str) -> Option<Self> {
        hsm.load_with_label(label)
    }
}

/// A trait used to get rcgen keypairs and labels for keypairs on the hsm
#[enum_dispatch::enum_dispatch]
pub trait KeyPairTrait {
    /// Get an rcgen version of the keypair
    fn keypair(&self) -> rcgen::KeyPair;
    /// Get the label of the key
    fn label(&self) -> String;
    /// Get the https signing algorithm
    fn https_algorithm(&self) -> Option<HttpsSigningMethod>;
}

//TODO try to use enum_dispatch for this impl
impl rcgen::RemoteKeyPair for KeyPair {
    fn public_key(&self) -> &[u8] {
        match self {
            KeyPair::RsaSha256(m) => m.public_key(),
            KeyPair::EcdsaSha384(m) => m.public_key(),
            KeyPair::SoftRsaSha256(m) => m.public_key(),
            KeyPair::SoftEcdsaSha384(m) => m.public_key(),
        }
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        match self {
            KeyPair::RsaSha256(m) => m.sign(msg),
            KeyPair::EcdsaSha384(m) => m.sign(msg),
            KeyPair::SoftRsaSha256(m) => m.sign(msg),
            KeyPair::SoftEcdsaSha384(m) => m.sign(msg),
        }
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            KeyPair::RsaSha256(m) => m.algorithm(),
            KeyPair::EcdsaSha384(m) => m.algorithm(),
            KeyPair::SoftRsaSha256(m) => m.algorithm(),
            KeyPair::SoftEcdsaSha384(m) => m.algorithm(),
        }
    }
}

/// ECDSA signature structure for ASN.1 encoding
#[derive(Debug, der::Sequence)]
pub struct EcdsaSignature {
    /// The r component of the ECDSA signature
    pub r: der::asn1::Uint,
    /// The s component of the ECDSA signature
    pub s: der::asn1::Uint,
}

/// An ecdsa sha-384 ssm keypair
#[derive(Clone, Debug)]
pub struct SsmEcdsaSha384Keypair {
    /// The cert contents
    cert: Vec<u8>,
    /// The actual public key
    pubkey: Vec<u8>,
    /// The label for the keypair
    label: String,
}

impl KeyPairTrait for SsmEcdsaSha384Keypair {
    fn keypair(&self) -> rcgen::KeyPair {
        let alg = rcgen::SignatureAlgorithm::from_oid(&OID_ECDSA_P384_SHA384_SIGNING.components())
            .unwrap();
        let p = rustls_pki_types::PrivatePkcs8KeyDer::from(self.cert.clone());
        rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&p, alg).unwrap()
    }

    fn label(&self) -> String {
        self.label.clone()
    }

    fn https_algorithm(&self) -> Option<HttpsSigningMethod> {
        Some(HttpsSigningMethod::EcdsaSha384)
    }
}

impl rcgen::RemoteKeyPair for SsmEcdsaSha384Keypair {
    fn public_key(&self) -> &[u8] {
        &self.pubkey
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        use p384::ecdsa::{signature::Signer, Signature, SigningKey};
        use p384::pkcs8::DecodePrivateKey;

        // Parse the private key from PKCS#8 DER format
        let signing_key =
            SigningKey::from_pkcs8_der(&self.cert).map_err(|_| rcgen::Error::RemoteKeyError)?;

        // Sign the message
        let signature: Signature = signing_key.sign(msg);

        // Return the signature in DER format
        Ok(signature.to_der().as_bytes().to_vec())
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        rcgen::SignatureAlgorithm::from_oid(&OID_ECDSA_P384_SHA384_SIGNING.components()).unwrap()
    }
}

/// An ecdsa sha-384 hsm keypair
#[derive(Clone, Debug)]
pub struct EcdsaSha384Keypair {
    /// The handle for the public key
    _public: cryptoki::object::ObjectHandle,
    /// The handle for the private key
    private: cryptoki::object::ObjectHandle,
    /// The actual public key
    pubkey: Vec<u8>,
    /// The label for the keypair
    label: String,
    /// The reference hsm to commmunicate with
    hsm: Arc<crate::hsm2::HsmInner>,
}

impl KeyPairTrait for EcdsaSha384Keypair {
    fn keypair(&self) -> rcgen::KeyPair {
        rcgen::KeyPair::from_remote(Box::new(self.clone())).unwrap()
    }

    fn label(&self) -> String {
        self.label.clone()
    }

    fn https_algorithm(&self) -> Option<HttpsSigningMethod> {
        Some(HttpsSigningMethod::EcdsaSha384)
    }
}

impl rcgen::RemoteKeyPair for SsmRsaSha256Keypair {
    fn public_key(&self) -> &[u8] {
        &self.pubkey
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        use rsa::pkcs1v15::SigningKey;
        use rsa::signature::SignatureEncoding;
        use rsa::signature::Signer;
        let signing_key = SigningKey::<sha2::Sha256>::new(self.rsa_priv_key.clone());
        Ok(signing_key.sign(msg).to_vec())
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        rcgen::SignatureAlgorithm::from_oid(&OID_PKCS1_SHA256_RSA_ENCRYPTION.components()).unwrap()
    }
}

impl rcgen::RemoteKeyPair for EcdsaSha384Keypair {
    fn public_key(&self) -> &[u8] {
        &self.pubkey
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let session = self.hsm.session.lock().unwrap();
        let hash = session
            .digest(&cryptoki::mechanism::Mechanism::Sha384, &msg)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;

        let r = session.sign(&cryptoki::mechanism::Mechanism::Ecdsa, self.private, &hash);
        let raw = r.map_err(|e| {
            service::log::error!("The error for ecdsa sign is {:?}", e);
            rcgen::Error::RemoteKeyError
        })?;

        let sig = EcdsaSignature {
            r: der::asn1::Uint::new(&raw[0..48]).unwrap(),
            s: der::asn1::Uint::new(&raw[48..96]).unwrap(),
        };

        use der::Encode;
        let yder = sig.to_der().unwrap();

        Ok(yder)
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        rcgen::SignatureAlgorithm::from_oid(&OID_ECDSA_P384_SHA384_SIGNING.components()).unwrap()
    }
}

/// An rsa sha-256 ssm keypair
#[derive(Clone, Debug)]
pub struct SsmRsaSha256Keypair {
    /// The rsa private key object
    rsa_priv_key: rsa::RsaPrivateKey,
    /// The rsa public key object
    rsa_pubkey: rsa::RsaPublicKey,
    /// The actual public key
    pubkey: Vec<u8>,
    /// The label for the keypair
    label: String,
}

/// An rsa sha-256 hsm keypair
#[derive(Clone, Debug)]
pub struct RsaSha256Keypair {
    /// The handle for the public key
    _public: cryptoki::object::ObjectHandle,
    /// The handle for the private key
    private: cryptoki::object::ObjectHandle,
    /// The actual public key
    pubkey: Vec<u8>,
    /// The label for the keypair
    label: String,
    /// The reference hsm to commmunicate with
    hsm: Arc<crate::hsm2::HsmInner>,
}

impl KeyPairTrait for RsaSha256Keypair {
    fn keypair(&self) -> rcgen::KeyPair {
        rcgen::KeyPair::from_remote(Box::new(self.clone())).unwrap()
    }

    fn label(&self) -> String {
        self.label.clone()
    }

    fn https_algorithm(&self) -> Option<HttpsSigningMethod> {
        Some(HttpsSigningMethod::RsaSha256)
    }
}

impl rcgen::RemoteKeyPair for RsaSha256Keypair {
    fn public_key(&self) -> &[u8] {
        &self.pubkey
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let session = self.hsm.session.lock().unwrap();
        let hash = session
            .digest(&cryptoki::mechanism::Mechanism::Sha256, msg)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        let hashed = crate::utility::rsa_sha256(&hash);
        let r = session.sign(
            &cryptoki::mechanism::Mechanism::RsaPkcs,
            self.private,
            &hashed,
        );
        r.map_err(|_| rcgen::Error::RemoteKeyError)
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        rcgen::SignatureAlgorithm::from_oid(&OID_PKCS1_SHA256_RSA_ENCRYPTION.components()).unwrap()
    }
}

/// Retrieve the default path for the tpm2 device node
#[cfg(target_os = "linux")]
pub fn hsm2_path() -> String {
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so".to_string()
}

#[cfg(target_os = "windows")]
pub fn hsm2_path() -> String {
    "unknown".to_string()
}

/// The security module for storing certificates
#[enum_dispatch::enum_dispatch(SecurityModuleTrait)]
pub enum SecurityModule {
    /// A hardware security module is used
    Hardware(Hsm),
    /// Not a hardware security module
    Software(Ssm),
}

#[derive(Clone, Debug)]
struct HsmInner {
    /// A session used to communicate with the hardware
    session: Arc<Mutex<cryptoki::session::Session>>,
}

/// A hardware security module, using pkcs11
#[derive(Debug)]
pub struct Hsm {
    inner: Arc<HsmInner>,
}

/// A software security module
pub struct Ssm {
    /// The path for where to save keypairs
    pub path: std::path::PathBuf,
    /// The key that private keys are encrypted with at rest.
    ///
    /// `None` means this module was created without one and keeps writing private keys in
    /// the clear, which is what happens in the rare code path that has not unlocked a
    /// configuration. Keys that were stored in the clear before this existed are still
    /// read back, so an installation can be upgraded without regenerating its certificate
    /// authority.
    key: Option<zeroize::Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for Ssm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ssm")
            .field("path", &self.path)
            .field("keys_encrypted", &self.key.is_some())
            .finish()
    }
}

impl Ssm {
    /// Create a software security module that stores keys under `path` unencrypted.
    pub fn new(path: std::path::PathBuf) -> Self {
        Self { path, key: None }
    }

    /// Create a software security module that encrypts the private keys it stores.
    ///
    /// `key` should be the key that already protects the configuration, so that the
    /// private keys on disk are no easier to recover than the configuration is. In a tpm2
    /// deployment that key never exists on disk at all, it is unsealed from the hardware at
    /// start up, which makes the stored private keys worthless to anyone who copies the
    /// directory off a running machine.
    pub fn with_key(path: std::path::PathBuf, key: zeroize::Zeroizing<Vec<u8>>) -> Self {
        Self {
            path,
            key: Some(key),
        }
    }

    /// Store a private key under `name`.
    ///
    /// The key is never overwritten, and it is created private to the user, because a
    /// certificate authority private key that any local account can read is as good as
    /// stolen.
    fn write_key(&self, name: &str, der: &[u8]) -> Result<(), std::io::Error> {
        let data = match &self.key {
            Some(key) => crate::tpm2::encrypt(der, key, name),
            None => der.to_vec(),
        };
        let path = self.path.join(name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&path).map_err(|e| {
            service::log::error!("ERROR making file {}: {}", path.display(), e);
            e
        })?;
        f.write_all(&data)
    }

    /// Recover the private key stored under `name`.
    ///
    /// A file written in the clear by an older version is accepted, because the private key
    /// itself is self identifying DER. Anything that looks like an encrypted envelope is
    /// only ever handed back once it authenticates, so a wrong key or tampered file is an
    /// error rather than a bogus key.
    fn read_key(&self, name: &str) -> Result<Vec<u8>, std::io::Error> {
        let path = self.path.join(name);
        let contents = std::fs::read(&path)?;
        if !crate::tpm2::is_encrypted(&contents) {
            return Ok(contents);
        }
        match &self.key {
            Some(key) => crate::tpm2::decrypt(contents, key, name).map_err(|e| {
                service::log::error!(
                    "Failed to decrypt the private key in {}: {e}",
                    path.display()
                );
                std::io::Error::new(std::io::ErrorKind::InvalidData, e)
            }),
            None => {
                service::log::error!(
                    "{} holds an encrypted private key, but no key was available to decrypt \
                     it with",
                    path.display()
                );
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "No key available to decrypt the stored private key",
                ))
            }
        }
    }
}

impl KeyPairTrait for SsmRsaSha256Keypair {
    fn keypair(&self) -> rcgen::KeyPair {
        rcgen::KeyPair::from_remote(Box::new(self.clone())).unwrap()
    }

    fn https_algorithm(&self) -> Option<HttpsSigningMethod> {
        Some(HttpsSigningMethod::RsaSha256)
    }

    fn label(&self) -> String {
        self.label.clone()
    }
}

impl SecurityModuleTrait for Ssm {
    fn generate_https_keypair(
        &self,
        name: &str,
        method: HttpsSigningMethod,
        keysize: usize,
    ) -> Option<KeyPair> {
        match method {
            HttpsSigningMethod::RsaSha256 => {
                let mut rng = rand::thread_rng();
                let kp = rsa::RsaPrivateKey::new(&mut rng, keysize)
                    .map_err(|e| service::log::error!("ERROR making private key: {}", e))
                    .ok()?;
                let kpd = kp
                    .to_pkcs1_der()
                    .map_err(|e| service::log::error!("ERROR making secret document: {}", e))
                    .ok()?;
                self.write_key(name, kpd.as_bytes()).ok()?;
                let pubkey = rsa::RsaPublicKey::from(kp.clone());
                let pubbytes = rsa::pkcs1::EncodeRsaPublicKey::to_pkcs1_der(&pubkey)
                    .expect("Failed to build public key bytes");
                let k = SsmRsaSha256Keypair {
                    rsa_priv_key: kp,
                    rsa_pubkey: pubkey,
                    pubkey: pubbytes.as_bytes().to_vec(),
                    label: name.to_string(),
                };
                Some(KeyPair::SoftRsaSha256(k))
            }
            HttpsSigningMethod::EcdsaSha384 => {
                let rand = ring::rand::SystemRandom::new();
                let doc = ring::signature::EcdsaKeyPair::generate_pkcs8(
                    &ring::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
                    &rand,
                )
                .ok()?;
                let keypair = ring::signature::EcdsaKeyPair::from_pkcs8(
                    &ring::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
                    doc.as_ref(),
                    &rand,
                )
                .ok()?;
                let cert = doc.as_ref().to_vec();
                self.write_key(name, &cert).ok()?;
                let k = SsmEcdsaSha384Keypair {
                    cert,
                    pubkey: ring::signature::KeyPair::public_key(&keypair)
                        .as_ref()
                        .to_vec(),
                    label: name.to_string(),
                };
                Some(KeyPair::SoftEcdsaSha384(k))
            }
        }
    }

    fn list_certificates(&self) {}

    fn load_with_label(&self, label: &str) -> Option<KeyPair> {
        let rand = ring::rand::SystemRandom::new();
        let contents = self.read_key(label).ok()?;
        if let Ok(kp) = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
            &contents,
            &rand,
        ) {
            let k = SsmEcdsaSha384Keypair {
                cert: contents,
                pubkey: ring::signature::KeyPair::public_key(&kp).as_ref().to_vec(),
                label: label.to_string(),
            };
            Some(KeyPair::SoftEcdsaSha384(k))
        } else if let Ok(kp) = rsa::RsaPrivateKey::from_pkcs1_der(&contents) {
            let pubkey = rsa::RsaPublicKey::from(kp.clone());
            let pubbytes = rsa::pkcs1::EncodeRsaPublicKey::to_pkcs1_der(&pubkey)
                .expect("Failed to build public key bytes");
            let k = SsmRsaSha256Keypair {
                rsa_priv_key: kp,
                pubkey: pubbytes.as_bytes().to_vec(),
                rsa_pubkey: pubkey,
                label: label.to_string(),
            };
            Some(KeyPair::SoftRsaSha256(k))
        } else {
            None
        }
    }
}

/// Get the rsa public key from the hsm
fn get_rsa_public_key(
    session: &cryptoki::session::Session,
    public: cryptoki::object::ObjectHandle,
) -> Vec<u8> {
    let attrs = session
        .get_attributes(public, &[cryptoki::object::AttributeType::Modulus])
        .unwrap();
    let mut rsamod = Vec::new();
    let rsaexp = rsa::BigUint::new(vec![65537_u32]);
    for attr in &attrs {
        match attr {
            cryptoki::object::Attribute::Modulus(v) => {
                v.clone_into(&mut rsamod);
            }
            _ => {
                service::log::error!("Unexpected attribute");
            }
        }
    }
    let mut rsamod2 = vec![0];
    rsamod2.append(&mut rsamod);
    let pubkey = rsa::RsaPublicKey::new(rsa::BigUint::from_bytes_be(&rsamod2), rsaexp)
        .expect("Failed to build public key");

    let pubbytes = rsa::pkcs1::EncodeRsaPublicKey::to_pkcs1_der(&pubkey)
        .expect("Failed to build public key bytes");
    pubbytes.as_bytes().to_vec()
}

/// Get the rsa public key from the hsm
fn get_ecdsa_public_key(
    session: &cryptoki::session::Session,
    public: cryptoki::object::ObjectHandle,
) -> Vec<u8> {
    let attrs = session
        .get_attributes(
            public,
            &[
                cryptoki::object::AttributeType::EcParams,
                cryptoki::object::AttributeType::EcPoint,
            ],
        )
        .unwrap();
    let mut ecpoint = Vec::new();
    let mut params = Vec::new();
    for attr in &attrs {
        match attr {
            cryptoki::object::Attribute::EcPoint(d) => {
                ecpoint = d.to_owned();
            }
            cryptoki::object::Attribute::EcParams(p) => {
                params = p.to_owned();
            }
            _ => {
                panic!("Unexpected attribute");
            }
        }
    }

    ecpoint[2..].to_vec()
}

impl SecurityModuleTrait for Hsm {
    fn load_with_label(&self, label: &str) -> Option<KeyPair> {
        let session = self.inner.session.lock().unwrap();
        let objs = session
            .find_objects(&[
                cryptoki::object::Attribute::Label(label.as_bytes().to_vec()),
                cryptoki::object::Attribute::Class(cryptoki::object::ObjectClass::PUBLIC_KEY),
            ])
            .unwrap();
        service::log::debug!(
            "There are {} objects in the search for public {}",
            objs.len(),
            label
        );
        let public = if !objs.is_empty() {
            Some(objs[0])
        } else {
            None
        };
        let objs = session
            .find_objects(&[
                cryptoki::object::Attribute::Label(label.as_bytes().to_vec()),
                cryptoki::object::Attribute::Class(cryptoki::object::ObjectClass::PRIVATE_KEY),
            ])
            .unwrap();
        service::log::debug!(
            "There are {} objects in the search for private {}",
            objs.len(),
            label
        );
        let private = if !objs.is_empty() {
            Some(objs[0])
        } else {
            None
        };

        let public = public?;
        let private = private?;

        let attr_info = session
            .get_attributes(public, &[cryptoki::object::AttributeType::KeyType])
            .unwrap();
        let ktype = &attr_info[0];
        if let cryptoki::object::Attribute::KeyType(kt) = ktype {
            match kt.to_owned() {
                cryptoki::object::KeyType::RSA => {
                    let pubkey = get_rsa_public_key(&session, public);
                    //TODO Pick the correct rsa keypair instead of assuming sha256
                    Some(KeyPair::RsaSha256(RsaSha256Keypair {
                        _public: public,
                        private,
                        pubkey,
                        label: label.to_string(),
                        hsm: self.inner.clone(),
                    }))
                }
                cryptoki::object::KeyType::EC => {
                    let pubkey = get_ecdsa_public_key(&session, public);
                    //TODO Pick the correct ecdsa keypair instead of assuming sha384
                    Some(KeyPair::EcdsaSha384(EcdsaSha384Keypair {
                        _public: public,
                        private,
                        pubkey,
                        label: label.to_string(),
                        hsm: self.inner.clone(),
                    }))
                }
                _ => None,
            }
        } else {
            None
        }
    }

    fn list_certificates(&self) {
        let session = self.inner.session.lock().unwrap();

        let mut templates = Vec::new();

        let a = vec![
            cryptoki::object::Attribute::Token(true),
            cryptoki::object::Attribute::Private(false),
            cryptoki::object::Attribute::Class(cryptoki::object::ObjectClass::PUBLIC_KEY),
            cryptoki::object::Attribute::KeyType(cryptoki::object::KeyType::RSA),
        ];
        templates.push(a);
        for t in &templates {
            let res = session.find_objects(t).expect("Expected to find objects");
            service::log::debug!("There are {} objects", res.len());
            for t2 in res {
                service::log::debug!("Found object {:?}", t2);
            }
        }
    }

    fn generate_https_keypair(
        &self,
        name: &str,
        method: HttpsSigningMethod,
        keysize: usize,
    ) -> Option<KeyPair> {
        let session = self.get_user_session();
        let session = session.lock().unwrap();
        match method {
            HttpsSigningMethod::RsaSha256 => {
                let mechanism = cryptoki::mechanism::Mechanism::RsaPkcsKeyPairGen;
                let public_exponent: Vec<u8> = vec![0x01, 0x00, 0x01];
                #[cfg(target_os = "windows")]
                let bits: cryptoki::types::Ulong = (keysize as u32).into();
                #[cfg(not(target_os = "windows"))]
                let bits: cryptoki::types::Ulong = (keysize as u64).into();

                let pub_key_template = vec![
                    cryptoki::object::Attribute::Token(true),
                    cryptoki::object::Attribute::Private(false),
                    cryptoki::object::Attribute::PublicExponent(public_exponent),
                    cryptoki::object::Attribute::ModulusBits(bits),
                    cryptoki::object::Attribute::Encrypt(true),
                    cryptoki::object::Attribute::Label(name.as_bytes().to_vec()),
                ];
                let priv_key_template = vec![
                    cryptoki::object::Attribute::Token(true),
                    cryptoki::object::Attribute::Decrypt(true),
                    cryptoki::object::Attribute::Label(name.as_bytes().to_vec()),
                ];
                let (public, private) = session
                    .generate_key_pair(&mechanism, &pub_key_template, &priv_key_template)
                    .expect("Failed to generate keypair");
                let pubvec = get_rsa_public_key(&session, public);

                // data to encrypt
                let data = vec![0xFF, 0x55, 0xDD];

                // encrypt something with it
                let encrypted_data = session
                    .encrypt(&cryptoki::mechanism::Mechanism::RsaPkcs, public, &data)
                    .expect("Failed to encrypt sample data");

                // decrypt
                let decrypted_data = session
                    .decrypt(
                        &cryptoki::mechanism::Mechanism::RsaPkcs,
                        private,
                        &encrypted_data,
                    )
                    .expect("Failed to decrypt sample data");

                // The decrypted buffer is bigger than the original one.
                assert_eq!(data, decrypted_data);

                let rkp = RsaSha256Keypair {
                    _public: public,
                    private,
                    pubkey: pubvec,
                    hsm: self.inner.clone(),
                    label: name.to_string(),
                };
                Some(KeyPair::RsaSha256(rkp))
            }
            HttpsSigningMethod::EcdsaSha384 => {
                let mechanism = cryptoki::mechanism::Mechanism::EccKeyPairGen;

                let pub_key_template = vec![
                    cryptoki::object::Attribute::Token(true),
                    cryptoki::object::Attribute::Label(name.as_bytes().to_vec()),
                    cryptoki::object::Attribute::EcParams(vec![
                        0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
                    ]),
                    cryptoki::object::Attribute::Private(false),
                    cryptoki::object::Attribute::Encrypt(true),
                ];
                let priv_key_template = vec![
                    cryptoki::object::Attribute::Token(true),
                    cryptoki::object::Attribute::Label(name.as_bytes().to_vec()),
                    Attribute::Sensitive(true),
                    Attribute::Derive(true),
                    cryptoki::object::Attribute::Private(true),
                    cryptoki::object::Attribute::Decrypt(true),
                ];
                let (public, private) = session
                    .generate_key_pair(&mechanism, &pub_key_template, &priv_key_template)
                    .expect("Failed to generate keypair");
                let pubvec = get_ecdsa_public_key(&session, public);

                let rkp = EcdsaSha384Keypair {
                    _public: public,
                    private,
                    pubkey: pubvec,
                    hsm: self.inner.clone(),
                    label: name.to_string(),
                };
                Some(KeyPair::EcdsaSha384(rkp))
            }
        }
    }
}

impl Hsm {
    /// Check to see if the hsm exists
    pub fn check(p: Option<std::path::PathBuf>) -> Result<(), ()> {
        let path = p
            .or_else(|| Some(std::path::PathBuf::from(hsm2_path())))
            .unwrap();
        match cryptoki::context::Pkcs11::new(path) {
            Ok(p) => {
                p.initialize(cryptoki::context::CInitializeArgs::OsThreads)
                    .map_err(|_| ())?;
                Ok(())
            }
            Err(_) => Err(()),
        }
    }

    /// Initialize hsm with slot and pin
    pub fn create(
        p: Option<std::path::PathBuf>,
        admin_pin: Zeroizing<String>,
        user_pin: Zeroizing<String>,
    ) -> Option<Self> {
        let path = p
            .or_else(|| Some(std::path::PathBuf::from(hsm2_path())))
            .unwrap();
        let pkcs11 = cryptoki::context::Pkcs11::new(path).ok()?;
        pkcs11
            .initialize(cryptoki::context::CInitializeArgs::OsThreads)
            .unwrap();
        let so_slot = pkcs11.get_slots_with_token().unwrap().remove(0);
        let so_pin = cryptoki::types::AuthPin::new(admin_pin.as_str().into());
        // C_InitToken destroys every key object on the token. This path is reached from
        // service start up (`PkiInstance::init_hsm`) whenever the `{name}-initialized`
        // marker file is missing, so initializing unconditionally would wipe the CA
        // signing key and generate a replacement pair under the same subject name.
        let Ok(token_info) = pkcs11.get_token_info(so_slot) else {
            service::log::error!(
                "Failed to read the token info; refusing to initialize the PKCS#11 token"
            );
            return None;
        };
        if token_info.token_initialized() {
            service::log::info!(
                "Token \"{}\" is already initialized, using the existing token",
                token_info.label()
            );
        } else {
            pkcs11.init_token(so_slot, &so_pin, "InitialToken").unwrap();
        }
        {
            // open a session
            let session = pkcs11.open_rw_session(so_slot).unwrap();
            // log in the session
            session
                .login(cryptoki::session::UserType::So, Some(&so_pin))
                .unwrap();
            session
                .init_pin(&cryptoki::types::AuthPin::new(user_pin.to_string()))
                .unwrap();
        }

        let session = pkcs11
            .open_rw_session(so_slot)
            .map(|s| {
                s.login(
                    cryptoki::session::UserType::User,
                    Some(&cryptoki::types::AuthPin::new(user_pin.as_str().into())),
                )
                .unwrap();
                s
            })
            .expect("Failed to get user session");

        Some(Self {
            inner: Arc::new(HsmInner {
                session: Arc::new(Mutex::new(session)),
            }),
        })
    }

    /// Open the hsm
    pub fn open(
        slot_num: usize,
        p: Option<std::path::PathBuf>,
        user_pin: Zeroizing<String>,
    ) -> Option<Self> {
        let path = p
            .or_else(|| Some(std::path::PathBuf::from(hsm2_path())))
            .unwrap();
        let pkcs11 = cryptoki::context::Pkcs11::new(path).ok()?;
        pkcs11
            .initialize(cryptoki::context::CInitializeArgs::OsThreads)
            .unwrap();
        let slots = pkcs11.get_slots_with_token().unwrap();
        // `slot_num` is an index, so it has to be strictly less than the number of slots;
        // `slots.len() < slot_num` let `slot_num == slots.len()` through and panicked.
        if slot_num >= slots.len() {
            return None;
        }
        let so_slot = slots[slot_num];

        let session = pkcs11.open_rw_session(so_slot);
        if let Ok(s) = &session {
            if s.login(
                cryptoki::session::UserType::User,
                Some(&cryptoki::types::AuthPin::new(user_pin.as_str().into())),
            )
            .is_err()
            {
                return None;
            };
        }

        Some(Self {
            inner: Arc::new(HsmInner {
                session: Arc::new(Mutex::new(session.ok()?)),
            }),
        })
    }

    /// Attempt to get a session as a user
    fn get_user_session(&self) -> Arc<Mutex<cryptoki::session::Session>> {
        self.inner.session.clone()
    }
}
