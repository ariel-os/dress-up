//! Minimal SUIT manifest example for `no_std` targets.
//!
//! This does the same as the `minimal` example, but runs on a bare-metal Cortex-M3 (emulated by
//! QEMU) without an operating system, a filesystem, `alloc` or OpenSSL. The manifest, payload and
//! public key are embedded at build time, and the ES384 signature is verified with the pure Rust
//! `p384` crate.
#![no_std]
#![no_main]

use core::cell::RefCell;

use cortex_m_rt::entry;
use cortex_m_semihosting::{
    debug::{self, EXIT_FAILURE, EXIT_SUCCESS},
    hprintln,
};
use dress_up::{component::Component, error::Error, OperatingHooks, SuitManifest};
use minicbor::{
    encode::write::Cursor,
    {Decoder, Encoder},
};
use p384::{
    ecdsa::{signature::Verifier, Signature, VerifyingKey},
    pkcs8::DecodePublicKey,
};
use panic_semihosting as _;
use uuid::{uuid, Uuid};

// Inputs which would be received from the network and be stored on the device in a real application
static MANIFEST: &[u8] = include_bytes!("../../minimal/suit.cbor");
static PAYLOAD: &[u8] = include_bytes!("../../minimal/payload.bin");
/// PEM encoded P-384 public key, shared with the `minimal` example
static PUBLIC_KEY: &[u8] = include_bytes!("../../minimal/public.pem");

const VENDOR_ID: Uuid = uuid!("019c9a95-f6cb-71a7-a0a6-aac148fc4743");
const CLASS_ID: Uuid = uuid!("019c9a96-347b-7d98-acc9-b90117f4a665");

const STORAGE_CAPACITY: usize = 1024;

/// COSE algorithm identifier of ECDSA with P-384 and SHA-384
const COSE_ALG_ES384: i64 = -35;
/// CBOR tag of a COSE_Sign1 message
const COSE_SIGN1_TAG: u64 = 18;

struct Hooks<'a> {
    payload: &'a [u8],
    storage: RefCell<heapless::Vec<u8, STORAGE_CAPACITY>>,
}

impl<'a> Hooks<'a> {
    fn new(payload: &'a [u8]) -> Self {
        Self {
            payload,
            storage: RefCell::new(heapless::Vec::new()),
        }
    }
}

impl OperatingHooks for Hooks<'_> {
    type ReadWriteBufferSize = generic_array::typenum::U64;

    fn match_vendor_id(&self, uuid: Uuid, _component: &Component) -> Result<bool, Error> {
        Ok(VENDOR_ID == uuid)
    }

    fn match_class_id(&self, uuid: Uuid, _component: &Component) -> Result<bool, Error> {
        Ok(CLASS_ID == uuid)
    }

    fn component_read(
        &self,
        _component: &Component,
        _slot: Option<u64>,
        offset: usize,
        bytes: &mut [u8],
    ) -> Result<(), Error> {
        let storage = self.storage.borrow();
        let end = offset
            .checked_add(bytes.len())
            .ok_or(Error::InvalidCommandSequence { position: 0 })?;
        let source = storage
            .get(offset..end)
            .ok_or(Error::InvalidCommandSequence { position: 0 })?;
        bytes.copy_from_slice(source);
        Ok(())
    }

    fn component_write(
        &self,
        _component: &Component,
        _slot: Option<u64>,
        offset: usize,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let mut storage = self.storage.borrow_mut();
        let end = offset
            .checked_add(bytes.len())
            .ok_or(Error::CapacityError)?;
        if end > storage.len() {
            storage.resize(end, 0).map_err(|_| Error::CapacityError)?;
        }
        storage[offset..end].copy_from_slice(bytes);
        Ok(())
    }

    fn component_size(&self, _component: &Component) -> Result<usize, Error> {
        Ok(self.storage.borrow().len())
    }

    fn component_capacity(&self, _component: &Component) -> Result<usize, Error> {
        Ok(STORAGE_CAPACITY)
    }

    fn fetch(&self, _component: &Component, _slot: Option<u64>, _uri: &str) -> Result<(), Error> {
        // There is no network, so the embedded payload is used when the manifest asks to fetch
        let mut storage = self.storage.borrow_mut();
        storage.clear();
        storage
            .extend_from_slice(self.payload)
            .map_err(|_| Error::CapacityError)
    }
}

/// Verify a COSE_Sign1 authentication block using ES384.
///
/// The COSE payload is detached: in SUIT it is the encoded digest of the manifest, which
/// `manifest_digest` holds.
///
/// Returns `Ok(false)` when the signature does not match the key.
fn verify_es384(cose: &[u8], manifest_digest: &[u8]) -> Result<bool, Error> {
    fn failure<E>(_: E) -> Error {
        Error::AuthenticationFailure
    }

    // COSE_Sign1 = [protected: bstr, unprotected: map, payload: nil, signature: bstr]
    let mut decoder = Decoder::new(cose);
    if decoder.datatype().map_err(failure)? == minicbor::data::Type::Tag
        && decoder.tag().map_err(failure)?.as_u64() != COSE_SIGN1_TAG
    {
        return Err(Error::AuthenticationFailure);
    }
    if decoder.array().map_err(failure)? != Some(4) {
        return Err(Error::AuthenticationFailure);
    }
    let protected = decoder.bytes().map_err(failure)?;
    decoder.skip().map_err(failure)?;
    decoder.null().map_err(failure)?;
    let signature = decoder.bytes().map_err(failure)?;

    // The protected header must be exactly `{1: -35}`
    let mut header = Decoder::new(protected);
    if header.map().map_err(failure)? != Some(1)
        || header.u8().map_err(failure)? != 1
        || header.i64().map_err(failure)? != COSE_ALG_ES384
    {
        return Err(Error::AuthenticationFailure);
    }

    // The signature is made over the Sig_structure
    // ["Signature1", protected, external_aad, manifest_digest]
    let mut buffer = [0u8; 128];
    let mut encoder = Encoder::new(Cursor::new(&mut buffer[..]));
    encoder
        .array(4)
        .and_then(|e| e.str("Signature1"))
        .and_then(|e| e.bytes(protected))
        .and_then(|e| e.bytes(&[]))
        .and_then(|e| e.bytes(manifest_digest))
        .map_err(|_| Error::CapacityError)?;
    let cursor = encoder.into_writer();
    let to_be_signed = &cursor.get_ref()[..cursor.position()];

    // Decode the PEM armor into a stack buffer; a P-384 SubjectPublicKeyInfo is 120 bytes
    let mut der = [0u8; 160];
    let (_label, der) = pem_rfc7468::decode(PUBLIC_KEY, &mut der).map_err(failure)?;
    let key = VerifyingKey::from_public_key_der(der).map_err(failure)?;
    let signature = Signature::from_slice(signature).map_err(failure)?;
    Ok(key.verify(to_be_signed, &signature).is_ok())
}

fn run() -> Result<(), Error> {
    let hooks = Hooks::new(PAYLOAD);
    let suit = SuitManifest::from_bytes(&MANIFEST).authenticate(verify_es384)?;
    hprintln!("Verified manifest signature");

    let envelope = suit.envelope()?;
    let manifest = envelope.manifest()?;
    manifest.execute_payload_installation(&hooks)?;

    hprintln!(
        "Storage now contains: {:02x?}",
        hooks.storage.borrow().as_slice()
    );
    Ok(())
}

#[entry]
fn main() -> ! {
    hprintln!("minimal suit manifest example (no_std)");
    match run() {
        Ok(()) => debug::exit(EXIT_SUCCESS),
        Err(error) => {
            hprintln!("error: {:?}", error);
            debug::exit(EXIT_FAILURE);
        }
    }
    loop {
        cortex_m::asm::wfi();
    }
}
