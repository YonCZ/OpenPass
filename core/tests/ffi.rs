use std::ffi::{CStr, c_void};
use std::ptr;
use std::slice;

use ed25519_dalek::SigningKey;
use openpass_core::crypto::{self, HybridMaterial};
use openpass_core::ffi::*;
use openpass_core::format::{self, Envelope, MAX_ENVELOPE_BYTES, RecipientStanza, StanzaKind};
use openpass_core::model::VaultPayload;
use uuid::Uuid;

const VAULT_ID: Uuid = Uuid::from_bytes([0x11; 16]);
const WRITER_ID: Uuid = Uuid::from_bytes([0x22; 16]);
const RECIPIENT_ID: Uuid = Uuid::from_bytes([0x33; 16]);

struct State {
    signing_key: SigningKey,
    mlkem_ciphertext: Vec<u8>,
    mlkem_public_key: Vec<u8>,
    p256_ciphertext: Vec<u8>,
    p256_public_key: Vec<u8>,
    mlkem_shared_secret: [u8; 32],
    p256_shared_secret: [u8; 32],
    encapsulations: usize,
    decapsulations: usize,
    trust_checks: usize,
    fail_encapsulate: bool,
    fail_decapsulate: bool,
    reject_writer: bool,
    reenter: bool,
    reentrant_status: i32,
    core: *mut OpCore,
}

impl State {
    fn new() -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&[7; 32]),
            mlkem_ciphertext: patterned(MLKEM768_CIPHERTEXT_BYTES, 3),
            mlkem_public_key: patterned(MLKEM768_PUBLIC_KEY_BYTES, 5),
            p256_ciphertext: patterned(P256_PUBLIC_KEY_BYTES, 9),
            p256_public_key: patterned(P256_PUBLIC_KEY_BYTES, 13),
            mlkem_shared_secret: [1; 32],
            p256_shared_secret: [2; 32],
            encapsulations: 0,
            decapsulations: 0,
            trust_checks: 0,
            fail_encapsulate: false,
            fail_decapsulate: false,
            reject_writer: false,
            reenter: false,
            reentrant_status: -1,
            core: ptr::null_mut(),
        }
    }
}

struct Fixture {
    state: Box<State>,
    core: *mut OpCore,
}

impl Fixture {
    fn new() -> Self {
        let mut state = Box::new(State::new());
        let callbacks = OpCallbacks {
            context: (&mut *state as *mut State).cast(),
            encapsulate: Some(encapsulate),
            decapsulate: Some(decapsulate),
            trusted_writer: Some(trusted_writer),
        };
        let mut core = ptr::null_mut();
        assert_eq!(test_core_create(callbacks, &mut core), OpStatus::Ok as i32);
        state.core = core;
        let mut fixture = Self { state, core };
        fixture.create_vault();
        fixture
    }

    fn create_vault(&mut self) {
        assert_eq!(
            test_core_create_vault(self.core, VAULT_ID.as_bytes().as_ptr()),
            OpStatus::Ok as i32
        );
    }

    fn seal(&self) -> Vec<u8> {
        let signing_key = self.state.signing_key.to_bytes();
        let mut output = OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        };
        assert_eq!(
            test_core_seal(
                self.core,
                WRITER_ID.as_bytes().as_ptr(),
                RECIPIENT_ID.as_bytes().as_ptr(),
                signing_key.as_ptr(),
                &mut output,
            ),
            OpStatus::Ok as i32
        );
        assert!(!output.data.is_null());
        assert!(output.length > 0);
        let bytes = unsafe { slice::from_raw_parts(output.data, output.length) }.to_vec();
        test_buffer_free(&mut output);
        assert!(output.data.is_null());
        assert_eq!(output.length, 0);
        bytes
    }

    fn open(&self, encoded: &[u8]) -> i32 {
        test_core_open(
            self.core,
            encoded.as_ptr(),
            encoded.len(),
            VAULT_ID.as_bytes().as_ptr(),
            RECIPIENT_ID.as_bytes().as_ptr(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        assert_eq!(test_core_destroy(self.core), OpStatus::Ok as i32);
    }
}

fn patterned(length: usize, start: u8) -> Vec<u8> {
    (0..length)
        .map(|index| start.wrapping_add(index as u8))
        .collect()
}

fn deterministic_vector(state: &State) -> (HybridStanza, Envelope) {
    let dek = [0x91; 32];
    let nonce = [0x44; 12];
    let mut payload = VaultPayload::new(VAULT_ID);
    payload.revision = 41;
    let aad = format::stanza_aad(VAULT_ID, StanzaKind::MacSepPqHybrid, RECIPIENT_ID);
    let material = HybridMaterial {
        mlkem_shared_secret: &state.mlkem_shared_secret,
        p256_shared_secret: &state.p256_shared_secret,
        mlkem_ciphertext: &state.mlkem_ciphertext,
        p256_ciphertext: &state.p256_ciphertext,
        mlkem_public_key: &state.mlkem_public_key,
        p256_public_key: &state.p256_public_key,
    };
    let hybrid = HybridStanza {
        mlkem_ciphertext: state.mlkem_ciphertext.clone(),
        mlkem_public_key: state.mlkem_public_key.clone(),
        p256_ciphertext: state.p256_ciphertext.clone(),
        p256_public_key: state.p256_public_key.clone(),
        wrapped_dek: crypto::wrap_dek_hybrid(&dek, &material, &aad).unwrap(),
    };
    let recipient = RecipientStanza {
        kind: StanzaKind::MacSepPqHybrid,
        recipient_id: RECIPIENT_ID,
        payload: hybrid.encode().unwrap(),
    };
    let plaintext = payload.to_deterministic_cbor().unwrap();
    let mut envelope = Envelope {
        vault_id: VAULT_ID,
        writer_device_id: WRITER_ID,
        stanzas: vec![recipient],
        nonce,
        ciphertext: vec![0; plaintext.len() + 16],
        signature: [0; 64],
    };
    let header = envelope.header_bytes().unwrap();
    envelope.ciphertext = crypto::encrypt(&plaintext, &header, &dek, &nonce).unwrap();
    envelope.signature = crypto::sign(&header, &envelope.ciphertext, &state.signing_key);
    (hybrid, envelope)
}

unsafe fn state<'a>(context: *mut c_void) -> &'a mut State {
    unsafe { &mut *context.cast::<State>() }
}

unsafe fn copy_output(pointer: *mut u8, length: usize, source: &[u8]) -> bool {
    if pointer.is_null() || length != source.len() {
        return false;
    }
    unsafe { ptr::copy_nonoverlapping(source.as_ptr(), pointer, length) };
    true
}

unsafe extern "C" fn encapsulate(
    context: *mut c_void,
    vault_id: *const u8,
    _recipient_id: *const u8,
    public: OpHybridPublicMaterial,
    secrets: OpHybridSecrets,
) -> i32 {
    let state = unsafe { state(context) };
    state.encapsulations += 1;
    if state.reenter {
        state.reentrant_status = test_core_create_vault(state.core, vault_id);
    }
    if state.fail_encapsulate {
        return OpStatus::CallbackFailed as i32;
    }
    let copied = unsafe {
        copy_output(
            public.mlkem_ciphertext,
            public.mlkem_ciphertext_length,
            &state.mlkem_ciphertext,
        )
    } && unsafe {
        copy_output(
            public.mlkem_public_key,
            public.mlkem_public_key_length,
            &state.mlkem_public_key,
        )
    } && unsafe {
        copy_output(
            public.p256_ciphertext,
            public.p256_ciphertext_length,
            &state.p256_ciphertext,
        )
    } && unsafe {
        copy_output(
            public.p256_public_key,
            public.p256_public_key_length,
            &state.p256_public_key,
        )
    } && unsafe {
        copy_output(
            secrets.mlkem_shared_secret,
            secrets.mlkem_shared_secret_length,
            &state.mlkem_shared_secret,
        )
    } && unsafe {
        copy_output(
            secrets.p256_shared_secret,
            secrets.p256_shared_secret_length,
            &state.p256_shared_secret,
        )
    };
    if copied {
        OpStatus::Ok as i32
    } else {
        OpStatus::InvalidArgument as i32
    }
}

unsafe extern "C" fn decapsulate(
    context: *mut c_void,
    _vault_id: *const u8,
    _recipient_id: *const u8,
    input: OpHybridInput,
    secrets: OpHybridSecrets,
) -> i32 {
    let state = unsafe { state(context) };
    state.decapsulations += 1;
    if state.fail_decapsulate {
        return OpStatus::CallbackFailed as i32;
    }
    let input_matches = input.mlkem_ciphertext_length == state.mlkem_ciphertext.len()
        && input.mlkem_public_key_length == state.mlkem_public_key.len()
        && input.p256_ciphertext_length == state.p256_ciphertext.len()
        && input.p256_public_key_length == state.p256_public_key.len()
        && unsafe { slice::from_raw_parts(input.mlkem_ciphertext, input.mlkem_ciphertext_length) }
            == state.mlkem_ciphertext
        && unsafe { slice::from_raw_parts(input.mlkem_public_key, input.mlkem_public_key_length) }
            == state.mlkem_public_key
        && unsafe { slice::from_raw_parts(input.p256_ciphertext, input.p256_ciphertext_length) }
            == state.p256_ciphertext
        && unsafe { slice::from_raw_parts(input.p256_public_key, input.p256_public_key_length) }
            == state.p256_public_key;
    let copied = unsafe {
        copy_output(
            secrets.mlkem_shared_secret,
            secrets.mlkem_shared_secret_length,
            &state.mlkem_shared_secret,
        )
    } && unsafe {
        copy_output(
            secrets.p256_shared_secret,
            secrets.p256_shared_secret_length,
            &state.p256_shared_secret,
        )
    };
    if input_matches && copied {
        OpStatus::Ok as i32
    } else {
        OpStatus::InvalidArgument as i32
    }
}

unsafe extern "C" fn trusted_writer(
    context: *mut c_void,
    writer_device_id: *const u8,
    public_key: *mut u8,
    public_key_length: usize,
) -> i32 {
    let state = unsafe { state(context) };
    state.trust_checks += 1;
    if state.reject_writer
        || unsafe { slice::from_raw_parts(writer_device_id, 16) } != WRITER_ID.as_bytes()
    {
        return OpStatus::UntrustedWriter as i32;
    }
    if unsafe {
        copy_output(
            public_key,
            public_key_length,
            state.signing_key.verifying_key().as_bytes(),
        )
    } {
        OpStatus::Ok as i32
    } else {
        OpStatus::InvalidArgument as i32
    }
}

fn test_core_create(callbacks: OpCallbacks, output: *mut *mut OpCore) -> i32 {
    unsafe { op_core_create(callbacks, output) }
}

fn test_core_destroy(core: *mut OpCore) -> i32 {
    unsafe { op_core_destroy(core) }
}

fn test_core_create_vault(core: *mut OpCore, vault_id: *const u8) -> i32 {
    unsafe { op_core_create_vault(core, vault_id) }
}

fn test_core_seal(
    core: *mut OpCore,
    writer_device_id: *const u8,
    recipient_id: *const u8,
    writer_signing_key: *const u8,
    output: *mut OpBuffer,
) -> i32 {
    unsafe {
        op_core_seal(
            core,
            writer_device_id,
            recipient_id,
            writer_signing_key,
            output,
        )
    }
}

fn test_core_open(
    core: *mut OpCore,
    encoded: *const u8,
    encoded_length: usize,
    expected_vault_id: *const u8,
    recipient_id: *const u8,
) -> i32 {
    unsafe {
        op_core_open(
            core,
            encoded,
            encoded_length,
            expected_vault_id,
            recipient_id,
        )
    }
}

fn test_buffer_free(buffer: *mut OpBuffer) {
    unsafe { op_buffer_free(buffer) }
}

#[test]
fn seal_open_reopen_without_plaintext_api() {
    let fixture = Fixture::new();
    let sealed = fixture.seal();
    assert_eq!(fixture.open(&sealed), OpStatus::Ok as i32);
    assert_eq!(fixture.state.decapsulations, 1);
    let resealed = fixture.seal();
    assert_ne!(sealed, resealed);
    assert_eq!(fixture.open(&resealed), OpStatus::Ok as i32);
    assert_eq!(fixture.state.decapsulations, 2);
}

#[test]
fn rejects_null_truncated_and_oversized_buffers() {
    let fixture = Fixture::new();
    assert_eq!(
        test_core_create_vault(ptr::null_mut(), VAULT_ID.as_bytes().as_ptr()),
        OpStatus::InvalidArgument as i32
    );
    assert_eq!(
        test_core_create_vault(fixture.core, ptr::null()),
        OpStatus::InvalidArgument as i32
    );
    assert_eq!(fixture.open(&[]), OpStatus::Malformed as i32);
    assert_eq!(
        test_core_open(
            fixture.core,
            ptr::null(),
            10,
            VAULT_ID.as_bytes().as_ptr(),
            RECIPIENT_ID.as_bytes().as_ptr(),
        ),
        OpStatus::InvalidArgument as i32
    );
    let sealed = fixture.seal();
    for length in [1, sealed.len() / 2, sealed.len() - 1] {
        assert_ne!(fixture.open(&sealed[..length]), OpStatus::Ok as i32);
    }
    assert_eq!(fixture.state.decapsulations, 0);
    assert_eq!(
        test_core_open(
            fixture.core,
            sealed.as_ptr(),
            MAX_ENVELOPE_BYTES + 1,
            VAULT_ID.as_bytes().as_ptr(),
            RECIPIENT_ID.as_bytes().as_ptr(),
        ),
        OpStatus::LimitExceeded as i32
    );
    test_buffer_free(ptr::null_mut());
}

#[test]
fn callback_failures_are_non_secret_statuses() {
    let mut fixture = Fixture::new();
    fixture.state.fail_encapsulate = true;
    let signing_key = fixture.state.signing_key.to_bytes();
    let mut output = OpBuffer {
        data: ptr::null_mut(),
        length: 0,
    };
    assert_eq!(
        test_core_seal(
            fixture.core,
            WRITER_ID.as_bytes().as_ptr(),
            RECIPIENT_ID.as_bytes().as_ptr(),
            signing_key.as_ptr(),
            &mut output,
        ),
        OpStatus::CallbackFailed as i32
    );
    assert!(output.data.is_null());
    assert_eq!(output.length, 0);
    fixture.state.fail_encapsulate = false;
    let sealed = fixture.seal();
    fixture.state.fail_decapsulate = true;
    assert_eq!(fixture.open(&sealed), OpStatus::CallbackFailed as i32);
}

#[test]
fn reentrant_callback_is_rejected() {
    let mut fixture = Fixture::new();
    fixture.state.reenter = true;
    let _ = fixture.seal();
    assert_eq!(fixture.state.reentrant_status, OpStatus::Reentrant as i32);
}

#[test]
fn trust_and_signature_precede_decapsulation() {
    let mut fixture = Fixture::new();
    let sealed = fixture.seal();
    fixture.state.reject_writer = true;
    assert_eq!(fixture.open(&sealed), OpStatus::UntrustedWriter as i32);
    assert_eq!(fixture.state.trust_checks, 1);
    assert_eq!(fixture.state.decapsulations, 0);

    fixture.state.reject_writer = false;
    let mut tampered = sealed;
    let signature_offset = tampered.len() - 1;
    tampered[signature_offset] ^= 1;
    assert_eq!(fixture.open(&tampered), OpStatus::InvalidSignature as i32);
    assert_eq!(fixture.state.trust_checks, 2);
    assert_eq!(fixture.state.decapsulations, 0);
}

#[test]
fn hybrid_stanza_rejects_bad_lengths_versions_truncation_and_trailing_bytes() {
    let fixture = Fixture::new();
    let sealed = fixture.seal();
    let envelope = openpass_core::format::Envelope::from_bytes(&sealed).unwrap();
    let encoded = envelope.stanzas[0].payload.clone();
    assert_eq!(encoded.len(), HYBRID_STANZA_BYTES);
    assert_eq!(
        HybridStanza::decode(&encoded).unwrap().encode().unwrap(),
        encoded
    );

    for length in [0, 1, 2, 11, encoded.len() - 1] {
        assert!(HybridStanza::decode(&encoded[..length]).is_err());
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(HybridStanza::decode(&trailing).is_err());
    let mut version = encoded.clone();
    version[..2].copy_from_slice(&2u16.to_be_bytes());
    assert!(HybridStanza::decode(&version).is_err());
    for offset in [2, 1092, 2278, 2345, 2412] {
        let mut invalid = encoded.clone();
        invalid[offset..offset + 2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(HybridStanza::decode(&invalid).is_err());
    }
}

#[test]
fn core_is_thread_confined() {
    let fixture = Fixture::new();
    let address = fixture.core as usize;
    let status = std::thread::spawn(move || {
        test_core_create_vault(address as *mut OpCore, VAULT_ID.as_bytes().as_ptr())
    })
    .join()
    .unwrap();
    assert_eq!(status, OpStatus::WrongThread as i32);
}

#[test]
fn deterministic_ffi_envelope_matches_published_vector() {
    let fixture = Fixture::new();
    let (hybrid, envelope) = deterministic_vector(&fixture.state);
    let stanza_hex = hex::encode(hybrid.encode().unwrap());
    let envelope_hex = hex::encode(envelope.to_bytes().unwrap());
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("test-vectors/ffi-envelope-v1.json");
    if std::env::var_os("OPENPASS_REGENERATE_FFI_VECTOR").is_some() {
        let vector = serde_json::json!({
            "name": "ffi-envelope-v1",
            "description": "Empty-records payload with revision 41, fixed DEK and nonce, one ML-KEM-768/P-256 hybrid stanza",
            "vault_id": VAULT_ID.to_string(),
            "writer_device_id": WRITER_ID.to_string(),
            "recipient_id": RECIPIENT_ID.to_string(),
            "writer_signing_key": hex::encode(fixture.state.signing_key.to_bytes()),
            "dek": hex::encode([0x91; 32]),
            "nonce": hex::encode([0x44; 12]),
            "mlkem_shared_secret": hex::encode(fixture.state.mlkem_shared_secret),
            "p256_shared_secret": hex::encode(fixture.state.p256_shared_secret),
            "mlkem_ciphertext": hex::encode(&fixture.state.mlkem_ciphertext),
            "mlkem_public_key": hex::encode(&fixture.state.mlkem_public_key),
            "p256_ciphertext": hex::encode(&fixture.state.p256_ciphertext),
            "p256_public_key": hex::encode(&fixture.state.p256_public_key),
            "stanza": stanza_hex,
            "envelope": envelope_hex,
        });
        std::fs::write(&path, serde_json::to_string_pretty(&vector).unwrap() + "\n").unwrap();
    }
    let vector: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(vector["vault_id"], VAULT_ID.to_string());
    assert_eq!(vector["writer_device_id"], WRITER_ID.to_string());
    assert_eq!(vector["recipient_id"], RECIPIENT_ID.to_string());
    assert_eq!(vector["dek"], hex::encode([0x91; 32]));
    assert_eq!(vector["nonce"], hex::encode([0x44; 12]));
    assert_eq!(
        vector["mlkem_shared_secret"],
        hex::encode(fixture.state.mlkem_shared_secret)
    );
    assert_eq!(
        vector["p256_shared_secret"],
        hex::encode(fixture.state.p256_shared_secret)
    );
    assert_eq!(
        vector["mlkem_ciphertext"],
        hex::encode(&fixture.state.mlkem_ciphertext)
    );
    assert_eq!(
        vector["mlkem_public_key"],
        hex::encode(&fixture.state.mlkem_public_key)
    );
    assert_eq!(
        vector["p256_ciphertext"],
        hex::encode(&fixture.state.p256_ciphertext)
    );
    assert_eq!(
        vector["p256_public_key"],
        hex::encode(&fixture.state.p256_public_key)
    );
    assert_eq!(vector["stanza"], stanza_hex);
    assert_eq!(vector["envelope"], envelope_hex);
    let encoded = hex::decode(vector["envelope"].as_str().unwrap()).unwrap();
    assert_eq!(fixture.open(&encoded), OpStatus::Ok as i32);
    assert_eq!(fixture.state.decapsulations, 1);
}

#[test]
fn status_messages_never_contain_callback_canaries() {
    let canary = "OPENPASS-CANARY-9f42ad11";
    for status in -1..=20 {
        let message = unsafe { CStr::from_ptr(op_status_message(status)) }
            .to_str()
            .unwrap();
        assert!(!message.contains(canary));
        assert!(message.len() < 64);
    }
}

#[cfg(feature = "ffi-test-fixtures")]
#[test]
fn panic_is_contained_at_the_c_boundary() {
    assert_eq!(op_core_test_panic(), OpStatus::Panic as i32);
}

#[cfg(feature = "ffi-test-fixtures")]
#[test]
fn active_panic_resets_state_and_allows_use_and_destroy() {
    let mut fixture = Fixture::new();
    assert_eq!(
        op_core_test_active_panic(fixture.core),
        OpStatus::Panic as i32
    );
    assert_eq!(
        test_core_create_vault(fixture.core, VAULT_ID.as_bytes().as_ptr()),
        OpStatus::Ok as i32
    );
    let sealed = fixture.seal();
    assert_eq!(fixture.open(&sealed), OpStatus::Ok as i32);
    assert_eq!(test_core_destroy(fixture.core), OpStatus::Ok as i32);
    fixture.core = ptr::null_mut();
}
