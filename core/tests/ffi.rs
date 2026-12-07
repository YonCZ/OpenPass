use std::collections::BTreeMap;
use std::ffi::{CStr, c_void};
use std::ptr;
use std::slice;

use ed25519_dalek::{Signer, SigningKey};
use openpass_core::crypto::{self, HybridMaterial};
use openpass_core::ffi::*;
use openpass_core::format::{self, Envelope, MAX_ENVELOPE_BYTES, RecipientStanza, StanzaKind};
use openpass_core::model::VaultPayload;
use uuid::Uuid;

const VAULT_ID: Uuid = Uuid::from_bytes([0x11; 16]);
const WRITER_ID: Uuid = Uuid::from_bytes([0x22; 16]);
const RECIPIENT_ID: Uuid = Uuid::from_bytes([0x33; 16]);
const OTHER_RECIPIENT_ID: Uuid = Uuid::from_bytes([0x44; 16]);
const PEER_WRITER_ID: Uuid = Uuid::from_bytes([0x55; 16]);
const THIRD_WRITER_ID: Uuid = Uuid::from_bytes([0x66; 16]);

struct State {
    device_id: Uuid,
    signing_key: SigningKey,
    peer_signing_key: SigningKey,
    third_signing_key: SigningKey,
    mlkem_ciphertext: Vec<u8>,
    mlkem_public_key: Vec<u8>,
    p256_ciphertext: Vec<u8>,
    p256_public_key: Vec<u8>,
    mlkem_shared_secret: [u8; 32],
    p256_shared_secret: [u8; 32],
    encapsulations: usize,
    encapsulated_recipients: Vec<Uuid>,
    decapsulations: usize,
    decapsulated_recipients: Vec<Uuid>,
    decapsulation_recipient: Option<Uuid>,
    trust_checks: usize,
    fail_encapsulate: bool,
    fail_decapsulate: bool,
    reject_writer: bool,
    authorization_status: i32,
    authorization_calls: Vec<(String, String)>,
    denied_name: Option<String>,
    now: u64,
    fail_clock: bool,
    fail_sign: bool,
    fail_revision: bool,
    fail_commit: bool,
    signature_checks: usize,
    revision: Option<(Uuid, u64)>,
    writer_revisions: BTreeMap<(Uuid, Uuid), u64>,
    revision_calls: usize,
    revision_advances: usize,
    merge_revision_calls: usize,
    merge_revision_advances: usize,
    reenter: bool,
    reentrant_status: i32,
    core: *mut OpCore,
}

impl State {
    fn new(device_id: Uuid) -> Self {
        Self {
            device_id,
            signing_key: SigningKey::from_bytes(&[7; 32]),
            peer_signing_key: SigningKey::from_bytes(&[8; 32]),
            third_signing_key: SigningKey::from_bytes(&[9; 32]),
            mlkem_ciphertext: patterned(MLKEM768_CIPHERTEXT_BYTES, 3),
            mlkem_public_key: patterned(MLKEM768_PUBLIC_KEY_BYTES, 5),
            p256_ciphertext: patterned(P256_PUBLIC_KEY_BYTES, 9),
            p256_public_key: patterned(P256_PUBLIC_KEY_BYTES, 13),
            mlkem_shared_secret: [1; 32],
            p256_shared_secret: [2; 32],
            encapsulations: 0,
            encapsulated_recipients: Vec::new(),
            decapsulations: 0,
            decapsulated_recipients: Vec::new(),
            decapsulation_recipient: None,
            trust_checks: 0,
            fail_encapsulate: false,
            fail_decapsulate: false,
            reject_writer: false,
            authorization_status: OpStatus::Ok as i32,
            authorization_calls: Vec::new(),
            denied_name: None,
            now: 100,
            fail_clock: false,
            fail_sign: false,
            fail_revision: false,
            fail_commit: false,
            signature_checks: 0,
            revision: None,
            writer_revisions: BTreeMap::new(),
            revision_calls: 0,
            revision_advances: 0,
            merge_revision_calls: 0,
            merge_revision_advances: 0,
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
        Self::with_identity(WRITER_ID)
    }

    fn with_identity(device_id: Uuid) -> Self {
        let mut state = Box::new(State::new(device_id));
        state.signing_key = match device_id {
            PEER_WRITER_ID => SigningKey::from_bytes(&[8; 32]),
            THIRD_WRITER_ID => SigningKey::from_bytes(&[9; 32]),
            _ => SigningKey::from_bytes(&[7; 32]),
        };
        let callbacks = OpCallbacks {
            context: (&mut *state as *mut State).cast(),
            encapsulate: Some(encapsulate),
            decapsulate: Some(decapsulate),
            trusted_writer: Some(trusted_writer),
            authorize: Some(authorize),
            clock: Some(clock),
            sign: Some(sign),
            preflight_revision: Some(preflight_revision),
            commit_revision: Some(commit_revision),
            preflight_merge: Some(preflight_merge),
            commit_merge: Some(commit_merge),
        };
        let mut core = ptr::null_mut();
        assert_eq!(
            test_core_create(device_id.as_bytes().as_ptr(), callbacks, &mut core),
            OpStatus::Ok as i32
        );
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
        let bytes = self.prepare_seal();
        assert_eq!(
            unsafe { op_core_commit_pending(self.core) },
            OpStatus::Ok as i32
        );
        bytes
    }

    fn prepare_seal(&self) -> Vec<u8> {
        let mut output = OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        };
        assert_eq!(
            test_core_seal(self.core, RECIPIENT_ID.as_bytes().as_ptr(), &mut output,),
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

    fn seal_recipients(&self, recipients: &[Uuid]) -> (i32, Vec<u8>) {
        let recipients = recipient_bytes(recipients);
        let mut output = OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        };
        let status = unsafe {
            op_core_seal_recipients(
                self.core,
                recipients.as_ptr(),
                recipients.len() / 16,
                &mut output,
            )
        };
        (status, take_buffer(&mut output))
    }

    fn prepare_merge(
        &self,
        remote: &[u8],
        opening_recipient_id: Uuid,
        recipients: &[Uuid],
    ) -> (i32, Vec<u8>) {
        let recipients = recipient_bytes(recipients);
        let mut output = OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        };
        let status = unsafe {
            op_core_merge(
                self.core,
                remote.as_ptr(),
                remote.len(),
                VAULT_ID.as_bytes().as_ptr(),
                opening_recipient_id.as_bytes().as_ptr(),
                recipients.as_ptr(),
                recipients.len() / 16,
                &mut output,
            )
        };
        (status, take_buffer(&mut output))
    }

    fn merge(
        &self,
        remote: &[u8],
        opening_recipient_id: Uuid,
        recipients: &[Uuid],
    ) -> (i32, Vec<u8>) {
        let (status, merged) = self.prepare_merge(remote, opening_recipient_id, recipients);
        if status == OpStatus::Ok as i32 {
            assert_eq!(
                unsafe { op_core_commit_pending(self.core) },
                OpStatus::Ok as i32
            );
        }
        (status, merged)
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

    fn open_as(&self, encoded: &[u8], recipient_id: Uuid) -> i32 {
        unsafe {
            op_core_open(
                self.core,
                encoded.as_ptr(),
                encoded.len(),
                VAULT_ID.as_bytes().as_ptr(),
                recipient_id.as_bytes().as_ptr(),
            )
        }
    }

    fn create_record(&self, name: &str, value: &str) -> OpRecordMutation {
        let mut output = OpRecordMutation {
            id: [0; 16],
            revision: 0,
        };
        assert_eq!(
            test_record_create(self.core, "acme", name, 1, value, &mut output,),
            OpStatus::Ok as i32
        );
        assert_ne!(output.id, [0; 16]);
        output
    }

    fn has_record(&self, id: [u8; 16]) -> bool {
        let mut metadata = empty_record_metadata();
        let status = test_record_get(self.core, id, &mut metadata);
        if status == OpStatus::Ok as i32 {
            unsafe { op_record_metadata_free(&mut metadata) };
            true
        } else {
            false
        }
    }

    fn record_status(&self, id: [u8; 16]) -> i32 {
        let mut metadata = empty_record_metadata();
        let status = test_record_get(self.core, id, &mut metadata);
        if status == OpStatus::Ok as i32 {
            unsafe { op_record_metadata_free(&mut metadata) };
        }
        status
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        assert_eq!(test_core_destroy(self.core), OpStatus::Ok as i32);
    }
}

fn recipient_bytes(recipients: &[Uuid]) -> Vec<u8> {
    recipients
        .iter()
        .flat_map(|recipient| *recipient.as_bytes())
        .collect()
}

fn take_buffer(output: &mut OpBuffer) -> Vec<u8> {
    let bytes = if output.data.is_null() {
        Vec::new()
    } else {
        unsafe { slice::from_raw_parts(output.data, output.length) }.to_vec()
    };
    test_buffer_free(output);
    assert!(output.data.is_null());
    assert_eq!(output.length, 0);
    bytes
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
    recipient_id: *const u8,
    public: OpHybridPublicMaterial,
    secrets: OpHybridSecrets,
) -> i32 {
    let state = unsafe { state(context) };
    state.encapsulations += 1;
    state
        .encapsulated_recipients
        .push(Uuid::from_bytes(unsafe { read_bytes(recipient_id) }));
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
    recipient_id: *const u8,
    input: OpHybridInput,
    secrets: OpHybridSecrets,
) -> i32 {
    let state = unsafe { state(context) };
    state.decapsulations += 1;
    let recipient_id = Uuid::from_bytes(unsafe { read_bytes(recipient_id) });
    state.decapsulated_recipients.push(recipient_id);
    if state
        .decapsulation_recipient
        .is_some_and(|allowed| allowed != recipient_id)
        || state.fail_decapsulate
    {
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
    let writer_device_id = Uuid::from_bytes(unsafe { read_bytes(writer_device_id) });
    let signing_key = match writer_device_id {
        WRITER_ID => &state.signing_key,
        PEER_WRITER_ID => &state.peer_signing_key,
        THIRD_WRITER_ID => &state.third_signing_key,
        _ => {
            return OpStatus::UntrustedWriter as i32;
        }
    };
    if state.reject_writer {
        return OpStatus::UntrustedWriter as i32;
    }
    if unsafe {
        copy_output(
            public_key,
            public_key_length,
            signing_key.verifying_key().as_bytes(),
        )
    } {
        OpStatus::Ok as i32
    } else {
        OpStatus::InvalidArgument as i32
    }
}

unsafe extern "C" fn authorize(
    context: *mut c_void,
    project: *const u8,
    project_length: usize,
    name: *const u8,
    name_length: usize,
    now: u64,
) -> i32 {
    let state = unsafe { state(context) };
    let project = unsafe { slice::from_raw_parts(project, project_length) };
    let name = unsafe { slice::from_raw_parts(name, name_length) };
    state.authorization_calls.push((
        std::str::from_utf8(project).unwrap().to_owned(),
        std::str::from_utf8(name).unwrap().to_owned(),
    ));
    if state.authorization_status != OpStatus::Ok as i32 {
        return state.authorization_status;
    }
    assert_eq!(now, state.now);
    if state
        .denied_name
        .as_ref()
        .is_some_and(|denied| denied.as_bytes() == name)
    {
        OpStatus::RecordDenied as i32
    } else {
        OpStatus::Ok as i32
    }
}

unsafe extern "C" fn clock(context: *mut c_void, now: *mut u64) -> i32 {
    let state = unsafe { state(context) };
    if state.fail_clock {
        return OpStatus::CallbackFailed as i32;
    }
    unsafe { now.write(state.now) };
    OpStatus::Ok as i32
}

unsafe extern "C" fn sign(
    context: *mut c_void,
    writer_device_id: *const u8,
    message: *const u8,
    message_length: usize,
    signature: *mut u8,
    signature_length: usize,
) -> i32 {
    let state = unsafe { state(context) };
    state.signature_checks += 1;
    if state.fail_sign
        || unsafe { slice::from_raw_parts(writer_device_id, 16) } != state.device_id.as_bytes()
        || message_length != 32
        || signature_length != 64
    {
        return OpStatus::CallbackFailed as i32;
    }
    let signature_bytes = state
        .signing_key
        .sign(unsafe { slice::from_raw_parts(message, message_length) })
        .to_bytes();
    if unsafe { copy_output(signature, signature_length, &signature_bytes) } {
        OpStatus::Ok as i32
    } else {
        OpStatus::InvalidArgument as i32
    }
}

fn check_revision(state: &State, vault_id: Uuid, revision: u64) -> bool {
    state
        .revision
        .is_none_or(|(current_vault, current_revision)| {
            current_vault != vault_id || current_revision <= revision
        })
}

unsafe extern "C" fn preflight_revision(
    context: *mut c_void,
    vault_id: *const u8,
    _writer_device_id: *const u8,
    revision: u64,
) -> i32 {
    let state = unsafe { state(context) };
    state.revision_calls += 1;
    if state.fail_revision {
        return OpStatus::CallbackFailed as i32;
    }
    let vault_id = Uuid::from_bytes(unsafe { read_bytes(vault_id) });
    if check_revision(state, vault_id, revision) {
        OpStatus::Ok as i32
    } else {
        OpStatus::RevisionRollback as i32
    }
}

unsafe extern "C" fn commit_revision(
    context: *mut c_void,
    vault_id: *const u8,
    _writer_device_id: *const u8,
    revision: u64,
) -> i32 {
    let state = unsafe { state(context) };
    if state.fail_revision || state.fail_commit {
        return OpStatus::CallbackFailed as i32;
    }
    let vault_id = Uuid::from_bytes(unsafe { read_bytes(vault_id) });
    if !check_revision(state, vault_id, revision) {
        return OpStatus::RevisionRollback as i32;
    }
    state.revision = Some((vault_id, revision));
    state.revision_advances += 1;
    OpStatus::Ok as i32
}

fn check_merge_revision(
    state: &State,
    vault_id: Uuid,
    writer_device_id: Uuid,
    remote_revision: u64,
    merged_revision: u64,
) -> i32 {
    let writer_floor = state
        .writer_revisions
        .get(&(vault_id, writer_device_id))
        .copied()
        .unwrap_or(0);
    if remote_revision < writer_floor {
        return OpStatus::RevisionRollback as i32;
    }
    let local_floor = state
        .revision
        .filter(|(current_vault, _)| *current_vault == vault_id)
        .map(|(_, revision)| revision)
        .unwrap_or(0);
    if merged_revision <= remote_revision || merged_revision <= local_floor {
        return OpStatus::CallbackFailed as i32;
    }
    OpStatus::Ok as i32
}

unsafe extern "C" fn preflight_merge(
    context: *mut c_void,
    vault_id: *const u8,
    writer_device_id: *const u8,
    remote_revision: u64,
    merged_revision: u64,
) -> i32 {
    let state = unsafe { state(context) };
    state.merge_revision_calls += 1;
    if state.fail_revision {
        return OpStatus::CallbackFailed as i32;
    }
    check_merge_revision(
        state,
        Uuid::from_bytes(unsafe { read_bytes(vault_id) }),
        Uuid::from_bytes(unsafe { read_bytes(writer_device_id) }),
        remote_revision,
        merged_revision,
    )
}

unsafe extern "C" fn commit_merge(
    context: *mut c_void,
    vault_id: *const u8,
    writer_device_id: *const u8,
    remote_revision: u64,
    merged_revision: u64,
) -> i32 {
    let state = unsafe { state(context) };
    if state.fail_revision || state.fail_commit {
        return OpStatus::CallbackFailed as i32;
    }
    let vault_id = Uuid::from_bytes(unsafe { read_bytes(vault_id) });
    let writer_device_id = Uuid::from_bytes(unsafe { read_bytes(writer_device_id) });
    let status = check_merge_revision(
        state,
        vault_id,
        writer_device_id,
        remote_revision,
        merged_revision,
    );
    if status != OpStatus::Ok as i32 {
        return status;
    }
    state.revision = Some((vault_id, merged_revision));
    state
        .writer_revisions
        .insert((vault_id, writer_device_id), remote_revision);
    state.merge_revision_advances += 1;
    OpStatus::Ok as i32
}

unsafe fn read_bytes(pointer: *const u8) -> [u8; 16] {
    unsafe { slice::from_raw_parts(pointer, 16) }
        .try_into()
        .unwrap()
}

fn test_core_create(device_id: *const u8, callbacks: OpCallbacks, output: *mut *mut OpCore) -> i32 {
    unsafe { op_core_create(device_id, callbacks, output) }
}

fn test_core_destroy(core: *mut OpCore) -> i32 {
    unsafe { op_core_destroy(core) }
}

fn test_core_create_vault(core: *mut OpCore, vault_id: *const u8) -> i32 {
    unsafe { op_core_create_vault(core, vault_id) }
}

fn test_core_seal(core: *mut OpCore, recipient_id: *const u8, output: *mut OpBuffer) -> i32 {
    unsafe { op_core_seal(core, recipient_id, output) }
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

fn test_record_create(
    core: *mut OpCore,
    project: &str,
    name: &str,
    kind: u32,
    value: &str,
    output: *mut OpRecordMutation,
) -> i32 {
    unsafe {
        op_core_record_create(
            core,
            project.as_ptr(),
            project.len(),
            name.as_ptr(),
            name.len(),
            kind,
            value.as_ptr(),
            value.len(),
            ptr::null(),
            output,
        )
    }
}

fn record_input(url: Option<&str>, username: Option<&str>, notes: Option<&str>) -> OpRecordInput {
    OpRecordInput {
        url: url.map_or(ptr::null(), str::as_ptr),
        url_length: url.map_or(0, str::len),
        username: username.map_or(ptr::null(), str::as_ptr),
        username_length: username.map_or(0, str::len),
        notes: notes.map_or(ptr::null(), str::as_ptr),
        notes_length: notes.map_or(0, str::len),
    }
}

fn test_record_create_with_input(
    core: *mut OpCore,
    name: &str,
    kind: u32,
    value: &str,
    input: &OpRecordInput,
    output: *mut OpRecordMutation,
) -> i32 {
    unsafe {
        op_core_record_create(
            core,
            b"acme".as_ptr(),
            4,
            name.as_ptr(),
            name.len(),
            kind,
            value.as_ptr(),
            value.len(),
            input,
            output,
        )
    }
}

fn test_record_update_with_input(
    core: *mut OpCore,
    id: [u8; 16],
    base_revision: u64,
    value: &str,
    input: &OpRecordInput,
    output: *mut OpRecordMutation,
) -> i32 {
    unsafe {
        op_core_record_update(
            core,
            id.as_ptr(),
            base_revision,
            value.as_ptr(),
            value.len(),
            input,
            output,
        )
    }
}

fn test_record_update(
    core: *mut OpCore,
    id: [u8; 16],
    base_revision: u64,
    value: &str,
    output: *mut OpRecordMutation,
) -> i32 {
    unsafe {
        op_core_record_update(
            core,
            id.as_ptr(),
            base_revision,
            value.as_ptr(),
            value.len(),
            ptr::null(),
            output,
        )
    }
}

fn test_record_delete(
    core: *mut OpCore,
    id: [u8; 16],
    base_revision: u64,
    output: *mut OpRecordMutation,
) -> i32 {
    unsafe { op_core_record_delete(core, id.as_ptr(), base_revision, output) }
}

fn test_record_get(core: *mut OpCore, id: [u8; 16], output: *mut OpRecordMetadata) -> i32 {
    unsafe { op_core_record_get(core, id.as_ptr(), output) }
}

fn test_record_list(core: *mut OpCore, project: &str, output: *mut OpRecordList) -> i32 {
    unsafe { op_core_record_list(core, project.as_ptr(), project.len(), output) }
}

fn empty_record_metadata() -> OpRecordMetadata {
    OpRecordMetadata {
        id: [0; 16],
        project: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        name: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        kind: 0,
        url: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        username: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        modified: 0,
        revision: 0,
    }
}

fn buffer_text(buffer: &OpBuffer) -> &str {
    if buffer.length == 0 {
        return "";
    }
    std::str::from_utf8(unsafe { slice::from_raw_parts(buffer.data, buffer.length) }).unwrap()
}

fn test_buffer_free(buffer: *mut OpBuffer) {
    unsafe { op_buffer_free(buffer) }
}

fn test_configure_agent_audit(fixture: &Fixture, path: &std::path::Path) -> i32 {
    let path = path.as_os_str().as_encoded_bytes();
    unsafe { op_core_configure_agent_audit(fixture.core, path.as_ptr(), path.len()) }
}

fn test_register_github(fixture: &Fixture, project: &str, record: &str) -> i32 {
    unsafe {
        op_core_register_github(
            fixture.core,
            project.as_ptr(),
            project.len(),
            record.as_ptr(),
            record.len(),
        )
    }
}

fn test_register_rest(fixture: &Fixture, alias: &str, origin: &str, project: &str) -> i32 {
    unsafe {
        op_core_register_rest(
            fixture.core,
            alias.as_ptr(),
            alias.len(),
            origin.as_ptr(),
            origin.len(),
            project.as_ptr(),
            project.len(),
        )
    }
}

fn encoded_query(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(char::from(byte));
        } else {
            output.push('%');
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    output
}

fn test_request_parts(
    operation: &str,
    arguments: &[(&str, &str)],
) -> (String, Vec<(String, String)>) {
    let arguments = arguments
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect::<BTreeMap<_, _>>();
    if matches!(operation, "rows.list" | "rows.eq") {
        let table = arguments.get("table").map_or("missing", String::as_str);
        let mut query = Vec::new();
        if operation == "rows.eq" {
            let column = arguments.get("column").map_or("missing", String::as_str);
            let value = arguments.get("value").map_or("", String::as_str);
            query.push(format!("{column}=eq.{}", encoded_query(value)));
        }
        for key in ["select", "limit", "offset", "order"] {
            if let Some(value) = arguments.get(key) {
                query.push(format!("{key}={}", encoded_query(value)));
            }
        }
        for (key, value) in &arguments {
            if !matches!(
                key.as_str(),
                "table" | "column" | "value" | "select" | "limit" | "offset" | "order"
            ) {
                query.push(format!("{key}={}", encoded_query(value)));
            }
        }
        let path = format!("/rest/v1/{table}");
        let path = if query.is_empty() {
            path
        } else {
            format!("{path}?{}", query.join("&"))
        };
        return (
            path,
            vec![
                ("apikey".to_owned(), "${SUPABASE_KEY}".to_owned()),
                (
                    "authorization".to_owned(),
                    "Bearer ${SUPABASE_KEY}".to_owned(),
                ),
            ],
        );
    }
    let owner = arguments.get("owner").map_or("missing", String::as_str);
    let repo = arguments.get("repo").map_or("missing", String::as_str);
    let resource = if operation.starts_with("pulls.") {
        "pulls"
    } else {
        "issues"
    };
    let mut path = format!("/repos/{owner}/{repo}/{resource}");
    if matches!(
        operation,
        "issues.detail" | "issues.comments" | "pulls.detail" | "pulls.comments"
    ) {
        path.push('/');
        path.push_str(arguments.get("number").map_or("missing", String::as_str));
    }
    if operation.ends_with(".comments") {
        path.push_str("/comments");
    }
    if !matches!(
        operation,
        "issues.list"
            | "issues.detail"
            | "issues.comments"
            | "pulls.list"
            | "pulls.detail"
            | "pulls.comments"
    ) {
        path = "/unknown".to_owned();
    }
    let mut query = Vec::new();
    for (key, value) in &arguments {
        if !matches!(key.as_str(), "owner" | "repo" | "number") {
            query.push(format!("{key}={}", encoded_query(value)));
        }
    }
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }
    (
        path,
        vec![
            (
                "accept".to_owned(),
                "application/vnd.github+json".to_owned(),
            ),
            ("authorization".to_owned(), "Bearer ${TOKEN}".to_owned()),
            ("user-agent".to_owned(), "openpass-agent".to_owned()),
            ("x-github-api-version".to_owned(), "2022-11-28".to_owned()),
        ],
    )
}

fn test_agent_execute(
    fixture: &Fixture,
    service: &str,
    operation: &str,
    arguments: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (i32, u16, String) {
    let duplicate_arguments = arguments
        .iter()
        .map(|(name, _)| *name)
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != arguments.len();
    let (path, request_headers) = test_request_parts(operation, arguments);
    let mut headers = request_headers
        .iter()
        .map(|(name, value)| OpAgentHeader {
            name: name.as_ptr(),
            name_length: name.len(),
            value: value.as_ptr(),
            value_length: value.len(),
        })
        .collect::<Vec<_>>();
    if duplicate_arguments {
        headers.push(headers[0]);
    }
    if service == "github" && operation == "issues.list" && arguments.is_empty() {
        headers.clear();
    }
    let mut output = OpAgentResponse {
        status: 0,
        body: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        missing_project: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        missing_record: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        missing_kind: u32::MAX,
    };
    let status = unsafe {
        op_core_agent_execute(
            fixture.core,
            service.as_ptr(),
            service.len(),
            b"GET".as_ptr(),
            3,
            path.as_ptr(),
            path.len(),
            headers.as_ptr(),
            headers.len(),
            body.map_or(ptr::null(), |body| body.as_ptr()),
            body.map_or(0, |body| body.len()),
            &mut output,
        )
    };
    let response_status = output.status;
    let text = buffer_text(&output.body).to_owned();
    unsafe { op_agent_response_free(&mut output) };
    assert_eq!(output.status, 0);
    assert!(output.body.data.is_null());
    (status, response_status, text)
}

#[cfg(feature = "ffi-test-fixtures")]
#[allow(clippy::too_many_arguments)]
fn test_agent_injected(
    fixture: &Fixture,
    service: &str,
    operation: &str,
    arguments: &[(&str, &str)],
    body: Option<&[u8]>,
    digest: &[u8; 32],
    project: &str,
    record: &str,
    secret: &[u8],
) -> (i32, u16, String) {
    let (path, request_headers) = test_request_parts(operation, arguments);
    let headers = request_headers
        .iter()
        .map(|(name, value)| OpAgentHeader {
            name: name.as_ptr(),
            name_length: name.len(),
            value: value.as_ptr(),
            value_length: value.len(),
        })
        .collect::<Vec<_>>();
    let mut output = OpAgentResponse {
        status: 0,
        body: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        missing_project: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        missing_record: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        missing_kind: u32::MAX,
    };
    let status = unsafe {
        op_core_agent_injected_use_once(
            fixture.core,
            service.as_ptr(),
            service.len(),
            b"GET".as_ptr(),
            3,
            path.as_ptr(),
            path.len(),
            headers.as_ptr(),
            headers.len(),
            body.map_or(ptr::null(), |body| body.as_ptr()),
            body.map_or(0, |body| body.len()),
            digest.as_ptr(),
            project.as_ptr(),
            project.len(),
            record.as_ptr(),
            record.len(),
            secret.as_ptr(),
            secret.len(),
            &mut output,
        )
    };
    let response_status = output.status;
    let text = buffer_text(&output.body).to_owned();
    unsafe { op_agent_response_free(&mut output) };
    assert_eq!(output.status, 0);
    assert!(output.body.data.is_null());
    (status, response_status, text)
}

#[cfg(feature = "ffi-test-fixtures")]
struct PlanSnapshot {
    origin: String,
    target: String,
    method: String,
    records: Vec<(String, String)>,
    headers_digest: [u8; 32],
    body_digest: [u8; 32],
    request_digest: [u8; 32],
}

#[cfg(feature = "ffi-test-fixtures")]
fn test_agent_plan(
    fixture: &Fixture,
    service: &str,
    operation: &str,
    arguments: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (i32, Option<PlanSnapshot>) {
    let (path, request_headers) = test_request_parts(operation, arguments);
    let headers = request_headers
        .iter()
        .map(|(name, value)| OpAgentHeader {
            name: name.as_ptr(),
            name_length: name.len(),
            value: value.as_ptr(),
            value_length: value.len(),
        })
        .collect::<Vec<_>>();
    let mut output: OpAgentRequestPlan = unsafe { std::mem::zeroed() };
    let status = unsafe {
        op_core_agent_plan(
            fixture.core,
            service.as_ptr(),
            service.len(),
            b"GET".as_ptr(),
            3,
            path.as_ptr(),
            path.len(),
            headers.as_ptr(),
            headers.len(),
            body.map_or(ptr::null(), |body| body.as_ptr()),
            body.map_or(0, |body| body.len()),
            &mut output,
        )
    };
    let snapshot = (status == OpStatus::Ok as i32).then(|| PlanSnapshot {
        origin: buffer_text(&output.origin).to_owned(),
        target: buffer_text(&output.target).to_owned(),
        method: buffer_text(&output.method).to_owned(),
        records: unsafe { slice::from_raw_parts(output.records, output.record_count) }
            .iter()
            .map(|record| {
                (
                    buffer_text(&record.project).to_owned(),
                    buffer_text(&record.record).to_owned(),
                )
            })
            .collect(),
        headers_digest: output.headers_digest,
        body_digest: output.body_digest,
        request_digest: output.request_digest,
    });
    unsafe { op_agent_request_plan_free(&mut output) };
    assert!(output.records.is_null());
    assert_eq!(output.record_count, 0);
    (status, snapshot)
}

#[cfg(feature = "ffi-test-fixtures")]
#[test]
fn agent_plan_has_no_record_audit_or_transport_side_effects() {
    use openpass_core::audit::PersistentAuditLog;

    let directory = std::env::temp_dir().join(format!("openpass-plan-audit-{}", Uuid::new_v4()));
    let path = directory.join("agent.cbor");
    let mut fixture = Fixture::new();
    assert_eq!(
        test_configure_agent_audit(&fixture, &path),
        OpStatus::Ok as i32
    );
    assert_eq!(
        test_register_rest(
            &fixture,
            "analytics",
            "https://abcdefghijklmnopqrst.supabase.co",
            "acme"
        ),
        OpStatus::Ok as i32
    );
    fixture.state.authorization_calls.clear();
    let transport_calls = op_core_test_agent_transport_count();
    let (status, plan) = test_agent_plan(&fixture, "analytics", "rows.list", &[], None);
    assert_eq!(status, OpStatus::Ok as i32);
    let plan = plan.unwrap();
    assert_eq!(plan.origin, "https://abcdefghijklmnopqrst.supabase.co");
    assert_eq!(plan.target, "/rest/v1/missing?limit=100");
    assert_eq!(plan.method, "GET");
    assert_eq!(
        plan.records,
        vec![
            ("acme".to_owned(), "SUPABASE_KEY".to_owned()),
            ("acme".to_owned(), "SUPABASE_URL".to_owned())
        ]
    );
    assert_ne!(plan.request_digest, [0; 32]);
    assert_ne!(plan.headers_digest, [0; 32]);
    assert_ne!(plan.body_digest, [0; 32]);
    for (service, operation, body, expected) in [
        ("analytics", "unknown", None, OpStatus::AgentDenied),
        ("missing", "rows.list", None, OpStatus::AgentDenied),
        (
            "analytics",
            "rows.list",
            Some(b"private-body".as_slice()),
            OpStatus::InvalidArgument,
        ),
    ] {
        let (status, plan) = test_agent_plan(&fixture, service, operation, &[], body);
        assert_eq!(status, expected as i32);
        assert!(plan.is_none());
    }
    assert!(fixture.state.authorization_calls.is_empty());
    assert_eq!(op_core_test_agent_transport_count(), transport_calls);
    assert_eq!(PersistentAuditLog::open(&path).unwrap().events().len(), 0);
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(feature = "ffi-test-fixtures")]
#[test]
fn injected_ffi_validates_plan_and_binding_then_transports_once_without_storage() {
    let mut fixture = Fixture::new();
    assert_eq!(
        test_register_github(&fixture, "acme", "TOKEN"),
        OpStatus::Ok as i32
    );
    let revision_calls = fixture.state.revision_calls;
    let transport_calls = op_core_test_agent_transport_count();
    let (status, plan) = test_agent_plan(
        &fixture,
        "github",
        "issues.list",
        &[("owner", "acme"), ("repo", "vault")],
        None,
    );
    assert_eq!(status, OpStatus::Ok as i32);
    let digest = plan.unwrap().request_digest;
    let canary = b"OPENPASS-FFI-EPHEMERAL-CANARY-260d";
    fixture.state.authorization_calls.clear();
    let (status, http_status, body) = test_agent_injected(
        &fixture,
        "github",
        "issues.list",
        &[("owner", "acme"), ("repo", "vault")],
        None,
        &digest,
        "acme",
        "TOKEN",
        canary,
    );
    assert_eq!(status, OpStatus::Ok as i32);
    assert_eq!(http_status, 200);
    assert!(body.contains("[REDACTED]"));
    assert!(!body.contains(std::str::from_utf8(canary).unwrap()));
    assert_eq!(op_core_test_agent_transport_count(), transport_calls + 1);
    assert_eq!(fixture.state.authorization_calls.len(), 1);
    assert_eq!(fixture.state.authorization_calls[0].0, "acme");
    assert_eq!(fixture.state.authorization_calls[0].1, "TOKEN");
    assert_eq!(fixture.state.revision_calls, revision_calls);

    for (service, operation, candidate, project, record, secret) in [
        (
            "github",
            "issues.list",
            &digest,
            "other",
            "TOKEN",
            canary.as_slice(),
        ),
        (
            "github",
            "issues.list",
            &digest,
            "acme",
            "OTHER",
            canary.as_slice(),
        ),
        (
            "github",
            "issues.detail",
            &digest,
            "acme",
            "TOKEN",
            canary.as_slice(),
        ),
        (
            "missing",
            "issues.list",
            &digest,
            "acme",
            "TOKEN",
            canary.as_slice(),
        ),
        (
            "github",
            "issues.list",
            &digest,
            "acme",
            "TOKEN",
            &[0xc3, 0x28][..],
        ),
        (
            "github",
            "issues.list",
            &[0; 32],
            "acme",
            "TOKEN",
            canary.as_slice(),
        ),
    ] {
        fixture.state.authorization_calls.clear();
        let (status, _, _) = test_agent_injected(
            &fixture,
            service,
            operation,
            &[("owner", "acme"), ("repo", "vault")],
            None,
            candidate,
            project,
            record,
            secret,
        );
        assert_eq!(status, OpStatus::AgentDenied as i32);
        assert!(fixture.state.authorization_calls.is_empty());
    }
    assert_eq!(op_core_test_agent_transport_count(), transport_calls + 1);
    assert_eq!(fixture.state.revision_calls, revision_calls);
}

#[test]
fn persistent_agent_audit_is_shared_reloaded_and_redacted() {
    use openpass_core::audit::PersistentAuditLog;

    let directory = std::env::temp_dir().join(format!("openpass-ffi-audit-{}", Uuid::new_v4()));
    let path = directory.join("owner").join("agent.cbor");
    let canary = "OPENPASS-AUDIT-CANARY-9f42ad11";
    let first = Fixture::new();
    assert_eq!(
        test_configure_agent_audit(&first, &path),
        OpStatus::Ok as i32
    );
    assert_eq!(
        test_configure_agent_audit(&first, &path),
        OpStatus::InvalidState as i32
    );
    first.create_record("TOKEN", canary);
    assert_eq!(
        test_register_github(&first, "acme", "TOKEN"),
        OpStatus::Ok as i32
    );
    assert_eq!(
        test_agent_execute(&first, &format!("../../{canary}"), "issues.list", &[], None,).0,
        OpStatus::AgentDenied as i32
    );
    assert_eq!(
        test_agent_execute(&first, "github", canary, &[], None).0,
        OpStatus::AgentDenied as i32
    );
    drop(first);

    let reopened = PersistentAuditLog::open(&path).unwrap();
    assert_eq!(reopened.events().len(), 2);
    assert_eq!(reopened.events()[0].seq(), 0);
    assert_eq!(reopened.events()[1].seq(), 1);
    assert!(
        reopened.events()[0]
            .detail()
            .starts_with("service=INVALID ")
    );
    assert!(reopened.events()[1].detail().contains("operation=UNKNOWN"));
    assert!(!reopened.events()[0].detail().contains(canary));
    reopened.log().verify().unwrap();
    drop(reopened);

    let second = Fixture::new();
    assert_eq!(
        test_configure_agent_audit(&second, &path),
        OpStatus::Ok as i32
    );
    second.create_record("TOKEN", canary);
    assert_eq!(
        test_register_github(&second, "acme", "TOKEN"),
        OpStatus::Ok as i32
    );
    assert_eq!(
        test_agent_execute(&second, "missing", "issues.list", &[], None).0,
        OpStatus::AgentDenied as i32
    );
    drop(second);

    let reopened = PersistentAuditLog::open(&path).unwrap();
    assert_eq!(reopened.events().len(), 3);
    assert_eq!(reopened.events()[2].seq(), 2);
    assert_eq!(
        reopened.events()[2].prev_hash(),
        reopened.events()[1].hash()
    );
    reopened.log().verify().unwrap();
    assert!(
        !std::fs::read(&path)
            .unwrap()
            .windows(canary.len())
            .any(|bytes| bytes == canary.as_bytes())
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            directory
                .join("owner")
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    drop(reopened);

    let third = Fixture::new();
    assert_eq!(
        test_agent_execute(&third, "unknown", "issues.list", &[], None).0,
        OpStatus::AgentDenied as i32
    );
    assert_eq!(
        test_configure_agent_audit(&third, &directory.join("other.cbor")),
        OpStatus::InvalidState as i32
    );
    drop(third);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn agent_registration_and_invalid_requests_return_no_response() {
    let fixture = Fixture::new();
    fixture.create_record("TOKEN", "value");
    assert_eq!(
        test_register_github(&fixture, "", "TOKEN"),
        OpStatus::InvalidArgument as i32
    );
    assert_eq!(
        test_register_github(&fixture, "acme", "TOKEN"),
        OpStatus::Ok as i32
    );
    assert_eq!(
        test_register_github(&fixture, "acme", "TOKEN"),
        OpStatus::InvalidState as i32
    );
    for (service, operation, arguments, body, expected) in [
        (
            "unknown",
            "issues.list",
            vec![],
            None,
            OpStatus::AgentDenied,
        ),
        ("github", "unknown", vec![], None, OpStatus::AgentDenied),
        (
            "github",
            "issues.list",
            vec![],
            None,
            OpStatus::InvalidArgument,
        ),
        (
            "github",
            "issues.list",
            vec![("owner", "acme"), ("owner", "other"), ("repo", "vault")],
            None,
            OpStatus::InvalidArgument,
        ),
        (
            "github",
            "issues.list",
            vec![("owner", "acme"), ("repo", "vault")],
            Some(&b"forbidden"[..]),
            OpStatus::InvalidArgument,
        ),
    ] {
        let (status, http_status, body_text) =
            test_agent_execute(&fixture, service, operation, &arguments, body);
        assert_eq!(status, expected as i32);
        assert_eq!(http_status, 0);
        assert!(body_text.is_empty());
    }
}

#[test]
fn rest_registration_validates_origin_and_duplicate_aliases() {
    let fixture = Fixture::new();
    for origin in [
        "https://projectref.test/",
        "http://projectref.test",
        "https://user@projectref.test",
        "https://127.0.0.1",
        "https://PROJECTREF.test",
    ] {
        assert_eq!(
            test_register_rest(&fixture, "analytics", origin, "acme"),
            OpStatus::InvalidArgument as i32
        );
    }
    assert_eq!(
        test_register_rest(&fixture, "analytics", &"https://a".repeat(100), "acme"),
        OpStatus::LimitExceeded as i32
    );
    assert_eq!(
        test_register_rest(
            &fixture,
            "analytics",
            "https://abcdefghijklmnopqrst.supabase.co",
            ""
        ),
        OpStatus::InvalidArgument as i32
    );
    assert_eq!(
        test_register_rest(
            &fixture,
            "analytics",
            "https://abcdefghijklmnopqrst.supabase.co",
            "acme"
        ),
        OpStatus::Ok as i32
    );
    assert_eq!(
        test_register_rest(
            &fixture,
            "analytics",
            "https://otherprojectref000.supabase.co",
            "acme"
        ),
        OpStatus::InvalidState as i32
    );
}

#[cfg(feature = "ffi-test-fixtures")]
#[test]
fn rest_c_abi_substitutes_placeholders_and_stops_before_transport() {
    let mut fixture = Fixture::new();
    let key = "OPENPASS-SUPABASE-FFI-CANARY-9f42ad11";
    fixture.create_record("SUPABASE_URL", "https://abcdefghijklmnopqrst.supabase.co");
    fixture.create_record("SUPABASE_KEY", key);
    assert_eq!(
        test_register_rest(
            &fixture,
            "analytics",
            "https://abcdefghijklmnopqrst.supabase.co",
            "acme"
        ),
        OpStatus::Ok as i32
    );
    fixture.state.authorization_calls.clear();
    let before = op_core_test_agent_transport_count();
    let (status, http_status, body) = test_agent_execute(
        &fixture,
        "analytics",
        "rows.eq",
        &[
            ("table", "people"),
            ("column", "name"),
            ("value", "a,b&role=eq.admin"),
            ("limit", "20"),
        ],
        None,
    );
    assert_eq!(status, OpStatus::Ok as i32);
    assert_eq!(http_status, 200);
    assert_eq!(op_core_test_agent_transport_count(), before + 1);
    assert!(body.contains(
        "GET https://abcdefghijklmnopqrst.supabase.co/rest/v1/people?name=eq.a%2Cb%26role%3Deq.admin&limit=20"
    ));
    assert!(body.contains("apikey: [REDACTED]"));
    assert!(body.contains("authorization: [REDACTED]"));
    assert!(!body.contains(key));
    assert_eq!(
        fixture.state.authorization_calls,
        vec![
            ("acme".to_owned(), "SUPABASE_URL".to_owned()),
            ("acme".to_owned(), "SUPABASE_KEY".to_owned()),
        ]
    );

    for (operation, arguments, request_body, expected) in [
        (
            "rows.delete",
            vec![("table", "people")],
            None,
            OpStatus::AgentDenied,
        ),
        (
            "rows.list",
            vec![("table", "people"), ("or", "(id.eq.1)")],
            None,
            OpStatus::InvalidArgument,
        ),
        (
            "rows.list",
            vec![("table", "public.people")],
            None,
            OpStatus::AgentDenied,
        ),
        (
            "rows.list",
            vec![("table", "people")],
            Some(&b"forbidden"[..]),
            OpStatus::InvalidArgument,
        ),
    ] {
        let before = op_core_test_agent_transport_count();
        fixture.state.authorization_calls.clear();
        let (status, http_status, body) =
            test_agent_execute(&fixture, "analytics", operation, &arguments, request_body);
        assert_eq!(status, expected as i32);
        assert_eq!(http_status, 0);
        assert!(body.is_empty());
        assert_eq!(op_core_test_agent_transport_count(), before);
        assert!(fixture.state.authorization_calls.is_empty());
    }

    fixture.state.denied_name = Some("SUPABASE_KEY".to_owned());
    let before = op_core_test_agent_transport_count();
    let (status, http_status, body) = test_agent_execute(
        &fixture,
        "analytics",
        "rows.list",
        &[("table", "people")],
        None,
    );
    assert_eq!(status, OpStatus::AgentDenied as i32);
    assert_eq!(http_status, 0);
    assert!(body.is_empty());
    assert_eq!(op_core_test_agent_transport_count(), before);
}

#[cfg(feature = "ffi-test-fixtures")]
#[test]
fn agent_c_abi_uses_gateway_scrubbing_and_rejects_before_transport() {
    let mut fixture = Fixture::new();
    let canary = "OPENPASS-AGENT-FFI-CANARY-9f42ad11";
    fixture.create_record("TOKEN", canary);
    assert_eq!(
        test_register_github(&fixture, "acme", "TOKEN"),
        OpStatus::Ok as i32
    );
    let initial_calls = op_core_test_agent_transport_count();
    let (status, http_status, body) = test_agent_execute(
        &fixture,
        "github",
        "issues.list",
        &[("owner", "acme"), ("repo", "vault"), ("state", "open")],
        None,
    );
    assert_eq!(status, OpStatus::Ok as i32);
    assert_eq!(http_status, 200);
    assert_eq!(op_core_test_agent_transport_count(), initial_calls + 1);
    assert!(body.contains("GET https://api.github.com/repos/acme/vault/issues?state=open"));
    assert!(body.contains("accept: application/vnd.github+json"));
    assert!(!body.contains(canary));

    for (index, (state_authorization, service, operation, arguments, body)) in [
        (OpStatus::Ok, "unknown", "issues.list", vec![], None),
        (OpStatus::Ok, "github", "unknown", vec![], None),
        (
            OpStatus::RecordDenied,
            "github",
            "issues.list",
            vec![("owner", "acme"), ("repo", "vault")],
            None,
        ),
        (
            OpStatus::GrantExpired,
            "github",
            "issues.list",
            vec![("owner", "acme"), ("repo", "vault")],
            None,
        ),
        (
            OpStatus::Ok,
            "github",
            "issues.list",
            vec![("owner", "acme"), ("repo", "vault"), ("url", canary)],
            None,
        ),
        (
            OpStatus::Ok,
            "github",
            "issues.list",
            vec![("owner", "acme"), ("repo", "vault")],
            Some(&b"forbidden"[..]),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        fixture.state.authorization_status = state_authorization as i32;
        let before = op_core_test_agent_transport_count();
        let (_, response_status, response_body) =
            test_agent_execute(&fixture, service, operation, &arguments, body);
        assert_eq!(response_status, 0, "case {index}");
        assert!(response_body.is_empty(), "case {index}");
        assert_eq!(op_core_test_agent_transport_count(), before, "case {index}");
    }
    fixture.state.authorization_status = OpStatus::Ok as i32;
    assert!(fixture.has_record(fixture.create_record("OTHER", "other").id));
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
fn record_crud_authorization_and_metadata_redaction() {
    let mut fixture = Fixture::new();
    let canary = "OPENPASS-CANARY-9f42ad11";
    let created = fixture.create_record("TOKEN", canary);
    assert_eq!(created.revision, 1);
    assert!(fixture.has_record(created.id));

    let mut metadata = OpRecordMetadata {
        id: [0; 16],
        project: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        name: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        kind: 0,
        url: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        username: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        modified: 0,
        revision: 0,
    };
    assert_eq!(
        test_record_get(fixture.core, created.id, &mut metadata),
        OpStatus::Ok as i32
    );
    assert_eq!(metadata.id, created.id);
    assert_eq!(buffer_text(&metadata.project), "acme");
    assert_eq!(buffer_text(&metadata.name), "TOKEN");
    assert_eq!(metadata.kind, 1);
    assert!(metadata.url.data.is_null());
    assert!(metadata.username.data.is_null());
    assert_eq!(metadata.modified, 100);
    assert_eq!(metadata.revision, 1);
    for buffer in [
        &metadata.project,
        &metadata.name,
        &metadata.url,
        &metadata.username,
    ] {
        assert!(!buffer_text(buffer).contains(canary));
    }
    unsafe { op_record_metadata_free(&mut metadata) };
    assert_eq!(metadata.id, [0; 16]);
    assert_eq!(metadata.revision, 0);
    assert!(metadata.project.data.is_null());

    let mut list = OpRecordList {
        items: ptr::null_mut(),
        length: 0,
    };
    assert_eq!(
        test_record_list(fixture.core, "acme", &mut list),
        OpStatus::Ok as i32
    );
    assert_eq!(list.length, 1);
    let listed = unsafe { &*list.items };
    assert_eq!(listed.id, created.id);
    assert!(!buffer_text(&listed.project).contains(canary));
    assert!(!buffer_text(&listed.name).contains(canary));
    unsafe { op_record_list_free(&mut list) };
    assert!(list.items.is_null());
    assert_eq!(list.length, 0);

    let mut denied_metadata = OpRecordMetadata {
        id: [0; 16],
        project: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        name: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        kind: 0,
        url: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        username: OpBuffer {
            data: ptr::null_mut(),
            length: 0,
        },
        modified: 0,
        revision: 0,
    };
    fixture.state.denied_name = Some("TOKEN".to_owned());
    assert_eq!(
        test_record_get(fixture.core, created.id, &mut denied_metadata),
        OpStatus::RecordDenied as i32
    );
    assert_eq!(denied_metadata.id, [0; 16]);
    assert!(denied_metadata.project.data.is_null());
    assert_eq!(
        test_record_list(fixture.core, "acme", &mut list),
        OpStatus::Ok as i32
    );
    assert!(list.items.is_null());
    assert_eq!(list.length, 0);
    assert_eq!(
        unsafe { op_core_palette_metadata(fixture.core, &mut list) },
        OpStatus::Ok as i32
    );
    assert_eq!(list.length, 1);
    assert_eq!(unsafe { &*list.items }.id, created.id);
    unsafe { op_record_list_free(&mut list) };
    fixture.state.denied_name = None;

    for status in [
        OpStatus::GrantExpired,
        OpStatus::ProjectDenied,
        OpStatus::RecordDenied,
    ] {
        fixture.state.authorization_status = status as i32;
        assert_eq!(fixture.record_status(created.id), status as i32);
    }
    fixture.state.authorization_status = OpStatus::InternalError as i32;
    assert_eq!(
        test_record_list(fixture.core, "acme", &mut list),
        OpStatus::CallbackFailed as i32
    );
    assert!(list.items.is_null());
    assert_eq!(list.length, 0);
    fixture.state.authorization_status = OpStatus::Ok as i32;

    let mut updated = OpRecordMutation {
        id: [0; 16],
        revision: 0,
    };
    assert_eq!(
        test_record_update(fixture.core, created.id, 1, "replacement", &mut updated),
        OpStatus::Ok as i32
    );
    assert_eq!(updated.id, created.id);
    assert_eq!(updated.revision, 2);
    assert!(fixture.has_record(created.id));

    let mut deleted = OpRecordMutation {
        id: [0; 16],
        revision: 0,
    };
    assert_eq!(
        test_record_delete(fixture.core, created.id, 2, &mut deleted),
        OpStatus::Ok as i32
    );
    assert_eq!(deleted.revision, 3);
    assert_eq!(
        fixture.record_status(created.id),
        OpStatus::RecordNotFound as i32
    );
}

#[test]
fn login_metadata_create_update_preserve_clear_and_validate() {
    let fixture = Fixture::new();
    let mut created = OpRecordMutation {
        id: [0; 16],
        revision: 0,
    };
    let input = record_input(
        Some("https://Example.COM:443/login"),
        Some("first@example.com"),
        Some("first notes"),
    );
    assert_eq!(
        test_record_create_with_input(
            fixture.core,
            "LOGIN",
            2,
            "first secret",
            &input,
            &mut created,
        ),
        OpStatus::Ok as i32
    );
    assert_eq!(created.revision, 1);
    let record_id = created.id;

    let mut metadata = empty_record_metadata();
    assert_eq!(test_record_get(fixture.core, created.id, &mut metadata), 0);
    assert_eq!(buffer_text(&metadata.url), "https://Example.COM:443/login");
    assert_eq!(buffer_text(&metadata.username), "first@example.com");
    unsafe { op_record_metadata_free(&mut metadata) };

    let invalid = record_input(Some("http://other.example/login"), None, None);
    assert_eq!(
        test_record_update_with_input(
            fixture.core,
            created.id,
            1,
            "invalid replacement",
            &invalid,
            &mut created,
        ),
        OpStatus::InvalidArgument as i32
    );
    assert_eq!(created.id, [0; 16]);
    assert_eq!(created.revision, 0);
    created.id = record_id;
    assert!(fixture.has_record(created.id));

    assert_eq!(
        test_record_get(fixture.core, created.id, &mut metadata),
        OpStatus::Ok as i32
    );
    assert_eq!(buffer_text(&metadata.url), "https://Example.COM:443/login");
    assert_eq!(buffer_text(&metadata.username), "first@example.com");
    unsafe { op_record_metadata_free(&mut metadata) };

    let replacement = record_input(
        Some("https://other.example:444/login"),
        Some("second@example.com"),
        Some("second notes"),
    );
    assert_eq!(
        test_record_update_with_input(
            fixture.core,
            created.id,
            1,
            "second secret",
            &replacement,
            &mut created,
        ),
        OpStatus::Ok as i32
    );
    assert_eq!(created.revision, 2);
    assert!(fixture.has_record(created.id));

    assert_eq!(
        test_record_update(fixture.core, created.id, 2, "third secret", &mut created),
        OpStatus::Ok as i32
    );
    assert_eq!(created.revision, 3);
    assert_eq!(test_record_get(fixture.core, created.id, &mut metadata), 0);
    assert_eq!(
        buffer_text(&metadata.url),
        "https://other.example:444/login"
    );
    assert_eq!(buffer_text(&metadata.username), "second@example.com");
    unsafe { op_record_metadata_free(&mut metadata) };

    let cleared = record_input(None, None, None);
    assert_eq!(
        test_record_update_with_input(
            fixture.core,
            created.id,
            3,
            "fourth secret",
            &cleared,
            &mut created,
        ),
        OpStatus::Ok as i32
    );
    assert_eq!(created.revision, 4);
    assert_eq!(test_record_get(fixture.core, created.id, &mut metadata), 0);
    assert!(metadata.url.data.is_null());
    assert!(metadata.username.data.is_null());
    unsafe { op_record_metadata_free(&mut metadata) };

    let empty_username = record_input(None, Some(""), None);
    assert_eq!(
        test_record_update_with_input(
            fixture.core,
            created.id,
            4,
            "fifth secret",
            &empty_username,
            &mut created,
        ),
        OpStatus::Ok as i32
    );
    assert_eq!(test_record_get(fixture.core, created.id, &mut metadata), 0);
    assert!(!metadata.username.data.is_null());
    assert_eq!(metadata.username.length, 0);
    unsafe { op_record_metadata_free(&mut metadata) };

    let oversized_username = "u".repeat(1_025);
    let oversized = record_input(Some("https://example.com"), Some(&oversized_username), None);
    let mut rejected = OpRecordMutation {
        id: [0; 16],
        revision: 0,
    };
    assert_eq!(
        test_record_create_with_input(
            fixture.core,
            "OVERSIZED",
            2,
            "not persisted",
            &oversized,
            &mut rejected,
        ),
        OpStatus::LimitExceeded as i32
    );
    assert_eq!(rejected.id, [0; 16]);

    let insecure = record_input(Some("http://example.com"), None, None);
    assert_eq!(
        test_record_create_with_input(
            fixture.core,
            "INSECURE",
            2,
            "not persisted",
            &insecure,
            &mut rejected,
        ),
        OpStatus::InvalidArgument as i32
    );
    assert_eq!(rejected.id, [0; 16]);
    assert!(fixture.has_record(created.id));
}

#[test]
fn denied_stale_and_failed_callback_mutations_preserve_state_and_empty_outputs() {
    let mut fixture = Fixture::new();
    let created = fixture.create_record("TOKEN", "original");
    let mut output = OpRecordMutation {
        id: [0; 16],
        revision: 0,
    };
    assert_eq!(
        test_record_update(fixture.core, created.id, 0, "stale", &mut output),
        OpStatus::StaleRevision as i32
    );
    assert_eq!(output.id, [0; 16]);
    assert_eq!(output.revision, 0);
    assert!(fixture.has_record(created.id));

    fixture.state.authorization_status = OpStatus::RecordDenied as i32;
    assert_eq!(
        test_record_update(fixture.core, created.id, 1, "denied", &mut output),
        OpStatus::RecordDenied as i32
    );
    assert_eq!(output.id, [0; 16]);
    fixture.state.authorization_status = OpStatus::Ok as i32;

    fixture.state.fail_clock = true;
    assert_eq!(
        test_record_update(fixture.core, created.id, 1, "clock", &mut output),
        OpStatus::CallbackFailed as i32
    );
    assert_eq!(output.revision, 0);
    fixture.state.fail_clock = false;
    assert!(fixture.has_record(created.id));

    let mut duplicate = OpRecordMutation {
        id: [0; 16],
        revision: 0,
    };
    assert_eq!(
        test_record_create(
            fixture.core,
            "acme",
            "TOKEN",
            1,
            "duplicate",
            &mut duplicate
        ),
        OpStatus::RecordAlreadyExists as i32
    );
    assert_eq!(duplicate.id, [0; 16]);
    assert_eq!(duplicate.revision, 0);
    assert!(fixture.has_record(created.id));

    assert_eq!(
        unsafe {
            op_core_record_create(
                fixture.core,
                "acme".as_ptr(),
                4,
                "INVALID".as_ptr(),
                7,
                1,
                [0xff].as_ptr(),
                1,
                ptr::null(),
                &mut duplicate,
            )
        },
        OpStatus::InvalidArgument as i32
    );
    assert_eq!(duplicate.id, [0; 16]);
    let second = fixture.create_record("OTHER", "valid");
    assert_eq!(second.revision, 2);
}

#[test]
fn create_vault_rejects_replacement_and_seal_uses_fixed_identity() {
    let fixture = Fixture::new();
    let created = fixture.create_record("TOKEN", "original");
    assert_eq!(
        test_core_create_vault(fixture.core, VAULT_ID.as_bytes().as_ptr()),
        OpStatus::InvalidState as i32
    );
    assert!(fixture.has_record(created.id));
    let sealed = fixture.seal();
    assert_eq!(
        Envelope::from_bytes(&sealed).unwrap().writer_device_id,
        WRITER_ID
    );
    assert_eq!(fixture.state.signature_checks, 1);
}

#[test]
fn seal_revision_and_signing_failures_return_empty_output() {
    let mut fixture = Fixture::new();
    let created = fixture.create_record("TOKEN", "original");
    let mut output = OpBuffer {
        data: ptr::null_mut(),
        length: 0,
    };
    fixture.state.fail_revision = true;
    assert_eq!(
        test_core_seal(fixture.core, RECIPIENT_ID.as_bytes().as_ptr(), &mut output),
        OpStatus::CallbackFailed as i32
    );
    assert!(output.data.is_null());
    assert_eq!(output.length, 0);
    assert_eq!(fixture.state.revision_calls, 1);
    assert_eq!(fixture.state.revision_advances, 0);
    assert!(fixture.has_record(created.id));
    fixture.state.fail_revision = false;

    fixture.state.fail_sign = true;
    assert_eq!(
        test_core_seal(fixture.core, RECIPIENT_ID.as_bytes().as_ptr(), &mut output),
        OpStatus::CallbackFailed as i32
    );
    assert!(output.data.is_null());
    assert_eq!(output.length, 0);
    assert_eq!(fixture.state.revision_calls, 1);
    assert_eq!(fixture.state.revision_advances, 0);
    fixture.state.fail_sign = false;

    fixture.state.revision = Some((VAULT_ID, 2));
    assert_eq!(
        test_core_seal(fixture.core, RECIPIENT_ID.as_bytes().as_ptr(), &mut output),
        OpStatus::RevisionRollback as i32
    );
    assert!(output.data.is_null());
    assert_eq!(output.length, 0);
    assert_eq!(fixture.state.revision_calls, 2);
    assert_eq!(fixture.state.revision_advances, 0);
    assert!(fixture.has_record(created.id));

    fixture.state.revision = None;
    let _ = fixture.seal();
    assert_eq!(fixture.state.revision_calls, 3);
    assert_eq!(fixture.state.revision_advances, 1);
}

#[test]
fn rollback_and_failed_open_adoption_preserve_existing_records() {
    let mut fixture = Fixture::new();
    let empty = fixture.seal();
    let created = fixture.create_record("TOKEN", "current");
    let current = fixture.seal();
    assert_eq!(fixture.state.revision_calls, 2);
    assert_eq!(fixture.open(&empty), OpStatus::RevisionRollback as i32);
    assert_eq!(fixture.state.revision_calls, 3);
    assert!(fixture.has_record(created.id));
    assert_eq!(fixture.open(&current), OpStatus::Ok as i32);
    assert_eq!(fixture.state.revision_calls, 4);

    fixture.state.fail_revision = true;
    fixture.state.revision = None;
    assert_eq!(fixture.open(&empty), OpStatus::CallbackFailed as i32);
    assert_eq!(fixture.state.revision_calls, 5);
    assert!(fixture.has_record(created.id));
}

#[test]
fn rejected_open_does_not_advance_revision() {
    let fixture = Fixture::new();
    let sealed = fixture.seal();
    let before = fixture.state.revision_calls;
    let mut tampered = sealed;
    let signature_offset = tampered.len() - 1;
    tampered[signature_offset] ^= 1;
    assert_eq!(fixture.open(&tampered), OpStatus::InvalidSignature as i32);
    assert_eq!(fixture.state.revision_calls, before);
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
    let mut output = OpBuffer {
        data: ptr::null_mut(),
        length: 0,
    };
    assert_eq!(
        test_core_seal(fixture.core, RECIPIENT_ID.as_bytes().as_ptr(), &mut output,),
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
fn recipient_lists_deduplicate_and_bound_before_kem_calls() {
    let fixture = Fixture::new();
    let (status, output) = fixture.seal_recipients(&[]);
    assert_eq!(status, OpStatus::InvalidStanza as i32);
    assert!(output.is_empty());
    let oversized = (0..17)
        .map(|index| Uuid::from_bytes([index; 16]))
        .collect::<Vec<_>>();
    let (status, output) = fixture.seal_recipients(&oversized);
    assert_eq!(status, OpStatus::LimitExceeded as i32);
    assert!(output.is_empty());
    assert_eq!(fixture.state.encapsulations, 0);

    let (status, output) = fixture.seal_recipients(&[
        RECIPIENT_ID,
        RECIPIENT_ID,
        OTHER_RECIPIENT_ID,
        OTHER_RECIPIENT_ID,
    ]);
    assert_eq!(status, OpStatus::Ok as i32);
    let envelope = Envelope::from_bytes(&output).unwrap();
    assert_eq!(envelope.stanzas.len(), 2);
    assert_eq!(fixture.state.encapsulations, 2);
    assert!(
        fixture
            .state
            .encapsulated_recipients
            .contains(&RECIPIENT_ID)
    );
    assert!(
        fixture
            .state
            .encapsulated_recipients
            .contains(&OTHER_RECIPIENT_ID)
    );
}

#[test]
fn ffi_merge_seals_all_retained_recipients_and_advances_once() {
    let fixture = Fixture::new();
    let local = fixture.create_record("LOCAL", "local");
    let remote_fixture = Fixture::new();
    let remote = remote_fixture.create_record("REMOTE", "remote");
    let (remote_status, remote_envelope) = remote_fixture.seal_recipients(&[OTHER_RECIPIENT_ID]);
    assert_eq!(remote_status, OpStatus::Ok as i32);
    let (status, merged) = fixture.merge(
        &remote_envelope,
        OTHER_RECIPIENT_ID,
        &[RECIPIENT_ID, OTHER_RECIPIENT_ID, OTHER_RECIPIENT_ID],
    );
    assert_eq!(status, OpStatus::Ok as i32);
    assert_ne!(merged, remote_envelope);
    assert_eq!(fixture.state.merge_revision_calls, 1);
    assert_eq!(fixture.state.merge_revision_advances, 1);
    assert_eq!(fixture.state.revision, Some((VAULT_ID, 2)));
    assert!(fixture.has_record(local.id));
    assert!(fixture.has_record(remote.id));
    let envelope = Envelope::from_bytes(&merged).unwrap();
    assert_eq!(envelope.stanzas.len(), 2);
    for recipient in [RECIPIENT_ID, OTHER_RECIPIENT_ID] {
        let opener = Fixture::new();
        assert_eq!(opener.open_as(&merged, recipient), OpStatus::Ok as i32);
        assert!(opener.has_record(local.id));
        assert!(opener.has_record(remote.id));
    }
}

#[test]
fn ffi_open_candidates_authenticate_decrypt_and_advance_once() {
    let fixture = Fixture::new();
    fixture.create_record("TOKEN", "value");
    let sealed = fixture.seal();
    let recipients = recipient_bytes(&[OTHER_RECIPIENT_ID, RECIPIENT_ID]);
    let trust_checks = fixture.state.trust_checks;
    let decapsulations = fixture.state.decapsulations;
    let revision_calls = fixture.state.revision_calls;
    assert_eq!(
        unsafe {
            op_core_open_recipients(
                fixture.core,
                sealed.as_ptr(),
                sealed.len(),
                VAULT_ID.as_bytes().as_ptr(),
                recipients.as_ptr(),
                2,
            )
        },
        OpStatus::Ok as i32
    );
    assert_eq!(fixture.state.trust_checks, trust_checks + 1);
    assert_eq!(fixture.state.decapsulations, decapsulations + 1);
    assert_eq!(fixture.state.revision_calls, revision_calls + 1);
    assert_eq!(
        fixture.state.decapsulated_recipients.last(),
        Some(&RECIPIENT_ID)
    );

    let missing = recipient_bytes(&[OTHER_RECIPIENT_ID]);
    assert_eq!(
        unsafe {
            op_core_open_recipients(
                fixture.core,
                sealed.as_ptr(),
                sealed.len(),
                VAULT_ID.as_bytes().as_ptr(),
                missing.as_ptr(),
                1,
            )
        },
        OpStatus::MissingRecipient as i32
    );
    assert_eq!(fixture.state.trust_checks, trust_checks + 2);
    assert_eq!(fixture.state.decapsulations, decapsulations + 1);
    assert_eq!(fixture.state.revision_calls, revision_calls + 1);
}

#[test]
fn ffi_merge_uses_opening_identity_separate_from_sorted_retained_recipients() {
    let remote_fixture = Fixture::new();
    let remote = remote_fixture.create_record("REMOTE", "remote");
    let (seal_status, remote_envelope) =
        remote_fixture.seal_recipients(&[RECIPIENT_ID, OTHER_RECIPIENT_ID]);
    assert_eq!(seal_status, OpStatus::Ok as i32);

    let mut fixture = Fixture::new();
    fixture.state.decapsulation_recipient = Some(OTHER_RECIPIENT_ID);
    let (status, merged) = fixture.merge(
        &remote_envelope,
        OTHER_RECIPIENT_ID,
        &[OTHER_RECIPIENT_ID, RECIPIENT_ID],
    );
    assert_eq!(status, OpStatus::Ok as i32);
    assert_eq!(fixture.state.decapsulated_recipients, [OTHER_RECIPIENT_ID]);
    assert_eq!(fixture.state.trust_checks, 1);
    assert_eq!(fixture.state.signature_checks, 1);
    assert_eq!(fixture.state.encapsulations, 2);
    assert_eq!(fixture.state.merge_revision_calls, 1);
    assert_eq!(fixture.state.merge_revision_advances, 1);
    assert!(fixture.has_record(remote.id));

    let envelope = Envelope::from_bytes(&merged).unwrap();
    assert_eq!(
        envelope
            .stanzas
            .iter()
            .map(|stanza| stanza.recipient_id)
            .collect::<Vec<_>>(),
        vec![RECIPIENT_ID, OTHER_RECIPIENT_ID]
    );
}

#[test]
fn ffi_merge_failures_return_no_output_and_preserve_records() {
    let mut fixture = Fixture::new();
    let local = fixture.create_record("LOCAL", "local");
    let remote_fixture = Fixture::new();
    let _ = remote_fixture.create_record("REMOTE", "remote");
    let remote_envelope = remote_fixture.seal();
    for fail_sign in [true, false] {
        fixture.state.fail_sign = fail_sign;
        fixture.state.fail_revision = !fail_sign;
        let (status, output) = fixture.merge(&remote_envelope, RECIPIENT_ID, &[RECIPIENT_ID]);
        assert_eq!(status, OpStatus::CallbackFailed as i32);
        assert!(output.is_empty());
        assert_eq!(fixture.state.merge_revision_calls, usize::from(!fail_sign));
        assert_eq!(fixture.state.merge_revision_advances, 0);
        assert!(fixture.has_record(local.id));
    }
    fixture.state.fail_sign = false;
    fixture.state.fail_revision = false;
    fixture
        .state
        .writer_revisions
        .insert((VAULT_ID, WRITER_ID), 99);
    let (status, output) = fixture.merge(&remote_envelope, RECIPIENT_ID, &[RECIPIENT_ID]);
    assert_eq!(status, OpStatus::RevisionRollback as i32);
    assert!(output.is_empty());
    assert_eq!(fixture.state.merge_revision_advances, 0);
    assert!(fixture.has_record(local.id));

    let mut tampered = remote_envelope;
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let decapsulations = fixture.state.decapsulations;
    let (status, output) = fixture.merge(&tampered, RECIPIENT_ID, &[RECIPIENT_ID]);
    assert_eq!(status, OpStatus::InvalidSignature as i32);
    assert!(output.is_empty());
    assert_eq!(fixture.state.decapsulations, decapsulations);
    assert!(fixture.has_record(local.id));
}

#[test]
fn discarded_seal_preserves_floor_and_allows_old_disk_reload() {
    let fixture = Fixture::new();
    let old_disk = fixture.seal();
    let created = fixture.create_record("CURRENT", "current");
    let advances = fixture.state.revision_advances;
    let _prepared = fixture.prepare_seal();
    assert_eq!(fixture.state.revision_advances, advances);
    let mut rejected = OpRecordMutation {
        id: [0; 16],
        revision: 0,
    };
    assert_eq!(
        test_record_create(fixture.core, "acme", "BLOCKED", 1, "blocked", &mut rejected,),
        OpStatus::InvalidState as i32
    );
    assert_eq!(
        unsafe { op_core_discard_pending(fixture.core) },
        OpStatus::Ok as i32
    );
    assert_eq!(fixture.state.revision, Some((VAULT_ID, 0)));
    assert_eq!(fixture.open(&old_disk), OpStatus::Ok as i32);
    assert_eq!(
        test_record_get(fixture.core, created.id, &mut empty_record_metadata()),
        OpStatus::RecordNotFound as i32
    );
}

#[test]
fn keychain_commit_failure_after_disk_write_converges_on_next_open() {
    let mut fixture = Fixture::new();
    let old_disk = fixture.seal();
    let created = fixture.create_record("CURRENT", "current");
    let prepared = fixture.prepare_seal();
    fixture.state.fail_commit = true;
    assert_eq!(
        unsafe { op_core_commit_pending(fixture.core) },
        OpStatus::CallbackFailed as i32
    );
    assert_eq!(fixture.state.revision, Some((VAULT_ID, 0)));
    assert_eq!(
        unsafe { op_core_discard_pending(fixture.core) },
        OpStatus::Ok as i32
    );
    fixture.state.fail_commit = false;
    assert_ne!(prepared, old_disk);
    assert_eq!(fixture.open(&prepared), OpStatus::Ok as i32);
    assert_eq!(fixture.state.revision, Some((VAULT_ID, 1)));
    assert!(fixture.has_record(created.id));
}

#[test]
fn discarded_merge_preserves_records_and_both_floors() {
    let fixture = Fixture::new();
    let old_disk = fixture.seal();
    let local = fixture.create_record("LOCAL", "local");
    let remote_fixture = Fixture::with_identity(PEER_WRITER_ID);
    remote_fixture.create_record("REMOTE", "remote");
    let remote = remote_fixture.seal();
    let (status, _) = fixture.prepare_merge(&remote, RECIPIENT_ID, &[RECIPIENT_ID]);
    assert_eq!(status, OpStatus::Ok as i32);
    assert_eq!(fixture.state.revision, Some((VAULT_ID, 0)));
    assert!(fixture.state.writer_revisions.is_empty());
    assert_eq!(fixture.state.merge_revision_advances, 0);
    assert_eq!(
        test_record_create(
            fixture.core,
            "acme",
            "BLOCKED",
            1,
            "blocked",
            &mut OpRecordMutation {
                id: [0; 16],
                revision: 0,
            },
        ),
        OpStatus::InvalidState as i32
    );
    assert_eq!(
        unsafe { op_core_discard_pending(fixture.core) },
        OpStatus::Ok as i32
    );
    assert!(fixture.has_record(local.id));
    assert_eq!(fixture.open(&old_disk), OpStatus::Ok as i32);
    assert_eq!(fixture.state.revision, Some((VAULT_ID, 0)));
    assert!(fixture.state.writer_revisions.is_empty());
}

#[test]
fn writer_floor_accepts_new_peers_below_local_and_rejects_only_that_writers_replays() {
    let fixture = Fixture::new();
    for index in 0..12 {
        fixture.create_record(&format!("LOCAL-{index}"), "local");
    }
    let peer = Fixture::with_identity(PEER_WRITER_ID);
    let mut peer_envelopes = BTreeMap::new();
    for revision in 1..=11 {
        peer.create_record(&format!("REMOTE-{revision}"), "remote");
        peer_envelopes.insert(revision, peer.seal());
    }
    let (status, _) = fixture.merge(&peer_envelopes[&11], RECIPIENT_ID, &[RECIPIENT_ID]);
    assert_eq!(status, OpStatus::Ok as i32);
    assert_eq!(fixture.state.revision, Some((VAULT_ID, 13)));
    assert_eq!(
        fixture
            .state
            .writer_revisions
            .get(&(VAULT_ID, PEER_WRITER_ID)),
        Some(&11)
    );
    for stale in [10, 9] {
        let calls = fixture.state.merge_revision_calls;
        let (status, output) =
            fixture.prepare_merge(&peer_envelopes[&stale], RECIPIENT_ID, &[RECIPIENT_ID]);
        assert_eq!(status, OpStatus::RevisionRollback as i32);
        assert!(output.is_empty());
        assert_eq!(fixture.state.merge_revision_calls, calls + 1);
    }
    let third = Fixture::with_identity(THIRD_WRITER_ID);
    third.create_record("THIRD", "third");
    let third_envelope = third.seal();
    let (status, _) = fixture.merge(&third_envelope, RECIPIENT_ID, &[RECIPIENT_ID]);
    assert_eq!(status, OpStatus::Ok as i32);
    assert_eq!(fixture.state.revision, Some((VAULT_ID, 14)));
    assert_eq!(
        fixture
            .state
            .writer_revisions
            .get(&(VAULT_ID, THIRD_WRITER_ID)),
        Some(&1)
    );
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
    for status in -1..=OpStatus::InvalidStorageConfig as i32 {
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
    let mut list = OpRecordList {
        items: ptr::null_mut(),
        length: 0,
    };
    assert_eq!(
        test_record_list(fixture.core, "acme", &mut list),
        OpStatus::Ok as i32
    );
    unsafe { op_record_list_free(&mut list) };
    let sealed = fixture.seal();
    assert_eq!(fixture.open(&sealed), OpStatus::Ok as i32);
    assert_eq!(test_core_destroy(fixture.core), OpStatus::Ok as i32);
    fixture.core = ptr::null_mut();
}
