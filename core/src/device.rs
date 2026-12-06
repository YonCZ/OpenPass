use std::collections::BTreeMap;

use ed25519_dalek::VerifyingKey;
use p256::PublicKey;
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::ffi::{MLKEM768_PUBLIC_KEY_BYTES, P256_PUBLIC_KEY_BYTES};
use crate::format::{MAX_STANZAS, StanzaKind};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevicePublicKeys {
    pub stanza_kind: StanzaKind,
    pub mlkem_public_key: Vec<u8>,
    pub p256_public_key: Vec<u8>,
}

impl DevicePublicKeys {
    pub fn validate(&self) -> Result<()> {
        if self.stanza_kind != StanzaKind::MacSepPqHybrid
            || self.mlkem_public_key.len() != MLKEM768_PUBLIC_KEY_BYTES
            || self.p256_public_key.len() != P256_PUBLIC_KEY_BYTES
        {
            return Err(Error::InvalidDeviceKeys);
        }
        PublicKey::from_sec1_bytes(&self.p256_public_key).map_err(|_| Error::InvalidDeviceKeys)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceIdentity {
    pub device_id: Uuid,
    pub recipient_id: Uuid,
    pub public_keys: DevicePublicKeys,
    pub writer_verifying_key: [u8; 32],
}

impl DeviceIdentity {
    pub fn validate(&self) -> Result<()> {
        self.public_keys.validate()?;
        if self.device_id.is_nil()
            || self.recipient_id.is_nil()
            || self.writer_verifying_key == [0; 32]
        {
            return Err(Error::InvalidDeviceIdentity);
        }
        let writer = VerifyingKey::from_bytes(&self.writer_verifying_key)
            .map_err(|_| Error::InvalidDeviceIdentity)?;
        if writer.is_weak() {
            return Err(Error::InvalidDeviceIdentity);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceDirectory {
    devices: BTreeMap<Uuid, DeviceIdentity>,
}

impl Default for DeviceDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceDirectory {
    pub fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
        }
    }

    pub fn with_device(
        mut self,
        device_id: Uuid,
        recipient_id: Uuid,
        public_keys: DevicePublicKeys,
        writer_verifying_key: [u8; 32],
    ) -> Result<Self> {
        self.add(device_id, recipient_id, public_keys, writer_verifying_key)?;
        Ok(self)
    }

    pub fn add(
        &mut self,
        device_id: Uuid,
        recipient_id: Uuid,
        public_keys: DevicePublicKeys,
        writer_verifying_key: [u8; 32],
    ) -> Result<()> {
        let identity = DeviceIdentity {
            device_id,
            recipient_id,
            public_keys,
            writer_verifying_key,
        };
        identity.validate()?;
        let duplicate = self.devices.values().any(|existing| {
            existing.device_id == device_id
                || existing.recipient_id == recipient_id
                || existing.public_keys == identity.public_keys
                || existing.public_keys.mlkem_public_key == identity.public_keys.mlkem_public_key
                || existing.public_keys.p256_public_key == identity.public_keys.p256_public_key
                || existing.writer_verifying_key == writer_verifying_key
        });
        if duplicate {
            return Err(Error::DuplicateDevice);
        }
        if self.devices.len() >= MAX_STANZAS {
            return Err(Error::LimitExceeded);
        }
        self.devices.insert(device_id, identity);
        Ok(())
    }

    pub fn device_ids(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.devices.keys().copied()
    }

    pub fn get(&self, device_id: Uuid) -> Option<&DeviceIdentity> {
        self.devices.get(&device_id)
    }

    pub fn len(&self) -> usize {
        self.devices.len()
    }

    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevicePlan {
    current_device_id: Uuid,
    directory: DeviceDirectory,
}

impl DevicePlan {
    pub fn new(current_device_id: Uuid, directory: DeviceDirectory) -> Result<Self> {
        if !directory.devices.contains_key(&current_device_id) {
            return Err(Error::DeviceNotFound);
        }
        Ok(Self {
            current_device_id,
            directory,
        })
    }

    pub fn remove(self, vault_id: Uuid, device_id: Uuid) -> Result<RevocationPlan> {
        if vault_id.is_nil() {
            return Err(Error::InvalidDeviceIdentity);
        }
        if device_id == self.current_device_id {
            return Err(Error::LastWriter);
        }
        let revoked_device = self
            .directory
            .devices
            .get(&device_id)
            .cloned()
            .ok_or(Error::DeviceNotFound)?;
        if self.directory.devices.len() == 1 {
            return Err(Error::LastWriter);
        }
        let retained_recipient_ids = self
            .directory
            .devices
            .values()
            .filter(|identity| identity.device_id != device_id)
            .map(|identity| identity.recipient_id)
            .collect();
        Ok(RevocationPlan {
            current_device_id: self.current_device_id,
            retained_recipient_ids,
            revoked_device,
            revision_cleanup: WriterRevisionCleanup {
                vault_id,
                writer_device_id: device_id,
            },
        })
    }

    pub fn retained_recipient_ids(&self) -> Vec<Uuid> {
        self.directory
            .devices
            .values()
            .map(|identity| identity.recipient_id)
            .collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriterRevisionCleanup {
    pub vault_id: Uuid,
    pub writer_device_id: Uuid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevocationPlan {
    pub current_device_id: Uuid,
    pub retained_recipient_ids: Vec<Uuid>,
    pub revoked_device: DeviceIdentity,
    pub revision_cleanup: WriterRevisionCleanup,
}
