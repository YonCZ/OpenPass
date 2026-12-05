use std::collections::BTreeMap;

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
        if self.p256_public_key.first() != Some(&4) {
            return Err(Error::InvalidDeviceKeys);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceDirectory {
    devices: BTreeMap<Uuid, (Uuid, DevicePublicKeys)>,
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
    ) -> Result<Self> {
        self.add(device_id, recipient_id, public_keys)?;
        Ok(self)
    }

    pub fn add(
        &mut self,
        device_id: Uuid,
        recipient_id: Uuid,
        public_keys: DevicePublicKeys,
    ) -> Result<()> {
        public_keys.validate()?;
        if self.devices.len() >= MAX_STANZAS && !self.devices.contains_key(&device_id) {
            return Err(Error::LimitExceeded);
        }
        if self.devices.contains_key(&device_id)
            || self
                .devices
                .values()
                .any(|(existing, _)| *existing == recipient_id)
        {
            return Err(Error::DuplicateDevice);
        }
        self.devices.insert(device_id, (recipient_id, public_keys));
        Ok(())
    }

    pub fn device_ids(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.devices.keys().copied()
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

    pub fn remove(self, device_id: Uuid) -> Result<Self> {
        if device_id == self.current_device_id {
            return Err(Error::LastWriter);
        }
        if !self.directory.devices.contains_key(&device_id) {
            return Err(Error::DeviceNotFound);
        }
        let mut staged = self;
        staged.directory.devices.remove(&device_id);
        Ok(staged)
    }

    pub fn retained_recipient_ids(&self) -> Vec<Uuid> {
        self.directory
            .devices
            .values()
            .map(|(recipient_id, _)| *recipient_id)
            .collect()
    }
}
