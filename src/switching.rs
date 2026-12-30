//! Vendor-neutral switching values: VLANs and switch-port settings.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

/// Lowest VLAN ID.
pub const MIN_VLAN_ID: u16 = 1;
/// Highest VLAN ID (4095 is reserved by IEEE 802.1Q).
pub const MAX_VLAN_ID: u16 = 4094;
/// Longest VLAN name accepted, so a name fits every driver (NX-OS allows 32).
pub const MAX_VLAN_NAME_LENGTH: usize = 32;

/// An IEEE 802.1Q VLAN ID, from [`MIN_VLAN_ID`] through [`MAX_VLAN_ID`].
/// A driver may refuse IDs its platform reserves.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VlanId(u16);

impl VlanId {
    /// The default VLAN every switch has.
    pub const DEFAULT: Self = Self(1);

    /// Validates `id`.
    pub const fn new(id: u16) -> Result<Self, VlanIdError> {
        if id >= MIN_VLAN_ID && id <= MAX_VLAN_ID {
            Ok(Self(id))
        } else {
            Err(VlanIdError { id })
        }
    }

    /// Returns the numeric ID.
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl TryFrom<u16> for VlanId {
    type Error = VlanIdError;

    fn try_from(id: u16) -> Result<Self, Self::Error> {
        Self::new(id)
    }
}

impl fmt::Display for VlanId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Error returned for a VLAN ID outside 1 to 4094.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlanIdError {
    id: u16,
}

impl fmt::Display for VlanIdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "VLAN ID {} is outside {MIN_VLAN_ID} to {MAX_VLAN_ID}",
            self.id
        )
    }
}

impl std::error::Error for VlanIdError {}

/// A validated VLAN name: 1 to [`MAX_VLAN_NAME_LENGTH`] ASCII letters,
/// digits, `-`, `_` or `.`, starting with a letter or digit.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VlanName(String);

impl VlanName {
    /// Validates `name`.
    pub fn new(name: impl Into<String>) -> Result<Self, VlanNameError> {
        let name = name.into();
        let valid_start = name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric());
        let valid_bytes = name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        if valid_start && valid_bytes && name.len() <= MAX_VLAN_NAME_LENGTH {
            Ok(Self(name))
        } else {
            Err(VlanNameError { name })
        }
    }

    /// Returns the name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for VlanName {
    type Err = VlanNameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl TryFrom<&str> for VlanName {
    type Error = VlanNameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl fmt::Display for VlanName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Error returned for an invalid [`VlanName`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlanNameError {
    name: String,
}

impl fmt::Display for VlanNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "'{}' is not a VLAN name: 1 to {MAX_VLAN_NAME_LENGTH} ASCII letters, digits, '-', '_' or '.', starting with a letter or digit",
            self.name
        )
    }
}

impl std::error::Error for VlanNameError {}

/// A VLAN as a device defines it: its ID and an optional name.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Vlan {
    id: VlanId,
    name: Option<VlanName>,
}

impl Vlan {
    /// A VLAN without a name.
    pub const fn new(id: VlanId) -> Self {
        Self { id, name: None }
    }

    /// Sets the VLAN's name.
    #[must_use]
    pub fn named(mut self, name: VlanName) -> Self {
        self.name = Some(name);
        self
    }

    /// Returns the ID.
    pub const fn id(&self) -> VlanId {
        self.id
    }

    /// Returns the name, if any.
    pub const fn name(&self) -> Option<&VlanName> {
        self.name.as_ref()
    }
}

/// A set of VLAN IDs, written as sorted ranges such as `10,20-29,100`. The
/// empty set is written `none`.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct VlanSet(BTreeSet<VlanId>);

impl VlanSet {
    /// The empty set.
    pub const fn none() -> Self {
        Self(BTreeSet::new())
    }

    /// Every VLAN, 1 to 4094.
    pub fn all() -> Self {
        (MIN_VLAN_ID..=MAX_VLAN_ID).map(VlanId).collect()
    }

    /// Whether the set contains `id`.
    pub fn contains(&self, id: VlanId) -> bool {
        self.0.contains(&id)
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The IDs in ascending order.
    pub fn iter(&self) -> impl Iterator<Item = VlanId> + '_ {
        self.0.iter().copied()
    }

    /// Inclusive ranges of consecutive IDs, ascending.
    pub fn ranges(&self) -> Vec<(VlanId, VlanId)> {
        let mut ranges: Vec<(VlanId, VlanId)> = Vec::new();
        for id in self.iter() {
            match ranges.last_mut() {
                Some((_, last)) if last.0 + 1 == id.0 => *last = id,
                _ => ranges.push((id, id)),
            }
        }
        ranges
    }
}

impl FromIterator<VlanId> for VlanSet {
    fn from_iter<I: IntoIterator<Item = VlanId>>(ids: I) -> Self {
        Self(ids.into_iter().collect())
    }
}

impl fmt::Display for VlanSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return formatter.write_str("none");
        }
        for (index, (first, last)) in self.ranges().into_iter().enumerate() {
            if index > 0 {
                formatter.write_str(",")?;
            }
            if first == last {
                write!(formatter, "{first}")?;
            } else {
                write!(formatter, "{first}-{last}")?;
            }
        }
        Ok(())
    }
}

impl FromStr for VlanSet {
    type Err = VlanSetError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = || VlanSetError {
            value: value.to_owned(),
        };
        let trimmed = value.trim();
        if trimmed == "none" {
            return Ok(Self::none());
        }
        let id = |text: &str| -> Result<VlanId, VlanSetError> {
            let text = text.trim();
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid());
            }
            text.parse::<u16>()
                .ok()
                .and_then(|id| VlanId::new(id).ok())
                .ok_or_else(invalid)
        };
        let mut ids = BTreeSet::new();
        for part in trimmed.split(',') {
            match part.split_once('-') {
                Some((first, last)) => {
                    let (first, last) = (id(first)?, id(last)?);
                    if first > last {
                        return Err(invalid());
                    }
                    ids.extend((first.0..=last.0).map(VlanId));
                }
                None => {
                    ids.insert(id(part)?);
                }
            }
        }
        Ok(Self(ids))
    }
}

/// Error returned for text that is not a VLAN set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlanSetError {
    value: String,
}

impl fmt::Display for VlanSetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "'{}' is not a VLAN set: comma-separated IDs or ranges from 1 to 4094, or 'none'",
            self.value
        )
    }
}

impl std::error::Error for VlanSetError {}

/// How a switch port carries VLANs.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum SwitchPortMode {
    /// Untagged frames in one VLAN.
    Access {
        /// The port's VLAN.
        vlan: VlanId,
    },
    /// Tagged frames of the allowed VLANs; untagged frames are in the native VLAN.
    Trunk {
        /// VLAN of untagged frames.
        native: VlanId,
        /// VLANs the trunk carries.
        allowed: VlanSet,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vlan(id: u16) -> VlanId {
        VlanId::new(id).unwrap()
    }

    #[test]
    fn vlan_ids_and_names_are_validated() {
        assert!(VlanId::new(0).is_err());
        assert!(VlanId::new(4095).is_err());
        assert_eq!(VlanId::new(4094).unwrap().get(), 4094);
        assert!(VlanName::new("customer-a").is_ok());
        assert!(VlanName::new("").is_err());
        assert!(VlanName::new("has space").is_err());
        assert!(VlanName::new("x".repeat(33)).is_err());
    }

    #[test]
    fn vlan_sets_round_trip_as_ranges() {
        let set: VlanSet = "100, 10,11,12,20-22".parse().unwrap();
        assert_eq!(set.to_string(), "10-12,20-22,100");
        assert_eq!(set.ranges()[0], (vlan(10), vlan(12)));
        assert!(set.contains(vlan(21)) && !set.contains(vlan(13)));
        assert_eq!("none".parse::<VlanSet>().unwrap(), VlanSet::none());
        assert_eq!(VlanSet::none().to_string(), "none");
        assert_eq!(VlanSet::all().to_string(), "1-4094");
        for bad in ["", "0", "4095", "20-10", "a", "1,,2", "5-"] {
            assert!(bad.parse::<VlanSet>().is_err(), "{bad}");
        }
    }
}
