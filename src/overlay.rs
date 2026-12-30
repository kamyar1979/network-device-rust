//! Vendor-neutral values for carrying VRFs between devices: VXLAN overlays
//! and per-VRF BGP instances.

use crate::{AddressFamily, ExtendedCommunity, VrfName};
use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU32;

/// Lowest VXLAN network identifier accepted.
pub const MIN_VNI: u32 = 1;
/// Highest VXLAN network identifier (24 bits, RFC 7348).
pub const MAX_VNI: u32 = 16_777_215;

/// A VXLAN network identifier, from [`MIN_VNI`] through [`MAX_VNI`].
/// A driver may refuse identifiers its platform reserves.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Vni(u32);

impl Vni {
    /// Validates `id`.
    pub const fn new(id: u32) -> Result<Self, VniError> {
        if id >= MIN_VNI && id <= MAX_VNI {
            Ok(Self(id))
        } else {
            Err(VniError { id })
        }
    }

    /// Returns the numeric identifier.
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for Vni {
    type Error = VniError;

    fn try_from(id: u32) -> Result<Self, Self::Error> {
        Self::new(id)
    }
}

impl fmt::Display for Vni {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Error returned for a VXLAN network identifier outside its 24-bit range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VniError {
    id: u32,
}

impl fmt::Display for VniError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "VXLAN network identifier {} is outside {MIN_VNI} to {MAX_VNI}",
            self.id
        )
    }
}

impl std::error::Error for VniError {}

/// An autonomous system number, 2-byte or 4-byte, never zero.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Asn(NonZeroU32);

impl Asn {
    /// Creates a number; `None` for zero, which RFC 7607 reserves.
    pub const fn new(number: u32) -> Option<Self> {
        match NonZeroU32::new(number) {
            Some(number) => Some(Self(number)),
            None => None,
        }
    }

    /// Returns the number.
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for Asn {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// How a VRF is carried between devices over an EVPN/VXLAN overlay: the VNI
/// of its routed traffic and the route targets its EVPN routes import and
/// export, in every address family the VRF routes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VrfOverlay {
    vrf: VrfName,
    vni: Vni,
    import_targets: BTreeSet<ExtendedCommunity>,
    export_targets: BTreeSet<ExtendedCommunity>,
}

impl VrfOverlay {
    /// Carries `vrf` in `vni`, without route targets.
    pub const fn new(vrf: VrfName, vni: Vni) -> Self {
        Self {
            vrf,
            vni,
            import_targets: BTreeSet::new(),
            export_targets: BTreeSet::new(),
        }
    }

    /// Adds route targets to import.
    pub fn import_targets(mut self, targets: impl IntoIterator<Item = ExtendedCommunity>) -> Self {
        self.import_targets.extend(targets);
        self
    }

    /// Adds route targets to export.
    pub fn export_targets(mut self, targets: impl IntoIterator<Item = ExtendedCommunity>) -> Self {
        self.export_targets.extend(targets);
        self
    }

    /// Returns the VRF.
    pub const fn vrf(&self) -> &VrfName {
        &self.vrf
    }

    /// Returns the VNI of the VRF's routed traffic.
    pub const fn vni(&self) -> Vni {
        self.vni
    }

    /// Returns the imported route targets, in order.
    pub const fn imports(&self) -> &BTreeSet<ExtendedCommunity> {
        &self.import_targets
    }

    /// Returns the exported route targets, in order.
    pub const fn exports(&self) -> &BTreeSet<ExtendedCommunity> {
        &self.export_targets
    }
}

/// The BGP instance of a VRF. It announces the VRF's connected and static
/// routes to its neighbours and, when it uses the overlay, to the other
/// devices of the VRF.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BgpVrf {
    vrf: VrfName,
    local_asn: Asn,
    address_families: BTreeSet<AddressFamily>,
    overlay: bool,
}

impl BgpVrf {
    /// Creates an instance for at least one address family, local to the
    /// device.
    pub fn new(
        vrf: VrfName,
        local_asn: Asn,
        address_families: impl IntoIterator<Item = AddressFamily>,
    ) -> Result<Self, BgpVrfError> {
        let address_families: BTreeSet<_> = address_families.into_iter().collect();
        if address_families.is_empty() {
            return Err(BgpVrfError::NoAddressFamily);
        }
        Ok(Self {
            vrf,
            local_asn,
            address_families,
            overlay: false,
        })
    }

    /// Sets whether routes are exchanged with the VRF's overlay.
    pub const fn overlay(mut self, overlay: bool) -> Self {
        self.overlay = overlay;
        self
    }

    /// Returns the VRF.
    pub const fn vrf(&self) -> &VrfName {
        &self.vrf
    }

    /// Returns the AS number the device's BGP process must run.
    pub const fn local_asn(&self) -> Asn {
        self.local_asn
    }

    /// Returns the address families, in order.
    pub const fn address_families(&self) -> &BTreeSet<AddressFamily> {
        &self.address_families
    }

    /// Whether routes are exchanged with the VRF's overlay.
    pub const fn uses_overlay(&self) -> bool {
        self.overlay
    }
}

/// Validation error for [`BgpVrf`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BgpVrfError {
    /// An instance carries at least one address family.
    NoAddressFamily,
}

impl fmt::Display for BgpVrfError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a VRF's BGP instance carries at least one address family")
    }
}

impl std::error::Error for BgpVrfError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn blue() -> VrfName {
        VrfName::new("blue").unwrap()
    }

    #[test]
    fn a_vni_is_a_nonzero_24_bit_number() {
        assert_eq!(Vni::new(1).unwrap().get(), 1);
        assert_eq!(Vni::try_from(MAX_VNI).unwrap().to_string(), "16777215");
        assert!(Vni::new(0).is_err());
        assert_eq!(
            Vni::new(16_777_216).unwrap_err().to_string(),
            "VXLAN network identifier 16777216 is outside 1 to 16777215"
        );
    }

    #[test]
    fn an_as_number_is_not_zero() {
        assert!(Asn::new(0).is_none());
        assert_eq!(Asn::new(u32::MAX).unwrap().to_string(), "4294967295");
    }

    #[test]
    fn an_overlay_keeps_unique_ordered_targets() {
        let target = |text: &str| text.parse::<ExtendedCommunity>().unwrap();
        let overlay = VrfOverlay::new(blue(), Vni::new(50100).unwrap())
            .import_targets([target("65000:2"), target("65000:1"), target("65000:2")])
            .export_targets([target("65000:1")]);
        assert_eq!(overlay.vni().get(), 50100);
        assert_eq!(
            overlay.imports().iter().copied().collect::<Vec<_>>(),
            [target("65000:1"), target("65000:2")]
        );
        assert_eq!(overlay.exports().len(), 1);
    }

    #[test]
    fn a_bgp_instance_needs_a_family_and_is_local_by_default() {
        let asn = Asn::new(65000).unwrap();
        assert_eq!(
            BgpVrf::new(blue(), asn, []),
            Err(BgpVrfError::NoAddressFamily)
        );
        let local = BgpVrf::new(blue(), asn, [AddressFamily::Ipv4]).unwrap();
        assert!(!local.uses_overlay());
        assert!(local.overlay(true).uses_overlay());
    }
}
