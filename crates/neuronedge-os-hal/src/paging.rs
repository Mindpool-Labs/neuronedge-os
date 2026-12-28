//! Identity-mapped 4 KiB page layouts.
use crate::HalError;
use alloc::vec::Vec;
use core::ops::Range;
/// Permissions cannot represent writable code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagePerm {
    /// Immutable data.
    ReadOnly,
    /// Code.
    ReadExecute,
    /// Mutable data.
    ReadWrite,
}
/// Guest ownership of identity-mapped pages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressSpaceDomain {
    /// Shared supervisor.
    Kernel,
    /// Private secrets.
    Vault,
    /// Untrusted packet processing.
    NetworkParser,
}
/// Present, supervisor-only leaf flags.
pub const fn build_pvh_page_table_flags(perm: PagePerm) -> u64 {
    match perm {
        PagePerm::ReadExecute => 1,
        PagePerm::ReadOnly => 1 | (1 << 63),
        PagePerm::ReadWrite => 3 | (1 << 63),
    }
}
/// Reject writable code even in externally supplied entries.
pub fn validate_flags(raw: u64) -> Result<(), HalError> {
    if raw & 2 != 0 && raw >> 63 == 0 {
        Err(HalError::WriteExecute)
    } else {
        Ok(())
    }
}
/// Check a live supervisor leaf. Ignore hardware accessed and dirty bits.
/// A guard or inaccessible private page must have its present bit clear.
pub fn matches_identity_leaf(raw: u64, address: u64, expected: Option<PagePerm>) -> bool {
    match expected {
        None => raw & 1 == 0,
        Some(perm) => {
            raw & 0x000f_ffff_ffff_f000 == address
                && raw & ((1 << 63) | 7) == build_pvh_page_table_flags(perm)
        }
    }
}

#[test]
fn live_guard_and_readonly_permissions() {
    let ro = 0x2000 | build_pvh_page_table_flags(PagePerm::ReadOnly);
    assert!(matches_identity_leaf(0, 0x2000, None));
    assert!(!matches_identity_leaf(ro, 0x2000, None));
    assert!(matches_identity_leaf(
        ro | 0x20,
        0x2000,
        Some(PagePerm::ReadOnly)
    ));
    for bad in [ro | 2, ro | 4, ro ^ (1 << 63), ro ^ 4096, 0] {
        assert!(!matches_identity_leaf(
            bad,
            0x2000,
            Some(PagePerm::ReadOnly)
        ));
    }
}
/// Validated region or reserved guard.
#[derive(Debug)]
pub struct Region {
    /// Half-open identity range.
    pub range: Range<u64>,
    /// Owner.
    pub domain: AddressSpaceDomain,
    /// None reserves an absent page.
    pub perm: Option<PagePerm>,
}
/// Non-overlapping identity map.
#[derive(Debug)]
pub struct AddressSpaceLayout(Vec<Region>);
impl AddressSpaceLayout {
    /// Includes explicit unmapped guards.
    pub fn regions(&self) -> &[Region] {
        &self.0
    }
    /// Resolve shared kernel or same-domain mappings.
    pub fn lookup(&self, domain: AddressSpaceDomain, address: u64) -> Option<PagePerm> {
        self.0
            .iter()
            .find(|r| {
                r.range.contains(&address)
                    && (r.domain == domain || r.domain == AddressSpaceDomain::Kernel)
            })
            .and_then(|r| r.perm)
    }
}
/// Builds the joint layout so guards cannot be remapped later.
#[derive(Default, Debug)]
pub struct AddressSpaceBuilder(Vec<Region>);
impl AddressSpaceBuilder {
    fn check(&self, r: &Range<u64>) -> Result<(), HalError> {
        if r.start >= r.end || r.end > 1 << 47 || (r.start | r.end) & 4095 != 0 {
            return Err(HalError::Bounds);
        }
        for old in &self.0 {
            if old.range.start < r.end && r.start < old.range.end {
                return Err(if old.perm.is_none() {
                    HalError::MissingGuard
                } else {
                    HalError::AddressSpaceIsolationViolation
                });
            }
        }
        Ok(())
    }
    /// Insert one mapping.
    pub fn map(
        &mut self,
        domain: AddressSpaceDomain,
        range: Range<u64>,
        perm: PagePerm,
    ) -> Result<(), HalError> {
        if range.start == 0 {
            return Err(HalError::Bounds);
        }
        self.check(&range)?;
        validate_flags(build_pvh_page_table_flags(perm))?;
        self.0.push(Region {
            range,
            domain,
            perm: Some(perm),
        });
        Ok(())
    }
    /// Reserve the preceding guard and the kernel stack's upper heap guard.
    /// Validate the complete layout before inserting any mapping.
    pub fn stack(&mut self, domain: AddressSpaceDomain, range: Range<u64>) -> Result<(), HalError> {
        self.check(&range)?;
        let guard = range
            .start
            .checked_sub(4096)
            .ok_or(HalError::MissingGuard)?..range.start;
        self.check(&guard).map_err(|_| HalError::MissingGuard)?;
        let heap_guard = if domain == AddressSpaceDomain::Kernel {
            let upper = range.end..range.end + 4096;
            self.check(&upper).map_err(|_| HalError::MissingGuard)?;
            Some(upper)
        } else {
            None
        };
        self.map(domain, range, PagePerm::ReadWrite)?;
        if let Some(range) = heap_guard {
            self.0.push(Region {
                domain,
                range,
                perm: None,
            });
        }
        self.0.push(Region {
            domain,
            range: guard,
            perm: None,
        });
        Ok(())
    }
    /// Seal the layout.
    pub fn build(self) -> AddressSpaceLayout {
        AddressSpaceLayout(self.0)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn masks() {
        assert_eq!(
            build_pvh_page_table_flags(PagePerm::ReadOnly),
            1 | (1 << 63)
        );
        assert_eq!(
            build_pvh_page_table_flags(PagePerm::ReadWrite),
            3 | (1 << 63)
        );
        assert_eq!(build_pvh_page_table_flags(PagePerm::ReadExecute), 1);
        assert_eq!(validate_flags(3), Err(HalError::WriteExecute));
    }
}

#[cfg(any(test, target_os = "none"))]
pub(crate) fn check_vault_entry(flags: u64, root: u64, network: u64) -> Result<(), HalError> {
    if flags & (1 << 9) != 0 || root != network {
        return Err(HalError::AddressSpaceIsolationViolation);
    }
    Ok(())
}
#[test]
fn vault_requires_network_root_and_interrupts_off() {
    assert!(check_vault_entry(2, 1, 1).is_ok());
    assert!(check_vault_entry(514, 1, 1).is_err());
    assert!(check_vault_entry(2, 2, 1).is_err());
}
