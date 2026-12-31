//! The `Ship` seal. This is the only code that returns [`Disposition::Ship`].
//!
//! `Ship` needs two receipts for one candidate tree: a `srx-verify` pass and a
//! `srx-oracle` holdout pass. A receipt that is missing never becomes a pass.
//! Every other source stops at [`crate::release::UNSEALED_CEILING`].

use crate::release;
use srx_proto::{Disposition, Sha384Digest};

/// Result of one receipt that `Ship` needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Receipt {
    /// The tool reported a pass for the tree with this custody digest.
    Pass(Sha384Digest),
    /// The tool reported a failure, or the tree changed during its run.
    Fail,
    /// The tool is absent, timed out, crashed, did not run, or its output does not parse.
    Missing,
}

/// Seals the disposition of the candidate with custody digest `tree`.
///
/// `prior` is the strictest disposition of all other checks. `ShipEligible` or
/// higher means that no other check objects. The result never exceeds
/// [`release::disposition_ceiling`].
#[must_use]
pub fn seal(
    prior: Disposition,
    tree: Sha384Digest,
    verify: Receipt,
    oracle: Receipt,
) -> Disposition {
    let graded = grade(tree, verify, oracle);
    let sealed = if prior >= Disposition::ShipEligible {
        graded
    } else {
        prior.min(graded)
    };
    sealed.min(release::disposition_ceiling())
}

/// Grades the two receipts before the release ceiling applies.
fn grade(tree: Sha384Digest, verify: Receipt, oracle: Receipt) -> Disposition {
    match (verify, oracle) {
        (Receipt::Fail, _) | (_, Receipt::Fail) => Disposition::Block,
        (Receipt::Pass(verified), Receipt::Pass(judged)) => {
            if verified == tree && judged == tree {
                Disposition::Ship
            } else {
                Disposition::Block
            }
        }
        (Receipt::Missing, _) | (_, Receipt::Missing) => Disposition::Hold,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_two_passes_for_the_candidate_tree_grade_as_ship() {
        let tree = Sha384Digest([1u8; 48]);
        let receipts = [
            Receipt::Pass(tree),
            Receipt::Pass(Sha384Digest([2u8; 48])),
            Receipt::Fail,
            Receipt::Missing,
        ];
        for verify in receipts {
            for oracle in receipts {
                let both = verify == Receipt::Pass(tree) && oracle == Receipt::Pass(tree);
                assert_eq!(
                    grade(tree, verify, oracle) == Disposition::Ship,
                    both,
                    "{verify:?} {oracle:?}"
                );
            }
        }
    }
}
