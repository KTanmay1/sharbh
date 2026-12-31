#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `Ship` seal: no `Ship` without a passing verify receipt and a passing oracle receipt (#1529).

use srx_policy::release::{UNSEALED_CEILING, cap_disposition, disposition_ceiling};
use srx_policy::ship::{Receipt, seal};
use srx_proto::{Disposition, Sha384Digest};

const TREE: Sha384Digest = Sha384Digest([7u8; 48]);
const OTHER_TREE: Sha384Digest = Sha384Digest([8u8; 48]);

#[test]
fn one_evidence_source_never_reaches_ship() {
    assert_eq!(UNSEALED_CEILING, Disposition::ShipEligible);
    assert_eq!(cap_disposition(Disposition::Ship), UNSEALED_CEILING);
    assert_eq!(cap_disposition(Disposition::Hold), Disposition::Hold);
    assert_eq!(cap_disposition(Disposition::Block), Disposition::Block);
}

#[test]
fn two_passing_receipts_reach_the_release_ceiling() {
    assert_eq!(
        seal(
            Disposition::ShipEligible,
            TREE,
            Receipt::Pass(TREE),
            Receipt::Pass(TREE),
        ),
        disposition_ceiling()
    );
}

#[test]
fn a_missing_receipt_holds() {
    for (verify, oracle) in [
        (Receipt::Missing, Receipt::Pass(TREE)),
        (Receipt::Pass(TREE), Receipt::Missing),
        (Receipt::Missing, Receipt::Missing),
    ] {
        assert_eq!(
            seal(Disposition::ShipEligible, TREE, verify, oracle),
            Disposition::Hold,
            "{verify:?} {oracle:?}"
        );
    }
}

#[test]
fn a_failed_receipt_blocks() {
    for (verify, oracle) in [
        (Receipt::Fail, Receipt::Pass(TREE)),
        (Receipt::Pass(TREE), Receipt::Fail),
        (Receipt::Fail, Receipt::Missing),
        (Receipt::Missing, Receipt::Fail),
    ] {
        assert_eq!(
            seal(Disposition::ShipEligible, TREE, verify, oracle),
            Disposition::Block,
            "{verify:?} {oracle:?}"
        );
    }
}

#[test]
fn a_receipt_for_another_tree_blocks() {
    for (verify, oracle) in [
        (Receipt::Pass(OTHER_TREE), Receipt::Pass(TREE)),
        (Receipt::Pass(TREE), Receipt::Pass(OTHER_TREE)),
        (Receipt::Pass(OTHER_TREE), Receipt::Pass(OTHER_TREE)),
    ] {
        assert_eq!(
            seal(Disposition::ShipEligible, TREE, verify, oracle),
            Disposition::Block,
            "{verify:?} {oracle:?}"
        );
    }
}

#[test]
fn passing_receipts_never_raise_an_earlier_objection() {
    for prior in [Disposition::Block, Disposition::Hold] {
        assert_eq!(
            seal(prior, TREE, Receipt::Pass(TREE), Receipt::Pass(TREE)),
            prior
        );
    }
    assert_eq!(
        seal(Disposition::Hold, TREE, Receipt::Fail, Receipt::Missing),
        Disposition::Block
    );
}
