//! Parity test: the `srx-store` move-preview resolver copy must agree with the
//! real `srx-kit::roam::resolve_inherited_things`. `crates/srx` sees both.

use std::collections::BTreeSet;

use srx_proto::{RoamInheritMode, RoamPlaceDto, RoamPlaceKind, RoamThingDto, RoamThingKind};
use srx_store::KernelStore;

fn pl(id: &str, parent: Option<&str>, inherit: bool) -> RoamPlaceDto {
    RoamPlaceDto {
        place_id: id.to_owned(),
        parent_id: parent.map(str::to_owned),
        kind: if id == "global" {
            RoamPlaceKind::Global
        } else {
            RoamPlaceKind::Project
        },
        title: id.to_owned(),
        private_flag: false,
        inherit_things: inherit,
        pinned: false,
        archived: false,
        updated_ns: 100,
    }
}

fn th(id: &str, place_id: &str, title: &str, mode: RoamInheritMode) -> RoamThingDto {
    RoamThingDto {
        thing_id: id.to_owned(),
        place_id: place_id.to_owned(),
        kind: RoamThingKind::Instructions,
        inherit_mode: mode,
        title: title.to_owned(),
        payload_json: "{}".to_owned(),
        updated_ns: 100,
    }
}

// Expected lost titles from the real resolver: inherited keys before minus after.
fn lost_via_kit(
    places: &[RoamPlaceDto],
    things: &[RoamThingDto],
    place_id: &str,
    target_parent: &str,
) -> Vec<String> {
    let keys = |ps: &[RoamPlaceDto]| -> BTreeSet<(u8, String)> {
        srx_kit::roam::resolve_inherited_things(ps, things, place_id)
            .into_iter()
            .filter(|rt| rt.inherited_from.is_some())
            .map(|rt| (rt.thing.kind as u8, rt.thing.title))
            .collect()
    };
    let before = keys(places);
    let after_places: Vec<RoamPlaceDto> = places
        .iter()
        .cloned()
        .map(|mut p| {
            if p.place_id == place_id {
                p.parent_id = Some(target_parent.to_owned());
            }
            p
        })
        .collect();
    let after = keys(&after_places);
    before.difference(&after).map(|(_, t)| t.clone()).collect()
}

#[test]
fn move_preview_matches_srx_kit_resolver() -> Result<(), Box<dyn std::error::Error>> {
    let places = vec![
        pl("global", None, true),
        pl("mid", Some("global"), true),
        pl("sub", Some("mid"), true),
        pl("leaf", Some("sub"), true),
        pl("other", Some("global"), true),
        pl("wall", Some("global"), false),
    ];
    let things = vec![
        th("g-rules", "global", "Rules", RoamInheritMode::Inherit),
        th("g-legacy", "global", "Legacy", RoamInheritMode::Inherit),
        th("m-rules", "mid", "Rules", RoamInheritMode::OverrideHere),
        th("s-legacy", "sub", "Legacy", RoamInheritMode::DisableHere),
        th("o-rules", "other", "Rules", RoamInheritMode::DisableHere),
        th("w-wall", "wall", "Wall", RoamInheritMode::Inherit),
    ];
    let store = KernelStore::open_in_memory()?;
    for p in &places {
        store.upsert_roam_place(p, 100)?;
    }
    for t in &things {
        store.upsert_roam_thing(t, 100)?;
    }
    let moves = [
        ("leaf", "other"),
        ("leaf", "sub"),
        ("sub", "other"),
        ("leaf", "wall"),
        ("mid", "other"),
    ];
    for (place_id, target) in moves {
        let preview = store.move_roam_place(place_id, target, true, 200)?;
        let mut got = preview.lost_inherited_things.clone();
        got.sort();
        let mut want = lost_via_kit(&places, &things, place_id, target);
        want.sort();
        assert_eq!(got, want, "move {place_id} -> {target}");
    }
    Ok(())
}
