//! Measure allocations only on the calling thread and inside the public constructor.
#![allow(unsafe_code)]

use sha2::{Digest, Sha256};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::BTreeMap,
};
use verysync_sidecar::{folders::DeliveryBatch, folders::DeliveryFile, DeviceId, Error, FolderId};

thread_local! {
    static ALLOCATED: Cell<Option<usize>> = const { Cell::new(None) };
}

struct ObservedAllocator;

// SAFETY: Return and release storage through the same system allocator.
// The calling thread's preinitialized counter adds no allocation of its own.
unsafe impl GlobalAlloc for ObservedAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATED.try_with(|count| {
            if let Some(bytes) = count.get() {
                count.set(Some(bytes.saturating_add(layout.size())));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: ObservedAllocator = ObservedAllocator;

fn measure<T>(call: impl FnOnce() -> T) -> (T, usize) {
    ALLOCATED.with(|counter| counter.set(Some(0)));
    let result = call();
    let bytes = ALLOCATED.with(|counter| counter.replace(None).unwrap());
    (result, bytes)
}

#[test]
fn path_bounds_are_checked_before_copying_components() {
    for (input, accepted) in [
        ("a".repeat(4096), true),
        ("a".repeat(4097), false),
        (["a"; 128].join("/"), true),
        (["a"; 129].join("/"), false),
        ("a/../b".into(), false),
    ] {
        let (result, allocated) = match verysync_sidecar::RelativeSubpath::parse(&input) {
            Ok(path) => measure(|| DeliveryFile::new(&path, 0, [0; 32])),
            Err(_) => measure(|| {
                verysync_sidecar::RelativeSubpath::parse(&input)
                    .and_then(|path| DeliveryFile::new(&path, 0, [0; 32]))
            }),
        };
        println!(
            "path bytes={} accepted={} allocated={allocated}",
            input.len(),
            result.is_ok()
        );
        if accepted {
            let file = result.unwrap();
            assert_eq!(file.components().join("/"), input);
        } else {
            match input.as_str() {
                "a/../b" => assert!(matches!(result, Err(Error::InvalidInput { .. }))),
                _ => assert!(matches!(
                    result,
                    Err(Error::LimitExceeded {
                        limit: 4096 | 128,
                        ..
                    })
                )),
            }
            assert_eq!(allocated, 0);
        }
    }
}

fn device(letter: char) -> DeviceId {
    let group = letter.to_string().repeat(7);
    DeviceId::parse(&[group.as_str(); 8].join("-")).unwrap()
}

fn files(count: usize) -> Vec<DeliveryFile> {
    (0..count)
        .map(|index| {
            DeliveryFile::new(
                &verysync_sidecar::RelativeSubpath::parse(&format!("selected/{index}")).unwrap(),
                index as u64,
                [0; 32],
            )
            .unwrap()
        })
        .collect()
}

#[test]
fn batch_bounds_are_checked_before_allocating_and_legal_fingerprints_stay_stable() {
    let folder = FolderId::parse("source").unwrap();
    let target = FolderId::parse("target").unwrap();
    let source = device('A');
    for count in [0, 1024, 1025] {
        let files = files(count);
        let peer = device('B');
        let map = BTreeMap::from([(peer.clone(), target.clone())]);
        let canonical =
            serde_json::to_vec(&("verysync-delivery-v1", &source, &folder, &files, &map)).unwrap();
        let (source, folder, target) = (source.clone(), folder.clone(), target.clone());
        let (result, allocated) =
            measure(move || DeliveryBatch::new(source, folder, files, [(peer, target)]));
        println!(
            "batch files={count} accepted={} allocated={allocated}",
            result.is_ok()
        );
        if count == 1024 {
            let batch = result.unwrap();
            assert_eq!(batch.files()[1023].components(), &["selected", "1023"]);
            assert_eq!(
                *batch.fingerprint(),
                <[u8; 32]>::from(Sha256::digest(canonical))
            );
        } else {
            if count == 0 {
                assert!(matches!(
                    result,
                    Err(Error::InvalidInput {
                        reason: "delivery requires distinct, nonempty file selections",
                        ..
                    })
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(Error::LimitExceeded {
                        resource: verysync_sidecar::operation::LimitResource::InputItems,
                        limit: 1024,
                        ..
                    })
                ));
            }
            assert_eq!(allocated, 0);
        }
    }
    let repeated = DeliveryFile::new(
        &verysync_sidecar::RelativeSubpath::parse("same").unwrap(),
        1,
        [1; 32],
    )
    .unwrap();
    assert!(DeliveryBatch::new(
        source.clone(),
        folder.clone(),
        vec![repeated.clone(), repeated],
        [(device('B'), target.clone())]
    )
    .is_err());
    let recipients = |last: char| ('B'..=last).map(|letter| (device(letter), target.clone()));
    assert!(DeliveryBatch::new(source.clone(), folder.clone(), files(1), recipients('Q')).is_ok());
    assert!(DeliveryBatch::new(source, folder, files(1), recipients('R')).is_err());
}
