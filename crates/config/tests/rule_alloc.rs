#![allow(unsafe_code, reason = "count the allocations a rule line costs")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use concord_config::{parse_rule, read_document};

struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: allocation and deallocation are delegated to System with unchanged arguments.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
        // SAFETY: the caller satisfies GlobalAlloc's contract for this layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the block was allocated through System with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn a_rule_line_allocates_only_what_the_rule_keeps() {
    ALLOCATIONS.set(0);
    let rule = parse_rule("DOMAIN-SUFFIX,example.com,Proxy").unwrap();
    // The payload, the target and the line.
    assert_eq!(ALLOCATIONS.get(), 3, "{rule:?}");
}

#[test]
fn writing_rules_out_does_not_allocate_per_rule() {
    let lines: String = (0..1000)
        .map(|i| format!("  - DOMAIN-SUFFIX,host{i}.example.com,DIRECT\n"))
        .collect();
    let document = read_document(format!("rules:\n{lines}").as_bytes()).unwrap();
    ALLOCATIONS.set(0);
    let text = document.to_text();
    let allocations = ALLOCATIONS.get();
    assert!(text.contains("host999.example.com"));
    assert!(allocations < 500, "{allocations}");
}
