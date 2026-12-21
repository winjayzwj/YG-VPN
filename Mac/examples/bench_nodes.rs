//! Offline Release comparison. Setup, fixture generation and teardown stay
//! outside the clock. "paste" includes parsing and UUID allocation.
use serde_json::json;
use std::{hint::black_box, net::Ipv4Addr, time::Instant};
use yg_vpn::{library::Library, profile::parse, sources::Source};

fn measure<I, O>(
    label: &str,
    count: usize,
    prep: impl Fn() -> I,
    run: impl Fn(I) -> O,
    check: impl Fn(&O),
) {
    let mut times = vec![];
    for i in 0..34 {
        let input = black_box(prep());
        let start = Instant::now();
        let out = black_box(run(input));
        let ns = start.elapsed().as_nanos();
        check(&out);
        if i >= 3 {
            times.push(ns)
        }
    }
    times.sort_unstable();
    println!("{label},{count},{},{},{}", times[0], times[15], times[29]);
}

fn main() {
    println!("case,n,min_ns,median_ns,p95_ns");
    for n in [10, 100, 500, 1000] {
        let raw = (0..n)
            .map(|i| format!("socks5://proxy-{i:04}.example.test:1080#Endpoint-{i:04}"))
            .collect::<Vec<_>>()
            .join("\n");
        let nodes = parse(&raw, "").unwrap();
        let mut base = Library::default();
        base.import(nodes.clone()).unwrap();
        let sub = Source::new("test", "https://nodes.example.test/list").unwrap();
        let mut existing = Library::default();
        existing.replace(sub.clone(), nodes.clone()).unwrap();
        let mut rotated = nodes.clone();
        rotated.reverse();
        for p in &mut rotated {
            p.id = uuid::Uuid::new_v4()
        }
        let valid = |lib: &Library| {
            assert_eq!(lib.nodes.len(), n);
            assert_eq!(lib.active().unwrap().host(), "proxy-0000.example.test")
        };
        measure(
            "import",
            n,
            || nodes.clone(),
            |input| {
                let mut l = Library::default();
                assert_eq!(l.import(input).unwrap(), n);
                l
            },
            valid,
        );
        // Some providers issue many different identities for a single host.
        for shape in ["shared_password", "shared_uuid", "shared_pin"] {
            let mut batch = nodes.clone();
            for (i, p) in batch.iter_mut().enumerate() {
                p.data["server"] = json!("shared.example.test");
                match shape {
                    "shared_password" => {
                        p.data["username"] = json!("fixture");
                        p.data["password"] = json!(format!("sample-{i}"));
                    }
                    "shared_uuid" => {
                        p.data["type"] = json!("vless");
                        p.data["uuid"] = json!(p.id);
                    }
                    _ => p.expected = Some(Ipv4Addr::new(8, 8, (i / 256) as u8, i as u8).into()),
                }
            }
            measure(
                shape,
                n,
                || batch.clone(),
                |input| {
                    let mut lib = Library::default();
                    assert_eq!(lib.import(input).unwrap(), n);
                    lib
                },
                |lib| {
                    assert!(lib.nodes.iter().eq(batch.iter()));
                    assert_eq!(lib.selected, Some(batch[0].id));
                },
            );
        }
        for (label, i) in [
            ("repeat_first", 0),
            ("repeat_middle", n / 2),
            ("repeat_last", n - 1),
        ] {
            measure(
                label,
                n,
                || (base.clone(), vec![nodes[i].clone()]),
                |(mut lib, batch)| {
                    assert_eq!(lib.import(batch).unwrap(), 0);
                    lib
                },
                valid,
            );
        }
        measure(
            "duplicates",
            n,
            || (base.clone(), nodes.clone()),
            |(mut l, input)| {
                assert_eq!(l.import(input).unwrap(), 0);
                l
            },
            valid,
        );
        measure(
            "duplicates_reversed",
            n,
            || (base.clone(), rotated.clone()),
            |(mut l, input)| {
                assert_eq!(l.import(input).unwrap(), 0);
                l
            },
            valid,
        );
        measure(
            "paste",
            n,
            || (),
            |_| {
                let mut l = Library::default();
                l.import(parse(black_box(&raw), "").unwrap()).unwrap();
                l
            },
            valid,
        );
        measure(
            "refresh",
            n,
            || (existing.clone(), rotated.clone(), sub.clone()),
            |(mut l, input, s)| {
                l.replace(s, input).unwrap();
                l
            },
            valid,
        );
        // Batch this operation to avoid timing single atomic increments near
        // the system clock's resolution. Includes drop for the first 63 copies.
        measure(
            "snapshot64",
            n,
            || (),
            |_| {
                for _ in 1..64 {
                    drop(black_box(black_box(&base).clone()))
                }
                black_box(&base).clone()
            },
            valid,
        );
        measure(
            "paste_encode",
            n,
            || (),
            |_| {
                let mut l = Library::default();
                l.import(parse(black_box(&raw), "").unwrap()).unwrap();
                serde_json::to_vec(&l).unwrap()
            },
            |data| valid(&serde_json::from_slice(data).unwrap()),
        );
    }
}
