//! Compare the original node page's full scan with the production search.
//! Both consume the count and the first 24 rows. No rendering or network.
use std::{hint::black_box, time::Instant};
use yg_vpn::{
    library::{Library, NodeSearch},
    profile::parse,
};

fn median(mut run: impl FnMut()) -> u128 {
    let mut samples = vec![];
    for i in 0..34 {
        let t = Instant::now();
        for _ in 0..64 {
            run();
        }
        if i >= 3 {
            samples.push(t.elapsed().as_nanos() / 64)
        }
    }
    samples.sort_unstable();
    samples[15]
}

fn main() {
    println!("nodes,query,scan_ns,first_ns,repeat_ns");
    for size in [10, 100, 500, 1000] {
        let mut lib = Library::default();
        let lines = (0..size)
            .map(|i| format!("n{i}.example.test:1080"))
            .collect::<Vec<_>>()
            .join("\n");
        lib.import(parse(&lines, "").unwrap()).unwrap();
        for query in ["", "n1", "EXAMPLE", "absent"] {
            let nodes = &lib.nodes;
            let original = || {
                let q = black_box(query).trim().to_lowercase();
                let all = black_box(nodes)
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| {
                        q.is_empty()
                            || n.name.to_lowercase().contains(&q)
                            || n.host().to_lowercase().contains(&q)
                            || n.kind().contains(&q)
                    })
                    .collect::<Vec<_>>();
                black_box(&all[..all.len().min(24)]);
                all.len()
            };
            let filtered = |cache: &mut NodeSearch| {
                let results = cache.indices(black_box(nodes), black_box(query), false);
                let page = results
                    .iter()
                    .take(24)
                    .map(|&i| (i, &nodes[i]))
                    .collect::<Vec<_>>();
                black_box(&page);
                results.len()
            };
            let mut cache = NodeSearch::default();
            let n = original();
            assert_eq!(filtered(&mut cache), n);
            let scan = median(|| assert_eq!(original(), n));
            let first = median(|| assert_eq!(filtered(&mut NodeSearch::default()), n));
            let repeat = median(|| assert_eq!(filtered(&mut cache), n));
            println!("{size},{query},{scan},{first},{repeat}");
        }
    }
}
