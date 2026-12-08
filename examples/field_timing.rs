//! Исследовательский тест времени обработки публичных тестовых ключей.
//! Не доказательство constant-time. Не использовать генератор для ключей.
use softgreengrass::{seal_record, Header, Suite};
use std::{hint::black_box, time::Instant};

const SAMPLES: usize = 2000;

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn main() {
    println!("suite,class,elapsed_ns");
    let mut rng = 0x7d35_9ef4_1752_9c83;
    for (name, suite) in [
        ("absolute-255", Suite::Absolute255),
        ("absolute-521", Suite::Absolute521),
    ] {
        let h = Header::new(suite, 4096, 1, [0x42; 32]).unwrap();
        let t = suite.tag_bytes();
        let plain = [0x31; 4096];
        let mut fixed = vec![0x23; h.record_key_bytes()];
        fixed[4096] = 0;
        fixed[4096 + t] = 0;
        let mut classes = vec![false; 2 * SAMPLES];
        classes[SAMPLES..].fill(true);
        for i in (1..classes.len()).rev() {
            classes.swap(i, next(&mut rng) as usize % (i + 1));
        }
        let mut random = fixed.clone();
        let mut results = Vec::with_capacity(classes.len());
        // Прогрев без измерения; используются только лабораторные данные.
        for _ in 0..100 {
            black_box(seal_record(&h, 1, &plain, &fixed).unwrap());
        }
        for class in classes {
            for b in &mut random[4096..] {
                *b = next(&mut rng) as u8;
            }
            random[4096] &= if t == 66 { 1 } else { 127 };
            random[4096 + t] &= if t == 66 { 1 } else { 127 };
            random[4096 + t - 1] &= 127;
            random[4096 + 2 * t - 1] &= 127;
            let key = if class { &random } else { &fixed };
            let start = Instant::now();
            let record = seal_record(black_box(&h), 1, black_box(&plain), black_box(key)).unwrap();
            let elapsed = start.elapsed().as_nanos();
            black_box(record);
            results.push((u8::from(class), elapsed));
        }
        // Вывод вне измеряемого участка.
        for (class, elapsed) in results {
            println!("{name},{class},{elapsed}");
        }
    }
}
