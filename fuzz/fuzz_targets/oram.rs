#![no_main]
use libfuzzer_sys::fuzz_target;
use softgreengrass::oram::{MemoryStore, Oram};

fuzz_target!(|data: &[u8]| {
    let mut oram = Oram::new(MemoryStore::default(), 8, 32, 32).unwrap();
    let mut model = [[0u8; 32]; 8];
    for cmd in data.chunks(3).take(48) {
        if cmd.len() != 3 {
            break;
        }
        let id = usize::from(cmd[0] % 8);
        let new = [cmd[2]; 32];
        let value = (cmd[1] & 1 == 1).then_some(new.as_slice());
        let old = oram.access(id, value).unwrap();
        assert_eq!(&old[..], &model[id]);
        if value.is_some() {
            model[id] = new;
        }
    }
    assert!(oram.access(8, None).is_err());
    assert!(!oram.poisoned());
});
