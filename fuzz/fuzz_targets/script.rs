//! De-obfuscation of PowerShell and VBScript: joined strings, character codes, base64, gzip, simple keys.
#![no_main]

use libfuzzer_sys::fuzz_target;
use parsers::unhide::{Lang, unhide};

fuzz_target!(|data: &[u8]| {
    let Some((&lang, text)) = data.split_first() else { return };
    let text = String::from_utf8_lossy(text);
    let lang = if lang & 1 == 0 { Lang::PowerShell } else { Lang::VbScript };
    let _ = unhide(&text, lang, &|word| word.contains("http"));
});
