//! Reading the text files people write by hand.

use std::path::Path;

/// The byte-order mark, as it appears at the start of a UTF-8 file.
const BOM: char = '\u{feff}';

/// Read a text file a person may have written or edited themselves,
/// without the byte-order mark some Windows tools put in front of it.
///
/// PowerShell 5.1's `Set-Content -Encoding utf8` writes one, and so did
/// Notepad until 2019. It is invisible in every editor, and `trim` does
/// not count it as whitespace, so a recovery phrase saved that way failed
/// as "unknown word (word 0)" with all 24 words right, and a
/// `network.json` as a syntax error at line 1, column 1 -- exactly the
/// two files the install guide asks people to make themselves.
///
/// Removed in place rather than by copying, so a buffer that held a
/// mnemonic is not left behind un-zeroized.
pub fn read_text(path: &Path) -> std::io::Result<String> {
    let mut text = std::fs::read_to_string(path)?;
    if text.starts_with(BOM) {
        text.drain(..BOM.len_utf8());
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str, bytes: &[u8]) -> (crate::test_dir::TempDir, std::path::PathBuf) {
        let dir = crate::test_dir::TempDir::new(&format!("files-{name}"));
        std::fs::create_dir_all(&*dir).unwrap();
        let path = dir.join("text.txt");
        std::fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    #[test]
    fn a_leading_byte_order_mark_is_not_part_of_the_text() {
        let (_dir, path) = temp("bom", b"\xEF\xBB\xBF{\"chain_id\": 1}");
        assert_eq!(read_text(&path).unwrap(), "{\"chain_id\": 1}");
    }

    #[test]
    fn text_without_one_is_left_exactly_as_it_was() {
        // Only a mark at the very start is the encoding's; one anywhere
        // else is content, and not this function's to judge.
        let (_dir, path) = temp("plain", "a\u{feff}b \n".as_bytes());
        assert_eq!(read_text(&path).unwrap(), "a\u{feff}b \n");
    }
}
