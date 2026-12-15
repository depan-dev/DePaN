//! Reading and writing the wallet file, for every binary that needs a
//! key.
//!
//! One place rather than one per binary: the node, the CLI light wallet
//! and the browser wallet all unlock the same file, and three copies of
//! "how to get a passphrase and what to do with an old plain-text file"
//! would drift into three answers.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use depan_crypto::{generate_mnemonic, keypair_from_mnemonic, parse_mnemonic, wallet_file, KeyPair};
use zeroize::Zeroizing;

/// Where an unattended process gets its passphrase -- a node started by
/// a service manager has nobody at the keyboard to ask.
///
/// The environment of a process is readable by the same user that runs
/// it and by root, which is the same boundary the file's own
/// permissions draw. It is not a secret store; for a node on a shared
/// machine, a proper one is the thing to reach for.
pub const PASSPHRASE_ENV: &str = "DEPAN_WALLET_PASSPHRASE";

/// Where an unattended process finds a *file* holding its passphrase, for
/// a start where the environment is not private enough: a container's
/// environment is shown to anyone who may run `docker inspect`, a path
/// is not. The first line is the passphrase, either bare or as
/// `DEPAN_WALLET_PASSPHRASE=...` -- the line of a Docker env file, taken
/// literally the way Docker takes it -- so an existing env file can be
/// pointed at as it is. Checked before [`PASSPHRASE_ENV`].
pub const PASSPHRASE_FILE_ENV: &str = "DEPAN_WALLET_PASSPHRASE_FILE";

/// The passphrase in the file at `path`, as [`PASSPHRASE_FILE_ENV`] describes.
pub fn passphrase_from_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let contents = Zeroizing::new(
        crate::files::read_text(path)
            .map_err(|e| format!("reading the passphrase file {}: {e}", path.display()))?,
    );
    let line = contents.lines().next().unwrap_or("");
    let value = line.strip_prefix("DEPAN_WALLET_PASSPHRASE=").unwrap_or(line);
    if value.is_empty() {
        return Err(format!("the passphrase file {} has no passphrase on its first line", path.display()));
    }
    Ok(Zeroizing::new(value.to_string()))
}

/// Set by [`read_passphrase_from_stdin`]: the passphrase comes as the
/// first line of standard input rather than from a terminal.
static FROM_STDIN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Take the passphrase from the first line of standard input from now on.
///
/// For a program that starts this one -- the desktop app -- and has asked
/// the person itself. A pipe between two processes of the same user is
/// not in the process list, not in the environment, and not in a shell's
/// history, which an argument or [`PASSPHRASE_ENV`] would be.
pub fn read_passphrase_from_stdin() {
    FROM_STDIN.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// One line of standard input, without its line ending.
pub fn stdin_line() -> Result<Zeroizing<String>, String> {
    let mut line = Zeroizing::new(String::new());
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("could not read standard input: {e}"))?;
    let trimmed = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string());
    if trimmed.is_empty() {
        return Err("standard input ended before a line was given".into());
    }
    Ok(trimmed)
}

/// A wallet as loaded, and whether it was still in the old plain-text
/// form -- in which case the caller should say so, loudly.
pub struct Loaded {
    pub keypair: KeyPair,
    pub was_plain_text: bool,
    /// The payment keys kept beside it, see [`pay_key_paths`]: none until the
    /// owner asked for one.
    pub pay_keys: Vec<KeyPair>,
    /// What unlocked it, to seal a new payment key with; `None` for a
    /// plain-text wallet.
    pub passphrase: Option<Zeroizing<String>>,
}

/// The words in the wallet file at `path`, and the passphrase that opened
/// them (`None`: the file is plain text).
fn unlock(path: &Path) -> Result<(Zeroizing<String>, Option<Zeroizing<String>>), String> {
    let contents = Zeroizing::new(
        crate::files::read_text(path)
            .map_err(|e| format!("reading wallet file {}: {e} -- run `keygen` first", path.display()))?,
    );
    if wallet_file::is_sealed(&contents) {
        let passphrase = passphrase(&format!("Passphrase for {}: ", path.display()))?;
        let phrase = wallet_file::open(&contents, &passphrase).map_err(|e| e.to_string())?;
        Ok((phrase, Some(passphrase)))
    } else {
        Ok((Zeroizing::new(contents.trim().to_string()), None))
    }
}

fn keypair_of(phrase: &str, path: &Path) -> Result<KeyPair, String> {
    let mnemonic = parse_mnemonic(phrase).map_err(|e| format!("invalid mnemonic in {}: {e}", path.display()))?;
    Ok(keypair_from_mnemonic(&mnemonic, ""))
}

/// Where a wallet's payment keys live (see `depan_core::paykey`): the one in
/// force, and one asked for that waits to take effect. Beside the wallet,
/// sealed with its passphrase, and made from words of their own that nobody
/// needs to write down: the wallet's own words can always ask for a new one.
pub fn pay_key_paths(wallet: &Path) -> [PathBuf; 2] {
    let stem = wallet.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "wallet".into());
    [wallet.with_file_name(format!("{stem}.paykey.txt")), wallet.with_file_name(format!("{stem}.paykey-next.txt"))]
}

/// The payment keys beside the wallet at `wallet`, opened with the passphrase
/// that opened the wallet.
pub fn open_pay_keys(wallet: &Path, passphrase: Option<&str>) -> Result<Vec<KeyPair>, String> {
    let mut keys = Vec::new();
    for path in pay_key_paths(wallet) {
        let Ok(contents) = crate::files::read_text(&path) else {
            continue;
        };
        let contents = Zeroizing::new(contents);
        let phrase = match (wallet_file::is_sealed(&contents), passphrase) {
            (true, Some(passphrase)) => wallet_file::open(&contents, passphrase).map_err(|e| format!("{}: {e}", path.display()))?,
            (true, None) => return Err(format!("{} is sealed but the wallet is not", path.display())),
            (false, _) => Zeroizing::new(contents.trim().to_string()),
        };
        keys.push(keypair_of(&phrase, &path)?);
    }
    Ok(keys)
}

/// Make a new payment key and keep it as the one that waits, sealed with
/// `passphrase` like the wallet. Replaces one that waited before: only a
/// request on the chain makes it count, and the caller has checked there is
/// none for it.
pub fn new_pay_key(wallet: &Path, passphrase: Option<&str>) -> Result<KeyPair, String> {
    let words = Zeroizing::new(generate_mnemonic().to_string());
    let contents = match passphrase {
        Some(passphrase) => Zeroizing::new(wallet_file::seal(&words, passphrase).map_err(|e| e.to_string())?),
        None => Zeroizing::new(format!("{}\n", words.as_str())),
    };
    let [_, next] = pay_key_paths(wallet);
    let staging = next.with_extension("writing");
    let _ = std::fs::remove_file(&staging);
    write_new(&staging, &contents)?;
    std::fs::rename(&staging, &next).map_err(|e| {
        let _ = std::fs::remove_file(&staging);
        format!("writing {}: {e}", next.display())
    })?;
    keypair_of(&words, &next)
}

/// The payment key that waited is now the one in force: it takes the place
/// of the one before, which pays for nothing any more.
pub fn promote_pay_key(wallet: &Path) -> Result<(), String> {
    let [current, next] = pay_key_paths(wallet);
    std::fs::rename(&next, &current).map_err(|e| format!("moving {} to {}: {e}", next.display(), current.display()))
}

/// Unlock the wallet at `path` once and derive its key twice: one for the
/// node, one for the wallet that the node's local API serves. The payment
/// keys go with the first.
///
/// A [`KeyPair`] is deliberately not `Clone` -- a copy of a private key is
/// not something to make by accident -- so the second one is derived from
/// the same words rather than copied, with the passphrase asked only once.
pub fn load_twice(path: &Path) -> Result<(Loaded, KeyPair), String> {
    let (phrase, passphrase) = unlock(path)?;
    let pay_keys = open_pay_keys(path, passphrase.as_deref().map(String::as_str))?;
    Ok((
        Loaded { keypair: keypair_of(&phrase, path)?, was_plain_text: passphrase.is_none(), pay_keys, passphrase },
        keypair_of(&phrase, path)?,
    ))
}

/// Unlock the wallet at `path`, with the payment keys beside it.
///
/// A sealed file asks for its passphrase (from [`PASSPHRASE_ENV`], or
/// the terminal). A plain-text file still loads, because refusing would
/// lock people out of money they own -- but it is reported, so the
/// caller can tell them to seal it.
pub fn load(path: &Path) -> Result<Loaded, String> {
    let (phrase, passphrase) = unlock(path)?;
    let pay_keys = open_pay_keys(path, passphrase.as_deref().map(String::as_str))?;
    Ok(Loaded { keypair: keypair_of(&phrase, path)?, was_plain_text: passphrase.is_none(), pay_keys, passphrase })
}

/// The warning every binary prints for a plain-text wallet, worded once.
pub fn plain_text_warning(path: &Path) -> String {
    format!(
        "WARNING: {} is not encrypted. Anyone who can read that file can spend \
         everything in it. Run `depan-node encrypt --wallet {}` to seal it.",
        path.display(),
        path.display()
    )
}

/// A passphrase to unlock an existing wallet: a file or the environment if set,
/// otherwise asked for once, without echo.
pub fn passphrase(prompt: &str) -> Result<Zeroizing<String>, String> {
    if FROM_STDIN.load(std::sync::atomic::Ordering::SeqCst) {
        return stdin_line();
    }
    if let Some(path) = std::env::var_os(PASSPHRASE_FILE_ENV) {
        return passphrase_from_file(Path::new(&path));
    }
    if let Ok(value) = std::env::var(PASSPHRASE_ENV) {
        return Ok(Zeroizing::new(value));
    }
    // Only ask when somebody can answer. The prompt reads the console
    // directly rather than standard input, so a process started by a
    // service manager -- no keyboard, input redirected -- would sit at
    // it forever without a word in any log. That was found by starting
    // one exactly that way; failing fast with a reason is the fix.
    if !std::io::stdin().is_terminal() {
        return Err(format!(
            "this wallet is encrypted and there is nobody here to type its passphrase -- \
             set {PASSPHRASE_FILE_ENV} or {PASSPHRASE_ENV} for an unattended start, or run this from a terminal"
        ));
    }
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| format!("could not read a passphrase: {e}"))
}

/// A passphrase to seal a wallet with: asked for twice, so a typo does
/// not lock somebody out of their own money with a passphrase nobody
/// knows. From the environment it is taken as given.
pub fn new_passphrase() -> Result<Zeroizing<String>, String> {
    // A program piping it in has asked twice itself; once is all it sends.
    if FROM_STDIN.load(std::sync::atomic::Ordering::SeqCst) {
        return stdin_line();
    }
    if let Some(path) = std::env::var_os(PASSPHRASE_FILE_ENV) {
        return passphrase_from_file(Path::new(&path));
    }
    if let Ok(value) = std::env::var(PASSPHRASE_ENV) {
        return Ok(Zeroizing::new(value));
    }
    let first = passphrase("New passphrase: ")?;
    let second = passphrase("Same passphrase again: ")?;
    if *first != *second {
        return Err("the two passphrases do not match -- nothing was written".into());
    }
    Ok(first)
}

/// Write a sealed wallet to `path`, which must not already exist.
///
/// `create_new` rather than a check followed by a write, so nothing can
/// appear in between and be silently overwritten -- and what it would
/// overwrite is the only copy of a wallet. Owner-only on Unix; on
/// Windows the file inherits its directory's access list.
pub fn write_new(path: &Path, sealed: &str) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("writing {}: {e} -- refusing to overwrite an existing wallet", path.display()))?;
    file.write_all(sealed.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("writing {}: {e}", path.display()))
}

/// Replace a plain-text wallet at `path` with a sealed one, without a
/// moment where neither exists.
///
/// Written beside it first and then renamed over it, so an interruption
/// leaves either the old file or the new one -- never half of one, and
/// never nothing. The sealed copy is checked to open before it replaces
/// anything, because a sealed file nobody can open is worse than the
/// plain-text one it replaced.
pub fn seal_in_place(path: &Path, sealed: &str, passphrase: &str) -> Result<(), String> {
    let expected =
        Zeroizing::new(crate::files::read_text(path).map_err(|e| format!("reading {}: {e}", path.display()))?);
    let reopened = wallet_file::open(sealed, passphrase).map_err(|e| e.to_string())?;
    if reopened.trim() != expected.trim() {
        return Err("the sealed copy does not open to the same mnemonic -- nothing was replaced".into());
    }

    let staging = path.with_extension("sealing");
    let _ = std::fs::remove_file(&staging);
    write_new(&staging, sealed)?;
    std::fs::rename(&staging, path).map_err(|e| {
        let _ = std::fs::remove_file(&staging);
        format!("replacing {}: {e} -- the original is untouched", path.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon abandon abandon abandon abandon abandon abandon art";

    fn temp(name: &str) -> (crate::test_dir::TempDir, std::path::PathBuf) {
        let dir = crate::test_dir::TempDir::new(&format!("store-{name}"));
        std::fs::create_dir_all(&*dir).unwrap();
        let path = dir.join("wallet.txt");
        (dir, path)
    }

    #[test]
    fn a_payment_key_waits_beside_the_wallet_sealed_like_it_and_then_takes_over() {
        let (_dir, path) = temp("pay-keys");
        let [current, next] = pay_key_paths(&path);
        assert_eq!(current.file_name().unwrap(), "wallet.paykey.txt");
        assert_eq!(next.file_name().unwrap(), "wallet.paykey-next.txt");
        assert!(open_pay_keys(&path, Some("correct horse battery")).unwrap().is_empty(), "none until asked for");

        let first = new_pay_key(&path, Some("correct horse battery")).unwrap();
        assert!(wallet_file::is_sealed(&crate::files::read_text(&next).unwrap()), "sealed like the wallet");
        assert!(open_pay_keys(&path, Some("wrong")).is_err());
        let opened = open_pay_keys(&path, Some("correct horse battery")).unwrap();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].address(), first.address());

        promote_pay_key(&path).unwrap();
        assert!(!next.exists() && current.exists());
        let second = new_pay_key(&path, Some("correct horse battery")).unwrap();
        let opened = open_pay_keys(&path, Some("correct horse battery")).unwrap();
        assert_eq!(opened.iter().map(KeyPair::address).collect::<Vec<_>>(), vec![first.address(), second.address()], "the one in force first");

        let third = new_pay_key(&path, Some("correct horse battery")).unwrap();
        assert_eq!(open_pay_keys(&path, Some("correct horse battery")).unwrap()[1].address(), third.address(), "a new one replaces the one that waited");

        let (_dir, plain) = temp("pay-keys-plain");
        new_pay_key(&plain, None).unwrap();
        assert!(!wallet_file::is_sealed(&crate::files::read_text(&pay_key_paths(&plain)[1]).unwrap()), "plain like a plain wallet");
        assert_eq!(open_pay_keys(&plain, None).unwrap().len(), 1);
        let _ = PHRASE;
    }

    #[test]
    fn a_passphrase_file_is_read_bare_or_as_a_docker_env_line() {
        let (_dir, path) = temp("passphrase-file");
        std::fs::write(&path, "DEPAN_WALLET_PASSPHRASE=a \"quoted\" $phrase # kept
").unwrap();
        assert_eq!(*passphrase_from_file(&path).unwrap(), "a \"quoted\" $phrase # kept", "taken literally, like Docker");
        std::fs::write(&path, "just the passphrase
second line").unwrap();
        assert_eq!(*passphrase_from_file(&path).unwrap(), "just the passphrase");
        std::fs::write(&path, "DEPAN_WALLET_PASSPHRASE=
").unwrap();
        assert!(passphrase_from_file(&path).is_err(), "an empty passphrase is refused");
        assert!(passphrase_from_file(&path.with_extension("missing")).is_err());
    }

    #[test]
    fn sealing_in_place_keeps_the_address_and_removes_the_plain_text() {
        let (_dir, path) = temp("in-place");
        std::fs::write(&path, PHRASE).unwrap();
        let before = parse_mnemonic(PHRASE).map(|m| keypair_from_mnemonic(&m, "").address()).unwrap();

        let sealed = wallet_file::seal(PHRASE, "a long enough passphrase").unwrap();
        seal_in_place(&path, &sealed, "a long enough passphrase").unwrap();

        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(wallet_file::is_sealed(&on_disk), "the file is sealed now");
        assert!(!on_disk.contains("abandon"), "and the mnemonic is no longer readable in it");
        assert!(!path.with_extension("sealing").exists(), "and no staging copy is left behind");

        let phrase = wallet_file::open(&on_disk, "a long enough passphrase").unwrap();
        let after = keypair_from_mnemonic(&parse_mnemonic(&phrase).unwrap(), "").address();
        assert_eq!(before, after, "sealing moved no funds");
    }

    #[test]
    fn a_sealed_copy_that_does_not_match_replaces_nothing() {
        // The guard against the worst outcome: swapping a working
        // wallet for a sealed file of some *other* mnemonic.
        let (_dir, path) = temp("mismatch");
        std::fs::write(&path, PHRASE).unwrap();
        let other = wallet_file::seal("legal winner thank year wave sausage worth useful legal winner thank yellow", "a long enough passphrase").unwrap();

        assert!(seal_in_place(&path, &other, "a long enough passphrase").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), PHRASE, "the original is untouched");
    }

    #[test]
    fn a_recovery_phrase_saved_by_powershell_restores_the_same_wallet() {
        // The install guide's restore step: the 24 words in a text file,
        // then `encrypt`. Saved with PowerShell 5.1's `-Encoding utf8`, the
        // file starts with a byte-order mark, and both loading and sealing
        // used to refuse it as "unknown word (word 0)".
        let (_dir, path) = temp("bom");
        let with_bom = format!("\u{feff}{PHRASE}\r\n");
        std::fs::write(&path, &with_bom).unwrap();
        let expected = keypair_from_mnemonic(&parse_mnemonic(PHRASE).unwrap(), "").address();

        let loaded = load(&path).expect("a phrase with a byte-order mark still loads");
        assert_eq!(loaded.keypair.address(), expected, "and it is the same wallet");

        let sealed = wallet_file::seal(PHRASE, "a long enough passphrase").unwrap();
        seal_in_place(&path, &sealed, "a long enough passphrase").expect("and it can be sealed in place");
        let phrase = wallet_file::open(&std::fs::read_to_string(&path).unwrap(), "a long enough passphrase").unwrap();
        assert_eq!(keypair_from_mnemonic(&parse_mnemonic(&phrase).unwrap(), "").address(), expected);
    }

    #[test]
    fn a_new_wallet_never_overwrites_an_old_one() {
        let (_dir, path) = temp("no-clobber");
        std::fs::write(&path, PHRASE).unwrap();
        assert!(write_new(&path, "{}").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), PHRASE);
    }

    #[test]
    fn a_new_wallet_file_is_readable_by_its_owner_alone() {
        // Encrypted or not, there is no reason anyone else on the
        // machine should be able to read it -- the passphrase is the
        // second line of defence, not the only one.
        let (_dir, path) = temp("permissions");
        write_new(&path, "{}").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "a wallet file must not be readable by anyone else");
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
    }
}
