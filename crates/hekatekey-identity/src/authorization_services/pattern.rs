//! Regular expressions as Java reads them, which policies are written for.
//!
//! Java's `\d`, `\w`, `\s` and `(?i)` know ASCII only and its `.` stops at
//! more line ends than Rust's. A pattern is rewritten so that it means the
//! same here; one that has something else the two read differently, or that
//! this engine lacks, is refused.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, PoisonError};

use regex::{Regex, RegexBuilder};

/// The longest pattern read.
const MAX_LENGTH: usize = 1_000;

/// How many compiled patterns are kept, of all resource servers together.
const KEPT: usize = 250;

static COMPILED: LazyLock<Mutex<HashMap<String, Regex>>> = LazyLock::new(Mutex::default);

/// [`whole_match`] of a policy that is evaluated: compiled once, and again
/// only after many others.
pub(super) fn compiled(pattern: &str) -> Result<Regex, String> {
    let kept = || COMPILED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(known) = kept().get(pattern) {
        return Ok(known.clone());
    }
    let new = whole_match(pattern)?;
    let mut kept = kept();
    if kept.len() >= KEPT {
        kept.clear();
    }
    kept.insert(pattern.to_string(), new.clone());
    Ok(new)
}

/// `pattern`, which must match a whole value. The error says what of it
/// cannot be evaluated here.
pub(super) fn whole_match(pattern: &str) -> Result<Regex, String> {
    if pattern.chars().count() > MAX_LENGTH {
        return Err(format!("it is longer than {MAX_LENGTH} characters"));
    }
    let rust = Reader {
        rest: pattern.chars().collect::<Vec<_>>().into_iter().peekable(),
        out: String::new(),
    }
    .whole()?;
    RegexBuilder::new(&format!(r"\A(?:{rust})\z"))
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 18)
        .build()
        .map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => "it is too large".to_string(),
            _ => "it is not valid".to_string(),
        })
}

struct Reader {
    rest: std::iter::Peekable<std::vec::IntoIter<char>>,
    out: String,
}

/// The flags in effect.
#[derive(Clone, Copy, Default)]
struct Flags {
    any_case: bool,
    dot_all: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum After {
    /// The start of a branch: nothing to repeat.
    Nothing,
    Something,
    Quantifier,
}

/// `\d`, `\w` or `\s`, as the inside of a class.
fn ascii_class(letter: char) -> Option<&'static str> {
    match letter {
        'd' => Some("0-9"),
        'w' => Some("a-zA-Z_0-9"),
        's' => Some(r"\x{20}\t\n\x{0B}\x{0C}\r"),
        _ => None,
    }
}

fn no<T>(what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{what} is not supported"))
}

impl Reader {
    fn whole(mut self) -> Result<String, String> {
        let mut flags = Flags::default();
        let mut groups: Vec<Flags> = Vec::new();
        let mut after = After::Nothing;
        while let Some(c) = self.rest.next() {
            match c {
                '(' => {
                    groups.push(flags);
                    self.out.push_str("(?:");
                    after = After::Nothing;
                    if self.rest.next_if_eq(&'?').is_some() {
                        let (inside, whole_group) = self.group(flags)?;
                        flags = inside;
                        if !whole_group {
                            // `(?i)`: until the end of the group it is in.
                            groups.pop();
                            self.out.push(')');
                        }
                    }
                }
                ')' => {
                    flags = groups.pop().ok_or("an unmatched )")?;
                    self.out.push(')');
                    after = After::Something;
                }
                '|' => {
                    self.out.push('|');
                    after = After::Nothing;
                }
                '*' | '+' | '?' | '{' => {
                    match after {
                        After::Nothing => return no("a quantifier after nothing"),
                        // The laziest match of a whole value is a match.
                        After::Quantifier if c == '?' => {}
                        After::Quantifier => return no("a possessive or repeated quantifier"),
                        After::Something => {}
                    }
                    let lazy = after == After::Quantifier;
                    self.out.push(c);
                    if c == '{' {
                        self.bounds()?;
                    }
                    after = if lazy {
                        After::Nothing
                    } else {
                        After::Quantifier
                    };
                }
                '^' => {
                    self.out.push('^');
                    after = After::Nothing;
                }
                // In the middle, Java's also stands before a last line end.
                '$' => {
                    if !groups.is_empty() || !matches!(self.rest.peek(), None | Some('|')) {
                        return no("a $ that is not at the end");
                    }
                    self.out.push('$');
                    after = After::Nothing;
                }
                '.' => {
                    self.out.push_str(if flags.dot_all {
                        r"(?s:.)"
                    } else {
                        r"[^\n\r\x{85}\x{2028}\x{2029}]"
                    });
                    after = After::Something;
                }
                '[' => {
                    self.class(flags)?;
                    after = After::Something;
                }
                '\\' => {
                    match self.rest.peek().copied() {
                        Some(letter) if ascii_class(letter.to_ascii_lowercase()).is_some() => {
                            self.rest.next();
                            self.perl(letter);
                        }
                        _ => {
                            let c = self.escaped()?;
                            self.literal(c, flags);
                        }
                    }
                    after = After::Something;
                }
                c => {
                    self.literal(c, flags);
                    after = After::Something;
                }
            }
        }
        if !groups.is_empty() {
            return Err("an unmatched (".into());
        }
        Ok(self.out)
    }

    /// After `(?`: the flags inside, and whether there is an inside.
    fn group(&mut self, mut flags: Flags) -> Result<(Flags, bool), String> {
        if self.rest.next_if_eq(&'<').is_some() {
            if !self.rest.peek().is_some_and(char::is_ascii_alphabetic) {
                return no("look-around");
            }
            while self.rest.next_if(char::is_ascii_alphanumeric).is_some() {}
            return match self.rest.next() {
                Some('>') => Ok((flags, true)),
                _ => Err("a group without a name".into()),
            };
        }
        let mut on = true;
        loop {
            match self.rest.next() {
                Some(':') => return Ok((flags, true)),
                Some(')') => return Ok((flags, false)),
                Some('-') => on = false,
                Some('i') => flags.any_case = on,
                Some('s') => flags.dot_all = on,
                Some('=' | '!') => return no("look-around"),
                Some(c) => return no(format!("(?{c}")),
                None => return Err("an unmatched (".into()),
            }
        }
    }

    /// After `{`: `n}`, `n,}` or `n,m}`.
    fn bounds(&mut self) -> Result<(), String> {
        let mut commas = 0;
        let mut digits = 0;
        for c in self.rest.by_ref() {
            self.out.push(c);
            match c {
                '0'..='9' => digits += 1,
                ',' if digits > 0 && commas == 0 => commas = 1,
                '}' if digits > 0 => return Ok(()),
                _ => break,
            }
        }
        no("a { that starts no repetition")
    }

    /// The character an escape stands for, after the `\`.
    fn escaped(&mut self) -> Result<char, String> {
        let c = self.rest.next().ok_or("a \\ at the end")?;
        Ok(match c {
            't' => '\t',
            'n' => '\n',
            'r' => '\r',
            'f' => '\x0C',
            'a' => '\x07',
            'e' => '\x1B',
            'x' | 'u' => {
                let wanted = if c == 'x' { 2 } else { 4 };
                let digits: String = self.rest.by_ref().take(wanted).collect();
                (Some(&digits).filter(|d| d.len() == wanted))
                    .and_then(|digits| u32::from_str_radix(digits, 16).ok())
                    .and_then(char::from_u32)
                    .ok_or_else(|| format!("\\{c}{digits} is not supported"))?
            }
            c if c.is_ascii_alphanumeric() => return no(format!("\\{c}")),
            c => c,
        })
    }

    fn perl(&mut self, letter: char) {
        let inside = ascii_class(letter.to_ascii_lowercase()).unwrap_or_default();
        let not = if letter.is_ascii_uppercase() { "^" } else { "" };
        self.out.push_str(&format!("[{not}{inside}]"));
    }

    fn literal(&mut self, c: char, flags: Flags) {
        if flags.any_case && c.is_ascii_alphabetic() {
            let (lower, upper) = (c.to_ascii_lowercase(), c.to_ascii_uppercase());
            self.out.push_str(&format!("[{lower}{upper}]"));
        } else {
            self.out.push_str(&format!(r"\x{{{:X}}}", c as u32));
        }
    }

    /// After `[`: characters, ranges and `\d` and its like.
    fn class(&mut self, flags: Flags) -> Result<(), String> {
        self.out.push('[');
        if self.rest.next_if_eq(&'^').is_some() {
            self.out.push('^');
        }
        let mut empty = true;
        loop {
            let c = match self.rest.next() {
                None => return Err("an unmatched [".into()),
                Some(']') if !empty => {
                    self.out.push(']');
                    return Ok(());
                }
                Some('[') => return no("a class in a class"),
                Some('&') if self.rest.peek() == Some(&'&') => return no("&&"),
                Some('\\') => match self.rest.peek().copied() {
                    Some(letter) if ascii_class(letter.to_ascii_lowercase()).is_some() => {
                        self.rest.next();
                        self.perl(letter);
                        // A `-` after it is one, or starts a range.
                        empty = false;
                        continue;
                    }
                    _ => self.escaped()?,
                },
                Some(c) => c,
            };
            empty = false;
            let mut last = c;
            if self.rest.peek() == Some(&'-') {
                let mut ahead = self.rest.clone();
                ahead.next();
                if ahead.peek() != Some(&']') {
                    self.rest.next();
                    last = match self.rest.next() {
                        None => return Err("an unmatched [".into()),
                        Some('[') => return no("a class in a class"),
                        Some('\\') => self.escaped()?,
                        Some(c) => c,
                    };
                    if last < c {
                        return Err("a range is the wrong way round".into());
                    }
                }
            }
            self.range(c, last);
            if flags.any_case {
                for (from, until, to) in [('a', 'z', 'A'), ('A', 'Z', 'a')] {
                    let (first, last) = (c.max(from), last.min(until));
                    if first <= last {
                        let moved = |c: char| (c as u8 - from as u8 + to as u8) as char;
                        self.range(moved(first), moved(last));
                    }
                }
            }
        }
    }

    fn range(&mut self, first: char, last: char) {
        let (first, last) = (first as u32, last as u32);
        self.out
            .push_str(&format!(r"\x{{{first:X}}}-\x{{{last:X}}}"));
    }
}

#[cfg(test)]
mod tests {
    use super::{compiled, whole_match, COMPILED, KEPT};

    #[test]
    fn only_so_many_compiled_patterns_are_kept() {
        for i in 0..KEPT + 10 {
            assert!(compiled(&format!("a{i}"))
                .unwrap()
                .is_match(&format!("a{i}")));
        }
        assert!(COMPILED.lock().unwrap().len() <= KEPT);
        assert!(compiled("(").is_err());
    }

    #[test]
    fn a_pattern_means_what_it_means_in_java() {
        for (pattern, yes, no) in [
            (r"\d+", &["42"][..], &["\u{664}\u{662}", "4a", ""][..]),
            (r"\w+", &["a_1"], &["\u{e9}", "a-b"]),
            (r"\s", &[" ", "\u{b}"], &["\u{a0}", "\u{2003}"]),
            (r"\D\W\S", &["a-b"], &["1-b", "aab", "a- "]),
            (
                "a.c",
                &["abc", "a\u{e9}c"],
                &["a\nc", "a\rc", "a\u{85}c", "a\u{2028}c"],
            ),
            ("(?s)a.c", &["a\nc"], &[]),
            ("(?i)k[a-c]s", &["KBS", "kas"], &["\u{212a}as", "ka\u{17f}"]),
            ("(?i)\u{e9}", &["\u{e9}"], &["\u{c9}"]),
            ("a(?i:b)c", &["aBc"], &["aBC"]),
            ("a((?i)b)c", &["aBc"], &["aBC"]),
            ("a|b", &["a", "b"], &["ab", "a\n"]),
            (r"[^\d.-]+", &["ab"], &["1", ".", "-"]),
            (
                r"[\w.+-]+@x\.org",
                &["a.b+c-d@x.org"],
                &["a@x-org", "\u{e9}@x.org"],
            ),
            (r"[\w-]+", &["a-b"], &["a.b"]),
            (r"[\d-z]", &["1", "-", "z"], &["m"]),
            (r"[\w-\d]", &["-", "5"], &["."]),
            (r"[\s-_]", &["-", "_"], &["A"]),
            (r"[\w--/]", &["a", "-", ".", "/"], &["+"]),
            (r"[\w-\.]+@x", &["a-.b@x"], &["a+@x"]),
            (r"[^\w-]", &["."], &["-", "a"]),
            ("[a-c-e]", &["b", "-", "e"], &["d"]),
            ("[]a]", &["]", "a"], &["[", "b"]),
            ("[^]a]", &["b"], &["]", "a"]),
            (".{1,500}", &["a", "\u{e9}"], &["", "\n"]),
            ("(?<name>a){2,3}", &["aa", "aaa"], &["a"]),
            ("a+?b*?", &["aab"], &["b"]),
            (r"\x41\u0042\t", &["AB\t"], &["ab\t"]),
            ("^ab$|^c$", &["ab", "c"], &["ab\n"]),
            ("a#b ~&", &["a#b ~&"], &["ab"]),
        ] {
            let regex = whole_match(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            for value in yes {
                assert!(regex.is_match(value), "{pattern} {value:?}");
            }
            for value in no {
                assert!(!regex.is_match(value), "{pattern} {value:?}");
            }
        }
    }

    #[test]
    fn what_would_mean_something_else_is_refused() {
        for (pattern, why) in [
            ("(?=x)", "look-around"),
            ("(?!x)", "look-around"),
            ("(?<=x)", "look-around"),
            (r"(a)\1", r"\1"),
            (r"\p{L}", r"\p"),
            (r"\bx", r"\b"),
            (r"\Qa\E", r"\Q"),
            (r"\ud83d", "not supported"),
            ("a++", "possessive"),
            ("a**", "possessive"),
            ("*a", "after nothing"),
            ("(?m)a", "(?m"),
            ("(?x)a", "(?x"),
            ("a$.", "$"),
            ("(a$)", "$"),
            ("[a[b]]", "class in a class"),
            ("[a&&b]", "&&"),
            ("[]", "["),
            (r"[a-\w]", r"\w"),
            (r"\h", r"\h"),
            (r"\R", r"\R"),
            (r"a\z", r"\z"),
            (r"\0", r"\0"),
            ("[z-a]", "range"),
            ("a{,2}", "{"),
            ("(", "("),
            (")", ")"),
            ("[a", "["),
            ("a{900}{900}", "quantifier"),
            ("(a{900}){900}", "too large"),
        ] {
            let error = whole_match(pattern).expect_err(pattern);
            assert!(error.contains(why), "{pattern}: {error}");
        }
        assert!(whole_match(&"a".repeat(1_001)).is_err());
    }
}
