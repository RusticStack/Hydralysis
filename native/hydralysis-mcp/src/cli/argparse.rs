//! The parts of Python's `argparse` (3.15) the command line uses, with its parsing order and its words.
//!
//! The order of the steps is observable: which error wins, whether `-h` prints before a later bad value, how an abbreviation or a
//! `--` is read. So this keeps `_parse_known_args`'s shape on purpose. Usage and help texts are not formatted here: they are generated
//! from the Python parser by tools/gen_cli_help.py (`cli_help.json`).

use hy_store::config::py_repr;
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

/// `nargs`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Nargs {
    One,
    Optional,
    Star,
    Zero,
    Parser,
}

/// `type=` and `action=`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Int,
    /// `_json_options`: a JSON object.
    Options,
    True,
    Help,
    Commands,
}

/// A parsed value.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    None,
    Text(String),
    /// A number that fits `i64`, or else its digits: `int()` is unbounded, and a tool reads either form with `int()` again.
    Int(Value),
    Flag(bool),
    Options(Map<String, Value>),
    List(Vec<String>),
}

#[derive(Clone)]
pub struct Arg {
    pub dest: &'static str,
    pub flags: &'static [&'static str],
    pub nargs: Nargs,
    pub kind: Kind,
    pub required: bool,
    pub choices: &'static [&'static str],
    pub default: Val,
}

pub struct Parser {
    pub prog: &'static str,
    pub args: Vec<Arg>,
    /// Indexes into `args` of the two members of a mutually exclusive group.
    pub exclusive: Vec<(usize, usize)>,
    pub commands: Vec<(&'static str, Parser)>,
}

/// What the process does instead of going on: the code and the text for each stream.
#[derive(Debug, PartialEq)]
pub struct Exit {
    pub code: i32,
    pub out: String,
    pub err: String,
}

/// `(usage, help)` of a parser, from its `prog`.
pub type Texts<'a> = &'a dyn Fn(&str) -> (String, String);

pub type Namespace = HashMap<&'static str, Val>;

/// `ArgumentError`: the action's name, if it has one, and the message.
struct ArgumentError {
    name: Option<String>,
    message: String,
}

enum Failure {
    Argument(ArgumentError),
    Exit(Exit),
}

impl From<Exit> for Failure {
    fn from(exit: Exit) -> Failure {
        Failure::Exit(exit)
    }
}

/// One way to read an option string: the argument's index (`None`: no such option here), the option as written in the table,
/// the separator and the explicit value.
#[derive(Clone)]
struct Reading {
    arg: Option<usize>,
    option: String,
    sep: Option<String>,
    explicit: Option<String>,
}

fn action_name(arg: &Arg) -> String {
    if arg.flags.is_empty() {
        arg.dest.to_string()
    } else {
        arg.flags.join("/")
    }
}

fn repr(text: &str) -> String {
    py_repr(&Value::String(text.to_string()))
}

/// `int(text)`: the digits Python takes, in base 10, ASCII digits only (see PORTING.md).
pub fn py_int(text: &str) -> Option<Value> {
    let stripped = hy_engine::pytext::py_strip(text);
    let (negative, digits) = match stripped.as_bytes().first() {
        Some(b'-') => (true, &stripped[1..]),
        Some(b'+') => (false, &stripped[1..]),
        _ => (false, stripped),
    };
    let bytes = digits.as_bytes();
    let well_formed = !bytes.is_empty()
        && bytes[0].is_ascii_digit()
        && bytes[bytes.len() - 1].is_ascii_digit()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || *byte == b'_')
        && !digits.contains("__");
    if !well_formed {
        return None;
    }
    let plain: String = digits.chars().filter(|c| *c != '_').collect();
    // sys.get_int_max_str_digits()
    if plain.len() > 4300 {
        return None;
    }
    let signed = if negative { format!("-{plain}") } else { plain };
    match signed.parse::<i64>() {
        Ok(number) => Some(Value::from(number)),
        Err(_) => {
            let bare = signed.trim_start_matches('-').trim_start_matches('0');
            Some(Value::String(if negative {
                format!("-{bare}")
            } else {
                bare.to_string()
            }))
        }
    }
}

/// `_json_options`: the object, or the text of the error.
pub fn json_options(text: &str) -> Result<Map<String, Value>, String> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err("options must be a JSON object".to_string()),
        Err(failure) => {
            Err(crate::pyerror::message(text.as_bytes()).unwrap_or_else(|| failure.to_string()))
        }
    }
}

/// The ratio `difflib.SequenceMatcher` gives two short strings, without its junk heuristic (see PORTING.md).
fn ratio(a: &[char], b: &[char]) -> f64 {
    fn matched(a: &[char], b: &[char]) -> usize {
        let (mut best, mut best_a, mut best_b) = (0, 0, 0);
        let mut lengths = vec![0usize; b.len() + 1];
        for (i, left) in a.iter().enumerate() {
            let mut next = vec![0usize; b.len() + 1];
            for (j, right) in b.iter().enumerate() {
                if left == right {
                    next[j + 1] = lengths[j] + 1;
                    if next[j + 1] > best {
                        best = next[j + 1];
                        best_a = i + 1 - best;
                        best_b = j + 1 - best;
                    }
                }
            }
            lengths = next;
        }
        if best == 0 {
            return 0;
        }
        best + matched(&a[..best_a], &b[..best_b])
            + matched(&a[best_a + best..], &b[best_b + best..])
    }
    let total = a.len() + b.len();
    if total == 0 {
        return 1.0;
    }
    2.0 * matched(a, b) as f64 / total as f64
}

/// `difflib.get_close_matches(word, choices, 1)`: the best at 0.6 or over; on a tie, the greater string.
fn closest(word: &str, choices: &[&'static str]) -> Option<&'static str> {
    let word: Vec<char> = word.chars().collect();
    let mut best: Option<(f64, &'static str)> = None;
    for choice in choices {
        let score = ratio(&choice.chars().collect::<Vec<char>>(), &word);
        let better =
            best.is_none_or(|(known, name)| score > known || (score == known && *choice > name));
        if score >= 0.6 && better {
            best = Some((score, choice));
        }
    }
    best.map(|(_, name)| name)
}

fn check_value(arg: &Arg, value: &str, choices: &[&'static str]) -> Result<(), ArgumentError> {
    if choices.is_empty() || choices.contains(&value) {
        return Ok(());
    }
    let listed = choices
        .iter()
        .map(|choice| repr(choice))
        .collect::<Vec<String>>()
        .join(", ");
    let message = match closest(value, choices) {
        Some(near) => format!(
            "invalid choice: {}, maybe you meant {}? (choose from {listed})",
            repr(value),
            repr(near)
        ),
        None => format!("invalid choice: {} (choose from {listed})", repr(value)),
    };
    Err(ArgumentError {
        name: Some(action_name(arg)),
        message,
    })
}

impl Parser {
    fn option_table(&self) -> Vec<(&'static str, usize)> {
        let mut table = Vec::new();
        for (index, arg) in self.args.iter().enumerate() {
            for flag in arg.flags {
                table.push((*flag, index));
            }
        }
        table
    }

    fn command_names(&self) -> Vec<&'static str> {
        self.commands.iter().map(|(name, _)| *name).collect()
    }

    fn error(&self, texts: Texts, message: &str) -> Exit {
        let (usage, _) = texts(self.prog);
        Exit {
            code: 2,
            out: String::new(),
            err: format!("{usage}{}: error: {message}\n", self.prog),
        }
    }

    fn converted(&self, arg: &Arg, text: &str) -> Result<Val, ArgumentError> {
        let name = || Some(action_name(arg));
        match arg.kind {
            Kind::Int => py_int(text).map(Val::Int).ok_or_else(|| ArgumentError {
                name: name(),
                message: format!("invalid int value: {}", repr(text)),
            }),
            Kind::Options => {
                json_options(text)
                    .map(Val::Options)
                    .map_err(|message| ArgumentError {
                        name: name(),
                        message,
                    })
            }
            _ => Ok(Val::Text(text.to_string())),
        }
    }

    /// `_parse_optional`.
    fn parse_optional(&self, text: &str) -> Option<Vec<Reading>> {
        if !text.starts_with('-') {
            return None;
        }
        let table = self.option_table();
        if let Some((_, index)) = table.iter().find(|(flag, _)| *flag == text) {
            return Some(vec![Reading {
                arg: Some(*index),
                option: text.to_string(),
                sep: None,
                explicit: None,
            }]);
        }
        if text.chars().count() == 1 {
            return None;
        }
        if let Some((option, explicit)) = text.split_once('=') {
            if let Some((_, index)) = table.iter().find(|(flag, _)| *flag == option) {
                return Some(vec![Reading {
                    arg: Some(*index),
                    option: option.to_string(),
                    sep: Some("=".to_string()),
                    explicit: Some(explicit.to_string()),
                }]);
            }
        }
        let tuples = self.option_tuples(text, &table);
        if !tuples.is_empty() {
            return Some(tuples);
        }
        if Regex::new(r"^-(?:\d+(?:_\d+)*(?:\.\d+(?:_\d+)*)?|\.\d+(?:_\d+)*)$")
            .is_ok_and(|negative| negative.is_match(text))
        {
            return None;
        }
        if text.contains(' ') {
            return None;
        }
        Some(vec![Reading {
            arg: None,
            option: text.to_string(),
            sep: None,
            explicit: None,
        }])
    }

    /// `_get_option_tuples`.
    fn option_tuples(&self, text: &str, table: &[(&'static str, usize)]) -> Vec<Reading> {
        let mut result = Vec::new();
        let (prefix, sep, explicit) = match text.split_once('=') {
            Some((prefix, explicit)) => (prefix, Some("=".to_string()), Some(explicit.to_string())),
            None => (text, None, None),
        };
        if text.starts_with("--") {
            for (flag, index) in table {
                if flag.starts_with(prefix) {
                    result.push(Reading {
                        arg: Some(*index),
                        option: (*flag).to_string(),
                        sep: sep.clone(),
                        explicit: explicit.clone(),
                    });
                }
            }
        } else {
            let split = text.char_indices().nth(2).map_or(text.len(), |(at, _)| at);
            let (short, tail) = text.split_at(split);
            for (flag, index) in table {
                if *flag == short {
                    result.push(Reading {
                        arg: Some(*index),
                        option: (*flag).to_string(),
                        sep: Some(String::new()),
                        explicit: Some(tail.to_string()),
                    });
                } else if flag.starts_with(prefix) {
                    result.push(Reading {
                        arg: Some(*index),
                        option: (*flag).to_string(),
                        sep: sep.clone(),
                        explicit: explicit.clone(),
                    });
                }
            }
        }
        result
    }

    fn positional_pattern(arg: &Arg) -> &'static str {
        match arg.nargs {
            Nargs::One => "(-*A-*)",
            Nargs::Optional => "(-*A?-*)",
            Nargs::Star => "(-*[A-]*)",
            Nargs::Zero => "(-*)",
            Nargs::Parser => "(-*A[-AO]*)",
        }
    }

    /// `_match_arguments_partial`.
    fn match_partial(&self, positionals: &[usize], pattern: &str) -> Vec<usize> {
        for count in (1..=positionals.len()).rev() {
            let joined: String = positionals[..count]
                .iter()
                .map(|index| Self::positional_pattern(&self.args[*index]))
                .collect();
            let Ok(compiled) = Regex::new(&format!("^{joined}")) else {
                continue;
            };
            let Some(found) = compiled.captures(pattern) else {
                continue;
            };
            let mut result: Vec<usize> = (1..found.len())
                .map(|group| found.get(group).map_or(0, |text| text.len()))
                .collect();
            let end = found.get(0).map_or(0, |whole| whole.end());
            if pattern.as_bytes().get(end) == Some(&b'O') {
                while result.last() == Some(&0) {
                    result.pop();
                }
            }
            return result;
        }
        Vec::new()
    }

    /// `parse_known_args`.
    pub fn parse_known(
        &self,
        strings: &[String],
        texts: Texts,
    ) -> Result<(Namespace, Vec<String>), Exit> {
        let mut namespace: Namespace = self
            .args
            .iter()
            .filter(|arg| arg.kind != Kind::Help)
            .map(|arg| (arg.dest, arg.default.clone()))
            .collect();
        let mut unrecognized = Vec::new();
        match self.run(strings, &mut namespace, &mut unrecognized, texts) {
            Ok(mut extras) => {
                extras.append(&mut unrecognized);
                Ok((namespace, extras))
            }
            Err(Failure::Exit(exit)) => Err(exit),
            Err(Failure::Argument(failure)) => {
                let message = match failure.name {
                    Some(name) => format!("argument {name}: {}", failure.message),
                    None => failure.message,
                };
                Err(self.error(texts, &message))
            }
        }
    }

    /// `parse_args`.
    pub fn parse(&self, strings: &[String], texts: Texts) -> Result<Namespace, Exit> {
        let (namespace, extras) = self.parse_known(strings, texts)?;
        if extras.is_empty() {
            Ok(namespace)
        } else {
            Err(self.error(
                texts,
                &format!("unrecognized arguments: {}", extras.join(" ")),
            ))
        }
    }

    /// `_parse_known_args`.
    fn run(
        &self,
        strings: &[String],
        namespace: &mut Namespace,
        unrecognized: &mut Vec<String>,
        texts: Texts,
    ) -> Result<Vec<String>, Failure> {
        let mut readings: BTreeMap<usize, Vec<Reading>> = BTreeMap::new();
        let mut pattern = String::with_capacity(strings.len());
        let mut only_arguments = false;
        for (index, text) in strings.iter().enumerate() {
            if only_arguments {
                pattern.push('A');
            } else if text == "--" {
                pattern.push('-');
                only_arguments = true;
            } else if let Some(found) = self.parse_optional(text) {
                readings.insert(index, found);
                pattern.push('O');
            } else {
                pattern.push('A');
            }
        }

        let mut state = Run {
            parser: self,
            strings,
            pattern,
            readings,
            namespace,
            unrecognized,
            texts,
            seen: HashSet::new(),
            seen_given: HashSet::new(),
            extras: Vec::new(),
            positionals: (0..self.args.len())
                .filter(|index| self.args[*index].flags.is_empty())
                .collect(),
        };

        let mut start = 0;
        let last_option = state.readings.keys().next_back().copied();
        while let Some(last) = last_option.filter(|last| start <= *last) {
            let next = (start..=last)
                .find(|index| state.readings.contains_key(index))
                .unwrap_or(last + 1);
            if start != next {
                let end = state.consume_positionals(start)?;
                if end > start {
                    start = end;
                    continue;
                }
                start = end;
            }
            if !state.readings.contains_key(&start) {
                state.extras.extend_from_slice(&strings[start..next]);
                start = next;
            }
            start = state.consume_optional(start)?;
        }
        let stop = state.consume_positionals(start)?;
        state.extras.extend_from_slice(&strings[stop..]);

        let missing: Vec<String> = self
            .args
            .iter()
            .enumerate()
            .filter(|(index, arg)| arg.required && !state.seen.contains(index))
            .map(|(_, arg)| action_name(arg))
            .collect();
        if !missing.is_empty() {
            return Err(Failure::Argument(ArgumentError {
                name: None,
                message: format!(
                    "the following arguments are required: {}",
                    missing.join(", ")
                ),
            }));
        }
        Ok(state.extras)
    }
}

/// The locals of `_parse_known_args`.
struct Run<'a> {
    parser: &'a Parser,
    strings: &'a [String],
    pattern: String,
    readings: BTreeMap<usize, Vec<Reading>>,
    namespace: &'a mut Namespace,
    unrecognized: &'a mut Vec<String>,
    texts: Texts<'a>,
    seen: HashSet<usize>,
    seen_given: HashSet<usize>,
    extras: Vec<String>,
    positionals: Vec<usize>,
}

impl Run<'_> {
    /// `take_action`, with `_get_values` and the action's call.
    fn take_action(&mut self, index: usize, given: &[String]) -> Result<(), Failure> {
        let parser = self.parser;
        let arg = &parser.args[index];
        self.seen.insert(index);
        let value = self.values(arg, given).map_err(Failure::Argument)?;
        if !arg.flags.is_empty() || !given.is_empty() {
            self.seen_given.insert(index);
            for (left, right) in &parser.exclusive {
                let other = if *left == index {
                    *right
                } else if *right == index {
                    *left
                } else {
                    continue;
                };
                if self.seen_given.contains(&other) {
                    return Err(Failure::Argument(ArgumentError {
                        name: Some(action_name(arg)),
                        message: format!(
                            "not allowed with argument {}",
                            action_name(&parser.args[other])
                        ),
                    }));
                }
            }
        }
        match arg.kind {
            Kind::Help => {
                let (_, help) = (self.texts)(parser.prog);
                return Err(Failure::Exit(Exit {
                    code: 0,
                    out: help,
                    err: String::new(),
                }));
            }
            Kind::True => {
                self.namespace.insert(arg.dest, Val::Flag(true));
            }
            Kind::Commands => {
                let Val::List(items) = value else {
                    return Ok(());
                };
                let Some(chosen) = parser.commands.iter().find(|(name, _)| *name == items[0])
                else {
                    return Ok(());
                };
                self.namespace.insert(arg.dest, Val::Text(items[0].clone()));
                let (inner, mut extras) = chosen.1.parse_known(&items[1..], self.texts)?;
                self.namespace.extend(inner);
                self.unrecognized.append(&mut extras);
            }
            _ => {
                self.namespace.insert(arg.dest, value);
            }
        }
        Ok(())
    }

    /// `_get_values`.
    fn values(&self, arg: &Arg, given: &[String]) -> Result<Val, ArgumentError> {
        let parser = self.parser;
        match arg.nargs {
            Nargs::Zero => Ok(Val::None),
            Nargs::Optional if given.is_empty() => Ok(arg.default.clone()),
            Nargs::Star => Ok(Val::List(given.to_vec())),
            Nargs::Parser => {
                let names = parser.command_names();
                check_value(arg, &given[0], &names)?;
                Ok(Val::List(given.to_vec()))
            }
            Nargs::One | Nargs::Optional => {
                let value = parser.converted(arg, &given[0])?;
                if let Val::Text(text) = &value {
                    check_value(arg, text, arg.choices)?;
                }
                Ok(value)
            }
        }
    }

    /// `consume_optional`.
    fn consume_optional(&mut self, start: usize) -> Result<usize, Failure> {
        let parser = self.parser;
        let found = self.readings[&start].clone();
        if found.len() > 1 {
            let options = found
                .iter()
                .map(|reading| reading.option.as_str())
                .collect::<Vec<&str>>()
                .join(", ");
            return Err(Failure::Argument(ArgumentError {
                name: None,
                message: format!(
                    "ambiguous option: {} could match {options}",
                    self.strings[start]
                ),
            }));
        }
        let Reading {
            arg: mut current,
            mut option,
            mut sep,
            mut explicit,
        } = found[0].clone();
        let mut actions: Vec<(usize, Vec<String>)> = Vec::new();
        let stop;
        loop {
            let Some(index) = current else {
                self.extras.push(self.strings[start].clone());
                return Ok(start + 1);
            };
            let arg = &parser.args[index];
            let takes_one = arg.nargs == Nargs::One;
            let Some(given) = explicit.clone() else {
                let next = start + 1;
                if !takes_one {
                    actions.push((index, Vec::new()));
                    stop = next;
                    break;
                }
                if self.pattern.as_bytes().get(next) != Some(&b'A') {
                    return Err(Failure::Argument(ArgumentError {
                        name: Some(action_name(arg)),
                        message: "expected one argument".to_string(),
                    }));
                }
                actions.push((index, vec![self.strings[next].clone()]));
                stop = next + 1;
                break;
            };
            if takes_one {
                actions.push((index, vec![given]));
                stop = start + 1;
                break;
            }
            let ignored = || {
                Failure::Argument(ArgumentError {
                    name: Some(action_name(arg)),
                    message: format!("ignored explicit argument {}", repr(&given)),
                })
            };
            if option.chars().nth(1) == Some('-') || given.is_empty() {
                return Err(ignored());
            }
            let first = given.chars().next().unwrap_or('-');
            if sep.as_deref().is_some_and(|text| !text.is_empty()) || first == '-' {
                return Err(ignored());
            }
            actions.push((index, Vec::new()));
            let rest = &given[first.len_utf8()..];
            option = format!("-{first}");
            let table = parser.option_table();
            match table.iter().find(|(flag, _)| *flag == option) {
                Some((_, next)) => {
                    current = Some(*next);
                    if rest.is_empty() {
                        sep = None;
                        explicit = None;
                    } else if let Some(value) = rest.strip_prefix('=') {
                        sep = Some("=".to_string());
                        explicit = Some(value.to_string());
                    } else {
                        sep = Some(String::new());
                        explicit = Some(rest.to_string());
                    }
                }
                None => {
                    self.extras.push(format!("-{given}"));
                    stop = start + 1;
                    break;
                }
            }
        }
        for (index, given) in actions {
            self.take_action(index, &given)?;
        }
        Ok(stop)
    }

    /// `consume_positionals`.
    fn consume_positionals(&mut self, mut start: usize) -> Result<usize, Failure> {
        let parser = self.parser;
        let remaining = self.positionals.clone();
        let counts = parser.match_partial(&remaining, &self.pattern[start..]);
        for (position, count) in counts.iter().enumerate() {
            let index = remaining[position];
            let mut given: Vec<String> = self.strings[start..start + count].to_vec();
            // The command's `--` is its parser's to read; only one in front of the command itself is this parser's.
            let strip = if parser.args[index].nargs == Nargs::Parser {
                self.pattern.as_bytes().get(start) == Some(&b'-')
            } else {
                self.pattern[start..start + count].contains('-')
            };
            if strip {
                if let Some(at) = given.iter().position(|text| text == "--") {
                    given.remove(at);
                }
            }
            start += count;
            self.take_action(index, &given)?;
        }
        self.positionals = remaining[counts.len()..].to_vec();
        Ok(start)
    }
}
