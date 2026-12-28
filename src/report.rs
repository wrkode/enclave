//! Where progress lines go, so library code never prints on its own.

pub trait Reporter: Send + Sync {
    fn info(&self, message: &str);
    fn warn(&self, message: &str);
}

/// Writes progress to standard error, keeping standard output for results.
pub struct Stderr;

impl Reporter for Stderr {
    fn info(&self, message: &str) {
        eprintln!("{message}");
    }

    fn warn(&self, message: &str) {
        eprintln!("warning: {message}");
    }
}

pub struct Silent;

impl Reporter for Silent {
    fn info(&self, _message: &str) {}
    fn warn(&self, _message: &str) {}
}

/// Starts every line with the name of the item it is about, so that lines of items added at
/// the same time can be told apart.
pub struct Labelled<'a> {
    label: &'a str,
    out: &'a dyn Reporter,
}

impl<'a> Labelled<'a> {
    pub fn new(label: &'a str, out: &'a dyn Reporter) -> Self {
        Labelled { label, out }
    }
}

impl Reporter for Labelled<'_> {
    fn info(&self, message: &str) {
        self.out.info(&format!("{}: {message}", self.label));
    }

    fn warn(&self, message: &str) {
        self.out.warn(&format!("{}: {message}", self.label));
    }
}
