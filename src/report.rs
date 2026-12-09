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
