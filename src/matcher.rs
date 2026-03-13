#[derive(Debug, Clone)]
pub struct PatternMatcher {
    needle: String,
}

impl PatternMatcher {
    pub fn new(needle: String) -> Self {
        Self { needle }
    }

    pub fn is_match(&self, candidate: &str) -> bool {
        candidate.contains(&self.needle)
    }
}

#[cfg(test)]
mod tests {
    use super::PatternMatcher;

    #[test]
    fn performs_contains_match() {
        let matcher = PatternMatcher::new("abc".to_string());
        assert!(matcher.is_match("k51xyzabc123"));
        assert!(!matcher.is_match("k51xyz"));
    }
}
