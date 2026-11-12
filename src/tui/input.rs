//! A minimal single-line text input with cursor movement and the usual
//! readline-style shortcuts.

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use unicode_width::UnicodeWidthStr;

#[derive(Debug, Default, Clone)]
pub struct LineInput {
    text: String,
    /// Cursor position as a char index.
    cursor: usize,
}

impl LineInput {
    pub fn value(&self) -> &str {
        &self.text
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Replace the text and put the cursor at the end.
    pub fn set(&mut self, text: impl Into<String>) {
        self.text = text.into();
        self.cursor = self.text.chars().count();
    }

    pub fn clear(&mut self) {
        self.set("");
    }

    fn byte_index(&self, char_index: usize) -> usize {
        self.text
            .char_indices()
            .nth(char_index)
            .map(|(i, _)| i)
            .unwrap_or(self.text.len())
    }

    fn len(&self) -> usize {
        self.text.chars().count()
    }

    /// Handle a key. Returns `true` if the text changed. Keys it does not
    /// understand (Enter, Esc, Tab, arrows up/down…) are left to the caller.
    pub fn handle(&mut self, key: KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Char(c) if !ctrl && !alt => {
                let at = self.byte_index(self.cursor);
                self.text.insert(at, c);
                self.cursor += 1;
                true
            }
            KeyCode::Backspace if ctrl || alt => self.delete_word_back(),
            KeyCode::Char('w') if ctrl => self.delete_word_back(),
            KeyCode::Backspace => {
                if self.cursor == 0 {
                    return false;
                }
                self.cursor -= 1;
                let at = self.byte_index(self.cursor);
                self.text.remove(at);
                true
            }
            KeyCode::Delete => {
                if self.cursor >= self.len() {
                    return false;
                }
                let at = self.byte_index(self.cursor);
                self.text.remove(at);
                true
            }
            KeyCode::Char('u') if ctrl => {
                let at = self.byte_index(self.cursor);
                let changed = at > 0;
                self.text.drain(..at);
                self.cursor = 0;
                changed
            }
            KeyCode::Char('k') if ctrl => {
                let at = self.byte_index(self.cursor);
                let changed = at < self.text.len();
                self.text.truncate(at);
                changed
            }
            KeyCode::Left if ctrl || alt => {
                self.cursor = self.word_start_before(self.cursor);
                false
            }
            KeyCode::Right if ctrl || alt => {
                self.cursor = self.word_end_after(self.cursor);
                false
            }
            KeyCode::Left => {
                self.cursor = self.cursor.saturating_sub(1);
                false
            }
            KeyCode::Right => {
                self.cursor = (self.cursor + 1).min(self.len());
                false
            }
            KeyCode::Home => {
                self.cursor = 0;
                false
            }
            KeyCode::Char('a') if ctrl => {
                self.cursor = 0;
                false
            }
            KeyCode::End => {
                self.cursor = self.len();
                false
            }
            KeyCode::Char('e') if ctrl => {
                self.cursor = self.len();
                false
            }
            _ => false,
        }
    }

    fn word_start_before(&self, from: usize) -> usize {
        let chars: Vec<char> = self.text.chars().collect();
        let mut i = from;
        while i > 0 && chars[i - 1].is_whitespace() {
            i -= 1;
        }
        while i > 0 && !chars[i - 1].is_whitespace() {
            i -= 1;
        }
        i
    }

    fn word_end_after(&self, from: usize) -> usize {
        let chars: Vec<char> = self.text.chars().collect();
        let mut i = from;
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        while i < chars.len() && !chars[i].is_whitespace() {
            i += 1;
        }
        i
    }

    fn delete_word_back(&mut self) -> bool {
        let start = self.word_start_before(self.cursor);
        if start == self.cursor {
            return false;
        }
        let (a, b) = (self.byte_index(start), self.byte_index(self.cursor));
        self.text.drain(a..b);
        self.cursor = start;
        true
    }

    /// The visible slice of the text for a field `width` columns wide, and the
    /// cursor's column within it. Scrolls horizontally to keep the cursor in view.
    pub fn view(&self, width: usize) -> (String, usize) {
        let width = width.max(1);
        let before: String = self.text.chars().take(self.cursor).collect();
        let mut skip = 0;
        // Drop leading chars until the cursor fits.
        while before.chars().skip(skip).collect::<String>().width() >= width {
            skip += 1;
        }
        let visible: String = self.text.chars().skip(skip).collect();
        let mut out = String::new();
        for c in visible.chars() {
            if (out.clone() + &c.to_string()).width() > width {
                break;
            }
            out.push(c);
        }
        let col = before.chars().skip(skip).collect::<String>().width();
        (out, col)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }
    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }
    fn typed(s: &str) -> LineInput {
        let mut i = LineInput::default();
        for c in s.chars() {
            i.handle(key(KeyCode::Char(c)));
        }
        i
    }

    #[test]
    fn editing() {
        let mut i = typed("tech:wordpress php");
        assert_eq!(i.value(), "tech:wordpress php");
        assert!(i.handle(ctrl('w')));
        assert_eq!(i.value(), "tech:wordpress ");
        i.handle(key(KeyCode::Home));
        i.handle(key(KeyCode::Char('-')));
        assert_eq!(i.value(), "-tech:wordpress ");
        i.handle(key(KeyCode::Right));
        assert!(i.handle(key(KeyCode::Delete)));
        assert_eq!(i.value(), "-tch:wordpress ");
        assert!(i.handle(ctrl('k')));
        assert_eq!(i.value(), "-t");
        assert!(i.handle(key(KeyCode::Backspace)));
        assert!(i.handle(key(KeyCode::Backspace)));
        assert!(!i.handle(key(KeyCode::Backspace)));
        assert!(i.is_empty());
    }

    #[test]
    fn horizontal_scrolling() {
        let i = typed("abcdefghij");
        assert_eq!(i.view(5), ("ghij".to_string(), 4));
        let mut i = typed("abcdefghij");
        i.handle(key(KeyCode::Home));
        assert_eq!(i.view(5), ("abcde".to_string(), 0));
        let i = typed("日本語");
        assert_eq!(i.view(10), ("日本語".to_string(), 6));
    }
}
