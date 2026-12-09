//! Lightweight constant-expression evaluator for taint dead-branch pruning
//! and constant propagation (integers, chars, strings, and boolean guards).

use std::collections::BTreeMap;

/// Evaluate a constant integer (or char) expression.
pub fn eval_const_int(
    expr: &str,
    ints: &BTreeMap<String, i64>,
    strs: &BTreeMap<String, String>,
) -> Option<i64> {
    let mut p = IntParser::new(expr, ints, strs);
    let val = p.parse_add_sub()?;
    p.skip_ws();
    if p.pos == p.bytes.len() {
        Some(val)
    } else {
        None
    }
}

/// Evaluate a constant string expression (`"abc"`, `var`, `a + b`, `s.substring(a, b)`).
pub fn eval_const_str(
    expr: &str,
    ints: &BTreeMap<String, i64>,
    strs: &BTreeMap<String, String>,
) -> Option<String> {
    let e = strip_outer_parens(expr.trim());
    if e.is_empty() {
        return None;
    }
    // Check top-level `+` concatenation
    if let Some(parts) = split_top_level_char(e, '+')
        && parts.len() > 1
    {
        let mut out = String::new();
        for part in parts {
            if let Some(s) = eval_const_str(part, ints, strs) {
                out.push_str(&s);
            } else {
                let n = eval_const_int(part, ints, strs)?;
                out.push_str(&n.to_string());
            }
        }
        return Some(out);
    }
    if let Some(lit) = unquote_double(e) {
        return Some(lit);
    }
    // `var.substring(a)` or `var.substring(a, b)`
    if let Some(dot) = e.rfind(".substring(")
        && e.ends_with(')')
    {
        let base = eval_const_str(&e[..dot], ints, strs)?;
        let args = &e[dot + ".substring(".len()..e.len() - 1];
        let parts: Vec<&str> = args.split(',').collect();
        let start = eval_const_int(parts.first()?, ints, strs)? as usize;
        let chars: Vec<char> = base.chars().collect();
        if start > chars.len() {
            return None;
        }
        return match parts.len() {
            1 => Some(chars[start..].iter().collect()),
            2 => {
                let end = eval_const_int(parts[1], ints, strs)? as usize;
                if end < start || end > chars.len() {
                    return None;
                }
                Some(chars[start..end].iter().collect())
            }
            _ => None,
        };
    }
    if is_ident(e) {
        return strs.get(e).cloned();
    }
    None
}

/// Evaluate a constant boolean condition (`(7 * 42) - num > 200`, `s.equals("a")`, etc.).
pub fn eval_const_bool(
    expr: &str,
    ints: &BTreeMap<String, i64>,
    strs: &BTreeMap<String, String>,
) -> Option<bool> {
    let e = strip_outer_parens(expr.trim());
    if e.is_empty() {
        return None;
    }
    if e == "true" {
        return Some(true);
    }
    if e == "false" {
        return Some(false);
    }
    // Logical OR
    if let Some((l, r)) = split_top_level_op(e, "||") {
        let lv = eval_const_bool(l, ints, strs);
        let rv = eval_const_bool(r, ints, strs);
        return match (lv, rv) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        };
    }
    // Logical AND
    if let Some((l, r)) = split_top_level_op(e, "&&") {
        let lv = eval_const_bool(l, ints, strs);
        let rv = eval_const_bool(r, ints, strs);
        return match (lv, rv) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        };
    }
    // Logical NOT
    if let Some(rest) = e.strip_prefix('!') {
        return eval_const_bool(rest, ints, strs).map(|b| !b);
    }
    // String `.equals(...)`
    if let Some(dot) = e.rfind(".equals(")
        && e.ends_with(')')
    {
        let lhs = eval_const_str(&e[..dot], ints, strs)?;
        let rhs = eval_const_str(&e[dot + ".equals(".len()..e.len() - 1], ints, strs)?;
        return Some(lhs == rhs);
    }
    // Comparisons
    for op in [">=", "<=", "==", "!=", ">", "<"] {
        if let Some((l, r)) = split_top_level_op(e, op) {
            if let (Some(lv), Some(rv)) =
                (eval_const_int(l, ints, strs), eval_const_int(r, ints, strs))
            {
                return Some(match op {
                    ">=" => lv >= rv,
                    "<=" => lv <= rv,
                    "==" => lv == rv,
                    "!=" => lv != rv,
                    ">" => lv > rv,
                    "<" => lv < rv,
                    _ => unreachable!(),
                });
            }
            if matches!(op, "==" | "!=")
                && let (Some(ls), Some(rs)) =
                    (eval_const_str(l, ints, strs), eval_const_str(r, ints, strs))
            {
                return Some(if op == "==" { ls == rs } else { ls != rs });
            }
            return None;
        }
    }
    None
}

/// Split a top-level ternary expression `cond ? true_expr : false_expr`.
pub fn split_ternary(expr: &str) -> Option<(&str, &str, &str)> {
    let bytes = expr.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut q_pos: Option<usize> = None;
    let mut ternary_depth = 0i32;

    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'?' if depth == 0 => {
                if q_pos.is_none() {
                    q_pos = Some(i);
                } else {
                    ternary_depth += 1;
                }
            }
            b':' if depth == 0 && q_pos.is_some() => {
                if ternary_depth == 0 {
                    let q = q_pos?;
                    return Some((
                        expr[..q].trim(),
                        expr[q + 1..i].trim(),
                        expr[i + 1..].trim(),
                    ));
                }
                ternary_depth -= 1;
            }
            _ => {}
        }
    }
    None
}

/// Extract a double-quoted string literal if `s` is a single literal.
pub fn unquote_double(s: &str) -> Option<String> {
    let s = s.trim();
    if s.len() < 2 || !s.starts_with('"') || !s.ends_with('"') {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                other => out.push(other),
            }
        } else if c == '"' {
            return None;
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if t.len() >= 2 && t.starts_with('(') && t.ends_with(')') {
            let mut depth = 0i32;
            let mut quote: Option<u8> = None;
            let mut wraps_all = true;
            for (i, b) in t.bytes().enumerate() {
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                    continue;
                }
                match b {
                    b'"' | b'\'' => quote = Some(b),
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 && i < t.len() - 1 {
                            wraps_all = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if wraps_all {
                s = &t[1..t.len() - 1];
                continue;
            }
        }
        return t;
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_alphabetic() || b == b'_' || (i > 0 && b.is_ascii_digit()))
}

fn split_top_level_op<'a>(s: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let op_bytes = op.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i + op_bytes.len() <= bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 && bytes[i..].starts_with(op_bytes) => {
                // Avoid matching `>` inside `>=` or `=` inside `==`/`!=`/`<=`/`>=`
                if op.len() == 1 && matches!(op, ">" | "<") && bytes.get(i + 1) == Some(&b'=') {
                    i += 2;
                    continue;
                }
                return Some((s[..i].trim(), s[i + op_bytes.len()..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_char(s: &str, sep: char) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut start = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 && b as char == sep => {
                parts.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(s[start..].trim());
    Some(parts)
}

struct IntParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    ints: &'a BTreeMap<String, i64>,
    strs: &'a BTreeMap<String, String>,
}

impl<'a> IntParser<'a> {
    fn new(
        src: &'a str,
        ints: &'a BTreeMap<String, i64>,
        strs: &'a BTreeMap<String, String>,
    ) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            ints,
            strs,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_add_sub(&mut self) -> Option<i64> {
        let mut lhs = self.parse_mul_div()?;
        loop {
            self.skip_ws();
            let Some(&op) = self.bytes.get(self.pos) else {
                return Some(lhs);
            };
            if op != b'+' && op != b'-' {
                return Some(lhs);
            }
            self.pos += 1;
            let rhs = self.parse_mul_div()?;
            lhs = if op == b'+' {
                lhs.checked_add(rhs)?
            } else {
                lhs.checked_sub(rhs)?
            };
        }
    }

    fn parse_mul_div(&mut self) -> Option<i64> {
        let mut lhs = self.parse_unary()?;
        loop {
            self.skip_ws();
            let Some(&op) = self.bytes.get(self.pos) else {
                return Some(lhs);
            };
            if !matches!(op, b'*' | b'/' | b'%') {
                return Some(lhs);
            }
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = match op {
                b'*' => lhs.checked_mul(rhs)?,
                b'/' => lhs.checked_div(rhs)?,
                b'%' => lhs.checked_rem(rhs)?,
                _ => unreachable!(),
            };
        }
    }

    fn parse_unary(&mut self) -> Option<i64> {
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(b'-') => {
                self.pos += 1;
                self.parse_unary()?.checked_neg()
            }
            Some(b'+') => {
                self.pos += 1;
                self.parse_unary()
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Option<i64> {
        self.skip_ws();
        let &b = self.bytes.get(self.pos)?;
        if b == b'(' {
            self.pos += 1;
            let v = self.parse_add_sub()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b')') {
                return None;
            }
            self.pos += 1;
            return Some(v);
        }
        // Char literal `'A'`
        if b == b'\'' {
            if self.pos + 2 < self.bytes.len() && self.bytes[self.pos + 2] == b'\'' {
                let ch = self.bytes[self.pos + 1] as i64;
                self.pos += 3;
                return Some(ch);
            }
            return None;
        }
        // String literal followed by `.charAt(idx)` or `.length()`
        if b == b'"' {
            let start = self.pos;
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != b'"' {
                if self.bytes[self.pos] == b'\\' {
                    self.pos += 1;
                }
                self.pos += 1;
            }
            if self.bytes.get(self.pos) != Some(&b'"') {
                return None;
            }
            self.pos += 1;
            let s = unquote_double(&self.src[start..self.pos])?;
            return self.parse_str_method(s);
        }
        // Integer literal
        if b.is_ascii_digit() {
            let start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            return self.src[start..self.pos].parse::<i64>().ok();
        }
        // Identifier (optionally `.charAt(idx)` or `.length()`)
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = self.pos;
            while self.pos < self.bytes.len()
                && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
            {
                self.pos += 1;
            }
            let ident = &self.src[start..self.pos];
            if self.bytes.get(self.pos) == Some(&b'.') {
                let s = self.strs.get(ident)?.clone();
                return self.parse_str_method(s);
            }
            return self.ints.get(ident).copied();
        }
        None
    }

    fn parse_str_method(&mut self, s: String) -> Option<i64> {
        let rest = &self.src[self.pos..];
        if let Some(after) = rest.strip_prefix(".length()") {
            self.pos = self.src.len() - after.len();
            return Some(s.chars().count() as i64);
        }
        if rest.starts_with(".charAt(") {
            self.pos += ".charAt(".len();
            let idx = self.parse_add_sub()? as usize;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b')') {
                return None;
            }
            self.pos += 1;
            return s.chars().nth(idx).map(|c| c as i64);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_arithmetic_and_comparisons() {
        let mut ints = BTreeMap::new();
        let strs = BTreeMap::new();
        ints.insert("num".into(), 86);
        assert_eq!(
            eval_const_bool("(7 * 42) - num > 200", &ints, &strs),
            Some(true)
        );
        assert_eq!(
            eval_const_bool("(7 * 42) - num < 200", &ints, &strs),
            Some(false)
        );
        ints.insert("num".into(), 106);
        assert_eq!(
            eval_const_bool("(7 * 18) + num > 200", &ints, &strs),
            Some(true)
        );
    }

    #[test]
    fn evaluates_char_at_and_ternary() {
        let ints = BTreeMap::new();
        let mut strs = BTreeMap::new();
        strs.insert("guess".into(), "ABC".into());
        assert_eq!(
            eval_const_int("guess.charAt(1)", &ints, &strs),
            Some('B' as i64)
        );
        assert_eq!(
            split_ternary("(7 * 18) + num > 200 ? \"safe\" : param"),
            Some(("(7 * 18) + num > 200", "\"safe\"", "param"))
        );
    }
}
