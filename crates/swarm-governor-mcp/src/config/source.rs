//! Parse strict YAML and retain source positions for compiler diagnostics.
use super::*;
use CanonicalValue as Value;
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::{Marker, TScalarStyle};

const MAX_NODES: usize = 1_000_000;

#[derive(Default)]
pub(super) struct Locations {
    file: String,
    marks: BTreeMap<String, (usize, usize)>,
}

impl Locations {
    fn ancestors(path: &str) -> impl Iterator<Item = &str> {
        std::iter::successors(Some(path), |s| s.rfind(['.', '[']).map(|i| &s[..i]))
    }

    fn position(&self, path: &str) -> (usize, usize) {
        Self::ancestors(path)
            .find_map(|p| self.marks.get(p).copied())
            .unwrap_or((1, 1))
    }

    pub fn location(&self, path: &str) -> String {
        let (line, col) = self.position(path);
        format!("{}:{line}:{col}", self.file)
    }

    fn message(&self, path: &str, code: &str, detail: impl std::fmt::Display) -> String {
        format!("{} {code} {path}  {detail}", self.location(path))
    }

    pub fn error(&self, path: &str, detail: impl std::fmt::Display) -> McpError {
        McpError::Config(self.message(path, "E_CONFIG", detail))
    }

    pub fn report(&self, items: &mut [(String, String)]) -> String {
        items.sort_by_cached_key(|(path, text)| (self.position(path), text.clone()));
        items
            .iter()
            .map(|(path, text)| {
                let (code, detail) = text.split_once(' ').unwrap_or((text, ""));
                self.message(path, code, detail)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

// Pull events so a malformed or oversized source stops at the offending node.
struct Source<'a> {
    parser: Parser<std::str::Chars<'a>>,
    loc: Locations,
    nodes: usize,
}

pub(super) fn parse_source(text: &str, file: &str) -> McpResult<(Value, Locations)> {
    let mut source = Source {
        parser: Parser::new_from_str(text),
        loc: Locations {
            file: file.into(),
            ..Default::default()
        },
        nodes: 0,
    };
    source.next()?; // StreamStart
    if source.next()?.0 != Event::DocumentStart {
        return Err(source.loc.error("$", "constitution YAML is empty"));
    }
    let root = source.node("", 0)?;
    if source.next()?.0 != Event::DocumentEnd || source.next()?.0 != Event::StreamEnd {
        return Err(source
            .loc
            .error("$", "multi-document constitution YAML is not supported"));
    }
    validate_shapes(&root, &source.loc)?;
    Ok((root, source.loc))
}

// Serde also accepts positional sequences for structs. Require mappings for
// source records before deserializing, leaving plugin configuration opaque.
fn validate_shapes(source: &Value, loc: &Locations) -> McpResult<()> {
    let Value::Map(root) = source else {
        return Err(loc.error("$", "expected a constitution mapping"));
    };
    for field in ["defaults", "invariants"] {
        if root
            .get(field)
            .is_some_and(|value| value.as_map().is_none())
        {
            return Err(loc.error(field, "expected a mapping"));
        }
    }
    if let Some(graph) = root.get("swarm_graph_genesis") {
        let graph = graph
            .as_map()
            .ok_or_else(|| loc.error("swarm_graph_genesis", "expected a graph mapping"))?;
        for field in ["agents", "groups", "sub_group_of", "authority_over"] {
            if let Some(records) = graph.get(field).and_then(Value::as_array)
                && let Some(i) = records.iter().position(|r| r.as_map().is_none())
            {
                return Err(loc.error(
                    &format!("swarm_graph_genesis.{field}[{i}]"),
                    "expected a graph record mapping",
                ));
            }
        }
    }
    if let Some(actions) = root.get("actions").and_then(Value::as_map) {
        for (name, action) in actions {
            let path = format!("actions.{name}");
            let action = action
                .as_map()
                .ok_or_else(|| loc.error(&path, "expected an action mapping"))?;
            if let Some(policy) = action.get("policy") {
                validate_policy_shape(policy, &format!("{path}.policy"), loc)?;
            }
        }
    }
    Ok(())
}

fn validate_policy_shape(policy: &Value, path: &str, loc: &Locations) -> McpResult<()> {
    let map = policy
        .as_map()
        .ok_or_else(|| loc.error(path, "expected a policy mapping"))?;
    for key in ["policies", "stages", "children"] {
        if let Some(items) = map.get(key).and_then(Value::as_array) {
            for (i, item) in items.iter().enumerate() {
                let child = format!("{path}.{key}[{i}]");
                if key == "children" {
                    let record = item
                        .as_map()
                        .ok_or_else(|| loc.error(&child, "expected a weighted child mapping"))?;
                    if let Some(p) = record.get("policy") {
                        validate_policy_shape(p, &format!("{child}.policy"), loc)?;
                    }
                } else {
                    validate_policy_shape(item, &child, loc)?;
                }
            }
        }
    }
    Ok(())
}

impl Source<'_> {
    fn next(&mut self) -> McpResult<(Event, Marker)> {
        self.parser
            .next_token()
            .map_err(|e| McpError::Config(format!("{}: {e}", self.loc.file)))
    }

    fn validate(&mut self, event: &Event, path: &str) -> McpResult<()> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(self.loc.error(path, "source exceeds 1,000,000 YAML nodes"));
        }
        let unsupported = match event {
            Event::Alias(_) => "aliases",
            Event::Scalar(_, _, anchor, tag)
            | Event::MappingStart(anchor, tag)
            | Event::SequenceStart(anchor, tag) => {
                if *anchor != 0 {
                    "anchors"
                } else if tag.is_some() {
                    "tags"
                } else {
                    return Ok(());
                }
            }
            _ => return Err(self.loc.error(path, "expected a YAML node")),
        };
        Err(self.loc.error(
            path,
            format!("YAML {unsupported} are not supported in constitution files"),
        ))
    }

    fn at_end(&mut self, end: Event) -> McpResult<bool> {
        let (event, _) = self
            .parser
            .peek()
            .map_err(|e| McpError::Config(format!("{}: {e}", self.loc.file)))?;
        if *event != end {
            return Ok(false);
        }
        self.next()?;
        Ok(true)
    }

    fn node(&mut self, path: &str, depth: usize) -> McpResult<Value> {
        let (event, mark) = self.next()?;
        self.loc
            .marks
            .insert(path.into(), (mark.line(), mark.col() + 1));
        self.validate(&event, path)?;
        if let Event::Scalar(text, style, ..) = event {
            return scalar(text, style).map_err(|e| {
                if key_path(path) || path == "human_root_pubkeys" {
                    self.loc.error(path, "invalid public key scalar")
                } else {
                    self.loc.error(path, e)
                }
            });
        }
        if depth >= MAX_YAML_DEPTH {
            return Err(self.loc.error(
                path,
                format!("YAML nesting depth exceeds maximum allowed ({MAX_YAML_DEPTH})"),
            ));
        }
        // Reject malformed key values before their contents enter diagnostic paths.
        if key_path(path) {
            return Err(self.loc.error(path, "expected a public key scalar"));
        }
        if matches!(event, Event::SequenceStart(..)) {
            if path == "human_root_pubkeys" {
                return Err(self.loc.error(path, "expected a public key mapping"));
            }
            let mut items = Vec::new();
            while !self.at_end(Event::SequenceEnd)? {
                items.push(self.node(&format!("{path}[{}]", items.len()), depth + 1)?);
            }
            return Ok(Value::Array(items));
        }
        let mut entries = BTreeMap::new();
        while !self.at_end(Event::MappingEnd)? {
            let (key, mark) = self.next()?;
            self.validate(&key, path)?;
            let bad_key = || self.loc.error(path, "YAML mapping keys must be strings");
            let Event::Scalar(text, style, ..) = key else {
                return Err(bad_key());
            };
            let Value::String(key) = scalar(text, style).map_err(|_| bad_key())? else {
                return Err(bad_key());
            };
            let child = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            if entries.contains_key(&key) {
                return Err(self.loc.error(
                    &child,
                    format!(
                        "duplicate YAML key `{key}` at {}:{}:{}",
                        self.loc.file,
                        mark.line(),
                        mark.col() + 1
                    ),
                ));
            }
            entries.insert(key, self.node(&child, depth + 1)?);
        }
        Ok(Value::Map(entries))
    }
}

fn scalar(text: String, style: TScalarStyle) -> McpResult<Value> {
    if style != TScalarStyle::Plain {
        return Ok(Value::String(text));
    }
    // yaml-rust2's integer type is signed. Preserve the full u64 range.
    let unsigned = if let Some(hex) = text.strip_prefix("0x") {
        u64::from_str_radix(hex, 16)
    } else if let Some(oct) = text.strip_prefix("0o") {
        u64::from_str_radix(oct, 8)
    } else {
        text.strip_prefix('+').unwrap_or(&text).parse::<u64>()
    };
    if let Ok(n) = unsigned {
        return Ok(Value::Int(n.into()));
    }
    if matches!(text.as_str(), "Null" | "NULL") {
        return Ok(Value::Null);
    }
    yaml_to_canonical_value(&YamlValue::from_str(&text))
}
