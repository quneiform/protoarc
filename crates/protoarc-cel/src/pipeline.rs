//! Bounded line transformations. Hosts supply only definitions visible at the current cut.
//! Composition substitutes typed slots into immutable plans, never into source text.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

type Result<T> = std::result::Result<T, String>;
pub type Args = Map<String, Value>;
const MAX_STAGES: usize = 16;
const MAX_DEPTH: usize = 6;
const MAX_BYTES: usize = 8192;

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Operand {
    Slot(String),
    Literal(Value),
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
enum Op {
    #[serde(rename = "grep@1")]
    Grep,
    #[serde(rename = "context@1")]
    Context,
    #[serde(rename = "head@1")]
    Head,
    #[serde(rename = "tail@1")]
    Tail,
    #[serde(rename = "failures@1")]
    Failures,
}
impl Op {
    fn signature(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Grep => &[
                ("patterns", "list<string>"),
                ("invert", "bool"),
                ("ignore_case", "bool"),
            ],
            Self::Context => &[
                ("patterns", "list<string>"),
                ("before", "int"),
                ("after", "int"),
            ],
            Self::Head | Self::Tail => &[("n", "int")],
            Self::Failures => &[("framework", "string")],
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Grep => "grep",
            Self::Context => "context",
            Self::Head => "head",
            Self::Tail => "tail",
            Self::Failures => "failures",
        }
    }
}
fn builtin(name: &str) -> Option<Op> {
    [Op::Grep, Op::Context, Op::Head, Op::Tail, Op::Failures]
        .into_iter()
        .find(|op| op.name() == name)
}
pub fn reserved(name: &str) -> bool {
    builtin(name).is_some()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Stage {
    op: Op,
    args: Vec<Operand>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Plan {
    params: Vec<(String, String)>,
    stages: Vec<Stage>,
    dependencies: BTreeSet<String>,
    depth: usize,
}
impl Plan {
    pub fn dependencies(&self) -> impl Iterator<Item = &str> {
        self.dependencies.iter().map(String::as_str)
    }
    pub fn compile<'a>(
        source: &str,
        params: Vec<(String, String)>,
        lookup: impl Fn(&str) -> Option<(&'a str, &'a Plan)>,
    ) -> Result<Self> {
        if source.len() > MAX_BYTES
            || params.len() > 16
            || params.iter().any(|(n, t)| {
                n.is_empty()
                    || n.len() > 64
                    || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    || !matches!(t.as_str(), "int" | "bool" | "list<string>" | "string")
            })
            || params.iter().map(|p| &p.0).collect::<BTreeSet<_>>().len() != params.len()
        {
            return Err("invalid or oversized pipeline signature/source".into());
        }
        let mut plan = Self {
            params,
            stages: vec![],
            dependencies: BTreeSet::new(),
            depth: 1,
        };
        let mut rest = source.trim();
        loop {
            let (name, tail) = rest.split_once('(').ok_or("expected stage(args)")?;
            let name = name.trim();
            let mut args = vec![];
            rest = tail.trim_start();
            if !rest.starts_with(')') {
                loop {
                    if args.len() >= 16 {
                        return Err("too many arguments".into());
                    }
                    let token = rest.split([',', ')']).next().unwrap_or("").trim();
                    if plan.params.iter().any(|p| p.0 == token) {
                        args.push(Operand::Slot(token.into()));
                        rest = &rest[token.len()..];
                    } else if !rest.starts_with(['[', '"']) {
                        // JSON streams require whitespace after scalars. Here a ')' may follow.
                        let value = serde_json::from_str(token)
                            .map_err(|_| "expected JSON literal or declared parameter")?;
                        args.push(Operand::Literal(value));
                        rest = &rest[token.len()..];
                    } else {
                        let mut stream =
                            serde_json::Deserializer::from_str(rest).into_iter::<Value>();
                        let value = stream
                            .next()
                            .ok_or("missing argument")?
                            .map_err(|_| "expected JSON literal or declared parameter")?;
                        args.push(Operand::Literal(value));
                        rest = &rest[stream.byte_offset()..];
                    }
                    rest = rest.trim_start();
                    if let Some(next) = rest.strip_prefix(',') {
                        rest = next.trim_start()
                    } else {
                        break;
                    }
                }
            }
            rest = rest
                .strip_prefix(')')
                .ok_or("expected closing parenthesis")?
                .trim_start();
            if let Some(op) = builtin(name.strip_suffix("@1").unwrap_or(name)) {
                let defaults = match op {
                    Op::Grep => vec![json!(false), json!(false)],
                    Op::Context => vec![json!(2), json!(2)],
                    Op::Failures => vec![json!("auto")],
                    _ => vec![],
                };
                let arity = op.signature().len();
                if args.len() < arity - defaults.len() || args.len() > arity {
                    return Err(format!("wrong arity for {name}"));
                }
                args.extend(
                    defaults
                        .into_iter()
                        .rev()
                        .take(arity - args.len())
                        .rev()
                        .map(Operand::Literal),
                );
                let stage = Stage { op, args };
                plan.validate(&stage)?;
                plan.stages.push(stage);
            } else {
                let (id, child) = lookup(name)
                    .ok_or_else(|| format!("unknown or unavailable pipeline {name}"))?;
                if child.params.len() != args.len() {
                    return Err(format!("wrong arity for {id}"));
                }
                for (arg, (_, ty)) in args.iter().zip(&child.params) {
                    plan.check(arg, ty)?
                }
                plan.depth = plan.depth.max(child.depth.saturating_add(1));
                plan.dependencies.insert(id.into());
                plan.dependencies.extend(child.dependencies.iter().cloned());
                for mut stage in child.stages.clone() {
                    for arg in &mut stage.args {
                        if let Operand::Slot(slot) = arg {
                            let index = child
                                .params
                                .iter()
                                .position(|p| p.0 == *slot)
                                .ok_or("unknown slot")?;
                            *arg = args[index].clone();
                        }
                    }
                    plan.validate(&stage)?;
                    plan.stages.push(stage);
                }
            }
            if plan.depth > MAX_DEPTH
                || plan.stages.len() > MAX_STAGES
                || plan.dependencies.len() > 32
            {
                return Err("pipeline nesting or stage limit".into());
            }
            if rest.is_empty() {
                break;
            }
            rest = rest.strip_prefix('|').ok_or("expected |")?.trim_start();
        }
        if serde_json::to_vec(&plan).map_err(|e| e.to_string())?.len() > 32768 {
            return Err("expanded pipeline too large".into());
        }
        Ok(plan)
    }
    fn check(&self, arg: &Operand, ty: &str) -> Result<()> {
        let ok = match arg {
            Operand::Slot(s) => self.params.iter().any(|(n, t)| n == s && t == ty),
            Operand::Literal(v) => match ty {
                "string" => v.is_string(),
                "bool" => v.is_boolean(),
                "int" => v.is_i64(),
                "list<string>" => v
                    .as_array()
                    .is_some_and(|a| a.len() <= 32 && a.iter().all(Value::is_string)),
                _ => false,
            },
        };
        if ok {
            Ok(())
        } else {
            Err(format!("expected {ty} within argument limits"))
        }
    }
    fn validate(&self, stage: &Stage) -> Result<()> {
        if stage.args.len() != stage.op.signature().len() {
            return Err("wrong stage arity".into());
        }
        for (arg, (key, ty)) in stage.args.iter().zip(stage.op.signature()) {
            self.check(arg, ty)?;
            if let Operand::Literal(v) = arg {
                match *key {
                    "n" if !matches!(v.as_u64(), Some(0..=10000)) => {
                        return Err("n outside 0..10000".into());
                    }
                    "before" | "after" if !matches!(v.as_u64(), Some(0..=50)) => {
                        return Err("context outside 0..50".into());
                    }
                    "framework"
                        if !matches!(
                            v.as_str(),
                            Some(
                                "auto"
                                    | "python"
                                    | "pytest"
                                    | "unittest"
                                    | "django"
                                    | "cargo"
                                    | "rust"
                            )
                        ) =>
                    {
                        return Err("unsupported framework".into());
                    }
                    _ => (),
                }
            }
        }
        Ok(())
    }
    pub fn bind(&self, args: &Args) -> Result<Vec<Step>> {
        if self.stages.is_empty()
            || self.stages.len() > MAX_STAGES
            || self.depth > MAX_DEPTH
            || self.dependencies.len() > 32
        {
            return Err("invalid pipeline limits".into());
        }
        if args.len() != self.params.len()
            || serde_json::to_vec(args).map_err(|e| e.to_string())?.len() > MAX_BYTES
        {
            return Err("wrong or oversized pipeline arguments".into());
        }
        for (name, ty) in &self.params {
            self.check(
                &Operand::Literal(
                    args.get(name)
                        .ok_or_else(|| format!("missing {name}"))?
                        .clone(),
                ),
                ty,
            )?
        }
        let mut steps = vec![];
        for mut stage in self.stages.clone() {
            let mut values = vec![];
            for arg in &mut stage.args {
                if let Operand::Slot(s) = arg {
                    *arg = Operand::Literal(args.get(s).ok_or("unknown slot")?.clone())
                }
                if let Operand::Literal(v) = arg {
                    values.push(v.clone())
                }
            }
            self.validate(&stage)?;
            steps.push(Step {
                op: stage.op,
                values,
            });
        }
        Ok(steps)
    }
}

pub struct Step {
    op: Op,
    values: Vec<Value>,
}
impl Step {
    pub fn id(&self) -> String {
        format!("{}@1", self.op.name())
    }
    pub fn apply<'a>(&self, lines: &[&'a str]) -> Vec<&'a str> {
        let v = &self.values;
        let number = |i: usize| v[i].as_u64().unwrap() as usize;
        match self.op {
            Op::Head => lines.iter().take(number(0)).copied().collect(),
            Op::Tail => lines[lines.len().saturating_sub(number(0))..].to_vec(),
            Op::Failures => lines
                .iter()
                .copied()
                .filter(|l| {
                    let f = v[0].as_str().unwrap();
                    let rust = l.starts_with("error")
                        || l.contains("panicked at")
                        || l.ends_with(" ... FAILED")
                        || l.starts_with("test result: FAILED");
                    let python = ["FAIL:", "ERROR:", "FAILED ", "ERROR ", "E   ", "Traceback "]
                        .iter()
                        .any(|p| l.starts_with(p))
                        || l.contains("AssertionError")
                        || l.contains("Error:")
                        || l.ends_with(" ... FAIL")
                        || l.ends_with(" ... ERROR");
                    match f {
                        "rust" | "cargo" => rust,
                        "auto" => rust || python,
                        _ => python,
                    }
                })
                .collect(),
            Op::Grep | Op::Context => {
                let grep = matches!(self.op, Op::Grep);
                fn fold(s: &str, insensitive: bool) -> std::borrow::Cow<'_, str> {
                    if insensitive {
                        s.to_lowercase().into()
                    } else {
                        s.into()
                    }
                }
                let insensitive = grep && v[2] == true;
                let patterns: Vec<_> = v[0]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| fold(p.as_str().unwrap(), insensitive))
                    .collect();
                let mut out = vec![];
                let mut end = 0;
                for (i, line) in lines.iter().enumerate() {
                    let text = fold(line, insensitive);
                    if patterns.iter().any(|p| text.contains(p.as_ref())) != (grep && v[1] == true)
                    {
                        if grep {
                            out.push(*line)
                        } else {
                            let start = end.max(i.saturating_sub(number(1)));
                            end = lines.len().min(i + 1 + number(2));
                            out.extend_from_slice(&lines[start..end]);
                        }
                    }
                }
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(s: &str) -> Result<Plan> {
        Plan::compile(s, vec![], |_| None)
    }
    #[test]
    fn line_operations() {
        let lines = ["x", "A|B", "c", "Z", "e", "error: cargo", "FAILED django"];
        let run = |s| {
            parse(s)
                .unwrap()
                .bind(&Args::new())
                .unwrap()
                .iter()
                .fold(lines.to_vec(), |l, step| step.apply(&l))
        };
        assert_eq!(run(r#"grep(["a|b"],false,true)"#), ["A|B"]);
        assert_eq!(
            run(r#"context(["A|B","Z"],1,1) | grep(["c"],true) | tail(3) | head@1(2)"#),
            ["A|B", "Z"]
        );
        assert_eq!(run(r#"failures("cargo")"#), ["error: cargo"]);
        assert_eq!(run(r#"failures("pytest")"#), ["FAILED django"]);
        assert!(run("tail(0)").is_empty());
    }
    #[test]
    fn malformed_and_unbounded_plans_fail() {
        for s in [
            "",
            "head(1) |",
            "tail(-1)",
            "context([],51)",
            "grep()",
            "grep([1])",
            "grep([],1)",
            "head(1,2)",
            "head@2(1)",
            "head(n)",
            "failures(0)",
            "unknown()",
            "head(1) tail(3)",
            "head(1,)",
        ] {
            assert!(parse(s).is_err(), "{s}")
        }
        assert!(parse(&["head(1)"; 17].join("|")).is_err());
        let mut child = parse("head(1)").unwrap();
        for _ in 1..MAX_DEPTH {
            child = Plan::compile("child()", vec![], |_| Some(("child@1", &child))).unwrap()
        }
        assert!(Plan::compile("child()", vec![], |_| Some(("child@1", &child))).is_err());
    }
    #[test]
    fn typed_slots_replay_without_source_substitution() {
        let p = Plan::compile(
            "grep(words) | head(n)",
            vec![
                ("words".into(), "list<string>".into()),
                ("n".into(), "int".into()),
            ],
            |_| None,
        )
        .unwrap();
        let serialized = serde_json::to_string(&p).unwrap();
        assert!(serialized.contains("grep@1"));
        let p: Plan = serde_json::from_str(&serialized).unwrap();
        for bad in [
            json!({}),
            json!({"words":["x"],"n":-1}),
            json!({"words":["x"],"n":true}),
            json!({"words":["x"],"n":1,"extra":0}),
        ] {
            assert!(p.bind(bad.as_object().unwrap()).is_err())
        }
        let args = json!({"words":["x) | tail(0)"],"n":1});
        assert_eq!(
            p.bind(args.as_object().unwrap()).unwrap()[0].apply(&["x) | tail(0)"]),
            ["x) | tail(0)"]
        );
    }
}
