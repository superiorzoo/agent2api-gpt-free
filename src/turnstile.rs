//! Turnstile dx 挑战求解器：按 chatgpt2api `internal/upstream/turnstile.go`（MIT License）移植。
//! 使用 arena 下标表示共享对象引用，并对非法指令做容错返回，避免 WASM panic。

use serde_json::Value;
use std::collections::HashMap;

#[derive(Clone, Debug)]
enum TVal {
    Nil,
    Num(f64),
    Str(String),
    StrList(Vec<String>),
    List(Vec<TVal>),
    Obj(usize),
}

#[derive(Default, Clone, Debug)]
struct OrderedMap {
    keys: Vec<String>,
    values: HashMap<String, TVal>,
}

impl OrderedMap {
    fn add(&mut self, key: String, value: TVal) {
        if !self.values.contains_key(&key) {
            self.keys.push(key.clone());
        }
        self.values.insert(key, value);
    }
    fn to_json_string(&self, arena: &[OrderedMap]) -> String {
        let mut out = String::from("{");
        for (i, k) in self.keys.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&serde_json::to_string(k).unwrap_or_default());
            out.push(':');
            out.push_str(&tval_json_string(self.values.get(k).unwrap_or(&TVal::Nil), arena, 0));
        }
        out.push('}');
        out
    }
}

fn tval_json_string(v: &TVal, arena: &[OrderedMap], depth: usize) -> String {
    if depth > 12 {
        return "null".into();
    }
    match v {
        TVal::Nil => "null".into(),
        TVal::Num(n) => serde_json::Number::from_f64(*n).map(|x| x.to_string()).unwrap_or_else(|| "0".into()),
        TVal::Str(s) => serde_json::to_string(s).unwrap_or_default(),
        TVal::StrList(l) => {
            let items: Vec<String> = l.iter().map(|s| serde_json::to_string(s).unwrap_or_default()).collect();
            format!("[{}]", items.join(","))
        }
        TVal::List(l) => {
            let items: Vec<String> = l.iter().map(|x| tval_json_string(x, arena, depth + 1)).collect();
            format!("[{}]", items.join(","))
        }
        TVal::Obj(id) => arena.get(*id).map(|o| o.to_json_string(arena)).unwrap_or_else(|| "{}".into()),
    }
}

struct Vm {
    values: HashMap<i64, TVal>,
    arena: Vec<OrderedMap>,
    result: String,
    steps: usize,
}

impl Vm {
    fn new(tokens: Vec<TVal>) -> Self {
        let mut values = HashMap::new();
        for n in [1i64, 2, 3, 5, 6, 7, 8, 9, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24] {
            values.insert(n, TVal::Num(n as f64));
        }
        values.insert(10, TVal::Str("window".into()));
        values.insert(9, TVal::List(tokens));
        Self { values, arena: Vec::new(), result: String::new(), steps: 0 }
    }

    fn num(&self, v: &TVal) -> Option<f64> {
        match v {
            TVal::Num(n) => Some(*n),
            _ => None,
        }
    }

    fn key(&self, token: &[TVal], idx: usize) -> Option<i64> {
        let n = self.num(token.get(idx)?)?;
        if n.is_finite() {
            Some(n as i64)
        } else {
            None
        }
    }

    fn get(&self, k: i64) -> TVal {
        self.values.get(&k).cloned().unwrap_or(TVal::Nil)
    }

    fn to_string(&self, v: &TVal) -> String {
        match v {
            TVal::Nil => "undefined".into(),
            TVal::Str(s) => match s.as_str() {
                "window.Math" => "[object Math]".into(),
                "window.Reflect" => "[object Reflect]".into(),
                "window.performance" => "[object Performance]".into(),
                "window.localStorage" => "[object Storage]".into(),
                "window.Object" => "function Object() { [native code] }".into(),
                "window.Reflect.set" => "function set() { [native code] }".into(),
                "window.performance.now" => "function () { [native code] }".into(),
                "window.Object.create" => "function create() { [native code] }".into(),
                "window.Object.keys" => "function keys() { [native code] }".into(),
                "window.Math.random" => "function random() { [native code] }".into(),
                _ => s.clone(),
            },
            TVal::Num(n) => {
                if n.fract() == 0.0 && n.abs() < 1e15 {
                    format!("{}", *n as i64)
                } else {
                    format!("{n}")
                }
            }
            TVal::StrList(l) => l.join(","),
            TVal::List(l) => {
                let items: Vec<String> = l.iter().map(|x| self.to_string(x)).collect();
                format!("[{}]", items.join(","))
            }
            TVal::Obj(id) => {
                self.arena.get(*id).map(|o| o.to_json_string(&self.arena)).unwrap_or_else(|| "{}".into())
            }
        }
    }

    fn deref(&self, token: &[TVal]) -> Vec<TVal> {
        token.iter().map(|t| self.get(self.num(t).unwrap_or(-1.0) as i64)).collect()
    }

    fn equal(&self, a: &TVal, b: &TVal, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match (a, b) {
            (TVal::Nil, TVal::Nil) => true,
            (TVal::Num(x), TVal::Num(y)) => x == y,
            (TVal::Str(x), TVal::Str(y)) => x == y,
            (TVal::StrList(x), TVal::StrList(y)) => x == y,
            (TVal::List(x), TVal::List(y)) => x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| self.equal(p, q, depth + 1)),
            (TVal::Obj(ix), TVal::Obj(iy)) => {
                let ox = self.arena.get(*ix).cloned().unwrap_or_default();
                let oy = self.arena.get(*iy).cloned().unwrap_or_default();
                ox.keys == oy.keys
                    && ox.keys.iter().all(|k| {
                        let va = ox.values.get(k).unwrap_or(&TVal::Nil);
                        let vb = oy.values.get(k).unwrap_or(&TVal::Nil);
                        self.equal(va, vb, depth + 1)
                    })
            }
            _ => false,
        }
    }

    fn xor_string(a: &str, key: &str) -> String {
        if key.is_empty() {
            return a.to_string();
        }
        let kb: Vec<char> = key.chars().collect();
        a.chars()
            .enumerate()
            .map(|(i, ch)| char::from_u32(ch as u32 ^ kb[i % kb.len()] as u32).unwrap_or(ch))
            .collect()
    }

    fn invoke(&mut self, target: &TVal, args: Vec<TVal>) {
        if let TVal::Num(code) = target {
            let mut call = Vec::with_capacity(args.len() + 1);
            call.push(TVal::Num(*code));
            call.extend(args);
            self.run(&call);
        }
    }

    fn run(&mut self, token: &[TVal]) {
        self.steps += 1;
        if self.steps > 20_000 || token.is_empty() {
            return;
        }
        let Some(op_f) = self.num(&token[0]) else { return };
        let opcode = op_f as i64;

        match opcode {
            1 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let a = self.to_string(&self.get(k1));
                    let b = self.to_string(&self.get(k2));
                    self.values.insert(k1, TVal::Str(Self::xor_string(&a, &b)));
                }
            }
            2 => {
                if let Some(k1) = self.key(token, 1) {
                    let v = token.get(2).cloned().unwrap_or(TVal::Nil);
                    self.values.insert(k1, v);
                }
            }
            3 => {
                if let Some(k1) = self.key(token, 1) {
                    let s = self.to_string(&self.get(k1));
                    self.result = crate::util::b64_encode(s.as_bytes());
                }
            }
            5 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let cur = self.get(k1);
                    let inc = self.get(k2);
                    let out = match &cur {
                        TVal::List(list) => {
                            let mut next = list.clone();
                            next.push(inc);
                            TVal::List(next)
                        }
                        _ => {
                            let numlike = |v: &TVal| matches!(v, TVal::Num(_) | TVal::Str(_) | TVal::StrList(_));
                            if numlike(&cur) || numlike(&inc) {
                                TVal::Str(format!("{}{}", self.to_string(&cur), self.to_string(&inc)))
                            } else {
                                TVal::Str("NaN".into())
                            }
                        }
                    };
                    self.values.insert(k1, out);
                }
            }
            6 => {
                if let (Some(k1), Some(k2), Some(k3)) = (self.key(token, 1), self.key(token, 2), self.key(token, 3)) {
                    let a = self.get(k2);
                    let b = self.get(k3);
                    if let (TVal::Str(sa), TVal::Str(sb)) = (a, b) {
                        let joined = format!("{sa}.{sb}");
                        let val = if joined == "window.document.location" { "https://chatgpt.com/".to_string() } else { joined };
                        self.values.insert(k1, TVal::Str(val));
                    }
                }
            }
            7 => {
                if let Some(k1) = self.key(token, 1) {
                    let target = self.get(k1);
                    let idxs = token[2.min(token.len())..].to_vec();
                    let args = self.deref(&idxs);
                    let is_set = matches!(&target, TVal::Str(s) if s == "window.Reflect.set");
                    if is_set && args.len() == 3 {
                        if let TVal::Obj(id) = args[0] {
                            let key_str = self.to_string(&args[1]);
                            if let Some(obj) = self.arena.get_mut(id) {
                                obj.add(key_str, args[2].clone());
                            }
                        }
                    } else {
                        self.invoke(&target, args);
                    }
                }
            }
            8 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let v = self.get(k2);
                    self.values.insert(k1, v);
                }
            }
            14 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let s = self.to_string(&self.get(k2));
                    if let Ok(v) = serde_json::from_str::<Value>(&s) {
                        self.values.insert(k1, Self::from_json_value(&v));
                    }
                }
            }
            15 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let val = self.get(k2);
                    let s = tval_json_string(&val, &self.arena, 0);
                    self.values.insert(k1, TVal::Str(s));
                }
            }
            17 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let target = self.get(k2);
                    let idxs = token.get(3..).unwrap_or(&[]).to_vec();
                    let args = self.deref(&idxs);
                    let ts = self.to_string(&target);
                    match ts.as_str() {
                        "window.performance.now" => {
                            self.values.insert(k1, TVal::Num(123.456 + (self.steps as f64) * 0.137));
                        }
                        "window.Object.create" => {
                            let id = self.arena.len();
                            self.arena.push(OrderedMap::default());
                            self.values.insert(k1, TVal::Obj(id));
                        }
                        "window.Object.keys" => {
                            if args.first().map(|a| self.to_string(a)) == Some("window.localStorage".into()) {
                                let list = ["STATSIG_LOCAL_STORAGE_INTERNAL_STORE_V4", "STATSIG_LOCAL_STORAGE_STABLE_ID", "client-correlated-secret", "oai/apps/capExpiresAt", "oai-did", "STATSIG_LOCAL_STORAGE_LOGGING_REQUEST", "UiState.isNavigationCollapsed.1"]
                                    .iter().map(|s| s.to_string()).collect();
                                self.values.insert(k1, TVal::StrList(list));
                            } else {
                                self.invoke(&target, args);
                            }
                        }
                        "window.Math.random" => {
                            self.values.insert(k1, TVal::Num(0.314159 + (self.steps as f64) * 0.0001 % 0.5));
                        }
                        _ => self.invoke(&target, args),
                    }
                }
            }
            18 => {
                if let Some(k1) = self.key(token, 1) {
                    let s = self.to_string(&self.get(k1));
                    if let Ok(b) = base64_decode_latin1(&s) {
                        self.values.insert(k1, TVal::Str(b));
                    }
                }
            }
            19 => {
                if let Some(k1) = self.key(token, 1) {
                    let s = self.to_string(&self.get(k1));
                    self.values.insert(k1, TVal::Str(crate::util::b64_encode(s.as_bytes())));
                }
            }
            20 => {
                if let (Some(k1), Some(k2), Some(k3)) = (self.key(token, 1), self.key(token, 2), self.key(token, 3)) {
                    let a = self.get(k1);
                    let b = self.get(k2);
                    if self.equal(&a, &b, 0) {
                        let target = self.get(k3);
                        let idxs = token.get(4..).unwrap_or(&[]).to_vec();
                        let args = self.deref(&idxs);
                        self.invoke(&target, args);
                    }
                }
            }
            21 => {}
            23 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    if !matches!(self.get(k1), TVal::Nil) {
                        let target = self.get(k2);
                        let idxs = token.get(3..).unwrap_or(&[]).to_vec();
                        let args = self.deref(&idxs);
                        self.invoke(&target, args);
                    }
                }
            }
            24 => {
                if let (Some(k1), Some(k2), Some(k3)) = (self.key(token, 1), self.key(token, 2), self.key(token, 3)) {
                    let a = self.get(k2);
                    let b = self.get(k3);
                    if let (TVal::Str(sa), TVal::Str(sb)) = (a, b) {
                        self.values.insert(k1, TVal::Str(format!("{sa}.{sb}")));
                    }
                }
            }
            _ => {}
        }
    }

    fn from_json_value(v: &Value) -> TVal {
        match v {
            Value::Null => TVal::Nil,
            Value::Number(n) => TVal::Num(n.as_f64().unwrap_or(0.0)),
            Value::String(s) => TVal::Str(s.clone()),
            Value::Bool(b) => TVal::Str(if *b { "True".into() } else { "False".into() }),
            Value::Array(a) => {
                if a.iter().all(|x| x.is_string()) {
                    TVal::StrList(a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                } else {
                    TVal::List(a.iter().map(Self::from_json_value).collect())
                }
            }
            Value::Object(m) => {
                // JSON 对象在非引用指令中出现时退化为字符串
                TVal::Str(serde_json::to_string(m).unwrap_or_default())
            }
        }
    }
}

fn base64_decode_latin1(s: &str) -> Result<String, ()> {
    let b = crate::util::b64_decode(s).map_err(|_| ())?;
    Ok(b.iter().map(|&x| x as char).collect())
}

fn from_parsed_json(v: &Value) -> Option<Vec<TVal>> {
    let arr = v.as_array()?;
    Some(arr.iter().map(|item| match item {
        Value::Array(row) => TVal::List(row.iter().map(Vm::from_json_value).collect()),
        other => Vm::from_json_value(other),
    }).collect())
}

pub fn solve_turnstile(dx: &str, p_token: &str) -> String {
    let Ok(decoded) = base64_decode_raw(dx) else { return String::new() };
    let key_bytes = p_token.as_bytes().to_vec();
    if key_bytes.is_empty() {
        return String::new();
    }
    let mut xored = Vec::with_capacity(decoded.len());
    for (i, &b) in decoded.iter().enumerate() {
        xored.push(b ^ key_bytes[i % key_bytes.len()]);
    }
    let Ok(json_str) = String::from_utf8(xored) else { return String::new() };
    let Ok(v) = serde_json::from_str::<Value>(&json_str) else { return String::new() };
    let Some(tokens) = from_parsed_json(&v) else { return String::new() };
    // tokens 元素应为 TVal::List(row)
    let mut vm = Vm::new(tokens);
    let rows: Vec<Vec<TVal>> = vm
        .values
        .get(&9)
        .and_then(|v| match v { TVal::List(l) => Some(l.clone()), _ => None })
        .unwrap_or_default()
        .into_iter()
        .map(|row| match row { TVal::List(r) => r, _ => Vec::new() })
        .collect();
    for row in rows {
        vm.run(&row);
    }
    vm.result
}

fn base64_decode_raw(s: &str) -> Result<Vec<u8>, ()> {
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s.trim()).map_err(|_| ())
}
