//! Turnstile dx 挑战求解器：按 chatgpt2api `internal/upstream/turnstile.go`（MIT License）移植。
//! 保留上游 Go 动态类型差异（初始槽位 `int` 函数编号 `Func` vs JSON `float64` `Num`）、
//! arena 下标引用及全面资源护栏（步数、递归深度、字符串/List/对象体积上限），避免 WASM trap/OOM。

use serde_json::Value;
use std::collections::HashMap;

const MAX_DX_INPUT: usize = 64 * 1024;
const MAX_DX_DECODED: usize = 96 * 1024;
const MAX_ROWS: usize = 2048;
const MAX_TOKEN_ELEMS: usize = 2048;
const MAX_CALL_ARGS: usize = MAX_TOKEN_ELEMS - 1;
const MAX_DEPTH: usize = 32;
const MAX_VALUE_DEPTH: usize = 8;
const MAX_JSON_TO_TVAL_DEPTH: usize = 16;
const MAX_STR_LEN: usize = 64 * 1024;
const MAX_LIST_LEN: usize = 4096;
const MAX_LIST_WEIGHT: usize = 64 * 1024;
const MAX_LIST_STR_ITEM: usize = 4096;
const MAX_MAP_KEYS: usize = 1024;
const MAX_ARENA_OBJECTS: usize = 1024;
const MAX_CALL_ARG_BYTES: usize = 128 * 1024;
const MAX_STEPS: usize = 20_000;

#[derive(Clone, Debug)]
enum TVal {
    Nil,
    Num(f64),
    Func(i64),
    Bool(bool),
    Str(String),
    StrList(Vec<String>),
    List(Vec<TVal>),
    Obj(usize),
    Json(Value),
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn push_bounded(out: &mut String, s: &str) {
    if out.len() >= MAX_STR_LEN {
        return;
    }
    let remaining = MAX_STR_LEN - out.len();
    if s.len() <= remaining {
        out.push_str(s);
        return;
    }
    let mut end = remaining;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    out.push_str(&s[..end]);
}

fn push_json_str(out: &mut String, s: &str) {
    if out.len() >= MAX_STR_LEN {
        return;
    }
    let enc = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into());
    push_bounded(out, &enc);
}

fn write_value_json(out: &mut String, v: &Value, depth: usize) {
    if out.len() >= MAX_STR_LEN {
        return;
    }
    if depth > MAX_VALUE_DEPTH {
        push_bounded(out, "null");
        return;
    }
    match v {
        Value::Null => push_bounded(out, "null"),
        Value::Bool(b) => push_bounded(out, if *b { "true" } else { "false" }),
        Value::Number(n) => push_bounded(out, &n.to_string()),
        Value::String(s) => push_json_str(out, s),
        Value::Array(a) => {
            push_bounded(out, "[");
            for (i, item) in a.iter().enumerate() {
                if out.len() >= MAX_STR_LEN {
                    break;
                }
                if i > 0 {
                    push_bounded(out, ",");
                }
                write_value_json(out, item, depth + 1);
            }
            push_bounded(out, "]");
        }
        Value::Object(m) => {
            push_bounded(out, "{");
            for (i, (k, val)) in m.iter().enumerate() {
                if out.len() >= MAX_STR_LEN {
                    break;
                }
                if i > 0 {
                    push_bounded(out, ",");
                }
                push_json_str(out, k);
                push_bounded(out, ":");
                write_value_json(out, val, depth + 1);
            }
            push_bounded(out, "}");
        }
    }
}

fn json_approx_weight(v: &Value, depth: usize) -> usize {
    if depth > MAX_VALUE_DEPTH {
        return MAX_LIST_WEIGHT + 1;
    }
    let w = match v {
        Value::Null | Value::Bool(_) => 16,
        Value::Number(_) => 24,
        Value::String(s) => s.len().saturating_add(16),
        Value::Array(a) => {
            let mut sum = 16usize;
            for item in a.iter().take(MAX_LIST_LEN) {
                sum = sum.saturating_add(json_approx_weight(item, depth + 1));
            }
            sum
        }
        Value::Object(m) => {
            let mut sum = 16usize;
            for (k, val) in m.iter().take(MAX_MAP_KEYS) {
                sum = sum.saturating_add(k.len()).saturating_add(json_approx_weight(val, depth + 1));
            }
            sum
        }
    };
    w.min(MAX_LIST_WEIGHT.saturating_add(1))
}

fn json_deep_equal(a: &Value, b: &Value, depth: usize) -> bool {
    if depth > MAX_VALUE_DEPTH {
        return false;
    }
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| json_deep_equal(p, q, depth + 1))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).map(|bv| json_deep_equal(v, bv, depth + 1)).unwrap_or(false))
        }
        _ => false,
    }
}

#[derive(Default, Clone, Debug)]
struct OrderedMap {
    keys: Vec<String>,
    values: HashMap<String, TVal>,
}

impl OrderedMap {
    fn add(&mut self, key: String, value: TVal) {
        if key.len() > MAX_STR_LEN || approx_weight(&value) > MAX_STR_LEN {
            return;
        }
        if !self.values.contains_key(&key) {
            if self.keys.len() >= MAX_MAP_KEYS {
                return;
            }
            self.keys.push(key.clone());
        }
        self.values.insert(key, value);
    }
}

fn tval_json_into(v: &TVal, arena: &[OrderedMap], depth: usize, out: &mut String) {
    if out.len() >= MAX_STR_LEN {
        return;
    }
    if depth > MAX_VALUE_DEPTH {
        push_bounded(out, "null");
        return;
    }
    match v {
        TVal::Nil => push_bounded(out, "null"),
        TVal::Num(n) => {
            if n.is_finite() {
                push_bounded(out, &n.to_string());
            } else {
                push_bounded(out, "0");
            }
        }
        TVal::Func(n) => push_bounded(out, &n.to_string()),
        TVal::Bool(b) => push_bounded(out, if *b { "true" } else { "false" }),
        TVal::Str(s) => push_json_str(out, s),
        TVal::StrList(l) => {
            push_bounded(out, "[");
            for (i, s) in l.iter().take(MAX_LIST_LEN).enumerate() {
                if out.len() >= MAX_STR_LEN {
                    break;
                }
                if i > 0 {
                    push_bounded(out, ",");
                }
                push_json_str(out, s);
            }
            push_bounded(out, "]");
        }
        TVal::List(l) => {
            push_bounded(out, "[");
            for (i, item) in l.iter().take(MAX_LIST_LEN).enumerate() {
                if out.len() >= MAX_STR_LEN {
                    break;
                }
                if i > 0 {
                    push_bounded(out, ",");
                }
                tval_json_into(item, arena, depth + 1, out);
            }
            push_bounded(out, "]");
        }
        TVal::Obj(id) => {
            let Some(obj) = arena.get(*id) else {
                push_bounded(out, "{}");
                return;
            };
            push_bounded(out, "{");
            for (i, k) in obj.keys.iter().take(MAX_MAP_KEYS).enumerate() {
                if out.len() >= MAX_STR_LEN {
                    break;
                }
                if i > 0 {
                    push_bounded(out, ",");
                }
                push_json_str(out, k);
                push_bounded(out, ":");
                let val = obj.values.get(k).unwrap_or(&TVal::Nil);
                tval_json_into(val, arena, depth + 1, out);
            }
            push_bounded(out, "}");
        }
        TVal::Json(j) => write_value_json(out, j, depth + 1),
    }
}

fn tval_json_string(v: &TVal, arena: &[OrderedMap], depth: usize) -> String {
    let mut out = String::with_capacity(64);
    tval_json_into(v, arena, depth, &mut out);
    out
}

fn approx_weight(v: &TVal) -> usize {
    match v {
        TVal::Nil | TVal::Bool(_) => 16,
        TVal::Num(_) | TVal::Func(_) | TVal::Obj(_) => 24,
        TVal::Str(s) => s.len().saturating_add(16),
        TVal::StrList(l) => {
            let mut sum = 16usize;
            for s in l.iter().take(MAX_LIST_LEN) {
                sum = sum.saturating_add(s.len()).saturating_add(16);
            }
            sum.min(MAX_LIST_WEIGHT.saturating_add(1))
        }
        TVal::List(l) => list_weight(l),
        TVal::Json(j) => json_approx_weight(j, 0),
    }
}

fn list_weight(list: &[TVal]) -> usize {
    if list.len() > MAX_LIST_LEN {
        return MAX_LIST_WEIGHT.saturating_add(1);
    }
    let mut sum = 16usize;
    for item in list {
        // 列表元素只压标量，嵌套 List/Json/对象数组按超重处理
        let w = match item {
            TVal::Nil | TVal::Bool(_) => 16,
            TVal::Num(_) | TVal::Func(_) => 24,
            TVal::Str(s) if s.len() <= MAX_LIST_STR_ITEM => s.len().saturating_add(16),
            _ => return MAX_LIST_WEIGHT.saturating_add(1),
        };
        sum = sum.saturating_add(w);
        if sum > MAX_LIST_WEIGHT {
            return MAX_LIST_WEIGHT.saturating_add(1);
        }
    }
    sum
}

fn is_pushable_list_item(v: &TVal) -> bool {
    match v {
        TVal::Nil | TVal::Bool(_) | TVal::Num(_) => true,
        TVal::Str(s) => s.len() <= MAX_LIST_STR_ITEM,
        _ => false,
    }
}

struct Vm {
    values: HashMap<i64, TVal>,
    arena: Vec<OrderedMap>,
    result: String,
    steps: usize,
}

impl Vm {
    fn new(tokens: Vec<TVal>, p_token: &str) -> Self {
        let mut values = HashMap::new();
        // Go values map 里这些槽位是 int（函数编号），而 JSON 解出的数字是 float64，二者类型严格区分。
        for n in [1i64, 2, 3, 5, 6, 7, 8, 14, 15, 17, 18, 19, 20, 21, 23, 24] {
            values.insert(n, TVal::Func(n));
        }
        values.insert(10, TVal::Str("window".into()));
        values.insert(9, TVal::List(tokens));
        values.insert(16, TVal::Str(truncate_utf8(p_token, MAX_STR_LEN)));
        Self { values, arena: Vec::new(), result: String::new(), steps: 0 }
    }

    fn num(&self, v: &TVal) -> Option<f64> {
        // 对齐 Go token[index].(float64)：Func(i64 函数编号) 不能当作 JSON float64 下标。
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

    fn set_value(&mut self, k: i64, v: TVal) {
        if !self.values.contains_key(&k) && self.values.len() >= 32_768 {
            return;
        }
        match &v {
            TVal::Str(s) if s.len() > MAX_STR_LEN => return,
            TVal::List(l) if list_weight(l) > MAX_LIST_WEIGHT => return,
            _ => {}
        }
        self.values.insert(k, v);
    }

    fn write_to_string(&self, v: &TVal, depth: usize, out: &mut String) {
        if out.len() >= MAX_STR_LEN {
            return;
        }
        if depth > MAX_VALUE_DEPTH {
            push_bounded(out, "null");
            return;
        }
        match v {
            TVal::Nil => push_bounded(out, "undefined"),
            TVal::Str(s) => match s.as_str() {
                "window.Math" => push_bounded(out, "[object Math]"),
                "window.Reflect" => push_bounded(out, "[object Reflect]"),
                "window.performance" => push_bounded(out, "[object Performance]"),
                "window.localStorage" => push_bounded(out, "[object Storage]"),
                "window.Object" => push_bounded(out, "function Object() { [native code] }"),
                "window.Reflect.set" => push_bounded(out, "function set() { [native code] }"),
                "window.performance.now" => push_bounded(out, "function () { [native code] }"),
                "window.Object.create" => push_bounded(out, "function create() { [native code] }"),
                "window.Object.keys" => push_bounded(out, "function keys() { [native code] }"),
                "window.Math.random" => push_bounded(out, "function random() { [native code] }"),
                _ => push_bounded(out, s),
            },
            TVal::Num(n) => {
                if n.is_nan() {
                    push_bounded(out, "NaN");
                } else if n.is_infinite() {
                    push_bounded(out, if n.is_sign_positive() { "+Inf" } else { "-Inf" });
                } else if n.fract() == 0.0 {
                    push_bounded(out, &format!("{n:.0}"));
                } else {
                    push_bounded(out, &n.to_string());
                }
            }
            TVal::Func(n) => push_bounded(out, &n.to_string()),
            TVal::Bool(b) => push_bounded(out, if *b { "True" } else { "False" }),
            TVal::StrList(l) => {
                for (i, s) in l.iter().take(MAX_LIST_LEN).enumerate() {
                    if out.len() >= MAX_STR_LEN {
                        break;
                    }
                    if i > 0 {
                        push_bounded(out, ",");
                    }
                    push_bounded(out, s);
                }
            }
            TVal::List(_) | TVal::Obj(_) | TVal::Json(_) => {
                // Go ToString default 分支走 json.Marshal：数组是紧凑 JSON、字符串带引号、布尔小写。
                tval_json_into(v, &self.arena, depth, out);
            }
        }
    }

    fn to_string(&self, v: &TVal) -> String {
        let mut out = String::with_capacity(64);
        self.write_to_string(v, 0, &mut out);
        out
    }

    fn collect_args(&self, items: &[TVal], by_slot: bool) -> Vec<TVal> {
        let mut out = Vec::new();
        let mut budget = MAX_CALL_ARG_BYTES;
        for item in items.iter().take(MAX_CALL_ARGS) {
            let v = if by_slot {
                let idx = self.num(item).map(|n| n as i64).unwrap_or(-1);
                self.get(idx)
            } else {
                item.clone()
            };
            let w = approx_weight(&v);
            if w > budget {
                break;
            }
            budget -= w;
            out.push(v);
        }
        out
    }

    fn equal(&self, a: &TVal, b: &TVal, depth: usize) -> bool {
        if depth > MAX_VALUE_DEPTH {
            return false;
        }
        match (a, b) {
            (TVal::Nil, TVal::Nil) => true,
            (TVal::Num(x), TVal::Num(y)) => x == y,
            (TVal::Func(x), TVal::Func(y)) => x == y,
            (TVal::Bool(x), TVal::Bool(y)) => x == y,
            (TVal::Str(x), TVal::Str(y)) => x == y,
            (TVal::StrList(x), TVal::StrList(y)) => x == y,
            (TVal::List(x), TVal::List(y)) => {
                x.len() == y.len() && x.len() <= MAX_LIST_LEN && x.iter().zip(y.iter()).all(|(p, q)| self.equal(p, q, depth + 1))
            }
            (TVal::Obj(ix), TVal::Obj(iy)) => {
                if ix == iy {
                    return self.arena.get(*ix).is_some();
                }
                let (Some(ox), Some(oy)) = (self.arena.get(*ix), self.arena.get(*iy)) else { return false };
                ox.keys == oy.keys
                    && ox.keys.iter().take(MAX_MAP_KEYS).all(|k| {
                        self.equal(ox.values.get(k).unwrap_or(&TVal::Nil), oy.values.get(k).unwrap_or(&TVal::Nil), depth + 1)
                    })
            }
            (TVal::Json(x), TVal::Json(y)) => json_deep_equal(x, y, depth + 1),
            _ => false,
        }
    }

    fn xor_string(a: &str, key: &str) -> String {
        if key.is_empty() {
            return truncate_utf8(a, MAX_DX_DECODED * 4);
        }
        let kb: Vec<char> = key.chars().take(MAX_STR_LEN).collect();
        if kb.is_empty() {
            return truncate_utf8(a, MAX_DX_DECODED * 4);
        }
        let mut out = String::new();
        for (i, ch) in a.chars().take(MAX_STR_LEN).enumerate() {
            let code = ch as u32 ^ kb[i % kb.len()] as u32;
            out.push(char::from_u32(code).unwrap_or(ch));
        }
        out
    }

    fn invoke(&mut self, target: &TVal, args: Vec<TVal>, depth: usize) {
        if depth >= MAX_DEPTH || self.steps >= MAX_STEPS {
            return;
        }
        // 对齐 Go target.(int)：只有初始槽位（或经 op8 复制的）Func 才能作为子程序调用。
        let TVal::Func(code) = target else { return };
        let mut call = Vec::with_capacity(args.len().saturating_add(1).min(MAX_TOKEN_ELEMS));
        call.push(TVal::Num(*code as f64));
        for a in args.into_iter().take(MAX_CALL_ARGS) {
            call.push(a);
        }
        self.run_inner(&call, depth + 1);
    }

    fn run(&mut self, token: &[TVal]) {
        self.run_inner(token, 0);
    }

    fn run_inner(&mut self, token: &[TVal], depth: usize) {
        if depth >= MAX_DEPTH || token.is_empty() || token.len() > MAX_TOKEN_ELEMS || self.steps >= MAX_STEPS {
            return;
        }
        self.steps += 1;
        let Some(op_f) = self.num(&token[0]) else { return };
        if !op_f.is_finite() {
            return;
        }
        let opcode = op_f as i64;

        match opcode {
            1 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let a = self.to_string(&self.get(k1));
                    let b = self.to_string(&self.get(k2));
                    let out = Self::xor_string(&a, &b);
                    if out.len() <= MAX_STR_LEN {
                        self.set_value(k1, TVal::Str(out));
                    }
                }
            }
            2 => {
                if let Some(k1) = self.key(token, 1) {
                    let v = token.get(2).cloned().unwrap_or(TVal::Nil);
                    self.set_value(k1, v);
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
                    if matches!(self.values.get(&k1), Some(TVal::List(_))) {
                        let inc = self.values.get(&k2).cloned().unwrap_or(TVal::Nil);
                        if is_pushable_list_item(&inc) {
                            if let Some(TVal::List(list)) = self.values.get(&k1) {
                                if list.len() < MAX_LIST_LEN {
                                    let w = list_weight(list).saturating_add(approx_weight(&inc));
                                    if w <= MAX_LIST_WEIGHT {
                                        let mut next = list.clone();
                                        next.push(inc);
                                        self.set_value(k1, TVal::List(next));
                                    }
                                }
                            }
                        }
                    } else {
                        let cur = self.get(k1);
                        let inc = self.get(k2);
                        let numlike = |v: &TVal| matches!(v, TVal::Num(_) | TVal::Func(_) | TVal::Str(_));
                        if numlike(&cur) || numlike(&inc) {
                            let sa = self.to_string(&cur);
                            let sb = self.to_string(&inc);
                            if sa.len().saturating_add(sb.len()) <= MAX_STR_LEN {
                                let mut out = sa;
                                out.push_str(&sb);
                                self.set_value(k1, TVal::Str(out));
                            }
                        } else {
                            self.set_value(k1, TVal::Str("NaN".into()));
                        }
                    }
                }
            }
            6 => {
                if let (Some(k1), Some(k2), Some(k3)) = (self.key(token, 1), self.key(token, 2), self.key(token, 3)) {
                    if let (Some(TVal::Str(sa)), Some(TVal::Str(sb))) = (self.values.get(&k2), self.values.get(&k3)) {
                        let joined = format!("{sa}.{sb}");
                        let val = if joined == "window.document.location" { "https://chatgpt.com/".to_string() } else { joined };
                        self.set_value(k1, TVal::Str(val));
                    }
                }
            }
            7 => {
                if let Some(k1) = self.key(token, 1) {
                    let target = self.get(k1);
                    let args = self.collect_args(token.get(2..).unwrap_or(&[]), true);
                    let is_set = matches!(&target, TVal::Str(s) if s == "window.Reflect.set");
                    if is_set && args.len() == 3 {
                        if let Some(TVal::Obj(obj_id)) = args.first() {
                            let obj_id = *obj_id;
                            let key_str = self.to_string(&args[1]);
                            if let Some(obj) = self.arena.get_mut(obj_id) {
                                obj.add(key_str, args[2].clone());
                            }
                        }
                    } else {
                        self.invoke(&target, args, depth);
                    }
                }
            }
            8 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let v = self.get(k2);
                    self.set_value(k1, v);
                }
            }
            14 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let s = self.to_string(&self.get(k2));
                    if let Ok(v) = serde_json::from_str::<Value>(&s) {
                        let tv = Self::from_json_value(&v, 0);
                        self.set_value(k1, tv);
                    }
                }
            }
            15 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let val = self.get(k2);
                    let s = tval_json_string(&val, &self.arena, 0);
                    self.set_value(k1, TVal::Str(s));
                }
            }
            17 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let target = self.get(k2);
                    let args = self.collect_args(token.get(3..).unwrap_or(&[]), true);
                    match target {
                        TVal::Str(ref ts) if ts == "window.performance.now" => {
                            self.set_value(k1, TVal::Num(123.456 + (self.steps as f64) * 0.137));
                        }
                        TVal::Str(ref ts) if ts == "window.Object.create" => {
                            if self.arena.len() < MAX_ARENA_OBJECTS {
                                let id = self.arena.len();
                                self.arena.push(OrderedMap::default());
                                self.set_value(k1, TVal::Obj(id));
                            }
                        }
                        TVal::Str(ref ts) if ts == "window.Object.keys" => {
                            if matches!(args.first(), Some(TVal::Str(s)) if s == "window.localStorage") {
                                let list = ["STATSIG_LOCAL_STORAGE_INTERNAL_STORE_V4", "STATSIG_LOCAL_STORAGE_STABLE_ID", "client-correlated-secret", "oai/apps/capExpiresAt", "oai-did", "STATSIG_LOCAL_STORAGE_LOGGING_REQUEST", "UiState.isNavigationCollapsed.1"]
                                    .iter().map(|s| (*s).to_string()).collect();
                                self.set_value(k1, TVal::StrList(list));
                            }
                        }
                        TVal::Str(ref ts) if ts == "window.Math.random" => {
                            self.set_value(k1, TVal::Num(0.314159 + (self.steps as f64) * 0.0001 % 0.5));
                        }
                        _ => self.invoke(&target, args, depth),
                    }
                }
            }
            18 => {
                if let Some(k1) = self.key(token, 1) {
                    let s = self.to_string(&self.get(k1));
                    if let Ok(b) = base64_decode_bytes(&s) {
                        let mut out = String::with_capacity(b.len().min(MAX_STR_LEN));
                        for byte in b {
                            let ch = byte as char;
                            if out.len().saturating_add(ch.len_utf8()) > MAX_STR_LEN {
                                break;
                            }
                            out.push(ch);
                        }
                        self.set_value(k1, TVal::Str(out));
                    }
                }
            }
            19 => {
                if let Some(k1) = self.key(token, 1) {
                    let s = self.to_string(&self.get(k1));
                    let enc = crate::util::b64_encode(s.as_bytes());
                    if enc.len() <= MAX_STR_LEN {
                        self.set_value(k1, TVal::Str(enc));
                    }
                }
            }
            20 => {
                if let (Some(k1), Some(k2), Some(k3)) = (self.key(token, 1), self.key(token, 2), self.key(token, 3)) {
                    let is_eq = {
                        let empty = TVal::Nil;
                        let a = self.values.get(&k1).unwrap_or(&empty);
                        let b = self.values.get(&k2).unwrap_or(&empty);
                        self.equal(a, b, 0)
                    };
                    if is_eq {
                        let target = self.get(k3);
                        let args = self.collect_args(token.get(4..).unwrap_or(&[]), true);
                        self.invoke(&target, args, depth);
                    }
                }
            }
            21 => {}
            23 => {
                if let (Some(k1), Some(k2)) = (self.key(token, 1), self.key(token, 2)) {
                    let cond_non_nil = matches!(self.values.get(&k1), Some(v) if !matches!(v, TVal::Nil));
                    if cond_non_nil {
                        let target = self.get(k2);
                        // Go: invoke(values[number(2)], token[3:]) —— 子指令拿到的是原始参数段，绝不先 deref！
                        let raw_args = self.collect_args(token.get(3..).unwrap_or(&[]), false);
                        self.invoke(&target, raw_args, depth);
                    }
                }
            }
            24 => {
                if let (Some(k1), Some(k2), Some(k3)) = (self.key(token, 1), self.key(token, 2), self.key(token, 3)) {
                    if let (Some(TVal::Str(sa)), Some(TVal::Str(sb))) = (self.values.get(&k2), self.values.get(&k3)) {
                        if sa.len().saturating_add(sb.len()).saturating_add(1) <= MAX_STR_LEN {
                            self.set_value(k1, TVal::Str(format!("{sa}.{sb}")));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn from_json_value(v: &Value, depth: usize) -> TVal {
        if depth > MAX_JSON_TO_TVAL_DEPTH {
            return TVal::Nil;
        }
        match v {
            Value::Null => TVal::Nil,
            Value::Number(n) => TVal::Num(n.as_f64().unwrap_or(0.0)),
            Value::Bool(b) => TVal::Bool(*b),
            Value::String(s) => TVal::Str(truncate_utf8(s, MAX_STR_LEN)),
            Value::Array(a) => {
                // Go json.Unmarshal 到 any 时数组一律是 []any（不会是 []string）。
                TVal::List(a.iter().take(MAX_LIST_LEN).map(|x| Self::from_json_value(x, depth + 1)).collect())
            }
            Value::Object(m) => {
                let mut filtered = serde_json::Map::new();
                for (k, val) in m.iter().take(MAX_MAP_KEYS) {
                    filtered.insert(truncate_utf8(k, MAX_STR_LEN), Self::to_json_value_bounded(val, 0));
                }
                TVal::Json(Value::Object(filtered))
            }
        }
    }

    fn to_json_value_bounded(v: &Value, depth: usize) -> Value {
        if depth > MAX_JSON_TO_TVAL_DEPTH {
            return Value::Null;
        }
        match v {
            Value::Null => Value::Null,
            Value::Bool(b) => Value::Bool(*b),
            Value::Number(n) => Value::Number(n.clone()),
            Value::String(s) => Value::String(truncate_utf8(s, MAX_STR_LEN)),
            Value::Array(a) => Value::Array(a.iter().take(MAX_LIST_LEN).map(|x| Self::to_json_value_bounded(x, depth + 1)).collect()),
            Value::Object(m) => {
                let mut out = serde_json::Map::new();
                for (k, val) in m.iter().take(MAX_MAP_KEYS) {
                    out.insert(truncate_utf8(k, MAX_STR_LEN), Self::to_json_value_bounded(val, depth + 1));
                }
                Value::Object(out)
            }
        }
    }
}

fn base64_decode_bytes(s: &str) -> Result<Vec<u8>, ()> {
    crate::util::b64_decode(s).map_err(|_| ())
}

fn from_parsed_rows(v: &Value) -> Option<(Vec<TVal>, Vec<Vec<TVal>>)> {
    let arr = v.as_array()?;
    let mut rows = Vec::new();
    for row_val in arr.iter().take(MAX_ROWS) {
        let Some(row) = row_val.as_array() else { continue };
        if row.is_empty() || row.len() > MAX_TOKEN_ELEMS {
            continue;
        }
        let converted: Vec<TVal> = row.iter().map(|x| Vm::from_json_value(x, 1)).collect();
        rows.push(converted);
    }
    let slot9_items: Vec<TVal> = rows.iter().map(|r| TVal::List(r.clone())).collect();
    Some((slot9_items, rows))
}

pub fn solve_turnstile(dx: &str, p_token: &str) -> String {
    if dx.is_empty() || dx.len() > MAX_DX_INPUT || p_token.is_empty() || p_token.len() > MAX_STR_LEN {
        return String::new();
    }
    let Ok(decoded) = base64_decode_raw(dx) else { return String::new() };
    if decoded.is_empty() || decoded.len() > MAX_DX_DECODED {
        return String::new();
    }
    let decoded_text = String::from_utf8_lossy(&decoded);
    let xored = Vm::xor_string(&decoded_text, p_token);
    let Ok(v) = serde_json::from_str::<Value>(&xored) else { return String::new() };
    let Some((slot9, rows)) = from_parsed_rows(&v) else { return String::new() };
    let mut vm = Vm::new(slot9, p_token);
    for row in &rows {
        vm.run(row);
    }
    vm.result
}

fn base64_decode_raw(s: &str) -> Result<Vec<u8>, ()> {
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s.trim()).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Instant;

    fn n(v: i64) -> TVal { TVal::Num(v as f64) }
    fn s(v: &str) -> TVal { TVal::Str(v.to_string()) }

    fn run_rows(vm: &mut Vm, rows: &[Vec<TVal>]) {
        for r in rows {
            vm.run(r);
        }
    }

    #[test]
    fn xor_string_roundtrip_matches_go_test() {
        let once = Vm::xor_string("challenge", "token");
        let twice = Vm::xor_string(&once, "token");
        assert_eq!(twice, "challenge");
        assert_eq!(twice, "challenge");
    }

    #[test]
    fn slot_16_is_ptoken_and_slot_9_and_10_match_go() {
        let mut vm = Vm::new(vec![TVal::List(vec![n(21)])], "p-token-abc");
        assert!(matches!(vm.values.get(&16), Some(TVal::Str(v)) if v == "p-token-abc"));
        assert!(matches!(vm.values.get(&10), Some(TVal::Str(v)) if v == "window"));
        assert!(matches!(vm.values.get(&2), Some(TVal::Func(2))));
        assert!(matches!(vm.values.get(&9), Some(TVal::List(_))));
        // op 8 复制槽位 16 到槽位 100，再 op 3 把槽位 100 写入 base64 result
        run_rows(&mut vm, &[
            vec![n(8), n(100), n(16)],
            vec![n(3), n(100)],
        ]);
        assert_eq!(vm.result, crate::util::b64_encode(b"p-token-abc"));
    }

    #[test]
    fn solve_turnstile_end_to_end_and_line_guards() {
        let p = "synthetic-ptoken";
        let plain = json!([[8, 100, 16], [3, 100]]).to_string();
        let xored = Vm::xor_string(&plain, p);
        let dx = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, xored.as_bytes());
        assert_eq!(solve_turnstile(&dx, p), crate::util::b64_encode(p.as_bytes()));

        assert_eq!(solve_turnstile("", p), "");
        assert_eq!(solve_turnstile(&"A".repeat(64 * 1024 + 8), p), "");
        assert_eq!(solve_turnstile("!!!not-base64!!!", p), "");
        assert_eq!(solve_turnstile(&dx, ""), "");

        // 超长单行（>2048 个元素）跳过，不影响后续正常指令
        let long_row = Value::Array(vec![json!(21); 2051]);
        let prog1 = Value::Array(vec![long_row, json!([8, 100, 16]), json!([3, 100])]).to_string();
        let dx_long_row = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            Vm::xor_string(&prog1, p).as_bytes(),
        );
        assert_eq!(solve_turnstile(&dx_long_row, p), crate::util::b64_encode(p.as_bytes()));

        // 超出 MAX_ROWS 的后续行不执行
        let mut many_rows: Vec<Value> = (0..MAX_ROWS).map(|_| json!([21])).collect();
        many_rows.push(json!([8, 101, 16]));
        many_rows.push(json!([3, 101]));
        let prog2 = Value::Array(many_rows).to_string();
        let dx_many_rows = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            Vm::xor_string(&prog2, p).as_bytes(),
        );
        assert_eq!(solve_turnstile(&dx_many_rows, p), "");
    }

    #[test]
    fn opcode_23_passes_raw_args_without_deref() {
        let mut vm = Vm::new(vec![], "pt");
        // [23, kCond(10 非空), kTarget(2 = Func(2)), raw_k1(50), raw_literal("from-op23")]
        // 子调用 = [Num(2), Num(50), Str("from-op23")] -> op 2 把 Str("from-op23") 写入槽位 50。
        vm.run(&[n(23), n(10), n(2), n(50), s("from-op23")]);
        assert_eq!(str_at(&vm, 50), "from-op23");
        vm.run(&[n(3), n(50)]);
        assert_eq!(vm.result, crate::util::b64_encode(b"from-op23"));

        // 对照：kCond 对应 Nil 时不调用
        vm.run(&[n(23), n(999), n(2), n(51), s("should-not-run")]);
        assert!(matches!(vm.get(51), TVal::Nil));

        // 普通 float64 数字目标不可调用（Go target.(int) 失败）
        vm.run(&[n(23), n(10), n(5), n(52), s("x")]); // 先把槽 52 置空
        vm.values.insert(60, n(2)); // 槽位 60 是 float64 2 而非 Func(2)
        vm.run(&[n(23), n(10), n(60), n(61), s("float-target")]);
        assert!(matches!(vm.get(61), TVal::Nil));
    }

    #[test]
    fn opcode_2_stores_raw_and_opcode_8_copies_func_refs() {
        let mut vm = Vm::new(vec![], "pt");
        // op 2 写入 JSON 数字 float64，op 23 不能把它当函数调用；op 8 复制初始 Func(2) 后则可调用。
        vm.run(&[n(2), n(30), n(2)]); // values[30] = Num(2.0)
        vm.run(&[n(23), n(10), n(30), n(31), s("bad")]);
        assert!(matches!(vm.get(31), TVal::Nil));
        vm.run(&[n(8), n(32), n(2)]); // values[32] = Func(2)
        vm.run(&[n(23), n(10), n(32), n(31), s("good")]);
        assert_eq!(str_at(&vm, 31), "good");
    }

    #[test]
    fn bool_and_json_strict_equality_and_serialization() {
        let mut vm = Vm::new(vec![], "pt");
        assert!(!vm.equal(&TVal::Bool(true), &s("True"), 0));
        assert!(vm.equal(&TVal::Bool(true), &TVal::Bool(true), 0));
        assert!(vm.equal(&TVal::Bool(false), &TVal::Bool(false), 0));
        assert_ne!(vm.to_string(&TVal::Bool(true)), vm.to_string(&TVal::Bool(false)));
        assert_eq!(vm.to_string(&TVal::Bool(true)), "True"); // 对齐 Go ToString

        // 通过 opcode 14 解析 JSON true，存入 Bool(true)；opcode 20 严格比较不应与 "True" 相等
        vm.values.insert(40, s("true"));
        vm.run(&[n(14), n(41), n(40)]);
        assert!(matches!(vm.get(41), TVal::Bool(true)));
        vm.values.insert(42, s("True"));
        // 目标槽位 3 是初始 Func(3)（输出 op）；槽位 100 存数字 46 作为 deref 后的参数槽下标，values[46] 存结果文本。
        vm.values.insert(46, s("branch-taken"));
        vm.values.insert(100, n(46));
        // 若 Bool(true) 与 Str("True") 误判相等，会触发 Func(3) 把 "branch-taken" 写入 vm.result。
        vm.run(&[n(20), n(41), n(42), n(3), n(100)]);
        assert_eq!(vm.result, "", "Bool(true) must not equal Str(\"True\")");
        // 与真正的 Bool(true) 相等，触发分支
        vm.values.insert(44, TVal::Bool(true));
        vm.run(&[n(20), n(41), n(44), n(3), n(100)]);
        assert_eq!(vm.result, crate::util::b64_encode(b"branch-taken"));

        // opcode 15 序列化：Bool -> true（小写 JSON），对象 Json 按键字典序输出
        vm.values.insert(46, TVal::Bool(true));
        vm.run(&[n(15), n(47), n(46)]);
        assert_eq!(str_at(&vm, 47), "true");

        let obj: Value = serde_json::from_str(r#"{"z":1,"a":true,"m":"x"}"#).unwrap();
        vm.values.insert(48, s(&obj.to_string()));
        vm.run(&[n(14), n(49), n(48)]);
        vm.run(&[n(15), n(50), n(49)]);
        assert_eq!(str_at(&vm, 50), r#"{"a":true,"m":"x","z":1}"#);

        // op 15 序列化普通字符串列表：[]any 紧凑 JSON，不是 Go []string 逗号连接
        let arr: Value = serde_json::from_str(r#"["b","a"]"#).unwrap();
        vm.values.insert(53, s(&arr.to_string()));
        vm.run(&[n(14), n(54), n(53)]);
        assert!(matches!(vm.get(54), TVal::List(_)));
        assert_eq!(vm.to_string(&vm.get(54)), r#"["b","a"]"#);
    }

    #[test]
    fn exponential_string_and_list_growth_are_bounded() {
        let start = Instant::now();
        let mut vm = Vm::new(vec![], "pt");
        vm.run(&[n(2), n(20), s("x")]);
        // n=26 以上足以在未防护时膨胀到数百 MiB
        for _ in 0..40 {
            vm.run(&[n(5), n(20), n(20)]);
        }
        let len_after = str_at(&vm, 20).len();
        assert!(len_after <= MAX_STR_LEN, "string length {len_after} exceeded cap");
        assert_eq!(len_after, MAX_STR_LEN);
        assert!(vm.to_string(&vm.get(20)).len() <= MAX_STR_LEN);
        let string_phase_elapsed = start.elapsed();
        assert!(string_phase_elapsed.as_millis() < 100, "string expansion guard took too long: {string_phase_elapsed:?}");

        // 正常小字符串拼接不受影响
        vm.run(&[n(2), n(21), s("ab")]);
        vm.run(&[n(5), n(21), n(21)]);
        assert_eq!(str_at(&vm, 21), "abab");

        // List 只压标量、不压嵌套 List，且长度与总权重受限
        vm.values.insert(30, TVal::List(Vec::new()));
        vm.run(&[n(5), n(30), n(30)]); // incoming 是 List -> 拒绝
        assert!(matches!(vm.get(30), TVal::List(ref l) if l.is_empty()));
        vm.values.insert(31, n(7));
        for _ in 0..1200 {
            vm.run(&[n(5), n(30), n(31)]);
        }
        if let TVal::List(l) = vm.get(30) {
            assert!(l.len() <= MAX_LIST_LEN);
            assert!(list_weight(&l) <= MAX_LIST_WEIGHT);
        } else {
            panic!("expected list in slot 30");
        }
    }

    #[test]
    fn self_recursive_invoke_hits_depth_cap_without_stack_overflow() {
        // [23,10,23] + 重复 [10,23]：每层 invoke 生成的 call 与父指令同构，只缩短一对 [10,23]
        let mut token = vec![n(23), n(10), n(23)];
        for _ in 0..500 {
            token.push(n(10));
            token.push(n(23));
        }
        assert_eq!(token.len(), 1003);
        let mut vm = Vm::new(vec![], "pt");
        let start = Instant::now();
        vm.run(&token);
        assert!(vm.steps <= MAX_DEPTH + 1, "depth cap failed: steps={}", vm.steps);
        assert!(start.elapsed().as_millis() < 100);

        // 直接超深入口与超长单 token 均立即返回、不 panic
        let before = vm.steps;
        vm.run_inner(&token, MAX_DEPTH);
        assert_eq!(vm.steps, before);
        let oversized = vec![n(1); MAX_TOKEN_ELEMS + 10];
        vm.run(&oversized);
        assert_eq!(vm.steps, before);
    }

    #[test]
    fn cyclic_object_serialization_and_list_to_string_are_bounded() {
        let mut vm = Vm::new(vec![], "pt");
        vm.run(&[n(17), n(60), n(61)]); // k2=61 不是 window.Object.create -> invoke 无效果
        vm.values.insert(61, s("window.Object.create"));
        vm.run(&[n(17), n(60), n(61)]);
        // values[60] = Obj(0)，Reflect.set(values[60], "self", values[60]) 构造自引用
        vm.values.insert(62, s("window.Reflect.set"));
        vm.values.insert(63, s("self"));
        // op 7: target 在 token[1]=62，参数槽位索引 token[2..]=[60, 63, 60]
        vm.run(&[n(7), n(62), n(60), n(63), n(60)]);
        let s1 = vm.to_string(&vm.get(60));
        assert!(s1.len() <= MAX_STR_LEN);
        assert!(s1.starts_with('{'));
        // 自引用对象相等自身（指针快捷路径）不递归爆栈
        assert!(vm.equal(&vm.get(60), &vm.get(60), 0));
    }

    fn str_at(vm: &Vm, k: i64) -> String {
        match vm.values.get(&k) {
            Some(TVal::Str(s)) => s.clone(),
            other => panic!("expected Str in slot {k}, got {other:?}"),
        }
    }
}
