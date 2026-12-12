//! Tagged templates: `name"text $value"` calls `name(Template)`. The built-in tags are `sql`
//! (a parameterized query: values never become SQL text), `html` (escapes values) and `url`
//! (percent-encodes values).
use crate::{NAny, NFn, NJson, Show, Str};
use std::sync::Arc;

fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }

/// The literal pieces of a tagged template and the values between them (parts.len() == values.len() + 1).
#[derive(Clone, PartialEq)]
pub struct NTemplate(Arc<(Vec<Str>, Vec<NAny>)>);
impl Show for NTemplate { fn show(&self) -> String { self.raw().as_str().to_string() } }

impl NTemplate {
    pub fn new(parts: Vec<Str>, values: Vec<NAny>) -> NTemplate { NTemplate(Arc::new((parts, values))) }
    pub fn parts(&self) -> Vec<Str> { self.0 .0.clone() }
    pub fn values(&self) -> Vec<NAny> { self.0 .1.clone() }
    /// Join the parts, turning each value into text with `transform`.
    pub fn build(&self, transform: NFn<dyn Fn(NAny) -> Str + Send + Sync>) -> Str {
        let (parts, values) = &*self.0;
        let mut out = String::new();
        for (i, p) in parts.iter().enumerate() {
            out += p.as_str();
            if let Some(v) = values.get(i) { out += transform(v.clone()).as_str(); }
        }
        s(out)
    }
    /// The text as a plain string template would produce it.
    pub fn raw(&self) -> Str { self.join(|v| v.show()) }
    fn join(&self, f: impl Fn(&NAny) -> String) -> Str {
        let (parts, values) = &*self.0;
        let mut out = String::new();
        for (i, p) in parts.iter().enumerate() {
            out += p.as_str();
            if let Some(v) = values.get(i) { out += &f(v); }
        }
        s(out)
    }
}

/// A SQL statement with `?` placeholders and the values that go into them.
#[derive(Clone, PartialEq)]
pub struct NSqlQuery { text: Str, params: Vec<NJson> }
impl Show for NSqlQuery {
    fn show(&self) -> String { format!("SqlQuery({:?}, {})", self.text.as_str(), self.params.show()) }
}
impl NSqlQuery {
    pub fn text(&self) -> Str { self.text.clone() }
    pub fn params(&self) -> Vec<NJson> { self.params.clone() }
}

/// A value from a template as a SQL parameter.
fn to_param(v: &NAny) -> NJson {
    let a = v.0.as_any();
    macro_rules! try_as {
        ($t:ty, $f:expr) => {
            if let Some(x) = a.downcast_ref::<$t>() { return $f(x); }
            if let Some(x) = a.downcast_ref::<Option<$t>>() { return x.as_ref().map($f).unwrap_or_else(NJson::null); }
        };
    }
    try_as!(i64, |x: &i64| NJson::ofInt(*x));
    try_as!(f64, |x: &f64| NJson::ofFloat(*x));
    try_as!(bool, |x: &bool| NJson::ofBool(*x));
    try_as!(Str, |x: &Str| NJson::ofStr(x.clone()));
    try_as!(char, |x: &char| NJson::ofStr(s(x.to_string())));
    try_as!(NJson, |x: &NJson| x.clone());
    try_as!(i32, |x: &i32| NJson::ofInt(*x as i64));
    NJson::ofStr(s(v.show()))
}

pub fn tag_sql(t: NTemplate) -> NSqlQuery {
    let (parts, values) = &*t.0;
    let mut text = String::new();
    for (i, p) in parts.iter().enumerate() {
        text += p.as_str();
        if i < values.len() { text.push('?'); }
    }
    NSqlQuery { text: s(text), params: values.iter().map(to_param).collect() }
}

pub fn html_escape(t: &str) -> String {
    let mut o = String::with_capacity(t.len());
    for c in t.chars() {
        match c { '&' => o += "&amp;", '<' => o += "&lt;", '>' => o += "&gt;", '"' => o += "&quot;", '\'' => o += "&#39;", c => o.push(c) }
    }
    o
}
pub fn tag_html(t: NTemplate) -> Str { t.join(|v| html_escape(&v.show())) }
pub fn tag_url(t: NTemplate) -> Str { t.join(|v| crate::stdnet::url_encode(&v.show())) }
