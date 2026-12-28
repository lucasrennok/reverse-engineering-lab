//! Compara duas amostras: que funções, textos, importações e arquivos mudaram.

use crate::model::*;
use crate::native::code;
use crate::store::Project;
use crate::view::View;
use serde::Serialize;
use serde_json::{json, Value};
use similar::{capture_diff_slices, Algorithm, DiffOp};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};

const MAX_LIST: usize = 3000;
/// Abaixo disto, duas funções são consideradas diferentes demais para serem "a mesma alterada".
const MIN_SCORE: f32 = 0.6;
/// A partir disto, o nome dado a uma serve para a outra.
const SURE: f32 = 0.75;

fn digest(value: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Impressão de uma função sem os endereços, que mudam a cada compilação.
struct Print {
    whole: u64,
    /// Tipo de cada instrução, em ordem crescente, para medir semelhança.
    tokens: Vec<u32>,
    /// Textos, importações e funções com nome que ela usa.
    labels: BTreeSet<u64>,
}

fn prints(a: &Analysis) -> Vec<Print> {
    a.functions
        .iter()
        .map(|function| {
            let (body, mut tokens) = if let Some(native) = &a.native {
                let start = a.offset_of(function.id).unwrap_or(0) as usize;
                let end = (start + function.size as usize).min(a.bytes.len());
                let mapped = |va: u64| a.section_at(va).is_some_and(|s| s.va != 0);
                code::print(&a.bytes[start.min(end)..end], function.id, native, mapped)
            } else {
                let (d, m) = crate::android::dex::split_id(function.id);
                let lines = a.dex.get(d).map(|f| f.listing(d, m, |_| 0, usize::MAX)).unwrap_or_default();
                let tokens: Vec<u32> = lines.iter().map(|l| digest(&l.op) as u32).collect();
                (digest(lines.iter().map(|l| (&l.op, &l.args)).collect::<Vec<_>>()), tokens)
            };
            let mut ordered = Vec::new();
            if a.native.is_some() {
                for xref in a.xrefs.from(function.id, function.size) {
                    if let Some(label) = stable_label(a, xref.to) {
                        ordered.push(digest(label));
                    }
                }
            }
            tokens.sort_unstable();
            Print { whole: digest((body, &ordered)), tokens, labels: ordered.into_iter().collect() }
        })
        .collect()
}

/// Nome que continua valendo em outra compilação. Funções sem nome e dados soltos não têm.
fn stable_label(a: &Analysis, id: u64) -> Option<String> {
    if let Some(import) = a.import(id) {
        return Some(import.name.clone());
    }
    if let Some(function) = a.function(id) {
        return named(function).then(|| function.name.clone());
    }
    let (index, delta) = a.string_at(id)?;
    let text = &a.strings[index];
    (delta == 0).then(|| text.value.chars().take(60).collect())
}

fn named(function: &Function) -> bool {
    !function.name.starts_with("sub_") && function.name != "entrada"
}

/// 0 a 1: quanto as instruções e os nomes usados coincidem.
fn score(a: &Print, b: &Print) -> f32 {
    let (mut i, mut j, mut same) = (0, 0, 0);
    while i < a.tokens.len() && j < b.tokens.len() {
        match a.tokens[i].cmp(&b.tokens[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                same += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let code = 2.0 * same as f32 / (a.tokens.len() + b.tokens.len()).max(1) as f32;
    let total = a.labels.len() + b.labels.len();
    if total == 0 {
        return code;
    }
    let shared = a.labels.intersection(&b.labels).count();
    code * 0.6 + 0.4 * 2.0 * shared as f32 / total as f32
}

/// Pares (função daqui, função da outra).
fn pair(a: &Analysis, b: &Analysis, pa: &[Print], pb: &[Print]) -> Vec<Option<usize>> {
    let mut found: Vec<Option<usize>> = vec![None; pa.len()];
    let mut taken = vec![false; pb.len()];
    let dex = a.native.is_none();

    // 1. Mesmo nome (no Android, mesma classe, método e assinatura).
    let name = |x: &Analysis, f: &Function| -> Option<String> {
        if !dex {
            return (named(f) && !f.thunk).then(|| f.name.clone());
        }
        let (d, m) = crate::android::dex::split_id(f.id);
        let method = x.dex.get(d)?.methods.get(m)?;
        Some(format!("{}{}{}", method.class, method.name, method.signature))
    };
    // 2. Mesmo conteúdo. Repetidos só são pareados se houver a mesma quantidade dos dois lados.
    let by_name = |x: &Analysis| x.functions.iter().map(|f| name(x, f).map(digest)).collect::<Vec<_>>();
    let by_print = |prints: &[Print]| prints.iter().map(|p| Some(p.whole)).collect::<Vec<_>>();
    for (left, right) in [(by_name(a), by_name(b)), (by_print(pa), by_print(pb))] {
        let mut index: HashMap<u64, (Vec<usize>, Vec<usize>)> = HashMap::new();
        for (i, key) in left.iter().enumerate().filter(|(i, _)| found[*i].is_none()) {
            if let Some(key) = key {
                index.entry(*key).or_default().0.push(i);
            }
        }
        for (j, key) in right.iter().enumerate().filter(|(j, _)| !taken[*j]) {
            if let Some(key) = key {
                index.entry(*key).or_default().1.push(j);
            }
        }
        for (mine, theirs) in index.into_values().filter(|(m, t)| m.len() == t.len()) {
            for (i, j) in mine.into_iter().zip(theirs) {
                found[i] = Some(j);
                taken[j] = true;
            }
        }
    }
    if dex {
        return found;
    }

    // 3. Parecidas: vizinhas de funções já pareadas ou que usam os mesmos nomes raros.
    let mut users: HashMap<u64, Vec<usize>> = HashMap::new();
    for (j, print) in pb.iter().enumerate().filter(|(j, _)| !taken[*j]) {
        for label in &print.labels {
            users.entry(*label).or_default().push(j);
        }
    }
    let mut candidates: Vec<(f32, usize, usize)> = Vec::new();
    let mut after = 0;
    for i in 0..pa.len() {
        if let Some(j) = found[i] {
            after = j + 1;
            continue;
        }
        let near = (after.saturating_sub(4)..pb.len()).filter(|&j| !taken[j]).take(12);
        let mut options: BTreeSet<usize> = near.collect();
        for label in &pa[i].labels {
            options.extend(users.get(label).filter(|list| list.len() <= 16).into_iter().flatten());
        }
        candidates.extend(options.into_iter().map(|j| (score(&pa[i], &pb[j]), i, j)).filter(|c| c.0 >= MIN_SCORE));
    }
    candidates.sort_by(|x, y| y.0.total_cmp(&x.0));
    for (_, i, j) in candidates {
        if found[i].is_none() && !taken[j] {
            found[i] = Some(j);
            taken[j] = true;
        }
    }
    found
}

fn listed<'a>(only: impl Iterator<Item = &'a String>) -> Value {
    let all: Vec<&String> = only.collect();
    json!({ "total": all.len(), "items": all.iter().take(MAX_LIST).collect::<Vec<_>>() })
}

/// O que só existe de um lado.
fn sets(mine: &BTreeSet<String>, theirs: &BTreeSet<String>) -> Value {
    json!({ "here": listed(mine.difference(theirs)), "there": listed(theirs.difference(mine)) })
}

/// Uma função e a correspondente na outra amostra.
pub struct Pair {
    here: u64,
    there: u64,
    /// Certeza suficiente para herdar o que a pessoa escreveu.
    sure: bool,
}

/// Quanto do trabalho feito em uma amostra pode ir para a outra.
#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Carry {
    pub names: usize,
    pub comments: usize,
    pub marks: usize,
    pub notes: bool,
    /// Ficou de fora: função sem par, parecida demais para ter certeza ou instrução que mudou.
    pub left: usize,
}

impl Carry {
    pub fn total(&self) -> usize {
        self.names + self.comments + self.marks + usize::from(self.notes)
    }
}

/// Leva nomes, comentários e marcas de uma amostra para a outra. O que já existe no destino não muda.
pub fn carry(from: &View, to: &View, pairs: &[Pair], reverse: bool) -> (Project, Carry) {
    let key = |id: u64| format!("0x{id:x}");
    let mut project = to.project.clone();
    let mut done = Carry::default();
    let twins: HashMap<u64, u64> = pairs
        .iter()
        .filter(|pair| pair.sure)
        .map(|pair| if reverse { (pair.there, pair.here) } else { (pair.here, pair.there) })
        .collect();
    let twin = |id: &str| parse_addr(id).and_then(|id| twins.get(&id)).map(|id| key(*id));

    for (id, name) in &from.project.names {
        match twin(id) {
            Some(id) if project.names.contains_key(&id) => {}
            Some(id) => {
                project.names.insert(id, name.clone());
                done.names += 1;
            }
            None => done.left += 1,
        }
    }
    for id in &from.project.marks {
        match twin(id) {
            Some(id) => done.marks += usize::from(project.marks.insert(id)),
            None => done.left += 1,
        }
    }
    // Comentários em instruções seguem a instrução igual da outra função, que pode estar em outro lugar.
    let mut lines: HashMap<u64, HashMap<String, String>> = HashMap::new();
    for (id, text) in &from.project.comments {
        let owner = parse_addr(id.split(':').next().unwrap_or(id)).and_then(|at| from.owner(at)).map(|f| f.id);
        let place = match owner {
            Some(owner) if key(owner) == *id => twin(id),
            Some(owner) => twins.get(&owner).and_then(|other| {
                lines.entry(owner).or_insert_with(|| same_lines(from, to, owner, *other)).get(id).cloned()
            }),
            None => None,
        };
        match place {
            Some(id) if project.comments.contains_key(&id) => {}
            Some(id) => {
                project.comments.insert(id, text.clone());
                done.comments += 1;
            }
            None => done.left += 1,
        }
    }
    if project.notes.trim().is_empty() && !from.project.notes.trim().is_empty() {
        project.notes.clone_from(&from.project.notes);
        done.notes = true;
    }
    (project, done)
}

/// Chave de comentário de cada instrução → chave da mesma instrução na outra função.
fn same_lines(from: &View, to: &View, id: u64, other: u64) -> HashMap<String, String> {
    let Some(diff) = function(from, to, id, other) else { return HashMap::new() };
    diff["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["same"] == true)
        .filter_map(|row| Some((row["here"]["note"].as_str()?.into(), row["there"]["note"].as_str()?.into())))
        .collect()
}

pub fn summary(mine: &View, theirs: &View) -> (Value, Vec<Pair>) {
    let (a, b) = (mine.analysis, theirs.analysis);
    let (pa, pb) = (prints(a), prints(b));
    let pairs = pair(a, b, &pa, &pb);
    let side = |view: &View, f: &Function| {
        let name = view.name(f);
        let name = if view.analysis.native.is_some() { name } else { format!("{}.{name}", f.group) };
        json!({ "id": format!("0x{:x}", f.id), "name": name, "size": f.size })
    };
    let mut taken = vec![false; pb.len()];
    let mut twins = Vec::new();
    let (mut same, mut changed, mut here, mut there) = (0, Vec::new(), Vec::new(), Vec::new());
    for (i, other) in pairs.iter().enumerate() {
        let function = &a.functions[i];
        match other {
            Some(j) => {
                taken[*j] = true;
                let twin = &b.functions[*j];
                let equal = pa[i].whole == pb[*j].whole;
                let score = if equal { 1.0 } else { score(&pa[i], &pb[*j]) };
                let same_name = function.name == twin.name && (a.native.is_none() || named(function));
                twins.push(Pair { here: function.id, there: twin.id, sure: same_name || score >= SURE });
                if equal {
                    same += 1;
                } else {
                    changed.push((score, side(mine, function), side(theirs, &b.functions[*j])));
                }
            }
            None if !function.thunk => here.push(side(mine, function)),
            None => {}
        }
    }
    for (j, function) in b.functions.iter().enumerate() {
        if !taken[j] && !function.thunk {
            there.push(side(theirs, function));
        }
    }
    // As mais alteradas primeiro.
    changed.sort_by(|x, y| x.0.total_cmp(&y.0));
    let counts = json!({ "same": same, "changed": changed.len(), "here": here.len(), "there": there.len() });
    let changed: Vec<Value> = changed
        .into_iter()
        .take(MAX_LIST)
        .map(|(score, here, there)| json!({ "score": (score * 100.0).min(99.0) as u32, "here": here, "there": there }))
        .collect();
    here.truncate(MAX_LIST);
    there.truncate(MAX_LIST);

    // "outro" é onde caem os restos de bytes que só parecem texto.
    let texts = |x: &Analysis| -> BTreeSet<String> {
        x.strings.iter().filter(|s| s.category != "outro" || s.value.len() >= 8).map(|s| s.value.clone()).collect()
    };
    let imports = |x: &Analysis| -> BTreeSet<String> {
        x.imports.iter().map(|i| format!("{} {}", i.name, i.library).trim().to_string()).collect()
    };
    let permissions = |x: &Analysis| -> BTreeSet<String> {
        x.package.iter().flat_map(|p| p.permissions.iter().map(|x| x.name.clone())).collect()
    };
    let entries = |x: &Analysis| -> BTreeMap<String, u32> {
        x.package.iter().flat_map(|p| p.entries.iter().map(|e| (e.name.clone(), e.crc))).collect()
    };
    let (ea, eb) = (entries(a), entries(b));
    let names = |x: &BTreeMap<String, u32>| x.keys().cloned().collect::<BTreeSet<String>>();
    let edited: Vec<&String> = ea
        .iter()
        .filter(|(name, crc)| eb.get(*name).is_some_and(|other| other != *crc))
        .map(|(name, _)| name)
        .collect();
    let mut files = sets(&names(&ea), &names(&eb));
    files["changed"] = listed(edited.into_iter());

    let table = |x: &Analysis| -> Vec<(String, String)> {
        let sections =
            x.sections.iter().map(|s| (format!("Seção {}", s.name), format!("{} bytes, {}", s.size, s.perms)));
        let facts = x.facts.iter().chain(&x.protections).map(|f| (f.label.clone(), f.value.clone()));
        std::iter::once(("Tamanho".into(), format!("{} bytes", x.bytes.len()))).chain(facts).chain(sections).collect()
    };
    let (ta, tb) = (table(a), table(b));
    let get = |t: &[(String, String)], label: &str| t.iter().find(|x| x.0 == label).map_or("", |x| &x.1).to_string();
    let mut labels: Vec<&String> = ta.iter().chain(&tb).map(|x| &x.0).collect();
    let mut seen = BTreeSet::new();
    labels.retain(|label| seen.insert(*label));
    let facts: Vec<Value> = labels
        .into_iter()
        .map(|label| (label, get(&ta, label), get(&tb, label)))
        .filter(|(_, x, y)| x != y)
        .map(|(label, x, y)| json!({ "label": label, "here": x, "there": y }))
        .collect();

    let value = json!({
        "name": b.name, "path": b.path.display().to_string(), "sha256": b.sha256, "identical": a.sha256 == b.sha256,
        "counts": counts, "changed": changed, "here": here, "there": there, "facts": facts, "files": files,
        "texts": sets(&texts(a), &texts(b)), "imports": sets(&imports(a), &imports(b)),
        "permissions": sets(&permissions(a), &permissions(b)),
    });
    (value, twins)
}

/// Instruções das duas funções alinhadas lado a lado.
pub fn function(mine: &View, theirs: &View, id: u64, other: u64) -> Option<Value> {
    let (left, right) = (mine.function(id)?, theirs.function(other)?);
    let (a, b) = (left["lines"].as_array()?, right["lines"].as_array()?);
    let keys = |lines: &[Value]| lines.iter().map(line_key).collect::<Vec<_>>();
    let mut rows = Vec::new();
    for op in capture_diff_slices(Algorithm::Patience, &keys(a), &keys(b)) {
        match op {
            DiffOp::Equal { old_index, new_index, len } => {
                rows.extend(
                    (0..len).map(|i| json!({ "same": true, "here": a[old_index + i], "there": b[new_index + i] })),
                );
            }
            _ => {
                let (old, new) = (op.old_range(), op.new_range());
                rows.extend((0..old.len().max(new.len())).map(|i| {
                    let pick = |lines: &[Value], range: &std::ops::Range<usize>| {
                        (i < range.len()).then(|| lines[range.start + i].clone())
                    };
                    json!({ "same": false, "here": pick(a, &old), "there": pick(b, &new) })
                }));
            }
        }
    }
    Some(json!({ "here": left["name"], "there": right["name"], "rows": rows }))
}

/// Texto da instrução sem os endereços.
fn line_key(line: &Value) -> String {
    let op = line["op"].as_str().unwrap_or("");
    let args = line["args"].as_str().unwrap_or("");
    let target = &line["target"];
    let label = target["label"].as_str().unwrap_or("");
    // No DEX os argumentos já trazem nomes; só os saltos têm posição.
    let dex = line["at"].as_str().is_some_and(|at| at.starts_with(':'));
    match target["kind"].as_str() {
        Some("local") => format!("{op} {} salto", args.rsplit_once(',').map_or("", |(before, _)| before)),
        Some(_) if dex => format!("{op} {args}"),
        Some("function") if label.starts_with("sub_") => format!("{op} função"),
        Some("address") => format!("{op} {} dado", args.split(['[', '0']).next().unwrap_or("")),
        Some(_) => format!("{op} {} {label}", args.split(['[', '0']).next().unwrap_or("")),
        None => format!("{op} {args}"),
    }
}
