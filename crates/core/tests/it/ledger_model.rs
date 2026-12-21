//! The ledger against a reference model that is too simple to be wrong in the same way.
//!
//! The ledger keeps running totals. The model keeps the list of reservations and adds it up
//! from nothing after every step, in `i128`, so a total that drifted from what is really
//! outstanding shows as a difference. Random sequences of open, reserve, settle, close, seed
//! and restart are played on both; a failing sequence is cut down to a short one before it is
//! printed.
//!
//! The domain, stated: at most 60 steps, amounts recorded without a check stay at or under
//! 2^40 micro-USD and budgets at or under 2^62, so no running total saturates. A checked
//! estimate goes up to `i64::MAX`. Chains of 64 ancestors have their own test in `ledger`.

use std::collections::{BTreeMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use tokenfuse_core::{
    BudgetBasis, BudgetError, ChainLink, Ledger, Microusd, Outstanding, Reservation, Settlement,
};

/// Runs the operations act on. `h` is the one a hostile journal record names.
const RUNS: [&str; 5] = ["a", "b", "c", "d", "h"];
/// Parents a run may declare: the runs above and one that is never opened.
const PARENTS: [&str; 5] = ["a", "b", "c", "d", "ghost"];
/// The largest id or generation a restore takes back, the model's own statement of the rule.
const LARGEST_TAKEN: u64 = u64::MAX / 2;
/// Values at the far end of a counter, and both sides of the rule above.
const EDGES: [u64; 4] = [u64::MAX, u64::MAX - 1, LARGEST_TAKEN + 1, LARGEST_TAKEN];

#[derive(Debug, Clone)]
enum Op {
    Open {
        run: &'static str,
        budget: i64,
        parent: Option<&'static str>,
        basis: BudgetBasis,
    },
    /// `near` asks for exactly what is left on the run plus `estimate`.
    Reserve {
        run: &'static str,
        estimate: i64,
        near: bool,
    },
    ReserveUnchecked {
        run: &'static str,
        estimate: i64,
    },
    Settle {
        pick: usize,
        actual: i64,
    },
    Close {
        run: &'static str,
    },
    Seed {
        run: &'static str,
        amount: i64,
        stale: bool,
    },
    /// A new process: a fresh ledger given every outstanding reservation back, and with them
    /// a journal record this ledger never wrote, if there is one.
    Restart {
        hostile: Option<(u64, u64, u32)>,
    },
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }
    fn amount(&mut self) -> i64 {
        match self.below(8) {
            0 => 0,
            1 => 1,
            2 => 1 << 40,
            _ => self.below(1_000) as i64,
        }
    }
    fn op(&mut self) -> Op {
        let run = self.pick(&RUNS);
        match self.below(20) {
            0..=4 => Op::Open {
                run,
                budget: match self.below(6) {
                    0 => 0,
                    1 => 1 << 62,
                    _ => self.below(3_000) as i64,
                },
                parent: (self.below(2) == 0).then(|| self.pick(&PARENTS)),
                basis: if self.below(2) == 0 {
                    BudgetBasis::Operator
                } else {
                    BudgetBasis::Caller
                },
            },
            5..=9 => {
                let near = self.below(3) == 0;
                Op::Reserve {
                    run,
                    near,
                    estimate: if near {
                        self.below(2) as i64
                    } else if self.below(10) == 0 {
                        i64::MAX
                    } else {
                        self.below(1_000) as i64
                    },
                }
            }
            10..=11 => Op::ReserveUnchecked {
                run,
                estimate: self.amount(),
            },
            12..=15 => Op::Settle {
                pick: self.next() as usize,
                actual: self.amount(),
            },
            16 => Op::Close { run },
            17 => Op::Seed {
                run,
                amount: self.amount() - i64::from(self.below(4) == 0),
                stale: self.below(4) == 0,
            },
            _ => Op::Restart {
                hostile: (self.below(2) == 0).then(|| {
                    let id = if self.below(2) == 0 {
                        self.pick(&EDGES)
                    } else {
                        1_000_000 + self.below(1_000)
                    };
                    let generation = if self.below(2) == 0 {
                        self.pick(&EDGES)
                    } else {
                        1 + self.below(1_000)
                    };
                    let step = if self.below(2) == 0 { u32::MAX } else { 1 };
                    (id, generation, step)
                }),
            },
        }
    }
}

struct Run {
    budget: i128,
    spent: i128,
    steps: u32,
    parent: Option<String>,
    generation: u64,
    admitted: bool,
    closed: bool,
}

struct Held {
    reservation: Reservation,
    outstanding: bool,
}

#[derive(Debug, PartialEq)]
enum Refusal {
    UnknownRun,
    UnknownParent,
    Closed,
    Exceeded(String),
}

fn kind(e: &BudgetError) -> Result<Refusal, String> {
    match e {
        BudgetError::UnknownRun { .. } => Ok(Refusal::UnknownRun),
        BudgetError::UnknownParent { .. } => Ok(Refusal::UnknownParent),
        BudgetError::RunClosed { .. } => Ok(Refusal::Closed),
        BudgetError::Exceeded { run_id, .. } => Ok(Refusal::Exceeded(run_id.clone())),
        BudgetError::ChainTooDeep { .. } => Err(format!("no chain here is that deep: {e}")),
    }
}

/// How often each outcome was reached, so a sweep that stopped reaching one says so.
#[derive(Debug, Default)]
struct Reached {
    granted: u64,
    exceeded_on_an_ancestor: u64,
    unknown_parent: u64,
    closed: u64,
    settled: u64,
    settled_twice: u64,
    link_dropped: u64,
    restored: u64,
    hostile_refused: u64,
    hostile_taken: u64,
    own_refused: u64,
}

#[derive(Default)]
struct Model {
    runs: BTreeMap<String, Run>,
    held: Vec<Held>,
    ids: HashSet<u64>,
    generations: HashSet<u64>,
}

macro_rules! check {
    ($cond:expr, $($why:tt)+) => {
        if !$cond {
            return Err(format!($($why)+));
        }
    };
}

impl Model {
    /// What is outstanding on a run, added up from the reservations every time.
    fn reserved(&self, run: &str) -> i128 {
        let Some(r) = self.runs.get(run) else {
            return 0;
        };
        self.held
            .iter()
            .filter(|h| h.outstanding)
            .flat_map(|h| {
                h.reservation
                    .chain
                    .iter()
                    .map(move |l| (l, h.reservation.amount))
            })
            .filter(|(l, _)| l.run_id == run && l.generation == r.generation)
            .map(|(_, amount)| i128::from(amount.0))
            .sum()
    }

    fn chain(&self, run: &str) -> (Vec<ChainLink>, Option<Refusal>) {
        let mut links: Vec<ChainLink> = Vec::new();
        let mut at = Some(run.to_string());
        while let Some(id) = at {
            if links.iter().any(|l| l.run_id == id) {
                break;
            }
            match self.runs.get(&id) {
                None => return (links, Some(Refusal::UnknownParent)),
                Some(r) if r.closed => return (links, Some(Refusal::Closed)),
                Some(r) => {
                    links.push(ChainLink {
                        run_id: id,
                        generation: r.generation,
                    });
                    at = r.parent.clone();
                }
            }
        }
        (links, None)
    }

    fn refusal(&self, run: &str, estimate: i64) -> Option<Refusal> {
        if !self.runs.contains_key(run) {
            return Some(Refusal::UnknownRun);
        }
        let (links, stop) = self.chain(run);
        if stop.is_some() {
            return stop;
        }
        links
            .iter()
            .find(|l| {
                let r = &self.runs[&l.run_id];
                r.spent + self.reserved(&l.run_id) + i128::from(estimate) > r.budget
            })
            .map(|l| Refusal::Exceeded(l.run_id.clone()))
    }

    /// A generation the ledger just gave out: never zero, never one it gave out before.
    fn fresh_generation(&mut self, generation: u64) -> Result<(), String> {
        check!(
            generation != 0 && self.generations.insert(generation),
            "generation {generation} was already in use"
        );
        Ok(())
    }

    fn admit(&mut self, run: &str, estimate: i64, r: Reservation) -> Result<(), String> {
        check!(
            r.id != 0 && self.ids.insert(r.id),
            "reservation id {} was already in use",
            r.id
        );
        let (links, _) = self.chain(run);
        check!(
            r.chain == links,
            "admitted on {:?}, expected {links:?}",
            r.chain
        );
        check!(
            r.amount == Microusd(estimate) && r.run_id == run,
            "the handle is not for this call: {r:?}"
        );
        for l in &links {
            self.runs.get_mut(&l.run_id).expect("walked").admitted = true;
        }
        let leaf = self.runs.get_mut(run).expect("walked");
        leaf.steps = leaf.steps.saturating_add(1);
        check!(
            r.step == leaf.steps && r.generation == leaf.generation,
            "step {} generation {}, expected {} and {}",
            r.step,
            r.generation,
            leaf.steps,
            leaf.generation
        );
        self.held.push(Held {
            reservation: r,
            outstanding: true,
        });
        Ok(())
    }

    fn agrees(&self, ledger: &Ledger) -> Result<(), String> {
        check!(
            ledger.list_runs().len() == self.runs.len(),
            "the ledger lists {} runs, expected {}",
            ledger.list_runs().len(),
            self.runs.len()
        );
        for (id, r) in &self.runs {
            let s = ledger.snapshot(id).ok_or("a run is missing")?;
            let got = (
                i128::from(s.budget.0),
                i128::from(s.reserved.0),
                i128::from(s.spent.0),
                s.steps,
            );
            let want = (r.budget, self.reserved(id), r.spent, r.steps);
            check!(
                got == want,
                "run {id}: (budget, reserved, spent, steps) is {got:?}, expected {want:?}"
            );
            let i = ledger.run_info(id).ok_or("a run is missing")?;
            let got = (i.generation, i.parent, i.closed, i.admitted_ever);
            let want = (r.generation, r.parent.clone(), r.closed, r.admitted);
            check!(
                got == want,
                "run {id}: (generation, parent, closed, admitted) is {got:?}, expected {want:?}"
            );
        }
        Ok(())
    }
}

fn open(
    m: &mut Model,
    ledger: &Ledger,
    run: &str,
    budget: i64,
    parent: Option<&str>,
    basis: BudgetBasis,
) -> Result<(), String> {
    let got = ledger.open_run_as(run, Microusd(budget), parent, basis);
    let refused = parent == Some(run)
        || m.runs.get(run).filter(|r| !r.closed).is_some_and(|r| {
            match (r.parent.as_deref(), parent) {
                (_, None) => false,
                (Some(held), Some(declared)) => held != declared,
                (None, Some(_)) => r.admitted,
            }
        });
    check!(
        got.is_err() == refused,
        "open {run} under {parent:?} gave {got:?}, refusal expected: {refused}"
    );
    let Ok(opened) = got else {
        return Ok(());
    };
    let held = m.runs.get(run).filter(|r| !r.closed).map(|r| r.budget);
    let raise = held.is_some_and(|h| i128::from(budget) > h) && basis == BudgetBasis::Caller;
    check!(
        opened.raise_refused == raise.then_some(Microusd(budget)),
        "open {run} at {budget} over {held:?} reported {:?} as refused",
        opened.raise_refused
    );
    match m.runs.get_mut(run).filter(|r| !r.closed) {
        Some(r) => {
            if r.parent.is_none() {
                r.parent = parent.map(str::to_string);
            }
            let asked = i128::from(budget);
            r.budget = match basis {
                BudgetBasis::Operator => asked,
                BudgetBasis::Caller => asked.min(r.budget),
            };
        }
        None => {
            m.fresh_generation(opened.generation)?;
            m.runs.insert(
                run.to_string(),
                Run {
                    budget: i128::from(budget),
                    spent: 0,
                    steps: 0,
                    parent: parent.map(str::to_string),
                    generation: opened.generation,
                    admitted: false,
                    closed: false,
                },
            );
        }
    }
    Ok(())
}

fn restart(
    m: &mut Model,
    old: &Ledger,
    hostile: Option<(u64, u64, u32)>,
    reached: &mut Reached,
) -> Result<Ledger, String> {
    m.held.retain(|h| h.outstanding);
    let mut entries: Vec<Outstanding> = Vec::new();
    for h in &m.held {
        // The parent of the chain's last run, unless that run was reopened since.
        let last = h.reservation.chain.last().expect("never empty");
        let tail_parent = m
            .runs
            .get(&last.run_id)
            .filter(|r| r.generation == last.generation)
            .and_then(|r| r.parent.clone());
        let got = old.tail_parent(&h.reservation);
        check!(
            got == tail_parent,
            "tail parent {got:?}, expected {tail_parent:?}"
        );
        entries.push(Outstanding {
            reservation: h.reservation.clone(),
            tail_parent,
        });
    }
    let ours = entries.len();
    let hostile = hostile.filter(|(id, _, _)| m.held.iter().all(|h| h.reservation.id != *id));
    if let Some((id, generation, step)) = hostile {
        entries.push(Outstanding {
            reservation: Reservation {
                id,
                run_id: "h".into(),
                amount: Microusd(5),
                step,
                generation,
                chain: vec![ChainLink {
                    run_id: "h".into(),
                    generation,
                }],
            },
            tail_parent: None,
        });
    }

    // Taken back or not is decided here, never read from the ledger's report. A record the
    // ledger issued itself is refused by the same rule once a hostile one near the bound
    // moved the counters past it.
    let taken = |e: &Outstanding| {
        let r = &e.reservation;
        r.id <= LARGEST_TAKEN && r.chain.iter().all(|l| l.generation <= LARGEST_TAKEN)
    };
    let ids = |want: bool| -> Vec<u64> {
        let kept = entries.iter().filter(|e| taken(e) == want);
        kept.map(|e| e.reservation.id).collect()
    };
    let fresh = Ledger::new();
    let report = fresh.restore_outstanding(&entries);
    check!(
        report.restored == ids(true)
            && report.out_of_range == ids(false)
            && report.invalid + report.duplicate == 0,
        "expected {:?} taken back and {:?} refused: {report:?}",
        ids(true),
        ids(false)
    );
    for (n, e) in entries.iter().enumerate() {
        match (n < ours, taken(e)) {
            (true, true) => reached.restored += 1,
            (true, false) => reached.own_refused += 1,
            (false, true) => reached.hostile_taken += 1,
            (false, false) => reached.hostile_refused += 1,
        }
    }
    entries.retain(taken);
    m.held = entries
        .iter()
        .map(|e| Held {
            reservation: e.reservation.clone(),
            outstanding: true,
        })
        .collect();

    // Settled spend and every run with nothing outstanding are gone with the old process.
    m.ids = m.held.iter().map(|h| h.reservation.id).collect();
    m.runs.clear();
    m.generations.clear();
    for l in m.held.iter().flat_map(|h| h.reservation.chain.iter()) {
        m.generations.insert(l.generation);
        let r = m.runs.entry(l.run_id.clone()).or_insert_with(|| Run {
            budget: 0,
            spent: 0,
            steps: 0,
            parent: None,
            generation: 0,
            admitted: true,
            closed: false,
        });
        r.generation = r.generation.max(l.generation);
    }
    // A run's parent is the next run on the first chain that names one for it.
    for e in &entries {
        let chain = &e.reservation.chain;
        for (n, l) in chain.iter().enumerate() {
            let above = chain.get(n + 1).map(|next| next.run_id.clone());
            let above = above.or_else(|| e.tail_parent.clone());
            let r = m.runs.get_mut(&l.run_id).expect("just listed");
            if r.generation == l.generation && r.parent.is_none() {
                r.parent = above.filter(|p| *p != l.run_id);
            }
        }
    }
    for h in &m.held {
        let r = m
            .runs
            .get_mut(&h.reservation.run_id)
            .expect("the leaf is on its own chain");
        if r.generation == h.reservation.generation {
            r.steps = r.steps.max(h.reservation.step);
        }
    }
    Ok(fresh)
}

fn step(m: &mut Model, ledger: &mut Ledger, op: &Op, reached: &mut Reached) -> Result<(), String> {
    match *op {
        Op::Open {
            run,
            budget,
            parent,
            basis,
        } => open(m, ledger, run, budget, parent, basis)?,
        Op::Reserve {
            run,
            estimate,
            near,
        } => {
            let left = m
                .runs
                .get(run)
                .filter(|_| near)
                .map_or(0, |r| (r.budget - r.spent - m.reserved(run)).max(0));
            let estimate = i64::try_from(i128::from(estimate) + left).expect("under 2^62 + 1");
            let want = m.refusal(run, estimate);
            // The question asked without reserving names the same refusal, except for a run
            // the ledger does not know, where it has nothing to say.
            let asked = ledger.would_exceed(run, Microusd(estimate));
            let asked = asked.as_ref().map(kind).transpose()?;
            check!(
                asked.as_ref() == want.as_ref().filter(|w| **w != Refusal::UnknownRun),
                "would_exceed said {asked:?}, expected {want:?}"
            );
            match ledger.reserve(run, Microusd(estimate)) {
                Ok(r) => {
                    check!(want.is_none(), "admitted, expected {want:?}");
                    m.admit(run, estimate, r)?;
                    reached.granted += 1;
                }
                Err(e) => {
                    let got = Some(kind(&e)?);
                    check!(got == want, "refused with {got:?}, expected {want:?}");
                    match want {
                        Some(Refusal::UnknownParent) => reached.unknown_parent += 1,
                        Some(Refusal::Closed) => reached.closed += 1,
                        Some(Refusal::Exceeded(at)) if at != run => {
                            reached.exceeded_on_an_ancestor += 1;
                        }
                        _ => {}
                    }
                }
            }
        }
        Op::ReserveUnchecked { run, estimate } => {
            let r = ledger.reserve_unchecked(run, Microusd(estimate));
            if m.runs.get(run).is_none_or(|r| r.closed) {
                m.fresh_generation(r.generation)?;
                m.runs.insert(
                    run.to_string(),
                    Run {
                        budget: 0,
                        spent: 0,
                        steps: 0,
                        parent: None,
                        generation: r.generation,
                        admitted: false,
                        closed: false,
                    },
                );
            }
            m.admit(run, estimate, r)?;
        }
        Op::Settle { pick, actual } => {
            if m.held.is_empty() {
                return Ok(());
            }
            let at = pick % m.held.len();
            let got = ledger.settle(&m.held[at].reservation, Microusd(actual));
            if !m.held[at].outstanding {
                check!(
                    got == Settlement::NotOutstanding,
                    "a second settlement was applied: {got:?}"
                );
                reached.settled_twice += 1;
                return Ok(());
            }
            m.held[at].outstanding = false;
            let (mut links, mut dropped) = (0, 0);
            for l in &m.held[at].reservation.chain {
                match m.runs.get_mut(&l.run_id) {
                    Some(r) if r.generation == l.generation => {
                        r.spent += i128::from(actual);
                        links += 1;
                    }
                    _ => dropped += 1,
                }
            }
            check!(
                got == Settlement::Applied { links, dropped },
                "settled as {got:?}, expected {links} links and {dropped} dropped"
            );
            reached.settled += 1;
            reached.link_dropped += u64::from(dropped > 0);
        }
        Op::Close { run } => {
            ledger.close_run(run);
            if let Some(r) = m.runs.get_mut(run) {
                r.closed = true;
            }
        }
        Op::Seed { run, amount, stale } => {
            let held = m.runs.get(run).map_or(1, |r| r.generation);
            let generation = if stale { held.wrapping_add(1) } else { held };
            let got = ledger.seed_spend(run, Microusd(amount), generation);
            let r = m
                .runs
                .get_mut(run)
                .filter(|r| !r.closed && !stale && amount >= 0);
            check!(got == r.is_some(), "seed of {amount} applied: {got}");
            if let Some(r) = r {
                r.spent += i128::from(amount);
            }
        }
        Op::Restart { hostile } => *ledger = restart(m, ledger, hostile, reached)?,
    }
    m.agrees(ledger)
}

/// Play the operations; the first disagreement, or a panic of the ledger, is the error.
fn play(ops: &[Op], reached: &mut Reached) -> Result<(), String> {
    let mut m = Model::default();
    let mut ledger = Ledger::new();
    for (n, op) in ops.iter().enumerate() {
        catch_unwind(AssertUnwindSafe(|| step(&mut m, &mut ledger, op, reached)))
            .unwrap_or_else(|_| Err("the ledger panicked".into()))
            .map_err(|why| format!("step {n}, {op:?}: {why}"))?;
    }
    Ok(())
}

/// Drop operations one at a time while the sequence still fails.
fn shortest(mut ops: Vec<Op>) -> Vec<Op> {
    let mut at = 0;
    while at < ops.len() {
        let mut fewer = ops.clone();
        fewer.remove(at);
        if play(&fewer, &mut Reached::default()).is_err() {
            ops = fewer;
            at = 0;
        } else {
            at += 1;
        }
    }
    ops
}

#[test]
fn the_ledger_agrees_with_its_model_on_every_sequence() {
    let mut reached = Reached::default();
    for seed in 0..3_000 {
        let mut rng = Rng(seed);
        let ops: Vec<Op> = (0..60).map(|_| rng.op()).collect();
        if play(&ops, &mut reached).is_err() {
            let ops = shortest(ops);
            let why = play(&ops, &mut Reached::default()).unwrap_err();
            panic!("the ledger disagrees with its model (seed {seed}): {why}\n{ops:#?}");
        }
    }
    let Reached {
        granted,
        exceeded_on_an_ancestor,
        unknown_parent,
        closed,
        settled,
        settled_twice,
        link_dropped,
        restored,
        hostile_refused,
        hostile_taken,
        own_refused,
    } = reached;
    for (what, n) in [
        ("granted", granted),
        ("exceeded on an ancestor", exceeded_on_an_ancestor),
        ("unknown parent", unknown_parent),
        ("closed run on the chain", closed),
        ("settled", settled),
        ("settled twice", settled_twice),
        ("settled with a link dropped", link_dropped),
        ("restored", restored),
        ("hostile record refused", hostile_refused),
        ("hostile record taken", hostile_taken),
        ("own record past the bound refused", own_refused),
    ] {
        assert!(n >= 100, "the sweep reached '{what}' only {n} times");
    }
}
