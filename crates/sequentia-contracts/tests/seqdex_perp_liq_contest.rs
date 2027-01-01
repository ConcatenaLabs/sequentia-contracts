//! Spend a liquidation contest on the Bit Machine. The opening, oracle trees,
//! Bitcoin outputs and successor scripts are constructed independently here.

include!("perp/fixtures.rs");

static LIQ: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_liq_contest"));
static RELEASE: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_solvent_release_escrow"));

fn script_hash(name: &str) -> [u8; 32] {
    sha(&[wallet(name).as_bytes()])
}

fn bond(hop: u32) -> u64 {
    match hop {
        0 | 1 => 0,
        2..=15 => 10_000_000 << (hop - 2),
        _ => 163_840_000_000,
    }
}

// One unit of each market. The sixteen notionals sum to $60,423. The
// medians equal the entries, so the only net PnL here is the realized PnL.
fn full(pnl: i128) -> Vault {
    Vault::new()
        .with_aux(&[50, 100_000_000])
        .with_pledge_of(|p| p.sats = 2_000_000)
        .change(|v| {
            v.state.pnl = pnl;
            v.state.positions = markets()
                .0
                .iter()
                .take(16)
                .enumerate()
                .map(|(i, m)| Position {
                    market: m.id,
                    quantity: 10i64.pow(m.decimals.into()) * if i % 2 == 0 { 1 } else { -1 },
                    entry: m.quotes[1].mark,
                    funding: 0,
                })
                .collect();
        })
}

struct Contest {
    v: Vault,
    feed: Feed,
    hop: u32,
    credit: u8,
    matured: u8,
    receipt: Option<Receipt>,
}

impl Contest {
    fn new(v: Vault, hop: u32) -> Self {
        let v = v.change(|v| {
            v.contests[1] = LIQ.cmr();
            v.terms.payouts = ["trader", "maker"].map(script_hash);
        });
        let mut feed = markets();
        for m in &mut feed.0 {
            for q in &mut m.quotes {
                q.mark -= 3;
                q.twap -= 4;
                q.funding -= 3000;
            }
        }
        let receipt = v.pledge_token.map(|_| v.fresh());
        Self {
            v,
            feed,
            hop,
            credit: u8::from(receipt.is_some()),
            matured: 0,
            receipt,
        }
    }

    fn digest(&self, state: &State) -> [u8; 32] {
        state.digest(h("genesis"), self.v.id, self.v.epoch)
    }

    fn data(&self, state: &State, hop: u32, payee: &str) -> Vec<u8> {
        let mut data = self.v.data();
        data.extend(self.digest(state));
        data.extend(hop.to_le_bytes());
        data.extend(bond(hop).to_le_bytes());
        data.extend(if hop < 2 { [0; 32] } else { script_hash(payee) });
        for (i, index) in FIVE.into_iter().enumerate() {
            data.push(index as u8);
            data.extend((ORACLE_TIME + 40 - 10 * i as u32).to_le_bytes());
            data.extend(self.feed.signed(index)[8][0]);
        }
        data.push(self.credit);
        assert_eq!(data.len(), 589);
        data
    }

    fn spend(&self, head: &State, path: String, wait: u32) -> Spend {
        let v = &self.v;
        let data = self.data(&v.state, self.hop, "previous");
        let (script, control) = covenant(&LIQ.cmr(), &data);
        let principal = out(v.settle, v.total + v.terms.bond + bond(self.hop), script);
        let mut input = vec![input("contest", 0), input("contest", 1), input("clock", 3)];
        input[0].sequence = Sequence::from_consensus(wait);
        input[2].sequence = Sequence::from_consensus(30);
        let utxos = vec![principal, v.anchor(1), v.liq_clock(ORACLE_TIME, self.matured)];
        let tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input,
            output: vec![],
        };

        // Slice the serialized leaf at its wire widths. Names come from the
        // sealed leaf, so a change of order also changes the witness.
        let names = LIQ.descriptor.template["tree"]["branch"][1]["data"].as_array().unwrap();
        let mut bytes = data.as_slice();
        let mut witness = Vec::new();
        for name in names {
            let name = name.as_str().unwrap();
            let width = match name {
                "FUNDING_EPOCH_LE"
                | "SETTLE_TOTAL_LE"
                | "EXIT_FEE_LE"
                | "COMMITTED_FEE_FLOOR_LE"
                | "CHALLENGER_BOND_BAL_LE" => 8,
                "HOP_LE" | "EXPIRY_HEIGHT_LE" => 4,
                "EXIT_DELTA_LE" => 2,
                "PLEDGE_PRESENT" | "BTC_CREDIT_ACTIVE_T0" => 1,
                n if n.starts_with("INDEX_") => 1,
                n if n.starts_with("TIME_") => 4,
                _ => 32,
            };
            let (field, rest) = bytes.split_at(width);
            witness.push((name, x(field)));
            bytes = rest;
        }
        assert!(bytes.is_empty());
        witness.extend([
            ("CONTEST_CMR", x(&v.contests[0])),
            ("HEAD", head.head()),
            ("TERMS", v.terms.witness()),
            ("MATURED", self.matured.to_string()),
            ("PATH", path),
            ("COLLATERAL", "(None, None, None)".into()),
            ("BOOK", sixteen(vec![])),
        ]);
        Spend {
            tx,
            utxos,
            control,
            witness,
        }
    }

    fn challenge(&self, seq: u64, keys: [u8; 2], mature: u8) -> Spend {
        let v = &self.v;
        let old = &v.state;
        let mut next = old.clone();
        next.seq = seq;
        next.pnl += USD;
        let [a, b] = keys.map(|k| sign(k, self.digest(&next)));
        let hop = self.hop.saturating_add(1);
        let payee = if hop < 2 { [0; 32] } else { script_hash("next") };
        let path = format!(
            "Left(({}, {}, {}, ({a}, {b}), {}, {mature}))",
            old.head(),
            old.positions(),
            next.positions(),
            x(&payee)
        );
        let mut s = self.spend(&next, path, 0);
        let data = self.data(&next, hop, "next");
        s.tx.output = vec![
            out(
                v.settle,
                v.total + v.terms.bond + bond(hop),
                covenant(&LIQ.cmr(), &data).0,
            ),
            v.anchor(1),
            if self.hop >= 2 {
                drip(v, bond(self.hop))
            } else {
                filler()
            },
            v.liq_clock(ORACLE_TIME, mature),
        ];
        if hop >= 2 {
            s.append(out(v.settle, bond(hop), wallet("next")));
        }
        s
    }

    fn resume(&self, s: &mut Spend, floor: u32, finalize: bool) {
        let v = &self.v;
        let mut data = v.contest_data();
        data[359..363].copy_from_slice(&1u32.to_le_bytes());
        let mut outputs = vec![filler(); 10];
        outputs[0] = out(v.settle, v.total, covenant(&v.contests[0], &data).0);
        outputs[1] = v.anchor(1);
        if self.hop >= 2 {
            outputs[2] = out(v.settle, bond(self.hop), wallet("previous"));
        }
        outputs[3] = v.contest_clock(floor);
        if finalize {
            if let Some(r) = self.receipt {
                outputs[4] = v.receipt(v.pledge_token.unwrap(), r, 0);
            }
        }
        for (i, a) in v.terms.aux.iter().enumerate() {
            if a.balance > 0 {
                outputs[5 + 2 * i] = v.escrow(a.asset, a.balance);
            }
        }
        outputs[9] = out(v.settle, v.terms.bond, wallet("trader"));
        s.tx.output = outputs;
    }

    fn escrows(&self, s: &mut Spend) {
        for a in &self.v.terms.aux {
            if a.balance > 0 {
                s.append(self.v.escrow(a.asset, a.balance));
            }
        }
    }

    fn fallback(&self, abort: Option<(u32, Auth)>) -> Spend {
        let request = optional(abort, |(now, auth)| {
            let d = tagged(
                "SeqDEX/perp/liq-clock",
                &[
                    &[1],
                    &h("genesis"),
                    &h("clock"),
                    &3u32.to_be_bytes(),
                    &now.to_le_bytes(),
                ],
            );
            format!("({now}, {})", auth.witness(d))
        });
        let state = &self.v.state;
        let path = format!("Right(Left(({}, {request})))", state.positions());
        let mut s = self.spend(state, path, if abort.is_some() { 0 } else { 180 });
        self.escrows(&mut s);
        let floor = abort.map_or(state.time.max(ORACLE_TIME), |(now, _)| now);
        if abort.is_some() {
            s.tx.lock_time = LockTime::from_consensus(floor);
        }
        self.resume(&mut s, floor, false);
        s
    }

    fn finalize(&self, takes: Option<[u64; 5]>) -> Spend {
        let v = &self.v;
        let state = &v.state;
        let proof = match takes {
            None => format!("Left({})", state.positions()),
            Some([a, b, c, d, e]) => format!("Right((({a}, {b}), ({c}, {d}), {e}))"),
        };
        let receipt = optional(self.receipt, |r| r.witness());
        let mut s = self.spend(
            state,
            format!("Right(Right(({receipt}, {proof})))"),
            if self.hop < 2 { 60 } else { 30 },
        );
        self.escrows(&mut s);
        if let Some(r) = self.receipt {
            s.append(v.receipt(v.pledge_token.unwrap(), r, 0));
        }
        if takes.is_some() {
            let opening = |id| self.feed.opening(id, self.feed.get(id), &FIVE);
            let aux = |i| optional(v.terms.aux.get(i), |a: &Aux| opening(a.market));
            let btc = optional(self.receipt, |_| opening(0));
            s.set("COLLATERAL", format!("({}, {}, {btc})", aux(0), aux(1)));
            s.set(
                "BOOK",
                sixteen(
                    state
                        .positions
                        .iter()
                        .map(|p| format!("({}, {})", p.witness(), opening(p.market)))
                        .collect(),
                ),
            );
            if state
                .margin(&v.terms, &self.feed, &FIVE, self.credit == 1)
                .iter()
                .all(|(eq, mm)| eq < mm)
            {
                s.tx.output = vec![filler(), out(v.token, 2, op_return())];
                if self.hop >= 2 {
                    s.tx.output.push(out(v.settle, bond(self.hop), wallet("previous")));
                }
                return s;
            }
        }
        self.resume(&mut s, state.time.max(ORACLE_TIME), true);
        s
    }
}

#[derive(Clone)]
struct Spend {
    tx: Transaction,
    utxos: Vec<TxOut>,
    control: ControlBlock,
    witness: Vec<(&'static str, String)>,
}

impl Spend {
    fn append(&mut self, coin: TxOut) {
        self.tx.input.push(input("other", self.utxos.len() as u32));
        self.utxos.push(coin);
    }

    fn pad(mut self) -> Self {
        // The extra inputs pay for the fee and the unused output slots.
        let slots = self.tx.output.iter().filter(|o| **o == filler()).count() as u64;
        let change = (15 - self.utxos.len() as u64) * 50 - slots;
        while self.utxos.len() < 16 {
            self.append(sponsor());
        }
        self.tx.output.push(out(h("SEQ"), change, wallet("sponsor")));
        self.tx.output.push(fee());
        self
    }

    fn set(&mut self, name: &str, value: String) {
        self.witness.iter_mut().find(|(k, _)| *k == name).unwrap().1 = value;
    }

    fn run(&self) -> Result<Ran, String> {
        run(
            &LIQ,
            &self.witness,
            &environment(&LIQ, &self.tx, &self.utxos, 0, &self.control),
        )
    }

    #[track_caller]
    fn accepted(&self) -> Ran {
        let r = self.run().unwrap_or_else(|e| panic!("refused {e}"));
        assert!(
            r.cost_wu <= 4 * r.stack() + 50,
            "{} WU for {} bytes",
            r.cost_wu,
            r.stack()
        );
        assert!(r.cost_wu <= 4_000_050);
        assert!(r.cells <= CELLS_MAX, "{} bits", r.cells);
        r
    }

    #[track_caller]
    fn reject(&self, why: &str, change: impl FnOnce(&mut Self)) {
        let mut s = self.clone();
        change(&mut s);
        assert!(s.run().is_err(), "accepted {why}");
    }
}

fn release(v: &Vault) -> TxOut {
    let pledge = v.state.pledge.as_ref().unwrap();
    let [t, l] = v.terms.payouts;
    let data = [&v.settle[..], &pledge.h_rel, &l, &t].concat();
    out(v.settle, v.state.release_bond, covenant(&RELEASE.cmr(), &data).0)
}

fn bitcoin_outputs(v: &Vault, raw: u64) -> [u8; 32] {
    let p = v.state.pledge.as_ref().unwrap();
    let change = p.sats - raw;
    let seize = if change < 330 { p.sats } else { raw };
    let mut outputs = seize.to_le_bytes().to_vec();
    outputs.extend(push(&p.spk));
    if change >= 330 {
        let leaf = [script_number(144), vec![0xb2, 0x75], push(&p.trader), vec![0xac]].concat();
        let key = nums_key(tagged("TapLeaf", &[&[0xc0], &push(&leaf)]), "").0;
        outputs.extend(change.to_le_bytes());
        outputs.extend(push(p2tr(&key).as_bytes()));
    }
    sha(&[&outputs])
}

fn certified(v: &Vault, r: Receipt, raw: u64) -> TxOut {
    let mut data = v.receipt_data(r, 2);
    data[75..].copy_from_slice(&bitcoin_outputs(v, raw));
    out(v.pledge_token.unwrap(), 1, covenant(&RECEIPT.cmr(), &data).0)
}

// $1,101 loss consumes the $1,000 cash, all $100 of the first asset,
// then 33,333,334 atoms of the second. Its remaining 66,666,666 atoms
// and the senior overpayment cover $2 of the $604.23 penalty.
const TAKES: [u64; 5] = [50, 0, 33_333_334, 66_666_666, 1_019_865];

fn settlement(expired: bool, takes: [u64; 5]) -> Spend {
    let mut c = Contest::new(full(-1_101 * USD), 3);
    let v = &c.v;
    let r = Receipt(v.terms.static_hash, 1, u8::from(expired));
    c.receipt = Some(r);
    let mut s = c.finalize(Some(takes));
    let a = &v.terms.aux;
    s.tx.output[0] = out(
        v.settle,
        if expired { 3_150_000_000 } else { 3_300_000_000 },
        wallet("maker"),
    );
    s.tx.output.extend([
        drip(v, 700),
        out(a[0].asset, 50, wallet("maker")),
        out(a[1].asset, 86_666_667, wallet("maker")),
        out(a[1].asset, 13_333_333, Script::from(unhex(DRIP_SCRIPT))),
    ]);
    if expired {
        s.tx.output.push(v.receipt(v.pledge_token.unwrap(), r, 1));
        s.tx.output.push(release(v));
    } else {
        s.tx.output.push(certified(v, r, TAKES[4]));
    }
    s
}

const STALE: u32 = ORACLE_TIME + 7201;

static MEASURED: LazyLock<Vec<(&str, Ran)>> = LazyLock::new(|| {
    let c = Contest::new(full(-1_101 * USD), 2);
    let stale = Contest::new(full(0).change(|v| v.state.time = ORACLE_TIME + 1), 2);
    let solvent = Contest::new(full(0), 2);
    assert_eq!(c.v.state.positions.len(), 16);
    assert_eq!(c.v.terms.aux.len(), 2);
    assert!(c.v.state.pledge.is_some());
    [
        ("Challenge", c.challenge(42, [X_T, X_L], 1)),
        ("Withholding timeout", c.fallback(None)),
        ("Stale abort", c.fallback(Some((STALE, Auth::Watch(WT_T.map(Some)))))),
        ("A, stale", stale.finalize(None)),
        ("A, solvent", solvent.finalize(Some([0; 5]))),
        ("B, released", settlement(true, TAKES)),
        ("B, certified", settlement(false, TAKES)),
    ]
    .into_iter()
    .map(|(name, s)| {
        let s = s.pad();
        assert_eq!(s.tx.input.len(), 16);
        (name, s.run().unwrap_or_else(|e| panic!("{name} refused {e}")))
    })
    .collect()
});

#[test]
fn sixteen_positions_and_sixteen_inputs_fit_the_node_limits() {
    assert_eq!(MEASURED.len(), 7);
    for (name, r) in MEASURED.iter() {
        assert!(r.cost_wu <= (4 * r.stack() + 50).min(4_000_050), "{name}");
        assert!(r.cells <= CELLS_MAX, "{name}");
    }
}

#[test]
fn the_document_states_this_program() {
    let doc = std::fs::read_to_string(format!("{}/../../docs/seqdex-perp-liq-contest.md", LIQ.dir)).unwrap();
    let n = |v: u64| {
        let digits = v.to_string();
        let groups: Vec<&str> = digits
            .as_bytes()
            .rchunks(3)
            .rev()
            .map(|g| std::str::from_utf8(g).unwrap())
            .collect();
        groups.join(",")
    };
    let mut rows = vec![
        format!("| Internal key (NUMS) | `{NUMS_KEY}` |"),
        format!("| Root (CMR) | `{}` |", hex(&LIQ.cmr())),
        format!(
            "| Source SHA256 | `{}` |",
            LIQ.program()["source_sha256"].as_str().unwrap()
        ),
        format!("| Template hash | `{}` |", LIQ.descriptor.template_hash),
        format!(
            "| Committed program, without witness | {} bytes |",
            n(LIQ.compiled.commit().to_vec_without_witness().len() as u64)
        ),
        format!(
            "| Cost bound, every branch kept | {} WU |",
            n(LIQ.program()["max_cost_wu"].as_u64().unwrap())
        ),
    ];
    for (name, r) in MEASURED.iter() {
        rows.push(format!(
            "| {name} | {} | {} | {} | {} | {} | {} |",
            n(r.program as u64),
            n(r.witness as u64),
            n(r.stack()),
            n(r.cost_wu),
            n(4 * r.stack() + 50),
            n(r.cells as u64)
        ));
    }
    for row in &rows {
        println!("{row}");
    }
    for row in &rows {
        assert!(doc.lines().any(|line| line == row), "missing {row}");
    }
}

#[test]
fn higher_state_requires_both_signatures_and_keeps_the_snapshot() {
    let c = Contest::new(Vault::new().with_aux(&[50]).with_pledge(), 1);
    let s = c.challenge(42, [X_T, X_L], 1);
    s.accepted();
    for (seq, keys) in [
        (40, [X_T, X_L]),
        (41, [X_T, X_L]),
        (42, [STRANGER, X_L]),
        (42, [X_T, STRANGER]),
    ] {
        assert!(c.challenge(seq, keys, 1).run().is_err());
    }
    s.reject("premature clock", |s| {
        s.tx.input[2].sequence = Sequence::from_consensus(29)
    });
    s.reject("missing new bond", |s| s.tx.output[0].value = s.utxos[0].value);
    s.reject("spent escrow", |s| s.append(c.v.escrow(c.v.terms.aux[0].asset, 50)));
    s.reject("spent pledge", |s| {
        s.append(c.v.receipt(c.v.pledge_token.unwrap(), c.v.fresh(), 0))
    });
    let mut next = c.v.state.clone();
    next.seq += 1;
    next.pnl += USD;
    for offset in [363, 371, 408, 588] {
        let mut data = c.data(&next, 2, "next");
        data[offset] ^= 1;
        s.reject("changed bid or snapshot", |s| {
            s.tx.output[0].script_pubkey = covenant(&LIQ.cmr(), &data).0
        });
    }
}

#[test]
fn superseded_bonds_go_to_the_drip_and_the_last_bid_is_refunded() {
    for h in [0, 2, 15, 16, 17, u32::MAX] {
        let mut c = Contest::new(Vault::new(), h);
        c.matured = 1;
        let s = c.challenge(50, [X_T, X_L], 1);
        s.accepted();
        if h == 2 {
            assert!(c.challenge(50, [X_T, X_L], 0).run().is_err());
            s.reject("refund on supersession", |s| {
                s.tx.output[2].script_pubkey = wallet("previous")
            });
        }
    }
    let s = Contest::new(Vault::new(), 3).fallback(None);
    s.accepted();
    s.reject("winning bid forfeited", |s| {
        s.tx.output[2].script_pubkey = Script::from(unhex(DRIP_SCRIPT))
    });
    s.reject("partial refund", |s| {
        s.tx.output[2].value = Amount::Explicit(19_999_999)
    });
}

#[test]
fn withholding_needs_only_the_principals_own_180_blocks() {
    let c = Contest::new(Vault::new().with_aux(&[50, 900]).with_pledge(), 0);
    let mut s = c.fallback(None);
    s.tx.input[2].sequence = Sequence::from_consensus(500);
    s.accepted();
    for d in [0, 179, 0x0040_00b4, 0x8000_00b4] {
        s.reject("wrong distance or unit", |s| {
            s.tx.input[0].sequence = Sequence::from_consensus(d)
        });
    }
    s.reject("version 1", |s| s.tx.version = 1);
    s.reject("missing escrow", |s| s.utxos[3] = sponsor());
    s.reject("partial carry", |s| s.tx.output[7].value = Amount::Explicit(899));
    s.reject("pledge spent", |s| {
        s.append(c.v.receipt(c.v.pledge_token.unwrap(), c.v.fresh(), 0))
    });
    s.reject("liquidation bond withheld", |s| {
        s.tx.output[9].value = Amount::Explicit(c.v.terms.bond - 1)
    });
    s.tx.input[0].sequence = Sequence::from_consensus(181);
    s.accepted();
}

#[test]
fn abort_binds_the_clock_its_time_and_the_traders_authority() {
    let mut c = Contest::new(Vault::new(), 2);
    let trader = Auth::Party(X_T);
    let s = c.fallback(Some((STALE, trader)));
    s.accepted();
    c.fallback(Some((STALE, Auth::Watch([Some(3), None, Some(5)]))))
        .accepted();
    for auth in [
        Auth::Party(X_L),
        Auth::Watch([Some(3), None, None]),
        Auth::Watch([Some(3), Some(5), None]),
    ] {
        assert!(c.fallback(Some((STALE, auth))).run().is_err());
    }
    assert!(c.fallback(Some((STALE - 1, trader))).run().is_err());
    s.reject("lock time too early", |s| {
        s.tx.lock_time = LockTime::from_consensus(STALE - 1)
    });
    s.reject("other outpoint", |s| s.tx.input[2].previous_output.vout += 1);
    s.reject("wrong clock floor", |s| s.tx.output[3] = c.v.contest_clock(ORACLE_TIME));
    s.reject("maker keeps bond", |s| s.tx.output[9].script_pubkey = wallet("maker"));
    c.matured = 1;
    assert!(c.fallback(Some((STALE, trader))).run().is_err());
}

#[test]
fn branch_a_resets_the_hop_and_slashes_the_entire_bond() {
    for stale in [true, false] {
        let v = Vault::new().with_aux(&[50, 900]).with_pledge().change(|v| {
            v.state.time = ORACLE_TIME + u32::from(stale);
        });
        let c = Contest::new(v, 2);
        let s = c.finalize((!stale).then_some([0; 5]));
        s.accepted();
        c.v.check_receipt(
            &s.tx,
            &s.utxos,
            [5, 1, 4],
            c.v.fresh(),
            &format!("Left(({}, 0, 0))", c.v.epoch),
        );
        let v = &c.v;
        s.reject("hop zero", |s| {
            s.tx.output[0].script_pubkey = covenant(&v.contests[0], &v.contest_data()).0
        });
        s.reject("bond carried forward", |s| s.tx.output[0].value = s.utxos[0].value);
        s.reject("bond short by one", |s| {
            s.tx.output[9].value = Amount::Explicit(v.terms.bond - 1)
        });
        s.reject("wrong bond payee", |s| s.tx.output[9].script_pubkey = wallet("maker"));
        s.reject("wrong receipt status", |s| {
            s.tx.output[4] = v.receipt(v.pledge_token.unwrap(), v.fresh(), 1)
        });
        s.reject("escrows swapped", |s| s.tx.output.swap(5, 7));
        s.reject("wrong refund", |s| s.tx.output[2].script_pubkey = wallet("next"));
        assert!(c.finalize(stale.then_some([0; 5])).run().is_err());
    }
}

#[test]
fn finalization_waits_for_both_coins() {
    for hop in [0, 1, 2] {
        let mut c = Contest::new(Vault::new().change(|v| v.state.time = ORACLE_TIME + 1), hop);
        let mut s = c.finalize(None);
        s.accepted();
        let short = if hop < 2 { 59 } else { 29 };
        s.reject("short principal wait", |s| {
            s.tx.input[0].sequence = Sequence::from_consensus(short)
        });
        s.reject("old version", |s| s.tx.version = 1);
        for d in [29, 0x0040_001e, 0x8000_001e] {
            s.reject("wrong clock wait", |s| {
                s.tx.input[2].sequence = Sequence::from_consensus(d)
            });
        }
        c.matured = 1;
        s = c.finalize(None);
        s.tx.input[2].sequence = Sequence::ZERO;
        s.accepted();
    }
}

#[test]
fn principal_anchor_and_explicit_input_limit() {
    let c = Contest::new(Vault::new(), 0);
    let s = c.fallback(None).pad();
    s.accepted();
    s.reject("not a sibling", |s| s.tx.input[1] = input("elsewhere", 1));
    s.reject("wrong anchor index", |s| s.tx.input[1].previous_output.vout = 2);
    s.reject("wrong principal amount", |s| {
        s.utxos[0].value = Amount::Explicit(c.v.total)
    });
    s.reject("wrong contest root", |s| s.set("CONTEST_CMR", x(&h("other"))));
    s.reject("changed digest", |s| s.set("STATE_DIGEST", x(&h("other"))));
    s.reject("extra input", |s| s.append(sponsor()));
    s.reject("unexpected escrow", |s| s.utxos[15] = c.v.escrow(h("SEQ"), 50));
    s.reject("issuance", |s| {
        s.tx.input[15].asset_issuance.amount = Amount::Explicit(1)
    });
}

#[test]
fn mark_and_average_must_both_be_below_maintenance() {
    // At $59,050 the long loses $950 and breaches. At $61,000 it passes.
    for average in [true, false] {
        let mut c = Contest::new(Vault::new(), 0);
        for q in &mut c.feed.market(0).quotes {
            if average {
                q.twap += 2_000 * USD as u64;
            } else {
                q.mark += 2_000 * USD as u64;
            }
        }
        let s = c.finalize(Some([0; 5]));
        s.accepted();
        s.reject("missing opening", |s| s.set("BOOK", sixteen(vec![])));
        s.reject("different snapshot", |s| s.set("ROOT_5", x(&h("later"))));
    }
}

#[test]
fn branch_b_cash_settles_before_fees_and_penalties() {
    // Cash after loss is $50. All of it pays penalty, $10 to the drip.
    // With $1,000 more realized PnL the trader instead gains $50 net.
    for (pnl, maker, trader, fees) in [
        (0, 3_140_000_000, 0, 10_000_700),
        (1000 * USD, 2_572_400_000, 459_500_000, 118_100_700),
    ] {
        let c = Contest::new(Vault::new().change(|v| v.state.pnl = pnl), 0);
        let v = &c.v;
        let mut s = c.finalize(Some([0; 5]));
        s.tx.output[0] = out(v.settle, maker, wallet("maker"));
        if trader > 0 {
            s.tx.output.push(out(v.settle, trader, wallet("trader")));
        }
        s.tx.output.push(drip(v, fees));
        s.accepted();
        s.reject("maker short", |s| s.tx.output[0].value = Amount::Explicit(maker - 1));
        s.reject("token not burned", |s| s.tx.output[1] = v.anchor(2));
        s.reject("fee short", |s| {
            s.tx.output.last_mut().unwrap().value = Amount::Explicit(fees - 1)
        });
    }
}

#[test]
fn branch_b_seniority_and_receipt_outputs_are_exact() {
    for expired in [true, false] {
        let s = settlement(expired, TAKES);
        s.accepted();
        let v = Contest::new(full(-1_101 * USD), 3).v;
        let r = Receipt(v.terms.static_hash, 1, u8::from(expired));
        let end = optional((!expired).then(|| bitcoin_outputs(&v, TAKES[4])), |d| x(&d));
        v.check_receipt(&s.tx, &s.utxos, [5, 1, 7], r, &format!("Right({end})"));
        for i in 0..s.tx.output.len() {
            s.reject("redirected payment", |s| s.tx.output[i].script_pubkey = wallet("other"));
            s.reject("changed amount", |s| {
                let value = &mut s.tx.output[i].value;
                *value = Amount::Explicit(value.explicit().unwrap() + 1);
            });
        }
        s.reject("missing collateral openings", |s| {
            s.set("COLLATERAL", "(None, None, None)".into())
        });
        s.reject("unrelated receipt", |s| s.utxos[5].script_pubkey = wallet("other"));
    }
    for i in 0..5 {
        let mut takes = TAKES;
        takes[i] ^= 1;
        assert!(settlement(false, takes).run().is_err(), "accepted take {i}");
    }
}

#[test]
fn a_live_seizure_right_still_releases_below_330_satoshis() {
    for raw in [329u64, 330] {
        // Leave just under or exactly 330 satoshis of unpaid penalty.
        let cash = 590_500_000 - raw * 59_050 / 100;
        let v = Vault::new()
            .with_pledge()
            .change(|v| v.state.pnl = i128::from(cash - 50_000_000) * 100);
        let mut c = Contest::new(v, 0);
        let v = &c.v;
        let r = Receipt(v.terms.static_hash, 1, 0);
        c.receipt = Some(r);
        c.credit = 0;
        let mut s = c.finalize(Some([0, 0, 0, 0, raw]));
        let maker = 3_150_000_000 - cash / 5 + if raw < 330 { 0 } else { v.state.release_bond };
        s.tx.output[0] = out(v.settle, maker, wallet("maker"));
        s.tx.output.push(drip(v, 700 + cash / 5));
        if raw < 330 {
            s.tx.output.push(v.receipt(v.pledge_token.unwrap(), r, 1));
            s.tx.output.push(release(v));
        } else {
            s.tx.output.push(certified(v, r, raw));
        }
        s.accepted();
        s.reject("other side of dust threshold", |s| {
            s.tx.output[3] = if raw < 330 {
                certified(v, r, raw)
            } else {
                v.receipt(v.pledge_token.unwrap(), r, 1)
            };
        });
    }
}
