# Examples

Small contracts in the shapes that came first on other chains, each in a broken and a correct version. The file name says what the red team should report: `_FAIL` has at least one finding, `_PASS` has none and every path explored. `cargo test` checks both. They are also built into the web page (`kaspa-redteam serve`): the example menu in the form loads five of them (one per kind of bug), broken or fixed, with the bug explained in plain words.

| Contract | What it is | `_FAIL` is caught by |
| --- | --- | --- |
| `htlc_swap` | Atomic swap: secret plus timeout refund | SEC-01: the revealed secret is enough to take the coin |
| `last_will` | Inheritance after a period of silence | OUT-01: the heir is not pinned |
| `recurring_payment` | Allowance paid out each period | OUT-01, OUT-03: the change output is not checked |
| `escrow` | Buyer, seller and an arbiter | SIG-02: the arbiter key comes from the caller |
| `crowdfund` | All-or-nothing pledge with refund | OUT-01: the refund can go to anyone |
| `revenue_split` | 70/30 payment splitter | IN-01, IN-02: shares measured against input 0 |
| `price_bet` | Bet settled by an oracle reading | ORC-04: the oracle key comes from the caller |
| `name_registry` | One coin per name, owner in state | ST-01: anyone can rewrite the owner |
| `doordash_escrow` | Delivery escrow released by a PIN, split four ways | IN-01, OUT-04: two deposits pay out once; the excess goes to whoever releases |
| `milestone_escrow` | Pays a milestone and moves the rest to the next stage's contract; the client stops it with a signed message or with a coin of their own | OUT-01: the next stage's output is checked for its amount, not its address |
| `inspection_escrow` | Trade escrow released by an inspector's signed report over a message the contract builds; recipients pinned by script hash | IN-01: the report names the shipment, not the coin, so one report releases two deposits and the second is left to the miner |
| `zk_payout` | Pays out on a RISC Zero proof | SEC-01: the proof is not bound to the recipient, so it can be copied from the mempool |
| `leaky_vault` | Every classic bug in one file | all ten covenant attacks |

```
kaspa-redteam examples/htlc_swap_FAIL.sil -v
for f in examples/*.sil; do kaspa-redteam "$f" | head -2; done
```
