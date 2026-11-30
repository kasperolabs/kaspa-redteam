# Changelog

## Tool 0.18.0 (library 0.11.0)

From a first run on real transactions that each carry a Groth16 proof. They replayed and their proofs verified, but the report took the fee of most of them for value left over, and no attack used the real proofs. Every change is tested on a neutral covenant with a verifying key of the tool's own (`tests/zk_real.rs`); nothing from the transactions of that run is in this repository.

- New pack `zk`, for real transactions that carry a Groth16 proof (`fetch`, or a baseline file). The key in the script stays the real one and the judge checks the real proof. ZK-01 changes the data next to the proof one byte at a time and keeps the proof; ZK-02 puts another real proof of the same program under this data; ZK-03 replays one transaction's proof and data on another coin of the program; ZK-04 re-randomizes the proof, which any Groth16 proof allows, and is always a note. The byte-level attacks run on one transaction of each shape. What the pack cannot test is the circuit.
- The fee of a heavy transaction is not a leftover. A spend that verifies a proof weighs around 170,000 grams; at 100 sompi per gram its fee is around 0.17 KAS, and more when it makes several small outputs (storage mass). OUT-04 took a plain payment's fee as the measure and reported the rest as "left over to keep", a false finding on every such spend. On real transactions it now compares with the fee a wallet pays for the transaction as it stands (the heaviest of compute, transient and storage mass), notes how many transactions left exactly that, and above it makes the copy pay the relay fee for its own weight first. `Judge::relay_floor` and `Judge::wallet_fee_of` give the numbers.
- New attack FEE-02, on real transactions anyone may send: how much less an output may carry than it did, and what the sender of a copy could keep of that in an output of its own, beyond the fee the real spend paid. One transaction of each shape. Coins of its own that the sender put in come off first, so a top-up of the covenant is not a gain. A note when the covenant names the allowance (`maxFee`, a tip, a budget) or when it is under 1 KAS a spend; a Low finding above that.
- Sources next to real transactions are compiled as deployed: the values from `--args` as given and the verifying key as given, with no test key swapped in (`Contract::load_deployed`). Before, a program with a verifying key was never recognized in its own transactions, because the tool's compile carried its test key. With and without `--baseline-only`.
- Programs with no state are recognized in real transactions too (the redeem script is the compiled bytes). Before, only a program with a state window became a pin.
- Constructor ints are named in the report next to state fields: a leftover within `maxFee` is a note that names it when `maxFee` is a constructor value, not only when it is a state field.
- From sources: a contract that takes its verifying key as a constructor value (`g16.verify(vk, proof, input)`, `byte[] vk`) gets the test key of the right shape when no value is given. Before, the default was not a key and the path stayed unexplored ("Nothing tested").
- For tests of attacks on real proofs: `zk::bound_vk` and `zk::bound_proof`, a key made with known secrets whose proofs commit to their public inputs as a real key's do, and `zk::rerandomized`.
- README: Real proofs, Fees on real transactions, the new rows of the attack table. BASELINE.md: the fee of a heavy transaction, constructor values as names.

Not changed: scans from sources give the same findings as 0.17.4 on every example, fixture and corpus file.

## Tool 0.17.4 (library 0.10.2)

From issue #1: two prototype contracts came back "Nothing could be attacked" because of two shapes the search could not build, neither a property of the contracts. Each has a regression test on a neutral contract (`tests/search_reach.rs`, failing on 0.17.3) and an example pair (`examples/inspection_escrow_*.sil`).

- A reading over a message the contract builds itself: `checkMsgSig(proof, blake2b(message), verifier)` with `message` put together in the entry from constructor values, another argument and the spent coin's outpoint, and no `byte[]` argument carrying it. Before, the path stopped at "data signature with no byte[] message argument to sign". Now nothing is guessed: the input runs once with a placeholder where the signature goes, the tool reads the digest the script's own `OpCheckSigFromStack` compares it with, and the party the source names signs that. The same works for a signature carried as bytes (`datasig(voucher)`), and as a second try after message candidates when there is a `byte[]` argument.
- That reading stays the one its signer made. Once a spend is accepted, its digest is fixed; every attack carries the same signature, as a copy from the mempool would. A message that names the coin (its outpoint), the outputs or an amount therefore protects what it names: a second coin spent next to the first asks for a reading over its own outpoint and is rejected, where a reading that names only an order id releases both (IN-01, the `_FAIL` example). ORC-04, the attacker signing with its own key, signs again for each transaction.
- A recipient pinned by the hash of its script: `require(blake2b(tx.outputs[0].scriptPubKey) == refundSpkHash)`, with `sha256`, with the sides swapped, or through a local name next to an allow list (`payeeHash == payeeA || payeeHash == payeeB`). Before, such a value was taken for a key hash (or a hash lock), no output could ever match, and the path was unexplored. Now it is the hash of a test key's pay-to-pubkey script, the key named after the parameter, and the search pays that address. In `--args` and on the web form it is played by the tool like a key hash; `--arg refundSpkHash=0x...` is used as given, with a note that the tool has no script to pay behind it.
- `--arg refundSpkHash=@alice` on such a parameter is the hash of @alice's address script, and `spkhash(@alice)` says so on any `byte[32]`.
- Spend map: a path a signed reading opens reads "anyone holding a reading signed by verifier", not "anyone who knows the secret behind reading signed by verifier".
- README: the web page section matches the page as hardened after the Nov 28 probe: the visitor's address comes from `X-Real-IP` only, and the limits per visitor and per network are listed.

## Tool 0.17.3 (library 0.10.2)

From a run on a four-file stateful project: three paths stayed unexplored for reasons that had nothing to do with the contract. Each fix has a regression test on a neutral contract (`tests/search_reach.rs`) that fails on 0.17.2.

- Hash-lock secrets take the length the source fixes: `require(preimage.length == 32)` or a `byte[32] secret` parameter gets a preimage of exactly that many bytes (derived from `redteam-secret:<name>`). Before, the secret was always that text, whose length depends on the parameter's name, so such a path was never spent and was reported unexplored. Without a fixed length the secret is the readable text, as before.
- Next states the entry names itself come first: a `State { field: value, ... }` literal in the entry (its `return(State {...})` or a `validateOutputState`) is tried before the generic guesses, with int and bool literals as written and `prev_state.field` read from the current state. Before, an entry that sets one field late in a state with several others (`closed: 1` after a header, a committee and a counter) never got that successor: the guesses for the earlier fields filled the cap first, and how soon depended on unrelated constructor ints.
- A hash lock is a value compared with a hash on its line (`sha256(x) == lockHash`, `byte[32](lockHash) == blake2b(x)`), not any value on a line with a hash call. An id that is only hashed into something else (`verify(sha256(journal), imageId)`) is the user's value and is no longer reported as played.
- `--arg` with a hash lock: the value is used as given (unlike `--args`, where the tool plays it), and the report now says that a path needing its secret will stay unexplored, and how to have it played.
- Real transactions in a project: each file is compiled with the values for its own parameters only. Before, a project's values file made every other file fail with "not used as a partner (the contract has no constructor parameter named ...)".

## Tool 0.17.2 (library 0.10.2)

Real transactions from a user's seat, from the same harness dump: what is left is what the covenants themselves decide.

- Own token cells: a new KCC-20 cell a listed key owns (owner scheme 0 or 1) is the signer's own, read from the `transfer(next_states, witness)` that makes it, on any build of the KCC-20 program (the shipped interface decodes it when the template is not the reference). Before, only the `own` list and plain addresses counted.
- The signer's own payments: on real transactions, OUT-01, OUT-02, OUT-03 and FEE-01 report an output paid from the signer's own coins as a note, not a finding. That is: every coin in the transaction is the signer's; or a plain payment to an address no other coin's program or state names; or a new coin of a family whose other new coins already carry the family's KAS. A payment an order names (its maker) stays protected.
- Designed leftovers: OUT-04 on real transactions compares the leftover with the numbers the covenant's state names as a tip, fee or budget (`refundTip`, `keeperTip`, `max_extra`, `maxFee`); within one, it is a note naming the field. A leftover no more than what the transaction already pays the signer is the fee out of the signer's own share, also a note. Above them it stays a finding. The fee the signer's listed-key coins paid no longer counts as left over either.
- `--baseline-only`: with `.sil` files and `--baseline`, the files only name the programs and state fields in the real transactions; they are not searched or attacked themselves. The project's links apply when the files are compiled for this (with or without `--baseline-only`), so a program that pins another by abbreviated name (`ASK_TPL`) is recognized in real transactions with no `--args`.

## Tool 0.17.1 (library 0.10.1)

From a production run on an order-book project (nine order contracts, a router generated from Argent, two KCC-20 builds) and its builder's harness dump of 1,913 transactions. Every change is tested on neutral fixtures; nothing from that project is in this repository.

- Constructor files in silverc's own format: `[{"kind": "bytes", "value": [3, 3, ...]}, {"kind": "int", "value": 1}, ...]`, values in order, kinds `int`, `bool`, `byte`, `bytes` (an array of byte numbers or a hex string) and `pubkey`. Also on the web page ("Paste values instead"). In a project, values in order go to the one contract they fit by count and kind; the report names it. Before, `--args` refused the file.
- Template links by abbreviated name: in a project, `ASK_TPL` is the template hash of the `...Ask` program and `ASK_PRE` / `ASK_SUF` its prefix and suffix lengths, with no `--args`. The closest name wins, and only when one file is closest. Before, such names were linked to the token program. A covenant id compared to a coin's still goes to the token when the file links to several programs. Fixture: `fixtures/project-links/`.
- ST-01 on a split: a new coin the spender funds and names the owner of (anyone may split off a seat and name its owner, the original keeps its value) is not a takeover. The attack then tries to move the covenant's own value into that coin, and reports only if that works; the report notes which output it judged to be the spender's. OUT-03 shortening such a coin is a note, not a finding. The upstream PublicMint `split` comes back clean; a copy that pins the new seat to the original value is still caught (`fixtures/ST-01/split_*.sil`).
- Baselines are checked exactly as given first, before any coin is swapped or any signature made again. A listed key's signature inside a 66-byte witness push (a path byte, then the signature: the KCC-20 owner witness on builds that are not the shipped reference) is found and signed again. Outputs paying a listed key stay byte for byte when the coins are kept as given. On the harness dump, the 201 transactions that only passed without keys now pass with them.
- A baseline file with a bad transaction: one rejected or unreadable as given is skipped with a note naming it and why, and the rest are attacked. A file where nothing can be attacked still stops with the reasons. `fetch` keeps the strict check. A DAA lock time at or above the context DAA score raises the context to lock time + 1, with a note.
- A dropped Argent file (`.ag`) gets a plain message instead of a syntax error: test the `sil/*.sil` files argentc generated from it, together.
- Attacks can mark an accepted attempt as expected and harmless, with the reason; the report gets a note instead of a finding.

## Tool 0.17.0 (library 0.10.0)

First live run on a KAS/KCC-20 pool's mainnet transactions: the token cells were opaque, the buyer's and seller's signatures made every trade a signed path, and 22 of 29 attacks were skipped. The same five transactions now run FAM-09, FAM-10 and BOR-01 against the pool, from a trader's seat, with no extra files.

- Known programs: the KCC-20 reference programs (argent-lang/kcc20-reference c8a0871, ISC, in `crates/redteam-covenant/library/`) ship with the tool and are recognized in baselines by their KCC-1 template hash, exact match only. Stated hashes are checked against the bytes at start. The report names each recognized cell (amount, owner scheme, borrow scheme, entry).
- A recognized cell is a partner, not the covenant under test, unless nothing else is: input attacks target the market next to it.
- The owner's signature inside a KCC-20 witness (`transfer(next_states, witness)`: path byte, then the signature) counts as a signature, in scans and in `fetch`. The spend map says whose: "signed by the owner of the KCC20 coin at input 1 (signature inside its token witness)" instead of "anyone, no signature". A listed key that made it is re-signed in place.
- The trader's seat: when the covenant under test is unsigned and only a trader signed (a buyer's coin, a seller's token cell), that trader's coins, token cells, payouts and new cells go to the tool's test key, signed again after every change. Kept only if consensus still accepts the trade; the covenant's own coins and state are never touched.
- Family and borrow attacks on real transactions: FAM-10 (a second cell the covenant owns, spent as a delegate and paid to the attacker), FAM-09 (the covenant's tokens leave, its coin keeps its KAS), BOR-01 (the covenant's cell with borrowing on) and BOR-02 (already borrowable on chain). Each hostile version must be accepted or refused by the covenant under test; one the token program itself refuses was built wrong, is dropped with a note and does not count.
- `--baseline` with several files: each file is attacked as before, and the transactions get one more report, labelled by the file whose program is a covenant input under test. Every stateful file is recognized in them by its template hash as compiled. The web page sends a baseline file or transaction ids with a project too.
- OUT-04 on real transactions: the fee the spender's own coins paid is no longer "value left over"; taking your own fee back is not a finding.
- `REDTEAM_DEBUG=1` prints why a baseline kept its plain coins as given.

## Tool 0.16.1 (library 0.9.1)

- Constructor form (web) and `params`: every uploaded file gets its group. A file that does not compile yet is listed with the first line of its error instead of hiding the values of the others. A default the tool moves to meet the contract's own bound (`require(fee >= MIN_LEFTOVER)`) shows the moved value, marked as such, so the form shows what a run starts from.
- Projects: a follower path no entry of its partner can pair with reads "not reachable with X as written", with the partner's lines that rule it out, instead of "it may need a coin of another program". BridgeMint's `retire` with bridge.sil: `advance` either leaves the mint untouched or keeps it going, and `init` runs only while the token is unset. When the sources do not settle it, the old wording stays.

## Tool 0.16.0 (library 0.9.1)

- `kaspa-redteam fetch <txid>...`: real mainnet or testnet transactions and every coin they spent, written as a baseline file, so a deployed covenant can be attacked through the transactions it already made. From the public Kaspa REST API by default (`--network mainnet|testnet-10|testnet-11`, `--api URL` for another server), or from your own node over wRPC (`--node ws://...:17110`; the API then only says which block holds each transaction). `daaScore` and `pastMedianTime` come from the accepting block. A rebuilt transaction must hash to the id that was asked for and pass the consensus judge as fetched, or nothing is written. `txid:name` names a transaction in the report; plain payments are left out. The scan itself stays offline.
- Web page: a "Real transactions" box takes up to 20 ids and a network; the server fetches them, attacks them (with or without a `.sil`), and offers the fetched file for download. `serve --api URL` (or `REDTEAM_API`) for your own kaspa-rest-server; the usage log counts the ids, never lists them.
- Baselines: when a transaction is only valid with its plain coins as given (a covenant that pins `tx.inputs[1]` to its owner's address), the import keeps them as given instead of stopping. Changes that break the owner's signature are then what gets tested.

## Tool 0.15.0 (library 0.9.1)

A subscription covenant with five paths, every rule in helper functions, a signed cancel message, a cancel that spends the subscriber's own coin and a first payment that locks the rest at another contract's address was fully unexplored with no values given (every attack skipped). It is now explored on all five paths with no values typed. Every example, corpus contract and fixture gives the same result as in 0.14.2.

- Helper functions count as the entry's own: the search, the output shapes and the tuner read the bodies of the functions an entry calls (`checkValues()`, `payBackAll()`, `payOneMonth(...)`), and the functions those call.
- Constructor values from the contract's own bounds: a default that breaks a `require` made on constructor values, constants and literals alone (`require(fee >= MIN_LEFTOVER)`, `require(maxNetworkFee < fee)`) is moved to the nearest value that holds, before anything else is tuned. The report says which values were moved and why; `--arg` still wins. Numbers a comment gives for a parameter (`period ... about 25,920,000`) are tried after the values the code compares against.
- Message signatures over a digest the contract holds: `checkMsgSig(datasig(cancelSig), cancelDigest, user)` with `cancelDigest` a constructor value or state field. The named party signs the digest itself; the path is recorded as signed by that party. SIG-01 (invalid signature) and SIG-02 (attacker's key) now cover these too. A `byte[32]` used as such a digest defaults to the hash of a test message, not a hash-lock secret.
- The spender's own coin: an entry that pins an input to a party's address (`tx.inputs[1].scriptPubKey == byte[](userScript)`) is tried with that party's ordinary coin at that index. A path that needs such a coin is recorded as signed by its owner.
- Output shapes read scripts held in local names (`byte[36] merchantScript = new ScriptPubKeyP2PK(merchant)`, `new ScriptPubKeyP2SH(nextScriptHash)`); a script computed at run time is tried as the covenant itself and as each address the covenant names; an output the entry counts but never checks the script of can go anywhere. When a payment is capped (`value <= fee`), the network fee is also taken out of it, so the rest can be exact.
- New example `milestone_escrow` (PASS and FAIL) uses all of the above; the FAIL version checks the next stage's amount but not its address, and OUT-01 catches it.

## Tool 0.14.2 (library 0.9.0)

- `serve --usage-log <file>` (or `REDTEAM_USAGE_LOG`): one line per scan with the time, an anonymous visitor tag, the uploaded file names, the verdict (passed, gaps, untested, findings, error), the attack and finding counts and the run time. Never the code. The visitor tag is a hash of the address with a salt held only in memory and changed daily, so it tells one visitor's runs apart from another's on the same day and nothing more. Off by default; when it is on, the page's privacy line says so.

## Tool 0.14.1 (library 0.9.0)

- A clean result now reads as a pass. When attacks ran, none got through and every path was explored, the web page shows a green PASSED badge: "Nothing we tried broke it", with a line saying it is a pass on this review, not an audit or a guarantee. The terminal prints `PASSED: 0 FINDINGS` in green.
- Project view: the header says "all N contracts passed" (green) or "M of N contracts passed, no findings" (amber, when paths are unexplored). A file attacked as part of another contract's spend passes with that contract.
- Runs with gaps or with nothing attacked keep their amber verdicts; findings stay red.

## Tool 0.14.0 (library 0.9.0)

- Smarter defaults: when a path stays unexplored with the tool's default numbers, the run is tried once more with the feature switches the user did not set at 0 ("off"): numbers the source compares with 0 or with the clock (`if (interval > 0)`, `maxFill == 0 || ...`, `slope != 0`, `tif == TIF_GTC`, `tx.daa >= activeFrom`). Prices, amounts and anything the source requires to be positive outside such a switch keep their defaults. The second run is kept only if it explores more, and the report says which values were set to 0. A two-sided order book (bid, ask, token) is now fully explored with no values given.
- A failed `require(a >= b || !flag)` is read through its left comparison, so the number in it can be repaired.
- Arguments that index inputs or outputs are never repaired as amounts; a number passed as fixed bytes is matched first.
- Web page: a covenant-id link reads "is the covenant id of the coins of", not "pins the program of".

## Tool 0.13.1 (library 0.9.0)

- Under a deadline (the web page), every path still gets its first 512 search tries, and a follower entry its first 512 pairing tries, even when the time is already used up. Easy paths (a signed transfer, its delegate) are found in a handful; on a slower server the last file of a project lost them (`transfer_delegator` unexplored).
- A token program's borrow paths are named after themselves (`transfer[borrow:threshold]`), so an unexplored plain `transfer` is no longer hidden behind them.

## Tool 0.13.0 (library 0.9.0)

- Orders that keep the token's ids in their state and read the token by hand (byte slices, hand-built scripts):
  - The token coin is tried as the order's own first, as before; if that cannot be built, once more as the spender's own coin (a seller filling a bid). A path that was explored before takes the same route.
  - A check on raw bytes of the token coin (`tin.slice(43, 46) == 0x040100`) is repaired in the coin's encoded state when the bytes occur there once, and only when no other repair applies.
  - A number passed as fixed bytes (`byte[8] nb`, `int n = int(nb)`) is repaired and seeds branches like an int (`if (n == 0)`).
  - Index arguments are placed for stateful orders too; a delivery at the slot drafted for the order's continuation gets the token's binding; a continuation the order asks for is added; drafted token outputs nothing asked for, and a duplicate holding exactly the excess, are dropped.

## Tool 0.12.1 (library 0.9.0)

- Links for contracts that read the token by hand (no `readInputStateWithTemplate`): when the project has exactly one token program (a leader transfer entry and a follower), a `byte[32]` value named for a template (`tokenTplHash`, `tokenTemplateHash`) is its template hash, and ints named for the template's prefix and suffix are their lengths. A value the file uses as its own template hash is left alone.
- A covenant-id value kept in state (`byte[32] tokenCovId = init_tokenCovId;`) is linked through the field it sets.

## Tool 0.12.0 (library 0.9.0)

- Token locks and vesting: a plain script that holds KCC-20 coins through owner scheme P2SH (its own script hash as owner) and checks them field by field. Tried on a public vesting contract with the KCC-20 reference: `claim` explored (signed by the beneficiary), SIG-01/02 and FAM-01 to FAM-05 rejected.
  - A template argument links to the program whose state has the same field types in the same order as the struct the call uses, whatever the fields are called (`tokTemplate`, `ownerScheme`).
  - A signature argument checked against a key of the contract (`checkSig(s, beneficiary)`) is signed by that party; the path is recorded as signed by it.
  - A state-shaped argument (`TokenState rest`) starts as the coin spent alongside and is repaired field by field from the entry's checks.
  - Index arguments: an output the entry validates as a state or a covenant id is the other program's new coin; an output checked against the entry's own script is its continuation.
  - A coin owned by a script hash is spent with the index of the input carrying that script as its witness.
- FAM-10 also covers coins owned by the contract's script hash. On a path only a key holder can spend, it is reported as medium: only that holder gains, from tokens sent by mistake.

## Tool 0.11.0 (library 0.9.0)

- KCC-20 borrowed receive (section 5 of the spec). New attack pack `borrow`:
  - A token program's borrow path is explored on every enabled scheme (`transfer[borrow:threshold]`, `[borrow:key]`, `[borrow:chain]`): the coin leads a transfer without its owner, a coin of the borrower follows and adds one token unit. BOR-03 to BOR-07 then try to take the coin, add nothing, take its KAS, borrow without the key or link, and rewrite the borrow settings. The KCC-20 reference survives all of them; `fixtures/family/kcc20_borrow` (owner and KAS checks removed from the borrow path) is caught by BOR-03 and BOR-05.
  - A covenant that holds a token coin by covenant id is tried with that coin's borrowing turned on. If it accepts such a coin, a stranger borrows it (one token unit, no part of the covenant in the transaction) and the path is run again: if it no longer works, BOR-01 (high, anyone can brick it); if it still works, BOR-02 (low, anyone can move its outpoint). The curve, which requires `borrow_scheme == 0` on its coin, survives; without that line (`fixtures/family/curve_borrow`) BOR-01 catches it.
- The attack list is sorted: found, then survived, then skipped (web and `-v`).
- The terminal verdict says NOTHING TESTED when no attack ran, and `0 FINDINGS, N PATHS UNEXPLORED` when paths were left out, instead of a green 0 FINDINGS. The finding count counts problems (grouped), not attempts.

## Tool 0.10.1 (library 0.8.0)

- Findings show where in the source the fix belongs: the line of the entry that does (or should do) the check the attack got past, with a line either side (`location` in the JSON report).
- The same hole on several paths is one finding: one card (web) or one entry (terminal) per attack and explanation, listing every path, each place in the source once with the paths that run through it, and every repro.
- A new coin a covenant owns (an order's remainder) is no longer sent to the minted-coin step, which reported it as stuck.

## Tool 0.10.0 (library 0.8.0)

- FAM-10: sweep coins sent to the covenant. A second coin of the token owned by the covenant's id (tokens sent to it by mistake, a second deposit) is spent next to the one the path uses, with the token program's follower entry, and its tokens go to the attacker. An ask order without a token input count check is caught; with `require(OpCovInputCount(tokenCovId) == 1)` it survives. The curve and the bridge survive it.
- Branches: after `[n>0]`, the same branch is tried with the other program's coin holding more than the trade takes (`settle+transfer[n>0,rest kept]`: an order that keeps a remainder and continues), as its own path when the spend comes out different.
- Repair: an output the script asks to be in the other program's family (`OpOutputCovenantId(out) == tokenCovId`) gets that family's binding. The honest spend's leftover KAS goes to a change output even when none was drafted.

## Tool 0.9.1 (library 0.7.0)

- Fix: FAM-01 to FAM-04 no longer change the spender's own new coin (a buyer's tokens from an ask). Making it a look-alike only cheats the spender; 0.9.0 reported that as FAM-04 on `settle+transfer[n>0]`.

## Tool 0.9.0 (library 0.7.0)

- A fourth family shape: orders. A coin with no state of its own that names a token by constructor values (`tokenCovId`, `tokenTplHash`) and trades with a KCC-20 coin in the same transaction (a bid paying KAS for tokens, an ask selling its tokens). Benchmarked on a bid and an ask from another team's order book with the KCC-20 reference program: `fill`, `settle` (refund) and `settle[n>0]` (fill) explored, 0 findings.
- Project links: a template argument links to the program whose state is the struct the call reads or writes, not just "the only other file" (two orders and a token in one upload linked the bid to the ask before). A `byte[32]` constructor value the source compares to a coin's covenant id gets that program's covenant id in the sandbox (new link kind `covenant id`).
- An entry that switches on a number argument (`if (n == 0) { refund } else { fill }`) has each branch explored as its own path (`settle+transfer[n>0]`).
- Repairs: lock times a path asks for; the other program's own books (`output_total == input_total`: the spender takes the rest as a coin of its own); an order ending instead of continuing (`OpCovOutputCount(self) == 0`); an output value plus a contract constant (`value + refundTip >= carriers`); a coin a key owns signs for itself (re-signed after every change). Count repairs act only when the script really counted coins (the opcodes before the comparison are now part of the failed check).
- FAM-04 on orders: the delivered coin is a look-alike with no covenant id while the real tokens stay with the attacker. A bid without `OpOutputCovenantId(out) == tokenCovId` is caught.
- The spend map and findings no longer say "only a user holding the listed key" when the only re-signed coin is the attacker's own.
- KAS the repairs left to the miner goes back to the spender's change, so the honest spend pays a normal fee (no OUT-04 on the tool's own overfunding).
- `REDTEAM_TRACE=1` (with `REDTEAM_DEBUG=1`) prints the last opcodes before each failed check.

## Tool 0.8.2 (library 0.7.0)

- A follower entry (one that requires another coin of its covenant to lead, `OpCovInputIdx(id, 0) != this.activeInputIndex`) gets a short solo search, and its time goes to pairing it with a leader. Before, its solo search used the whole budget first, and on a slower server the pairing step ran out of time (`minted:transfer_delegator` unexplored). The curve project now takes 2.5 s instead of 13.6 s.

## Tool 0.8.1 (library 0.7.0)

- A path of a program that ran inside another file's family spend counts as explored in its own report (`transfer_delegator` of the KCC-20 program, spent by the seller's coin in the curve's `sell`). On a slower server its own search could run out of tries looking for a leader it cannot build alone, and the report showed a gap that was not one.

## Tool 0.8.0 (library 0.7.0)

- A third family shape: a market that owns another program's coin by covenant id and computes every coin itself (a bonding curve). The repair loop now also sets the owned coin's state from the market's checks, moves the market's own state where a comparison asks (`m <= sold`), sets number arguments (`m > 0`) and output values (`successor >= in + cost`, paid by the funding coin).
- A second coin of the other program when the market asks for one (`OpCovInputCount(token) == 2`): owned by an honest key, spent with the follower entry (`transfer_delegator`), signed again after every change. Extra new coins are dropped when the market asks for fewer.
- FAM-09: take tokens without paying. On paths with no proof and no signature, the new coins go to the attacker and the coin under test gets no KAS.
- Benchmark three: `fixtures/family/curve` (a bonding curve and the KCC-20 reference program). init, buy and sell explored, 0 findings; a copy that forgets the price is caught by FAM-09.
- Helper functions are followed: `require_owner_authorized(owner, owner_scheme, ...)` maps its parameters to the state fields, so ownership checks inside helpers are found.
- Fixes: the spend map no longer says "a valid proof" for family paths that take no proof; a genesis path's `*_out` index arguments get the first new output.

## Tool 0.7.0 (library 0.6.0)

- Templates link by role: the template argument of `readInputStateWithTemplate` / `validateOutputStateWithTemplate` / `validateOutputStateWithInputTemplate` gets the other program's template hash whatever it is called, and length arguments in the same call get its prefix and suffix lengths.
- A second family shape: a program that controls another program's coin by covenant id and passes the new coins as typed arguments (a minter). Requirements are read from the source (field checks on the arguments, the ownership branch, the entry's own state checks); numbers the next state must carry come from the script's comparison.
- FAM-08: hand out the minting power. FAM-01 is now "Mint more than allowed" (proof, data or allowance).
- Benchmark two: the SilverScript repository's own KCC-20 and minter (`fixtures/family/upstream`, ISC). Every path explored on both files, minted coins included; a copy without the recipient check is caught by FAM-08.
- Fixes: a path is tried for a family spend once, even when it appears in several states.

## Tool 0.6.1 (library 0.5.0)

- Minted coins: both KCC-20 paths explored (`minted:transfer`, and `minted:transfer_delegator` pairing two minted coins); the program's own bytes carry the minted state. The ETH bridge project now has no unexplored path in any file (tests/family.rs checks it).
- Search debug output (`REDTEAM_DEBUG=1`) shows the comparison a rejected try failed on.

## Tool 0.6.0 (library 0.5.0)

- Genesis: a path that starts a new covenant family is tried with a new coin of a project program, its covenant id derived as consensus does (`SpendPlan.genesis`). The ETH bridge's `init` is now explored, so the bridge has no unexplored paths.
- FAM-07: start the family a second time.
- Minted coins are spent by their owner with their own program's entries and attacked there (`minted:...` paths), with the program's full search, so a delegate spend pairs two minted coins; a coin no entry can move is reported. This step gets up to 20 s of its own under `--deadline`; the web page stops a project's search at half its timeout to leave room.
- A file deadline, when set, replaces the overall one.

## Tool 0.5.1 (library 0.4.0)

- Family spends are tried even when the search deadline has passed (they take a few runs, and they are the only way into those paths). On a slower server the web page skipped them.
- Web project card: a program that was only attacked inside another file's family spend says so instead of "nothing could be attacked".

## Tool 0.5.0 (library 0.4.0)

- Families: a path that refers to another program's covenant id is also tried together with a coin of that program, each with its own covenant id, creating coins of a third (a bridge, its mint authority, the token cells). The draft is repaired from the scripts' own execution logs: a failed comparison shows the value the script computed, often a whole output script, and the tool uses it. Journals with records (`int off = FIXED + LEN * i`, a count, per-record checks) get one record.
- Template links by name: `kcc20_template` gets KCC20.sil's template hash in a project.
- New attack pack `family` (FAM-01 to FAM-06): mint more than the data says, mint to the attacker, mint twice, wrong covenant family, authority not continuing, replay on the next state. `fixtures/family/` and `tests/family.rs`: the real ETH bridge survives all six; a copy without replay protection is caught by FAM-06.
- A program that only took part in another file's family spend says so in its own report.
- Fixes: outputs with no value are refused before mass rules run; the KAS a relayer puts into a new coin is its own (no skim finding).

## Tool 0.4.9 (library 0.3.2)

- Projects on the web page: the project card lists every contract with its verdict and a link to its report, so the second and third contracts are not lost below the first one's tables.
- Projects under `--deadline` (the web page): each file gets an equal share of the time that is left, so the first files cannot use up the search time of the last.

## Tool 0.4.8 (library 0.3.2)

- ZK covenants: the Groth16 verifying key a script pushes (RISC Zero's fixed key, or the contract's own) is swapped in the sandbox for a test key whose one test proof verifies for any public inputs. Proof arguments get that proof; journal arguments are laid out from the entry's own `journal.slice(a, b) == value` checks. Proof-checked paths become explorable; a report note says what this does and does not test. Version-1 transactions with a compute budget for the verification.
- Covenant-declaration entries (`#[covenant...] function advance`) are searched with their function's body, so its hints apply.
- `examples/zk_payout_FAIL.sil` and `_PASS.sil`.

## Tool 0.4.7 (library 0.3.2)

- Every attack says how its situation comes about in real use ("a wallet sends the deposit twice", "someone watching the mempool copies the secret"). Findings carry it as `in_practice` (command line: "In practice:", web page: "How this happens in practice", finding files, JSON), and the attack library on the page lists it.

## Tool 0.4.6 (library 0.3.1)

- Constructor values take Kaspa addresses: `kaspa:q...` gives a key, `kaspa:p...` a contract's script hash (on the command line, in values files and on the page). A contract address where a key is expected, or a typo, is an error.
- Web form: each value says what it is in plain words ("script hash of another contract: paste its kaspa:p… address", "amount in sompi", "time in milliseconds since 1970") and shows it in human terms next to the box (KAS, a UTC date, "30 days", a percentage). Addresses are checked as you type.
- Fix: your own address for a P2SH parameter (`treasury=kaspa:p...`) is paid to as given; before, it left the paths that pay it unexplored.

## Tool 0.4.5 (library 0.3.1)

- Web page: "Constructor values" is a form built from the contract, folded under the file with a summary ("11 · 2 yours, 9 test values"). Every parameter is filled in for testing; a value you change becomes yours, and amounts show in KAS. Keys and hash locks are listed as played by the tool. A report with unexplored paths links back to the form. The old text box is under "Paste values instead".
- `kaspa-redteam params FILE...` and `POST /api/params`: each contract's constructor parameters, with the value the tool would use and whether it plays them.
- A `byte[32]` counts as a hash lock (played by the tool, value from a file ignored) only when the script hashes against it; ids, templates and commitments are always taken as given.

## Tool 0.4.4 (library 0.3.1)

- `--compiled FILE`: test the exact script a project's own (pinned) compiler made, with the `.sil` for entries and hints and `--args` for the values it was compiled with. Keys, key hashes and hash locks are swapped in place for the tool's own (same-length pushes); everything else is the given bytes. The report gives the script's sha256 and whether today's compile matches. A script that does not contain the given values, lacks an entry's dispatch tag, or hides its starting state is refused. The web page has a "Compiled script (advanced)" upload.

## Tool 0.4.3 (library 0.3.1)

- `--args FILE`: constructor values from the JSON a project deploys with (by name, in order, or wrapped in `constructorArgs`). Keys, key hashes and hash locks are played by test keys and secrets, and the report says which; every other value is used exactly. The web page takes the same JSON pasted into the constructor values box.
- Search: an entry that pins several payouts to constructor values (`tx.outputs[1].value == driverAmount`) is tried with a coin that holds them all plus a fee.

## Tool 0.4.2 (library 0.3.1)

- Older SilverScript: a file that does not parse is reported as a syntax error, in those words, with what changed in the language when the tool recognizes it. Files using struct literals from before Aug 3, 2026 (`State s = { .. }`, SilverScript PR #193) are tested rewritten in current syntax, with a note in the report saying so and that deployed bytecode from an older compiler may differ.

## Tool 0.4.1 (library 0.3.1)

- OUT-04 (new): a permissionless path that fixes its payouts but not the coin's value lets whoever spends it keep the rest. For a secret-released path that includes anyone who copies the secret from the mempool.
- Search: a coin the entry caps in its source (`tx.inputs[this.activeInputIndex].value <= a + b + maxFee`, or `==`, `<`) is tried at that value first.
- Spend map: secret paths read "anyone who knows the secret behind `pinHash`".
- `examples/doordash_escrow_FAIL.sil` and `_PASS.sil`: a delivery escrow released by a PIN.

## Tool 0.4.0 (library 0.3.0)

- Projects: give several `.sil` files in one run (`kaspa-redteam treasury.sil fund.sil`) and they are tested as one program. A P2SH parameter named after another file gets that contract's real script instead of a stand-in; a pinned `byte[32]` equal to another file's template hash is detected. The report lists the links, then each contract's results; findings go to `out/<stem>/`; `--arg` goes to whichever file has the parameter.
- Web page: drop or choose several files at once (up to 8) for a project report: the links the tool found, then each contract's verdict, findings and repro downloads.

## Tool 0.3.7 (library 0.3.0)

- Search: signers are ranked by the checks in the entry's own body (`deptSig` against `parks` in `pullParks`), so contracts with many similar paths stop burning their budget on the wrong key. A 12-path municipal budget went from 252 s with 5 paths unexplored to 0.1 s with all explored.
- Search: output shapes the entry pins in its source (`tx.outputs[i].scriptPubKey == ...P2PK(x)` with `.value ==` or `.value <=`, plus a change output back to the covenant) are tried first, including ten-output settlements.
- Search: running totals in state (`spent + amount`, a period start advancing by `period`) are built together with the payment they record.
- Defaults: running totals (`init_spent`, `claimed`) start at 0; in wall-clock contracts (`tx.time`, no DAA ages) times default to a date in milliseconds and periods to 30 days.
- Witness bytes: the signature alone is tried first unless the script slices off a path byte.
- `REDTEAM_DEBUG=1` prints search progress with rejection reasons.
- `corpus/town/`: a town treasury and department fund (council 3 of 5, two signatures per payment, monthly allotments, lapse at year end) with a guide.

## Tool 0.3.6 (library 0.3.0)

- `--deadline SECONDS`: the search stops at the deadline, paths it had not cracked are reported as unexplored (time limit), and everything found is still attacked and reported. The web page sets it to two thirds of `--timeout`, so a slow contract returns a partial report instead of a timeout error.

## Tool 0.3.5 (library 0.3.0)

- Web page: `HEAD` requests are answered like `GET` (they returned 404, and link-preview crawlers often ask `HEAD` first).

## Tool 0.3.4 (library 0.3.0)

- Web page: link-preview card (Open Graph and X `summary_large_image`), served at `/og.png`, with absolute URLs built from the request's host. Behind nginx, pass `proxy_set_header Host $host;`.

## Tool 0.3.3 (library 0.3.0)

- Web page: examples move into the form as one menu with a Broken/Fixed switch. Choosing one fills the source box and explains the bug (or the fix) in plain words; only "Attack it" runs anything. Five examples on the page, one per kind of bug; the rest stay in `examples/`. After an example run, one line offers the other version. Pressing "Attack it" scrolls to the status.

## Tool 0.3.2 (library 0.3.0)

- Web page: the examples are built in. An "Examples" grid under the form loads any of them, broken or fixed, shows the source and runs it in one click. `GET /api/examples` lists them.

## Tool 0.3.1 (library 0.3.0)

- `examples/`: eight everyday contract shapes (swap, inheritance, allowance, escrow, crowdfund, revenue split, oracle bet, name registry), each as `_FAIL` and `_PASS`, plus `leaky_vault_FAIL`; a test keeps the names honest.
- Search: when nothing else works, the spender may add a coin of their own (successors that keep every sompi, payments on top of the covenant's value); amounts at the fractions the script computes with (`total * 7 / 10`).
- ST-01 also rewrites arguments that named the honest owner (`transfer(new_owner)`).

## Tool 0.3.0 (library 0.3.0)

- Covenant families from the `.sil` alone: sandbox coins carry a covenant id and successor outputs are bound to it (version 1 transactions); `struct` and struct-array arguments are built from the successor outputs (or, for `prev...` parameters, the covenant inputs); a signature can sit inside a `byte[]` witness after a path byte; delegate entries are searched as a second coin next to an explored leader; a `byte[32] ...template` constructor value becomes the program's own template hash.
- Defaults: constructor ints used as `for` loop bounds get 3; byte selectors (`...scheme`, `...type`) get 0; `byte[32]` values used or named as keys (`pubkey(owner)`, `genesisPk`) get a party key.
- Tuning also flips `bool` constructor flags when the default closes a path (`require(!initialized)`).
- Successor search leaves room for two-field state changes, and tries doubling an amount (two coins merged).
- Rejections name the failing input (`input 1: signature invalid`).
- Paths that may need another program's coin say so in their unexplored note.
- ST-01: rewrite the recorded owner of the next state. New `state` pack, fixtures included.

## Tool 0.2.5 (library 0.2.0)

- `kaspa-redteam serve`: a web page where anyone drops a `.sil` file (plus optional constructor values or a baseline file) and gets the report, the spend map and downloadable repro files. Each scan runs as its own child process in a temporary folder, with a time limit, a 2 GiB memory limit, one scan per visitor and a cap on scans at once; the folder is deleted afterwards.

## Tool 0.2.4 (library 0.2.0)

- Baseline `own`: outputs that belong to the signing user; attacks no longer report a user taking from their own output. Outputs to a listed key's address count as its own automatically.
- Baseline import: only a 65-byte push ending in a sighash type counts as a signature (a KCC-20 transfer's 64-byte argument columns made a path look signed by an outsider).
- Reports say when a finding needs the listed key (a user of the covenant), and the spend map names that signer.

## Tool 0.2.3 (library 0.2.0)

- Baseline `keys`: throwaway private keys the harness signed with. A transaction signature one of them made is signed again after every change, so attacks can alter what that key signed over (the seller's own signature in a market sell, for example). Without keys such a path stays outsider-only, as before.
- Baseline import: a signature on any covenant input, not only a target, now keeps funding coins verbatim.

## Tool 0.2.2 (library 0.2.0)

- Constructor tuning: values a path's own bound checks reject are replaced by ones that open it, verified by an accepted spend, listed as report notes; `--no-tune` turns it off.
- Search: each entry's own reading message ranked first; a bounded first pass so one wrong guess cannot use up the budget.
- Report time now includes the search.

# Attack library changelog

## 0.6.0

- FAM-08: hand out the minting power. FAM-01 renamed "Mint more than allowed".

## 0.5.0

- FAM-07: start the family a second time.

## 0.4.0

- Pack `family`: FAM-01 mint more than the data says, FAM-02 mint to the attacker, FAM-03 mint one coin twice, FAM-04 coin of the right program in the wrong family, FAM-05 authority does not continue, FAM-06 replay the same proof on the next state.

## 0.3.2

- Every attack has an `in_practice` line: how its situation comes about in real use.

## 0.3.1

- OUT-04: keep what the fixed payouts leave over.

## 0.3.0

- ST-01: anyone may spend a coin whose next state records an owner key, and write their own key there.

## 0.2.0

- ORC-04: reading signed by a key the covenant never named (oracle pack opens).
- IN-02: attacker coin placed at input 0, for covenants that read `tx.inputs[0]` instead of the active input.
- SEC-01 now also covers signed readings: a reading is public once the honest spend is in the mempool.
- Engine: data-signature paths, stateful covenants (successor outputs and state exploration), stand-in coins for `ScriptPubKeyP2SH(h)` addresses (as outputs and as sibling inputs), exact-deposit coin sizes, baseline import (`--baseline`, BASELINE.md) and `export`.
- Considered and not added: replaying a reading on a second coin at the same address. With outputs pinned it moves nothing anyone did not already get; with outputs open, SEC-01 already reports it.

## 0.1.0

- SIG-01, SIG-02, SEC-01, OUT-01, OUT-02, OUT-03, FEE-01: Tier 1 baseline from the design document.
- IN-01: includes the "second coin left as fee" variant, from MinerDrip v1 (Kaspero Labs, Oct 2026), where two equal coins could share one output.
- MINE-01, NODE-01, NODE-02, NODE-03: node and mining conformance on simnet.
