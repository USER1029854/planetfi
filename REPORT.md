# Security Audit — Planet / Gamma Finance lending (BNB Smart Chain)

**Target handed off:** `UniswapAnchoredView` price oracle
`0xe235ee21299b232b13e9a119e553cc5d8a56cd0c` and the lending markets it prices.
**System:** a Compound-v2 fork ("Gammatroller" comptroller + "GErc20" gTokens)
formerly *Planet Finance*, now *Gamma*, on BSC. Chain id 56.
**Assessed at:** BSC block ~117,145,000 (2026-08-21). All USD figures are live at
that block.

**Bottom line up front.** The oracle path the brief flags as the priority
(manipulate the AQUA / GAMMA PancakeSwap TWAP to over-borrow) is **closed today by
a parameter, not by code**: both UNISWAP-priced markets have **collateral factor 0
and zero borrows**, so their oracle price feeds nothing that can move value. The
real, *currently open* way to take money from this deployment is a different,
already-exploited bug that the brief does not mention: the **publicly-callable
`updateUserDiscount()` debt-forgiveness primitive**, which is still present and
enabled in the live bytecode five months after it was used to steal ~$7,882 on
2026-03-11. It is the one finding below — though, per a mainnet-fork PoC (§2.6), it
can extract **~$0 at this exact block** because every market still holding reserves is
blocked by an unrelated gate; it re-arms as reserves accrue.

---

## 0. Open questions (read these first)

1. **Was gAQUA / gGAMMA collateral factor non-zero at the time of the 2026-03-11
   attack, and was setting it to 0 the mitigation?** I cannot read historical
   contract state (the public BSC RPCs prune; Etherscan's `account`/`logs`
   modules are gated off for BSC on the supplied key). Current state is
   unambiguous — `collateralFactorMantissa == 0` for both UNISWAP markets
   (§4) — so the oracle-manipulation path is closed *now*. If the answer is
   "yes, CF was lowered as the fix," then the manipulable oracle code is an
   unfixed latent risk that re-arms the instant an admin raises CF again
   (context item C1). **Settle it** by pulling `NewCollateralFactor` events for
   the two markets from an archive node / paid explorer.

2. **Nothing else is unresolved.** Every contract in the value path was read as
   verified source, every live parameter that the finding depends on was queried,
   and the finding itself was reproduced against live chain state (§3, PoC).

---

## 1. Verdict

**One finding clears the reachability gate (unprivileged • live • flash-loan
cheap):**

| # | Severity | Confidence | Title |
|---|----------|------------|-------|
| **F1** | **High** (mechanism); magnitude **~$0 at this block**, re-arms | **High** — reproduced on a mainnet fork + matches a confirmed on-chain exploit | Unprivileged debt forgiveness via public `updateUserDiscount()` drains market `totalReserves` |

Severity is High because it is an **unauthorised theft path open to any address**,
already used in the wild, and still unpatched. But a **fork PoC (§2.6,
`artifacts/fork-poc-results.md`) shows its realizable value is ~$0 at the audited
block**: every funded market is blocked by a *different* gate (borrow paused /
market frozen / not discount-listed / zero reserves). It **re-arms** as reserves
rebuild from a 40% reserve factor — with reserves present the same PoC nets **~$2,775
on $5,000 of reserves** after gas and flash-fee, and the real attacker took $7,882 in
March. So: a live, unpatched, already-exploited theft primitive that is momentarily
starved of anything to steal, not a fixed one.

**The flagged oracle-manipulation surface is *not* a finding today** — it is closed
by collateral-factor 0 (§4, C1). It is the single most important *context* item
because it is a code-level flaw held shut by a flippable parameter.

Everything else I looked at is in §5 (context) and §7 (killed candidates).

---

## 2. F1 — Unprivileged debt forgiveness via `updateUserDiscount()`

### 2.1 What it is
Every `GErc20` market exposes a **public, unauthenticated** function:

```solidity
// recovered/gtoken_main/GErc20.sol:151
function updateUserDiscount(address user) external {          // <-- no access control
    changeUserBorrowDiscountInternal(user);
    changeLastBorrowBalanceAtBorrow(user);
}
```
```solidity
// recovered/gtoken_main/GToken.sol:599
function changeUserBorrowDiscountInternal(address borrower) internal{
    accrueInterest();
    (accountBorrows[borrower].principal,
     accountBorrows[borrower].interestIndex,
     totalBorrows,
     totalReserves) = PlanetDiscount(discountLevel).changeUserBorrowDiscount(borrower);
}
```
It overwrites the borrower's **recorded debt** (`principal`), plus `totalBorrows`
and `totalReserves`, with whatever `PlanetDiscount.changeUserBorrowDiscount()`
returns. That function reduces the principal by a "loyalty discount":

```solidity
// recovered/planetdiscount/PlanetDiscountDelegate.sol  (changeUserBorrowDiscount)
uint discount = returnDiscountPercentage(borrower);              // 0 / 500 / 2000 / 5000  (=0/5/20/50%)
uint currentBorrowBal = market.borrowBalanceStored(borrower);
...
vars.interest    = currentBorrowBal - _dis.lastBorrowAmountDiscountGiven;   // <-- see 2.2
uint reserveFactor = market.reserveFactorMantissa();                        // 0.40e18 on every market
uint valueOfGivenInterestGoToReserves = mul_ScalarTruncate(Exp(vars.interest), reserveFactor);
vars.newDiscount = discount * valueOfGivenInterestGoToReserves / 10000;     // = discount% * RF * interest
vars.accountBorrowsNew = currentBorrowBal - vars.newDiscount;               // debt reduced, no cash paid
_dis.lastBorrowAmountDiscountGiven = currentBorrowBal;
return (vars.accountBorrowsNew, market.borrowIndex(),
        marketTotalBorrows - vars.newDiscount,
        market.totalReserves() - vars.newDiscount);                         // reserves reduced too
```

### 2.2 The bug
`vars.interest = currentBorrowBal - lastBorrowAmountDiscountGiven` is *meant* to be
the interest that accrued since the last discount, and the discount is meant to
refund the reserve-bound slice of it. But **`lastBorrowAmountDiscountGiven` is
updated only inside `updateUserDiscount` / `updateDiscountForAll` — never by
`borrow()`**. Confirmed by exhaustive grep of the deployed implementation:
`borrowFresh`, `repayBorrowFresh` and `mintFresh` do **not** touch the discount
snapshot (only `GErc20.sol:152-153,167-168` do).

Consequence: an attacker inflates `currentBorrowBal` with a **fresh borrow** while
`lastBorrowAmountDiscountGiven` stays behind, so the whole new borrow is counted as
"interest" and

```
forgiven per call = discount% × reserveFactor × (freshly-borrowed amount)
                  = 50%     × 40%           × Y            = 0.20 · Y
```

The forgiven amount reduces the attacker's debt *without any repayment*, freeing
collateral to borrow again. Loop → siphon the market.

### 2.3 The invariant it breaks
> A borrower's recorded debt (`accountBorrows[u].principal`, and the market's
> `totalBorrows`) equals the underlying actually lent to them, minus real
> repayments backed by incoming cash.

`updateUserDiscount` lets any address drive its own recorded debt below the cash it
received; the shortfall is charged to `totalReserves` (protocol equity), i.e. paid
out of other users' backing.

### 2.4 Exact call sequence (unprivileged)
1. `mint` GAMMA into the gGAMMA market (or deposit to the Infinity Vault) and
   `mint` collateral into a discount-listed market, sized so
   `gammaStaked / otherStaked ≥ 0.1` → `returnDiscountPercentage` returns the 50%
   tier (≥0.01 already yields the 5% tier). Collateral can be flash-loaned.
2. `enterMarkets`; `borrow(Y1)` once; `updateUserDiscount(self)` once — this only
   *registers* the snapshot (`_dis.exist=true`, `lastGiven=Y1`), no reduction yet.
3. **Loop:** `borrow(Y)` → `updateUserDiscount(self)`. Each iteration erases
   `0.20·Y` of debt and frees ~`0.20·Y` of borrowing power.
4. Walk away: repay the (reduced) debt and withdraw collateral, or leave the
   freed-liquidity gap as bad debt. Net profit = Σ forgiven.

This is exactly what attacker EOA `0x2eb7c45fD97872E7D23D5566E096131f857a94bA` did
on 2026-03-11 in tx
`0xe0835bb761805689bf3ee510c5b0950ead03977f3d99ddc1a59c6d23151c0f1f`
(BSC block 85,867,874, **status = success**, ~1,080 logs) for ~$7,882 out of gUSDT.
A larger attempt minutes earlier
(`0x330ccbfa69bc46712dc68b3ada182d104a0240629017394a923e3db6c9313349`, block
85,864,846) **reverted at 38.75M gas** — out of gas inside
`changeUserBorrowDiscount` looping the markets, not stopped by any guard.

### 2.5 Proof it is still live (2026-08-21)
* The gUSDT-and-11-others implementation `0x2f64203ed5606466783b61e8691784f07c25f0ed`
  (redeployed with a newer compiler, 0.8.17) **still contains** the public
  `updateUserDiscount` (selector `ebe8702b` present in runtime bytecode) with the
  same debt-overwriting body, and `borrowFresh` still never updates the snapshot.
* PlanetDiscount `0x9de8ca41…` is live, wired to the real comptroller/oracle, with
  tiers `5% / 20% / 50%` and every ERC-20 borrow market **still `isMarketListed = true`**.
* **Reproduced against live chain state** with `eth_call` state-overrides
  (`scripts/poc_discount_exploit.py`): representing "attacker just borrowed Y FRAX
  with a stale snapshot," one `changeUserBorrowDiscount` call returns a principal
  **20.0% below** the borrow, for Y ∈ {500, 2000, 5000} FRAX — i.e. `discount(50%) ×
  RF(40%)`, exactly as the code dictates.

### 2.6 Size, and why it nets ~$0 *today* (fork-verified)
`changeUserBorrowDiscount` returns `totalReserves() - newDiscount`; under Solidity
0.8 this **reverts (panic 0x11) when `newDiscount > totalReserves`**, so cumulative
extraction per market ≤ its `totalReserves`. A **BSC mainnet-fork PoC**
(`scripts/fork/`, results in `artifacts/fork-poc-results.md`) shows a market is
actually drainable only if **all four** hold: `accrueInterest` works · borrow not
paused · listed in PlanetDiscount · reserves > 0. At the audited block **no market
satisfies all four**:

| blocked by | markets (reserves) |
|---|---|
| borrow paused | gBUSD ($82) |
| market **frozen** — `accrueInterest`→`validate`→dead feed reverts | gFRAX ($2,235), gBNBx ($11) |
| not discount-listed (no-op) | gBNB ($3,354; $41k cash), gGAMMA, gAQUA |
| reserves ≈ 0 → underflow revert | gUSDT, gUSDC, gDAI, gETH, gBTCB, gCAKE, gAVAX, gADA, gXRP |

**=> F1 extracts ≈ $0 right now.** It **re-arms** as the working, borrowable, listed
markets accrue reserves (40% reserve factor on interest; gADA carries the largest
live borrow book, ~$54k). With reserves present the fork PoC nets, after ~$44 gas
(@1 gwei) and a $2–60 flash fee on a ~$20k loan:

| modeled reserves | gross | **net (V3 / V2 flash)** |
|---|---|---|
| $5,000 | $2,821 | **$2,775 / $2,717** |
| $2,000 | $1,800 | **$1,754 / $1,696** |
| $500 | $450 | **$404 / $346** |

The flash loan is small (extraction is reserve-capped, so ~$20k collateral suffices —
not a $100k loan) and its fee is negligible; gas dominates but stays tiny versus
gross whenever reserves exist. The Mar-2026 *failed* tx OOG'd only because it
over-iterated in one transaction (38.75M gas); paced across txs there is no ceiling.
Severity is High because the invariant break is an unprivileged, already-exploited
theft of protocol reserves; magnitude is reported honestly as ~$0 at this block,
climbing with accrued reserves, $7,882 realized historically.

### 2.7 Minimal fix
Any one of these breaks it; do at least the first two.
* Add access control to `updateUserDiscount` / `updateDiscountForAll`
  (`require(msg.sender == admin)` or an authorised keeper).
* Update `lastBorrowAmountDiscountGiven` inside `borrowFresh`/`repayBorrowFresh`
  (call `changeLastBorrowAmountDiscountGiven` on every principal change) so a fresh
  borrow can never be counted as discountable interest.
* Defensively, cap `newDiscount` to genuinely-accrued interest
  (`borrowBalance − principalAtLastAccrual`), independent of the snapshot.

### 2.8 What would falsify F1
Any of: `updateUserDiscount` reverts for an unprivileged caller on the live
contract; `changeUserBorrowDiscount` returns `principal ≥ borrowBalance` for a
freshly-borrowed position at a non-zero tier; or every borrow market is
`isMarketListed=false` in PlanetDiscount. All three were checked and are false.

---

## 3. Resolved system (map)

Trust graph, resolved in both directions from the oracle. Every contract below was
read as **verified source** (recovered under `recovered/`); live parameters queried
on-chain (`state/`).

### 3.1 Core contracts
| role | address | impl / notes |
|------|---------|--------------|
| Price oracle (target) | `0xe235ee21299b232b13e9a119e553cc5d8a56cd0c` | `UniswapAnchoredView`, non-proxy, Solidity 0.6.12 |
| Comptroller (Unitroller proxy) | `0x1e0c9d09f9995b95ec4175aaa18b49f49f6165a3` | impl `Gammatroller` `0x7153108655fbe0d2d687ffdc0956df142d874289` (0.8.10) |
| PlanetDiscount (proxy) | `0x9de8ca4129d5dd4f540e64c25ac61e55ea429589` | impl `0x4c9ed6a7c0ff31bf7302c73a2f76701e56bdf467` (0.8.17) |
| gToken impl — 12 ERC20 markets incl. **gUSDT** | `0x2f64203ed5606466783b61e8691784f07c25f0ed` | `GErc20Delegate` (0.8.17) — **carries F1** |
| gToken impl — gAQUA | `0x708205c30b978604eb59c4a6994a12791909ee8f` | `GErc20Delegate` (0.8.10) — also carries F1 |
| gToken impl — gGAMMA (active) | `0x62535b498e8f3655249041ce7d35b58bf0138d0e` | |
| gBNB market (native, non-delegate) | `0x190354707ad8221be30bf5f097fa51c9b1ebdb29` | self-contained |
| Admin / owner (ALL of the above) | `0xfd525f21c17f2469b730a118e0568b4b459d61b9` | single EOA-controlled key (context C4) |

`Comptroller.oracle()` → the target oracle. `PlanetDiscount.gammatroller()` /
`.oracle()` → the real comptroller/oracle. Wiring is internally consistent.

### 3.2 Oracle configuration (16 configs; `state/oracle_configs.json`)
Price sources (enum): `2=REPORTER` (Chainlink, gated by ±15% Uniswap-TWAP anchor),
`3=UNISWAP` (pool TWAP only, **no anchor, no access control on the writer**),
`4=CHAINLINK` (Chainlink direct, no anchor/staleness check). anchorPeriod=1800s,
anchor tolerance ±15% (`lower=0.85e18`, `upper=1.15e18`). **No market has
`failoverActive`.**

* **UNISWAP (3):** gAQUA (pool `0x03028d2f…` AQUA/WBNB), gGAMMA (pool
  `0x7cde1a8e…` GAMMA/WBNB, two market addresses — active `0xcd221e15…`,
  deprecated `0x0c6dd143…`). These are the "spot-manipulable" markets — see C1.
* **CHAINLINK (4):** gFRAX (reporter `0x13a9c98b…`), gBNBx (reporter
  `0xc4429b53…`). **Both reporters' underlying aggregators are unset — every read
  reverts** → prices frozen, `validate` reverts (C2). *(This corrects the brief's
  "shape-6 pool=address(0)" note: these are Chainlink markets, not zero-priced
  ones; `pool==address(0)` is required by the code for CHAINLINK.)*
* **REPORTER (2):** the other 11 (gBNB, gUSDT, gUSDC, gDAI, gETH, gBTCB, gAVAX,
  gCAKE, gADA, gXRP, gBUSD). Reporters verified as genuine Chainlink proxies where
  live (e.g. gBNB → "BNB / USD", gUSDT → "USDT / USD").

### 3.3 Markets, collateral factors, liquidity (`state/market_table.json`)
15 listed markets, total cash ≈ **$106k**, total borrows ≈ **$90k**.
CF>0 collateral: gUSDC/gUSDT/gDAI/gFRAX/gBNB/gETH/gBTCB/gAVAX/gCAKE/gADA/gXRP
(0.80), gCAKE (0.65), gBNBx (0.80). **CF=0: gBUSD, gGAMMA, gAQUA.**
`closeFactor=0.5`, `liquidationIncentive=1.08`.

### 3.4 Live reserves (why F1 is currently small)
`totalReserves` (underlying) is ~0 on gUSDT, gUSDC, gBTCB, gCAKE, gAVAX, gADA, gXRP;
gFRAX ≈ 2,252, gBNB ≈ 3,354 (BNB, but gBNB is not discount-listed), gBUSD ≈ 82,
gBNBx ≈ 0.015. Reserve factor is 0.40 everywhere.

### 3.5 Value sanity checks
* AQUA real spot (pool) = **$0.927** vs oracle **$0.968** → oracle tracks reality
  (the "AQUA is near-zero after hyperinflation" assumption is wrong; AQUA is ~$0.93).
* GAMMA real spot = $0.000280 vs oracle $0.000265 → tracks.
* AQUA/WBNB pool holds only ~36.6 WBNB (~$22k) and GAMMA/WBNB ~7.35 WBNB (~$4.4k) —
  tiny, cheap to move (relevant only if CF is ever raised, C1).

Deprecated gGAMMA `0x0c6dd143…` holds ~9.3M GAMMA (~$2.5k) but is **not listed** in
the comptroller (no borrowing power / authority) — inert as an attack surface
(C5).

---

## 4. Why the flagged oracle path is closed (not a finding today)

The brief's priority — move the AQUA/GAMMA PancakeSwap pool in-tx to inflate the
oracle and over-borrow — **cannot move value in the current configuration**:

* `getUnderlyingPrice(gAQUA/gGAMMA)` does feed the comptroller, but
  `getHypotheticalAccountLiquidityInternal` computes collateral as
  `collateralFactor × exchangeRate × oraclePrice × balance`
  (`recovered/gammatroller/Gammatroller.sol:645-660`). **collateralFactor = 0** for
  both UNISWAP markets ⇒ their price contributes **exactly zero** collateral value,
  at any price.
* Both markets also have **totalBorrows = 0**, so their price contributes zero to
  `sumBorrowPlusEffects` as well.
* Net: an attacker can call the unprotected `validate(gAQUA)` and set any price the
  TWAP yields, and it changes **no** account's liquidity, seize amount, or borrow
  capacity.

This is a *parameter* shutting a *code* flaw. See C1 for what re-opens it and the
manipulation mechanics.

---

## 5. Context (did not clear the reachability gate — not findings)

* **C1 — Oracle manipulation dormant behind CF=0 (highest-value context).** If an
  admin sets a non-zero collateral factor on gAQUA or gGAMMA, the pool-TWAP price
  becomes load-bearing again. The write path (`validate`, UNISWAP branch) has **no
  anchor check and no caller auth**. Single-transaction manipulation is *limited*
  by the standard counterfactual accumulator (a same-tx swap sets the pair's
  `blockTimestampLast=now`, so the manipulated spot enters the TWAP with weight 0);
  practical manipulation is the multi-block variety, cheap here because both pools
  hold <$25k. Requires the admin action first ⇒ context, not a live finding, but
  it is a code-level hole held shut by a flippable value. *(This also reframes the
  2026-03 "oracle attack": the borrows in those txs are explained by F1's discount
  bug; the OOG was inside `changeUserBorrowDiscount`. The secondary write-up's
  "counterfactual uses live reserves" root-cause does not match the deployed
  library, which is the standard Uniswap counterfactual.)*
* **C2 — gFRAX & gBNBx are FROZEN by dead Chainlink feeds (funds stuck).**
  Reporters `0x13a9c98b…` and `0xc4429b53…` revert on every read (underlying
  aggregator unset). Because `accrueInterest()` calls
  `gammatroller.getOracle().validate(this)` and `require`s success (§ fork results),
  **every mint/borrow/repay/redeem on gFRAX and gBNBx reverts** — the markets are
  frozen, so suppliers cannot withdraw and borrowers cannot repay (~$0.85k + ~$10.2k
  cash plus supplier principal stuck; gBNBx also has ~$2.2k live borrows that can
  never be repaid). This is a **liveness failure, not attacker theft** (nobody
  profits), so it is not a finding under this scope — but it is the most serious
  *non-theft* issue here and is admin-recoverable only by repointing the feed (plain
  failover won't help: CHAINLINK configs have no Uniswap anchor). It also removes
  gFRAX's $2,235 reserves from F1's reach (§2.6).
* **C3 — REPORTER prices are stale between `validate` calls** (e.g. stored BNB
  $604 vs live Chainlink $661). Bounded by the ±15% anchor on update; undervalues
  collateral in the safe direction. Not exploitable.
* **C4 — Full admin centralisation.** One key `0xfd525f…` owns the oracle,
  comptroller, every gToken (admin/upgrade), and PlanetDiscount. It can repoint the
  oracle, set CF, change the discount contract, and upgrade implementations. Out of
  scope by the gate (privileged), but it is also what makes C1/C2 one transaction
  away.
* **C5 — Deprecated gGAMMA `0x0c6dd143…`**: holds ~9.3M GAMMA but is delisted from
  the comptroller (no authority, no borrowing power). Funds redeemable by its own
  gToken holders; inert as an attack surface.
* **C6 — `pokeFailedOverPrice(bytes32)`** is public but requires `failoverActive`,
  which is off for every market. Dormant.
* **C7 — `updateDiscountForAll()`** is public and loops all borrowers through the
  same discount path; same class as F1 but the per-user reduction is still bounded
  by `interest` and `totalReserves`. Mainly a griefing/gas vector.

---

## 6. Entry-point ledger

### 6.1 Oracle (target) — 29 external selectors, extracted from runtime bytecode
| selector | function | guard | exploitable? |
|----------|----------|-------|--------------|
| `207c64fb` | `validate(address)` | **none** (by design) | Writes stored price. REPORTER: gated to Chainlink±15%. CHAINLINK: reverts (dead feeds, C2). UNISWAP: writes pool-TWAP with no anchor — **inert because CF=0** (C1). |
| `68f9a97f` | `pokeFailedOverPrice(bytes32)` | requires `failoverActive` | None active (C6). |
| `fc57d4df` | `getUnderlyingPrice(address)` | view | Returns stored price; consumed by comptroller. |
| `fe2c6198` `db55d367` `60846bc6` `eaa1c2ca` `37c0e12d` `8a003888` `6030abc4` `1a125204` `276c2cba` `20686c3f` `4da21942` `29feb7bc` `9e09ed5f` | price/config/observation getters | view | Read-only. |
| `e9206d78` `24105209` `92b84357` `d1b353b4` `69aa3ac6` `8da5cb5b` `f851a440` | params/owner/admin getters | view | Read-only. |
| `3f8c7683` `4b80fbcd` | `addNewConfig` / `updateConfig` | `onlyOwner` | Admin only (C4). |
| `5f396923` `8185b81c` | `activateFailover` / `deactivateFailover` | `onlyOwner` | Admin only. |
| `f2fde38b` `79ba5097` | `transferOwnership` / `acceptOwnership` | `onlyOwner`/pending | Admin only. |

5 further `PUSH4` immediates in the bytecode are non-selector constants (the
`ethHash` word etc.); "absence/presence of a byte pattern" was not used to conclude
anything about behaviour.

### 6.2 gToken (`GErc20`) value-touching externals
`mint/redeem/redeemUnderlying/borrow/repayBorrow*/liquidateBorrow` — standard
Compound, gated by comptroller `*Allowed` hooks and the liquidity check.
**`updateUserDiscount(address)` (`ebe8702b`) and `updateDiscountForAll()` — no
access control → F1 / C7.** `sweepToken`, `_addReserves`, `_setDiscountLevel`,
`_delegateGammaLikeTo`, admin `_set*` — admin-gated.

### 6.3 Comptroller (`Gammatroller`)
`enterMarkets/exitMarkets/*Allowed/getAccountLiquidity/liquidateCalculateSeizeTokens`
— standard Compound; collateral value strictly `CF × exchangeRate × price × balance`
(so CF=0 ⇒ 0). All `_set*` are `onlyOwner`/pauseGuardian.

---

## 7. Rebuttal register (candidates killed, with the reason)

| candidate | why it dies |
|-----------|-------------|
| Manipulate gAQUA/gGAMMA TWAP → over-borrow (the brief's priority) | **CF=0 and borrows=0** for both markets; their price contributes 0 to the liquidity calc (`Gammatroller.sol:645-673`). Value path absent. → C1. |
| Single-tx pool manipulation of the TWAP | Standard counterfactual accumulator (`UniswapLib.currentCumulativePrices`): a same-tx swap sets `blockTimestampLast=now`, so the manipulated spot enters with `timeElapsed=0`. Window is always ≥ anchorPeriod (1800s). Not single-tx movable. |
| "shape-6" gFRAX/gBNBx priced at ~0 (pool=address(0)) → free borrow | They are **CHAINLINK** markets (pool=0 is required), with real stored prices $0.99/$727. Not zero. (They are instead *frozen*, C2.) |
| Push a REPORTER collateral's price up to over-borrow | REPORTER stores the Chainlink price only if within ±15% of the Uniswap TWAP; pool manipulation can only *freeze* (PriceGuarded), never set an arbitrary value. |
| Zero oracle price → free borrow of gFRAX/gBNBx | `borrowAllowed` and the liquidity calc **reject price==0** (`Gammatroller.sol:385,651`). Frozen prices are non-zero. |
| Deprecated gGAMMA `0x0c6dd143…` as a lever | Delisted from comptroller (no authority/CF); its GAMMA is only redeemable by its own holders. |
| Drain gBNB's $41k cash via F1 | gBNB is `isMarketListed=false` in PlanetDiscount ⇒ `changeUserBorrowDiscount` returns a no-op for it. Only reachable indirectly via freed liquidity (bounded by other markets' reserves ≈ F1's cap). |
| Chainlink-feed manipulation (CHAINLINK/REPORTER) | Feeds are genuine Chainlink aggregators; not unprivileged-manipulable. Staleness (C2/C3) is a degradation, not an attacker primitive. |

**Adversarial recombination.** The strongest attack assembled from everything found
is F1 (open) *plus* C1 (dormant): if an admin ever restores CF on gAQUA/gGAMMA,
combine cheap multi-block TWAP inflation of the ~$22k AQUA pool with F1's freed
liquidity to over-borrow the deep markets (gBNB $41k, gUSDT $13k). Today the C1 leg
is closed by CF=0, so the chain collapses to F1 alone at its reserve-bounded size.

---

## 8. What I could not read / assumptions
* **Historical state** (archive) — unavailable (pruned RPC; Etherscan
  `account`/`logs` gated for BSC). Affects only Open-Question 1 (CF history); the
  live conclusion does not depend on it.
* **Off-chain component:** whoever calls `validate()` as a keeper decides how fresh
  REPORTER prices are (C3). No signing/attestation logic is in the trust path — the
  oracle reads on-chain Chainlink and PancakeSwap directly, so there is no external
  message whose contents must be trusted beyond those two sources.
* All source used is Etherscan-verified for the deployed addresses; F1 was
  additionally confirmed against the **deployed runtime bytecode** (selector
  present) and by **live-state simulation**, so it does not rest on source-vs-
  bytecode parity assumptions.
